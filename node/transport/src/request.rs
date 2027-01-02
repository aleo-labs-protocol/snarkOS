// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The requesting end of a connection: a request, and its reply item by item.

use crate::{
    Class,
    Config,
    Refusal,
    RequestError,
    Requester,
    Route,
    budget::{Charge, Share},
    conn::Lifetime,
    items::{ChunkedBody, DecodeError, ItemDecoder},
};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{
    Request,
    StatusCode,
    body::{Body, Incoming},
};
use std::{
    future::{Future, poll_fn},
    io,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, sleep_until, timeout},
};

impl From<DecodeError> for RequestError {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::TooLarge => Self::TooLarge,
            DecodeError::Malformed => Self::Malformed,
        }
    }
}

/// hyper reports a reset stream and a failed connection alike.
fn link(error: hyper::Error) -> RequestError {
    RequestError::Link(io::Error::other(error))
}

/// The slots of the requests on one connection. hyper queues without bound what the streams of
/// the connection cannot take, so a request goes to hyper only with a slot.
pub(crate) struct Slots {
    bulk: ClassSlots,
    control: ClassSlots,
}

impl Slots {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            bulk: ClassSlots::new(config.bulk_in_flight, config.max_waiting),
            control: ClassSlots::new(config.control_in_flight(), config.max_waiting),
        }
    }

    fn of(&self, class: Class) -> &ClassSlots {
        match class {
            Class::Bulk => &self.bulk,
            Class::Control => &self.control,
        }
    }
}

/// The slots of one class.
struct ClassSlots {
    /// A permit for each request that is in flight or waits for a slot. Nothing waits for these
    /// permits.
    places: Arc<Semaphore>,
    /// A permit for each request in flight, granted in the order of the calls.
    slots: Arc<Semaphore>,
}

/// What a request holds from before it is sent until its reply has ended.
struct Slot {
    _slot: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
}

impl ClassSlots {
    fn new(in_flight: u32, max_waiting: u32) -> Self {
        let places = in_flight as usize + max_waiting as usize;
        Self { places: Arc::new(Semaphore::new(places)), slots: Arc::new(Semaphore::new(in_flight as usize)) }
    }

    /// Waits for a slot, first come first served, for at most `max_wait` and while the connection
    /// is up. `Busy` at once if as many requests wait as may.
    async fn take(&self, max_wait: Duration, lifetime: &Lifetime) -> Result<Slot, RequestError> {
        // Dropped with this future, so a request that gives up leaves its place.
        let place = self.places.clone().try_acquire_owned().map_err(|_| RequestError::Busy)?;
        let mut slot = pin!(self.slots.clone().acquire_owned());
        let mut closed = pin!(lifetime.closed());
        let slot = poll_fn(|cx| match slot.as_mut().poll(cx) {
            Poll::Ready(slot) => Poll::Ready(slot.ok()),
            Poll::Pending => closed.as_mut().poll(cx).map(|_| None),
        });
        match timeout(max_wait, slot).await {
            Ok(Some(slot)) => Ok(Slot { _slot: slot, _place: place }),
            Ok(None) => Err(RequestError::Link(io::ErrorKind::NotConnected.into())),
            Err(_) => Err(RequestError::Busy),
        }
    }
}

/// The time limits of one request.
struct Limits {
    /// The longest single wait for the peer.
    progress: Duration,
    /// When the whole reply must have arrived.
    deadline: Option<Instant>,
}

impl Limits {
    fn starting_now(route: &Route) -> Self {
        Self {
            progress: route.progress,
            deadline: route.deadline.and_then(|deadline| Instant::now().checked_add(deadline)),
        }
    }

    /// Waits for the peer's next `step`, until the earlier of `progress` from now and the deadline.
    async fn bound<T>(&self, step: impl Future<Output = T>) -> Result<T, RequestError> {
        self.bound_for(self.progress, step).await.ok_or(RequestError::Deadline)
    }

    /// Waits for `step` until the earlier of `wait` from now and the deadline: `None` if that
    /// comes first. The limits bound waits: a step that needs no wait is done after them too.
    async fn bound_for<T>(&self, wait: Duration, step: impl Future<Output = T>) -> Option<T> {
        let wait = Instant::now().checked_add(wait);
        let Some(until) = [wait, self.deadline].into_iter().flatten().min() else { return Some(step.await) };
        let mut step = pin!(step);
        let mut late = pin!(sleep_until(until));
        // The step is polled first, and the timer with what the step leaves of the cooperative
        // budget of the task. So a step that is pending only for want of that budget does not time
        // out, as it does under `timeout_at`.
        poll_fn(|cx| match step.as_mut().poll(cx) {
            Poll::Ready(done) => Poll::Ready(Some(done)),
            Poll::Pending => late.as_mut().poll(cx).map(|()| None),
        })
        .await
    }

    /// Charges an item of `bytes` to `share`, and through it to the budget of the node. The wait
    /// for the two is this node's own. If it is longer than `progress` or lasts until the
    /// deadline, it fails with what the item waited for then, `Share` or `Budget`; and with
    /// `Link` if the connection of `lifetime` ends first.
    async fn charge(&self, share: &Share, bytes: u64, lifetime: &Lifetime) -> Result<Option<Charge>, RequestError> {
        let has_share = AtomicBool::new(false);
        let mut charge = pin!(share.charge_telling(bytes, &has_share));
        let mut closed = pin!(lifetime.closed());
        let charge = poll_fn(|cx| match charge.as_mut().poll(cx) {
            Poll::Ready(charge) => Poll::Ready(Some(charge)),
            Poll::Pending => closed.as_mut().poll(cx).map(|_| None),
        });
        match self.bound_for(self.progress, charge).await {
            Some(Some(charge)) => Ok(charge),
            Some(None) => Err(RequestError::Link(io::ErrorKind::NotConnected.into())),
            None if has_share.load(Ordering::Relaxed) => Err(RequestError::Budget),
            None => Err(RequestError::Share),
        }
    }
}

/// The bytes of a charged item that must arrive in each `progress` that its reply waits for the
/// peer, unless the item ends. Asked of each item, so a link must carry it for every bulk reply in
/// flight at once. The same number as `MIN_WRITE_BYTES` in `conn.rs`, which a connection asks of its
/// own writes; either can change without the other.
pub(crate) const MIN_ITEM_BYTES: usize = 64 * 1024;

/// An item of a bulk reply from its charge until it is returned, and the window of its rate.
struct Assembly {
    charge: Charge,
    /// How much of the item had arrived when the window began.
    counted: usize,
    /// How long the reply has waited for the peer in the window.
    waited: Duration,
}

/// Adds a wait for the peer to those of the window when it ends, or when its future is dropped.
struct Waiting<'a> {
    waited: &'a mut Duration,
    since: Instant,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        *self.waited = self.waited.saturating_add(self.since.elapsed());
    }
}

impl Assembly {
    fn new(charge: Charge) -> Self {
        Self { charge, counted: 0, waited: Duration::ZERO }
    }

    /// Waits for the peer's next `step` towards the item, of which `received` bytes have arrived:
    /// within `limits`, and for no longer than the window has left of `progress`. The window
    /// begins again once `MIN_ITEM_BYTES` have arrived in it.
    async fn wait<T>(
        &mut self,
        received: usize,
        limits: &Limits,
        step: impl Future<Output = T>,
    ) -> Result<T, RequestError> {
        if received.saturating_sub(self.counted) >= MIN_ITEM_BYTES {
            (self.counted, self.waited) = (received, Duration::ZERO);
        }
        let left = limits.progress.saturating_sub(self.waited);
        let _waiting = Waiting { waited: &mut self.waited, since: Instant::now() };
        limits.bound_for(left, step).await.ok_or(RequestError::Deadline)
    }
}

impl Requester {
    /// One request on one stream. Returns when the reply has started. Dropping the future cancels
    /// the stream. Cancelling is for the exception: each cancelled request costs both ends
    /// bookkeeping for the reset, and a caller that drops hundreds a second loses the connection.
    ///
    /// The request first waits for a slot of the route's class, at most the route's `max_wait`;
    /// `deadline` and `progress` count from the slot. It fails with `Busy`, and nothing is sent, if
    /// no slot comes free in that time or if `Config::max_waiting` requests of the class already
    /// wait. It holds the slot until its reply has ended.
    ///
    /// Nothing is sent, and no slot is taken, for a route with a path that a `Route` may not have,
    /// for a route of `Class::Bulk` with a `max_item_bytes` that it may not have, or for a body
    /// above the route's `max_request_bytes`: the request fails with `Invalid`.
    pub async fn request(&self, route: &'static Route, body: Bytes) -> Result<Response, RequestError> {
        if !route.has_usable_path() {
            return Err(RequestError::Invalid(format!("`{}` is not a path of a request", route.path)));
        }
        // No start checks the routes of the requests.
        if let Some(fault) = route.item_limit_fault(self.share.total_bytes()) {
            return Err(RequestError::Invalid(fault));
        }
        let (length, limit) = (body.len() as u64, route.max_request_bytes);
        if length > limit {
            let why = format!("a body of {length} bytes is above the route's limit of {limit}");
            return Err(RequestError::Invalid(why));
        }
        let request = Request::post(route.path)
            .body(ChunkedBody::new(body))
            .map_err(|error| RequestError::Invalid(error.to_string()))?;
        let slot = self.slots.of(route.class).take(route.max_wait, &self.lifetime).await?;
        let limits = Limits::starting_now(route);
        // On a timeout, or when the connection ends, the future of `send_request` is dropped,
        // which cancels the stream.
        let mut start = pin!(self.sender.clone().send_request(request));
        let mut closed = pin!(self.lifetime.closed());
        let start = poll_fn(|cx| match start.as_mut().poll(cx) {
            Poll::Ready(reply) => Poll::Ready(Some(reply)),
            Poll::Pending => closed.as_mut().poll(cx).map(|_| None),
        });
        let Some(reply) = limits.bound(start).await? else {
            return Err(RequestError::Link(io::ErrorKind::NotConnected.into()));
        };
        let reply = reply.map_err(link)?;
        if reply.status() != StatusCode::OK {
            return Err(RequestError::Refused(Refusal::from_status(reply.status().as_u16())));
        }
        Ok(Response {
            reading: Some(Reading {
                body: reply.into_body(),
                decoder: ItemDecoder::new(route.max_response_bytes, route.max_item_bytes),
                share: (route.class == Class::Bulk).then(|| self.share.clone()),
                assembly: None,
                returned: None,
                _slot: slot,
            }),
            limits,
            failed: false,
            received: Arc::default(),
            lifetime: self.lifetime.clone(),
        })
    }
}

/// A reply being read. Dropping it cancels the stream. Nothing times out a `Response` that is not
/// polled: it holds its stream until the whole reply has arrived, and its slot until the reply has
/// ended (`next` returned `None` or an error) or it is dropped. It also holds what an item is
/// charged to the `Budget`, and to the share of its connection, until the call of `next` after
/// the one that returned the item, or until the reply ends. So the item stays charged while the
/// caller works on it, and a `Response` that is no longer read keeps the charge of the item it
/// returned last, or of the one in the middle of which it was left.
pub struct Response {
    /// `None` once the reply has ended or failed.
    reading: Option<Reading>,
    limits: Limits,
    failed: bool,
    /// The bytes of the body that have arrived (see [`Response::received`]).
    received: Arc<AtomicU64>,
    /// Keeps the connection open while the reply is read.
    lifetime: Arc<Lifetime>,
}

/// What a reply holds until it has ended. The fields drop in this order: the stream is cancelled
/// before the slot is free.
struct Reading {
    body: Incoming,
    decoder: ItemDecoder,
    /// What the items of a reply to a bulk route are charged to.
    share: Option<Share>,
    /// The item that has started, if it is charged.
    assembly: Option<Assembly>,
    /// What the item that `next` returned last is charged: kept until the next call.
    returned: Option<Charge>,
    _slot: Slot,
}

impl Response {
    /// The next item; `None` after the last one.
    ///
    /// On a route of `Class::Bulk`, an item whose length has arrived is charged until the call
    /// after the one that returns it, or until the reply ends: first to the share that its
    /// connection has of the `Budget` of the node (`Budget::share_bytes`), then to the budget. A
    /// call first gives back the charge of the item that the call before it returned, so one
    /// reply is charged for one item at a time. While the share or the budget does not cover an
    /// item, no more of the reply is read (the chunk that carried the length is held). The reply
    /// fails if a call waits for the two longer than `progress` or until the `deadline`, with
    /// `Share` or `Budget` for the one it waited for then; and with `Link` if the connection ends
    /// in that wait. The peer's reset of the reply does not end that wait.
    ///
    /// From its charge on, in each `progress` that a call of `next` waits for the peer, 64 KiB
    /// of the item must arrive, or its end: otherwise the reply fails with `Deadline`. So an
    /// item that stops coming is given up within two `progress` of waiting. The rate is asked of
    /// each item, so a link must carry it for every bulk reply in flight: with four of them and a
    /// `progress` of 10 s, a link below about 26 KiB a second loses its replies.
    ///
    /// The time between two calls does not count for these limits. The serving end has its own:
    /// it cuts a reply that nobody reads when a chunk has waited for its `progress`.
    pub async fn next(&mut self) -> Result<Option<Bytes>, RequestError> {
        // A failed reply must not look complete.
        if self.failed {
            return Err(RequestError::Link(io::ErrorKind::NotConnected.into()));
        }
        let Some(reading) = &mut self.reading else { return Ok(None) };
        let next = reading.next(&self.limits, &self.lifetime, &self.received).await;
        if !matches!(next, Ok(Some(_))) {
            // Dropping the body cancels the stream, unless it has ended.
            self.reading = None;
            self.failed = next.is_err();
        }
        next
    }

    /// A count of the bytes of the reply's body that `next` has read so far, the length prefixes
    /// of the items with them. It rises while an item arrives, before `next` returns the item.
    pub fn received(&self) -> Arc<AtomicU64> {
        self.received.clone()
    }

    /// Every remaining item. For the replies of control routes: an item that this has gathered is
    /// no longer charged to the `Budget`, so the reply of a bulk route is read with `next`.
    pub async fn collect(mut self) -> Result<Vec<Bytes>, RequestError> {
        let mut items = Vec::new();
        while let Some(item) = self.next().await? {
            items.push(item);
        }
        Ok(items)
    }
}

impl Reading {
    async fn next(
        &mut self,
        limits: &Limits,
        lifetime: &Lifetime,
        body_bytes: &AtomicU64,
    ) -> Result<Option<Bytes>, RequestError> {
        // The caller asks for the next item: the one it has is no longer charged. This comes before
        // the charge of the next item, which may need all of the share.
        self.returned = None;
        loop {
            if let Some(share) = &self.share
                && self.assembly.is_none()
                && let Some(length) = self.decoder.next_length()?
            {
                self.assembly = limits.charge(share, length as u64, lifetime).await?.map(Assembly::new);
            }
            if let Some(item) = self.decoder.next()? {
                self.returned = self.assembly.take().map(|assembly| assembly.charge);
                return Ok(Some(item));
            }
            let (received, frame) = (self.decoder.received(), self.body.frame());
            let frame = match &mut self.assembly {
                Some(assembly) => assembly.wait(received, limits, frame).await?,
                None => limits.bound(frame).await?,
            };
            match frame {
                Some(Ok(frame)) => {
                    if let Ok(chunk) = frame.into_data() {
                        body_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        self.decoder.feed(chunk);
                    }
                }
                Some(Err(error)) => return Err(link(error)),
                // hyper ends the body without an error when the peer resets the stream with
                // NO_ERROR. Only an end the peer marked on the stream is the end of the reply.
                None if !self.body.is_end_stream() => {
                    return Err(RequestError::Link(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "the reply was reset before its end",
                    )));
                }
                None => {
                    self.decoder.finish()?;
                    return Ok(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Budget,
        Class,
        Config,
        EndReason,
        Handler,
        Peer,
        Place,
        Reply,
        Role,
        Server,
        StartError,
        conn::{MAX_OWN_RESETS, MAX_PENDING_RESET_STREAMS, MAX_REMEMBERED_RESETS, READY_PATH, start_serving},
        items::{BODY_CHUNK_BYTES, ITEM_LENGTH_BYTES, item_prefix},
        rt::Exec,
        start_requester,
        start_server,
        test_helpers::{
            FakeIdentity,
            FedBody,
            HandBody,
            RawClient,
            RawFrame,
            Stalls,
            TWO_ITEMS,
            WAIT,
            WireState,
            ends,
            establish,
            fast_keep_alive,
            frame,
            raw,
            raw_client,
            raw_server,
            ready_client,
            resets_spent,
            slow_writes_close,
            soon,
            stall,
            start_both,
            start_both_charging,
            tracked,
            until,
            wire,
        },
    };

    use hyper_util::rt::TokioIo;
    use std::{
        error::Error,
        iter::repeat_n,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf},
        sync::{mpsc, watch},
        task::JoinHandle,
    };

    const KIB: usize = 1024;
    const MIB: usize = 1024 * 1024;
    /// The lower bound of a wait of 300 ms.
    const ALMOST_300_MS: Duration = Duration::from_millis(240);
    /// The IP the serving end is told its peer has.
    const PEER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

    /// A route whose items may be as large as its reply.
    const fn route(path: &'static str) -> Route {
        Route {
            path,
            class: Class::Control,
            max_wait: WAIT,
            deadline: None,
            progress: WAIT,
            pace: None,
            max_request_bytes: 1000,
            max_response_bytes: 64 * MIB as u64,
            max_item_bytes: 64 * MIB as u64,
        }
    }

    /// The share that a connection has of a budget of 1 MiB: the largest item of the bulk routes
    /// that the tests use on such a connection.
    const QUARTER_MIB: u64 = MIB as u64 / 4;

    /// A route of the bulk class, whose requests wait for a slot for longer than a test runs. The
    /// test server answers `"/bulk/x"` as it answers `"/x"`. An item may be as large as the reply
    /// has room for, which is below the share of the default budget.
    const fn bulk(path: &'static str) -> Route {
        let reply = route(path);
        Route {
            class: Class::Bulk,
            max_wait: Duration::from_secs(60),
            max_item_bytes: reply.max_response_bytes - ITEM_LENGTH_BYTES as u64,
            ..reply
        }
    }

    static ECHO: Route = route("/echo");
    static NONE: Route = route("/none");
    static THREE: Route = route("/three");
    static REFUSE: Route = route("/refuse");
    static BIG: Route = Route { max_response_bytes: 207, max_item_bytes: 207, ..route("/big") };
    static STREAM: Route = route("/stream");
    static PANIC: Route = route("/panic");
    static NEVER: Route = route("/never");
    static SLEEP: Route = Route { deadline: Some(Duration::from_millis(300)), ..route("/sleep") };
    static HOLD: Route = Route { progress: Duration::from_millis(300), ..route("/hold") };
    static DRIP: Route =
        Route { deadline: Some(Duration::from_millis(500)), progress: Duration::from_secs(2), ..route("/drip") };
    static UNREAD: Route = Route { progress: Duration::from_millis(300), ..route("/unread") };
    static TWO_MIB: Route = Route { progress: Duration::from_secs(60), ..route("/two-mib") };
    static STALL: Route = Route { progress: Duration::from_millis(300), ..route("/stall") };
    static SMALL_ITEMS: Route = route("/small-items");
    static MEDIUM_ITEMS: Route = route("/medium-items");
    static HOLD_LARGE: Route = route("/hold-large");
    static HOLD_CHUNK: Route = route("/hold-chunk");
    static SMALL_THEN_END: Route = route("/small-then-end");
    static SMALL_THEN_WAIT: Route = route("/small-then-wait");
    static ITEM_THEN_WAIT: Route = route("/item-then-wait");
    static LARGE: Route = route("/large");
    static CHUNK_ITEMS: Route = Route { progress: Duration::from_millis(300), ..route("/chunk-items") };
    static FOUR_MIB: Route = Route { progress: Duration::from_millis(300), ..route("/four-mib") };
    static TAIL: Route = route("/tail");
    /// An item for each size the request states.
    static SIZED: Route = route("/sized");
    /// With its prefix, the item of `TAIL` is one chunk more than the window of a stream.
    const TAIL_ITEM_BYTES: usize = MIB + BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES;
    /// Of DATA frames of 13 bytes that do not end their streams, h2 lets 105 wait unread.
    const SMALL_REPLIES: usize = 300;
    static BULK_ECHO: Route = Route { max_item_bytes: QUARTER_MIB, ..bulk("/bulk/echo") };
    static BULK_NEVER: Route = bulk("/bulk/never");
    static BULK_TWO_MIB: Route = Route { progress: Duration::from_secs(60), ..bulk("/bulk/two-mib") };
    static BULK_BIG: Route = bulk("/bulk/big");
    static BULK_HOLD: Route =
        Route { progress: Duration::from_millis(300), max_item_bytes: QUARTER_MIB, ..bulk("/bulk/hold") };
    static BULK_STREAM: Route = bulk("/bulk/stream");
    static BULK_SIZED: Route = bulk("/bulk/sized");
    static BULK_MEDIUM_ITEMS: Route = bulk("/bulk/medium-items");
    static BULK_FOUR_MIB: Route = Route { progress: Duration::from_millis(100), ..bulk("/bulk/four-mib") };
    /// Routes whose items the serving end keeps to 1,000 bytes. The test server answers
    /// `"/capped/x"` as it answers `"/x"`.
    static CAPPED_SIZED: Route = Route { max_item_bytes: 1000, ..route("/capped/sized") };
    static CAPPED_UNREAD: Route = Route { max_item_bytes: 1000, ..route("/capped/unread") };
    /// A route of the replies that a test feeds, which waits for its peer for longer than a test runs.
    static BULK_PATIENT: Route =
        Route { progress: Duration::from_secs(60), max_item_bytes: QUARTER_MIB, ..bulk("/bulk/patient") };
    /// Routes of such replies with a `progress` of 500 ms, of 1 s and of 2 s. The last is for a
    /// connection with a share of 1 MiB.
    static BULK_PACED: Route =
        Route { progress: Duration::from_millis(500), max_item_bytes: QUARTER_MIB, ..bulk("/bulk/paced") };
    static BULK_PACED_1_S: Route =
        Route { progress: Duration::from_secs(1), max_item_bytes: QUARTER_MIB, ..bulk("/bulk/paced-1-s") };
    static BULK_PACED_2_S: Route =
        Route { progress: Duration::from_secs(2), max_item_bytes: MIB as u64, ..bulk("/bulk/paced-2-s") };
    static PACED: Route = Route { progress: Duration::from_millis(500), ..route("/paced") };
    /// The routes the test server knows.
    static ROUTES: &[&Route] = &[
        &ECHO,
        &NONE,
        &THREE,
        &REFUSE,
        &BIG,
        &STREAM,
        &PANIC,
        &NEVER,
        &SLEEP,
        &HOLD,
        &DRIP,
        &UNREAD,
        &TWO_MIB,
        &STALL,
        &SMALL_ITEMS,
        &MEDIUM_ITEMS,
        &HOLD_LARGE,
        &HOLD_CHUNK,
        &SMALL_THEN_END,
        &SMALL_THEN_WAIT,
        &ITEM_THEN_WAIT,
        &LARGE,
        &CHUNK_ITEMS,
        &FOUR_MIB,
        &TAIL,
        &SIZED,
        &BULK_ECHO,
        &BULK_NEVER,
        &BULK_TWO_MIB,
        &BULK_BIG,
        &BULK_HOLD,
        &BULK_STREAM,
        &BULK_SIZED,
        &BULK_MEDIUM_ITEMS,
        &BULK_FOUR_MIB,
        &CAPPED_SIZED,
        &CAPPED_UNREAD,
    ];

    /// Routes the test server does not know.
    static UNKNOWN: Route = route("/unknown");
    static ECHO_WITH_QUERY: Route = route("/echo?x=1");
    /// The path of `BIG`, with a limit its reply fits.
    static BIG_ALLOWED: Route = Route { max_response_bytes: 208, max_item_bytes: 208, ..route("/big") };
    /// The path of `TWO_MIB`, with a deadline.
    static TWO_MIB_HASTY: Route = Route { deadline: Some(Duration::from_millis(300)), ..route("/two-mib") };
    /// The path of `HOLD`, for a requester that waits.
    static HOLD_PATIENT: Route = route("/hold");
    /// The path of `NEVER`, for a requester that gives up early.
    static NEVER_HASTY: Route = Route { progress: Duration::from_millis(300), ..route("/never") };
    static BULK_UNKNOWN: Route = bulk("/bulk/unknown");
    /// The path of `BULK_BIG`, with a limit below its item.
    static BULK_BIG_TIGHT: Route = Route { max_response_bytes: 207, max_item_bytes: 199, ..bulk("/bulk/big") };
    /// The path of `BULK_ECHO`, for a requester that does not wait long for a slot.
    static BULK_ECHO_IMPATIENT: Route = Route { max_wait: Duration::from_millis(300), ..bulk("/bulk/echo") };
    /// The path of `BULK_ECHO`, with time limits.
    static BULK_ECHO_HASTY: Route = Route {
        deadline: Some(Duration::from_millis(300)),
        progress: Duration::from_millis(300),
        ..bulk("/bulk/echo")
    };
    /// A route with the time limits of `BULK_ECHO_HASTY`, of the other class.
    static ECHO_HASTY: Route =
        Route { deadline: Some(Duration::from_millis(300)), progress: Duration::from_millis(300), ..route("/echo") };
    /// The paths of `SIZED` and `BULK_SIZED`, for a requester that gives up early.
    static SIZED_HASTY: Route = Route { progress: Duration::from_millis(500), ..route("/sized") };
    static BULK_SIZED_HASTY: Route = Route { progress: Duration::from_millis(500), ..bulk("/bulk/sized") };

    /// The body of a request to `SIZED`.
    fn sizes(sizes: &[usize]) -> Bytes {
        sizes.iter().flat_map(|size| (*size as u32).to_le_bytes()).collect()
    }

    /// Item `index` of a streamed reply, `size` bytes long.
    fn stream_item(index: usize, size: usize) -> Bytes {
        Bytes::from(vec![index as u8; size])
    }

    /// How the producer of a streamed reply behaves.
    struct Producer {
        items: usize,
        item_bytes: usize,
        /// The pause after each item.
        pause: Duration,
        /// Whether it keeps its sender after the last item, so that the reply does not end.
        holds: bool,
    }

    /// Counts its drops.
    struct CountDrop(Arc<watch::Sender<usize>>);

    impl Drop for CountDrop {
        fn drop(&mut self) {
            self.0.send_modify(|drops| *drops += 1);
        }
    }

    /// Records its calls and answers by path.
    struct TestHandler {
        calls: watch::Sender<Vec<(&'static Route, Bytes, Peer<FakeIdentity>)>>,
        /// The number of items the producers of streamed replies have sent.
        sent: Arc<watch::Sender<usize>>,
        /// Set when a producer's `send` fails: the time since its last successful `send`.
        ended: Arc<watch::Sender<Option<Duration>>>,
        /// The number of `/never` calls whose future was dropped.
        dropped: Arc<watch::Sender<usize>>,
        /// The number of tracked items that are still in memory.
        live: Arc<watch::Sender<usize>>,
        /// Set to end the replies of `/small-then-wait` and `/item-then-wait`.
        release: watch::Sender<bool>,
    }

    impl TestHandler {
        fn calls(&self) -> usize {
            self.calls.borrow().len()
        }

        fn sent(&self) -> usize {
            *self.sent.borrow()
        }

        /// The bodies of the requests, in the order of the calls.
        fn bodies(&self) -> Vec<Bytes> {
            self.calls.borrow().iter().map(|(_, body, _)| body.clone()).collect()
        }

        fn stream(&self, place: Place, producer: Producer) -> Reply {
            let (sender, reply) = Reply::stream(place);
            let (sent, ended) = (self.sent.clone(), self.ended.clone());
            tokio::spawn(async move {
                let mut last = Instant::now();
                for index in 0..producer.items {
                    if sender.send(stream_item(index, producer.item_bytes)).await.is_err() {
                        ended.send_replace(Some(last.elapsed()));
                        return;
                    }
                    last = Instant::now();
                    sent.send_modify(|sent| *sent += 1);
                    tokio::time::sleep(producer.pause).await;
                }
                if producer.holds {
                    sender.closed().await;
                }
            });
            reply
        }
    }

    impl Handler<FakeIdentity> for TestHandler {
        async fn handle(&self, peer: &Peer<FakeIdentity>, route: &'static Route, body: Bytes, place: Place) -> Reply {
            self.calls.send_modify(|calls| calls.push((route, body.clone(), peer.clone())));
            let path = route.path.strip_prefix("/bulk").or_else(|| route.path.strip_prefix("/capped"));
            match path.unwrap_or(route.path) {
                "/echo" | "/stall" => Reply::items(vec![body]),
                "/none" => Reply::items(vec![]),
                "/three" => Reply::items(vec![Bytes::from_static(b"one"), Bytes::new(), Bytes::from_static(b"three")]),
                // The body is the status to refuse with.
                "/refuse" => Reply::refused(Refusal::from_status(u16::from_le_bytes([body[0], body[1]]))),
                "/big" => Reply::items(vec![Bytes::from(vec![7; 200])]),
                "/stream" => {
                    self.stream(place, Producer { items: 20, item_bytes: MIB, pause: Duration::ZERO, holds: false })
                }
                "/unread" => self.stream(place, Producer {
                    items: usize::MAX,
                    item_bytes: MIB,
                    pause: Duration::ZERO,
                    holds: false,
                }),
                "/hold" => {
                    self.stream(place, Producer { items: 1, item_bytes: 1000, pause: Duration::ZERO, holds: true })
                }
                "/hold-large" => {
                    self.stream(place, Producer { items: 1, item_bytes: 70_000, pause: Duration::ZERO, holds: true })
                }
                "/hold-chunk" => self.stream(place, Producer {
                    items: 1,
                    item_bytes: BODY_CHUNK_BYTES,
                    pause: Duration::ZERO,
                    holds: true,
                }),
                "/small-then-end" => {
                    self.stream(place, Producer { items: 1, item_bytes: 3, pause: Duration::ZERO, holds: false })
                }
                "/small-then-wait" | "/item-then-wait" => {
                    let size = if route.path == "/small-then-wait" { 3 } else { 1000 };
                    let (sender, reply) = Reply::stream(place);
                    let mut release = self.release.subscribe();
                    tokio::spawn(async move {
                        sender.send(stream_item(0, size)).await.unwrap();
                        tokio::select! {
                            _ = release.wait_for(|release| *release) => {}
                            _ = sender.closed() => {}
                        }
                    });
                    reply
                }
                "/drip" => self.stream(place, Producer {
                    items: usize::MAX,
                    item_bytes: 300,
                    pause: Duration::from_millis(150),
                    holds: false,
                }),
                // With its prefix, each item is one chunk.
                "/chunk-items" => self.stream(place, Producer {
                    items: usize::MAX,
                    item_bytes: BODY_CHUNK_BYTES - ITEM_LENGTH_BYTES,
                    pause: Duration::ZERO,
                    holds: false,
                }),
                "/large" => Reply::items(vec![stream_item(0, 70_000)]),
                "/small-items" => Reply::items(vec![Bytes::from_static(b"abc"); 500]),
                "/medium-items" => Reply::items(vec![stream_item(3, 300); 500]),
                "/four-mib" => Reply::items(vec![tracked(4 * MIB, &self.live)]),
                "/tail" => Reply::items(vec![tracked(TAIL_ITEM_BYTES, &self.live)]),
                "/two-mib" => Reply::items(vec![stream_item(2, 2 * MIB)]),
                "/sized" => Reply::items(
                    body.chunks(4)
                        .map(|size| stream_item(5, u32::from_le_bytes(size.try_into().unwrap()) as usize))
                        .collect(),
                ),
                "/sleep" => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    Reply::items(vec![])
                }
                "/panic" => panic!("the test handler panics"),
                "/never" => {
                    let _dropped = CountDrop(self.dropped.clone());
                    std::future::pending().await
                }
                other => unreachable!("no test route {other}"),
            }
        }
    }

    /// A connection with `fake(1)` sending requests and `fake(2)` serving them with a `TestHandler`.
    struct Link {
        requester: Requester,
        server: Server,
        handler: Arc<TestHandler>,
    }

    fn handler() -> Arc<TestHandler> {
        Arc::new(TestHandler {
            calls: watch::channel(Vec::new()).0,
            sent: Arc::new(watch::channel(0).0),
            ended: Arc::new(watch::channel(None).0),
            dropped: Arc::new(watch::channel(0).0),
            live: Arc::new(watch::channel(0).0),
            release: watch::channel(false).0,
        })
    }

    /// The requesting end as bare frames, with the stream window that `settings` states, against a
    /// `TestHandler`. The ready exchange is done.
    async fn raw_link(
        settings: &[u8],
    ) -> (RawClient<WriteHalf<impl AsyncRead + AsyncWrite + Send + 'static>>, Server, Arc<TestHandler>) {
        raw_link_with(settings, &Config::default()).await
    }

    /// As `raw_link`, with `config` on the serving end.
    async fn raw_link_with(
        settings: &[u8],
        config: &Config,
    ) -> (RawClient<WriteHalf<impl AsyncRead + AsyncWrite + Send + 'static + use<>>>, Server, Arc<TestHandler>) {
        let handler = handler();
        let (requesting, serving) = ends(Role::Forward).await;
        let serve = start_server(serving, PEER_IP, handler.clone(), ROUTES, config);
        let (client, server) = tokio::join!(ready_client(requesting.stream, settings), serve);
        (client, server.unwrap(), handler)
    }

    /// hyper's client by hand as the requesting end, for the request bodies that the requester does
    /// not send, against a `TestHandler`. The ready exchange is done, with the body `ready`.
    async fn hyper_link<B>(ready: B) -> (hyper::client::conn::http2::SendRequest<B>, Server, Arc<TestHandler>)
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn Error + Send + Sync>>,
    {
        let config = Config::default();
        let handler = handler();
        let (requesting, serving) = ends(Role::Forward).await;
        let client = async {
            let builder = hyper::client::conn::http2::Builder::new(Exec);
            let (mut sender, connection) = builder.handshake(TokioIo::new(requesting.stream)).await.unwrap();
            tokio::spawn(connection);
            let ready = sender.send_request(Request::post(READY_PATH).body(ready).unwrap()).await.unwrap();
            assert_eq!(ready.status(), StatusCode::OK);
            sender
        };
        let serve = start_server(serving, PEER_IP, handler.clone(), ROUTES, &config);
        let (sender, server) = tokio::join!(client, serve);
        (sender, server.unwrap(), handler)
    }

    async fn link() -> Link {
        link_charging(&Budget::default()).await
    }

    /// A link whose connection charges `budget`.
    async fn link_charging(budget: &Budget) -> Link {
        let (config, handler) = (Config::default(), handler());
        let (requesting, serving) = ends(Role::Forward).await;
        let serve = start_server(serving, PEER_IP, handler.clone(), ROUTES, &config);
        let (requester, server) = start_both_charging(requesting, serve, &config, budget).await;
        Link { requester, server, handler }
    }

    /// As `link`, with settings for each end, and with the serving end over a stream that the `Stalls`
    /// control.
    async fn link_with(requesting: &Config, serving: &Config) -> (Link, Arc<Stalls>) {
        let handler = handler();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (b, stalls) = stall(b);
        let (dialed, accepted) = establish(Role::Forward, a, b).await;
        let serve = start_server(accepted, PEER_IP, handler.clone(), ROUTES, serving);
        let (requester, server) = start_both(dialed, serve, requesting).await;
        (Link { requester, server, handler }, stalls)
    }

    /// A link over a pipe of 4 MiB, with each end over a stream of its own `Stalls`: those of the
    /// requesting end, then those of the serving end.
    async fn link_over_stalls(config: &Config) -> (Link, Arc<Stalls>, Arc<Stalls>) {
        let handler = handler();
        let (a, b) = tokio::io::duplex(4 * MIB);
        let ((a, requesting), (b, serving)) = (stall(a), stall(b));
        let (dialed, accepted) = establish(Role::Forward, a, b).await;
        let serve = start_server(accepted, PEER_IP, handler.clone(), ROUTES, config);
        let (requester, server) = start_both(dialed, serve, config).await;
        (Link { requester, server, handler }, requesting, serving)
    }

    /// Polls `future` until it is done, or `yields` times: then it is dropped.
    async fn polled<T>(future: impl Future<Output = T>, mut yields: usize) -> Option<T> {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            if let Poll::Ready(done) = future.as_mut().poll(cx) {
                return Poll::Ready(Some(done));
            }
            if yields == 0 {
                return Poll::Ready(None);
            }
            yields -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    #[tokio::test]
    async fn requests_given_up_while_the_serving_end_reads_nothing_end_the_connection_at_a_limit() {
        const ROUNDS: usize = 20;
        let (link, _requesting, serving) = link_over_stalls(&Config::default()).await;
        let echo = async |link: &Link| link.requester.request(&ECHO, Bytes::new()).await?.collect().await;
        let mut ended = None;
        for _ in 0..ROUNDS {
            // The serving end takes nothing from its stream: what the caller sends waits there.
            serving.reads.store(true, Ordering::Relaxed);
            for _ in 0..3 * MAX_PENDING_RESET_STREAMS {
                let given_up = polled(link.requester.request(&ECHO, Bytes::new()), 3).await;
                assert!(given_up.is_none());
            }
            serving.resume_reads();
            // The serving end has taken all of it once it answers a request, or has ended.
            if soon(echo(&link)).await.is_err() {
                ended = Some(soon(link.server.closed()).await);
                break;
            }
        }
        assert_eq!(ended, Some(EndReason::LimitReached("too_many_resets".into())));
        assert_eq!(ended.map(|reason| reason.label()), Some("limit_too_many_resets"));
        assert_eq!(soon(link.requester.closed()).await, EndReason::PeerClosed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_honest_ends_do_not_blame_each_other() {
        const CALLERS: u64 = 48;
        let until = Instant::now() + Duration::from_secs(3);
        let mut reasons = Vec::new();
        while Instant::now() < until {
            let (link, requesting, serving) = link_over_stalls(&fast_keep_alive()).await;
            // Each end in turn reads nothing for 30 ms, as an end whose task is not polled.
            let stalls = tokio::spawn(async move {
                for round in 0.. {
                    let stalled = if round % 2 == 0 { &requesting } else { &serving };
                    stalled.reads.store(true, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    stalled.resume_reads();
                    tokio::time::sleep(Duration::from_millis(70)).await;
                }
            });
            // Callers that are refused, whose handler panics, that read a reply to its end, give
            // it up in the middle, or give the request up at once.
            let callers: Vec<_> = (0..CALLERS)
                .map(|caller| {
                    let requester = link.requester.clone();
                    tokio::spawn(async move {
                        let mut random = caller;
                        while !requester.is_closed() && Instant::now() < until {
                            random = random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                            let (what, items) = ((random >> 33) % 8, (random >> 40) % 700);
                            let read = async |route: &'static Route, body: Bytes, items: u64| {
                                let mut response = requester.request(route, body).await?;
                                for _ in 0..items {
                                    if response.next().await?.is_none() {
                                        break;
                                    }
                                }
                                Ok::<_, RequestError>(())
                            };
                            let _ = match what {
                                0 => read(&REFUSE, Bytes::from_static(&[0xf7, 0x01]), 0).await,
                                1 => read(&PANIC, Bytes::new(), 0).await,
                                2 => read(&ECHO, Bytes::from_static(b"abc"), 2).await,
                                3 => read(&SMALL_ITEMS, Bytes::new(), items).await,
                                4 => read(&MEDIUM_ITEMS, Bytes::new(), items).await,
                                5 => read(&STREAM, Bytes::new(), items % 30).await,
                                _ => polled(read(&ECHO, Bytes::new(), 2), items as usize % 4).await.unwrap_or(Ok(())),
                            };
                            tokio::task::yield_now().await;
                        }
                    })
                })
                .collect();
            for caller in callers {
                tokio::time::timeout(Duration::from_secs(30), caller).await.unwrap().unwrap();
            }
            stalls.abort();
            link.requester.close();
            reasons.push((soon(link.requester.closed()).await, soon(link.server.closed()).await));
        }
        let blames = |reason: &EndReason| matches!(reason, EndReason::PeerProtocolError(_));
        assert!(!reasons.iter().any(|(requesting, serving)| blames(requesting) || blames(serving)), "{reasons:?}");
        assert!(!reasons.is_empty());
    }

    /// As `link`, with `config` on both ends.
    async fn link_of(config: &Config) -> Link {
        link_with(config, config).await.0
    }

    /// How many requests of `class` wait for a slot on a connection with `config`.
    fn waiting(link: &Link, class: Class, config: &Config) -> usize {
        // The places taken, less the slots taken.
        let slots = link.requester.slots.of(class);
        config.max_waiting as usize + slots.slots.available_permits() - slots.places.available_permits()
    }

    /// Waits until `count` requests of `class` wait for a slot.
    async fn queued(link: &Link, class: Class, config: &Config, count: usize) {
        until(|| waiting(link, class, config) == count).await;
    }

    /// Waits until the value `watched` holds satisfies `reached`.
    async fn reached<T>(watched: &watch::Sender<T>, reached: impl FnMut(&T) -> bool) {
        let mut receiver = watched.subscribe();
        soon(receiver.wait_for(reached)).await.unwrap();
    }

    /// Reads items until the reply ends or fails: how many came, and what came after them.
    async fn drain(response: &mut Response) -> (usize, Result<Option<Bytes>, RequestError>) {
        let mut items = 0;
        loop {
            match response.next().await {
                Ok(Some(_)) => items += 1,
                last => break (items, last),
            }
        }
    }

    /// Reads the whole reply of `STREAM` and checks each item.
    async fn read_stream(response: &mut Response, handler: &TestHandler) {
        for index in 0..20 {
            let item = soon(response.next()).await.unwrap().unwrap();
            assert!(item == stream_item(index, MIB), "item {index} is damaged");
        }
        assert!(matches!(soon(response.next()).await, Ok(None)));
        assert_eq!(handler.sent(), 20);
    }

    impl Link {
        /// A request with an empty body, whose reply has started.
        async fn open(&self, route: &'static Route) -> Response {
            soon(self.requester.request(route, Bytes::new())).await.unwrap()
        }

        /// A request whose whole reply is read.
        async fn ask(&self, route: &'static Route, body: &[u8]) -> Result<Vec<Bytes>, RequestError> {
            let body = Bytes::copy_from_slice(body);
            soon(async { self.requester.request(route, body).await?.collect().await }).await
        }

        /// A request in a task of its own, whose whole reply is read.
        fn spawn_ask(
            &self,
            route: &'static Route,
            body: &'static [u8],
        ) -> JoinHandle<Result<Vec<Bytes>, RequestError>> {
            let requester = self.requester.clone();
            tokio::spawn(async move { requester.request(route, Bytes::from_static(body)).await?.collect().await })
        }

        /// The status of the answer to a POST to `path` with `body`, sent by hand: the requester
        /// sends no body above the limit of its route.
        async fn post(&self, path: &str, body: Bytes) -> StatusCode {
            let post = Request::post(path).body(ChunkedBody::new(body)).unwrap();
            soon(self.requester.sender.clone().send_request(post)).await.unwrap().status()
        }

        /// Checks that the connection still serves a request.
        async fn assert_usable(&self) {
            assert_eq!(self.ask(&ECHO, b"still here").await.unwrap(), [&b"still here"[..]]);
            assert!(!self.requester.is_closed() && !self.server.is_closed());
        }

        /// Waits until the handler has been called `calls` times.
        async fn called(&self, calls: usize) {
            reached(&self.handler.calls, |made| made.len() >= calls).await;
        }
    }

    #[tokio::test]
    async fn echo() {
        let link = link().await;
        assert_eq!(link.ask(&ECHO, b"hello").await.unwrap(), [&b"hello"[..]]);

        let calls = link.handler.calls.borrow();
        let (route, body, peer) = &calls[0];
        assert!(std::ptr::eq(*route, &ECHO));
        assert_eq!(body, &b"hello"[..]);
        // The requesting end is `fake(1)`, whose hello states port 4001.
        assert_eq!(peer.address, [1; 32]);
        assert_eq!(peer.listener_addr, SocketAddr::new(PEER_IP, 4001));
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn no_items() {
        let link = link().await;
        let mut response = link.open(&NONE).await;
        assert!(matches!(soon(response.next()).await, Ok(None)));
        // The end stays the end.
        assert!(matches!(soon(response.next()).await, Ok(None)));
        assert_eq!(link.handler.calls(), 1);
    }

    #[tokio::test]
    async fn several_items() {
        let link = link().await;
        assert_eq!(link.ask(&THREE, b"").await.unwrap(), [&b"one"[..], b"", b"three"]);
    }

    #[tokio::test]
    async fn unknown_path_is_refused() {
        let link = link().await;
        assert!(matches!(link.ask(&UNKNOWN, b"").await, Err(RequestError::Refused(Refusal::UnknownRoute))));
        assert_eq!(link.handler.calls(), 0);
    }

    #[tokio::test]
    async fn get_is_refused() {
        let link = link().await;
        // The requester only sends POST, so this request is built by hand.
        let get = Request::get(ECHO.path).body(ChunkedBody::default()).unwrap();
        let answer = soon(link.requester.sender.clone().send_request(get)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        assert_eq!(link.handler.calls(), 0);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn path_with_query_is_refused() {
        let link = link().await;
        // The requester sends no query, so this request is built by hand.
        let post = Request::post(ECHO_WITH_QUERY.path).body(ChunkedBody::default()).unwrap();
        let answer = soon(link.requester.sender.clone().send_request(post)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        assert_eq!(link.handler.calls(), 0);
    }

    #[tokio::test]
    async fn refusals_round_trip() {
        let link = link().await;
        let refusals = [
            (&400u16.to_le_bytes(), Refusal::BadRequest),
            (&404u16.to_le_bytes(), Refusal::UnknownRoute),
            (&413u16.to_le_bytes(), Refusal::TooLarge),
            (&429u16.to_le_bytes(), Refusal::RateLimited),
            (&503u16.to_le_bytes(), Refusal::CannotServe),
            (&529u16.to_le_bytes(), Refusal::NoPlace),
            // `Other` is sent as 500, whatever it holds.
            (&418u16.to_le_bytes(), Refusal::Other(500)),
        ];
        for (index, (status, refusal)) in refusals.into_iter().enumerate() {
            let outcome = link.ask(&REFUSE, status).await;
            assert!(matches!(outcome, Err(RequestError::Refused(refused)) if refused == refusal), "{outcome:?}");
            assert_eq!(link.handler.calls(), index + 1);
        }
    }

    #[tokio::test]
    async fn request_body_limit() {
        const AT_THE_LIMIT: [u8; 1000] = [5; 1000];
        const OVER_THE_LIMIT: [u8; 1001] = [5; 1001];

        let link = link().await;
        assert_eq!(link.ask(&ECHO, &AT_THE_LIMIT).await.unwrap(), [&AT_THE_LIMIT[..]]);
        assert_eq!(link.handler.calls(), 1);
        assert_eq!(link.post(ECHO.path, Bytes::from_static(&OVER_THE_LIMIT)).await, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(link.handler.calls(), 1);
    }

    #[tokio::test]
    async fn a_body_above_the_route_limit_is_not_sent() {
        let link = link().await;
        let over_the_limit = Bytes::from(vec![5; 1001]);
        let outcome = soon(link.requester.request(&ECHO, over_the_limit.clone())).await.map(drop);
        assert!(matches!(&outcome, Err(RequestError::Invalid(why)) if why.contains("1001")), "{outcome:?}");
        let text = outcome.unwrap_err().to_string();
        assert_eq!(text, "the request cannot be sent: a body of 1001 bytes is above the route's limit of 1000");
        assert_eq!(link.handler.calls(), 0);

        // Every slot of the class is taken: the request does not wait for one.
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(link.open(&BULK_ECHO).await);
        }
        let slots = link.requester.slots.of(Class::Bulk);
        let free = (slots.slots.available_permits(), slots.places.available_permits());
        let outcome = soon(link.requester.request(&BULK_ECHO_IMPATIENT, over_the_limit)).await.map(drop);
        assert!(matches!(outcome, Err(RequestError::Invalid(_))), "{outcome:?}");
        assert_eq!((slots.slots.available_permits(), slots.places.available_permits()), free);
        assert_eq!(free.0, 0);
        assert_eq!(link.handler.calls(), 4);
    }

    #[tokio::test]
    async fn a_request_body_that_stalls_is_given_up() {
        fn post(path: &str, stalls: bool) -> Request<HandBody> {
            Request::post(path).body(HandBody { chunks: vec![b"abc"], stalls }).unwrap()
        }

        // The requester's bodies cannot stall.
        let (mut sender, _server, handler) = hyper_link(HandBody { chunks: vec![], stalls: false }).await;

        let started = Instant::now();
        let stalled = soon(sender.send_request(post(STALL.path, true))).await;
        assert!(stalled.is_err(), "{stalled:?}");
        assert!(started.elapsed() >= ALMOST_300_MS);
        assert_eq!(handler.calls(), 0);

        let answer = soon(sender.send_request(post(ECHO.path, false))).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(handler.calls(), 1);
    }

    /// An empty DATA frame is no part of a request body: a request that is sent one every 50 ms is
    /// given up after the 300 ms of its route, as one whose body does not come.
    #[tokio::test]
    async fn a_request_body_of_empty_data_frames_is_given_up() {
        let (mut client, server, handler) = raw_link(&[]).await;

        let id = client.post(STALL.path, 0).await;
        let started = Instant::now();
        let is_answer = |frame: &RawFrame| frame.stream_id == id && frame.kind != raw::WINDOW_UPDATE;
        let answer = loop {
            client.send(&frame(raw::DATA, 0, id, &[])).await;
            if let Some(answer) = client.frame_within(Duration::from_millis(50), is_answer).await {
                break answer;
            }
            assert!(started.elapsed() < WAIT, "the request was not given up");
        };
        let waited = started.elapsed();
        assert_eq!(answer.kind, raw::RST_STREAM);
        assert!((ALMOST_300_MS..Duration::from_secs(1)).contains(&waited), "{waited:?}");
        assert_eq!(handler.calls(), 0);

        // The connection goes on.
        let id = client.post(ECHO.path, raw::END_STREAM).await;
        client.answer_ok(id).await;
        assert!(!server.is_closed());
    }

    #[tokio::test]
    async fn nothing_is_served_before_the_ready_request() {
        let config = Config { start_deadline: Duration::from_millis(300), ..Config::default() };
        for sends_ready in [false, true] {
            let handler = handler();
            let (requesting, serving) = ends(Role::Forward).await;
            let client = async {
                let mut client = raw_client(requesting.stream, &[]).await;
                client.settle().await;
                // Not the first request either.
                for _ in 0..3 {
                    let id = client.post(ECHO.path, raw::END_STREAM).await;
                    assert_eq!(client.answer(id).await.kind, raw::RST_STREAM);
                }
                assert_eq!(handler.calls(), 0);

                if sends_ready {
                    client.ready().await;
                    let id = client.post(ECHO.path, raw::END_STREAM).await;
                    assert_eq!(client.answer(id).await.kind, raw::HEADERS);
                    assert_eq!(handler.calls(), 1);
                }
                // The connection stays open.
                client
            };
            let serve = start_server(serving, PEER_IP, handler.clone(), ROUTES, &config);
            let (_client, server) = tokio::join!(client, serve);
            if sends_ready {
                assert!(!server.unwrap().is_closed());
            } else {
                assert!(matches!(server, Err(StartError::Timeout)));
            }
        }
    }

    #[tokio::test]
    async fn refused_requests_with_bodies_leave_the_connection_up() {
        let link = link().await;
        // Three times what the pipe between the ends holds, and less than the serving end reads of
        // a refused body: the whole body is read before the refusal.
        let body = Bytes::from(vec![7; 200_000]);
        for _ in 0..3000 {
            assert_eq!(link.post(UNKNOWN.path, body.clone()).await, StatusCode::NOT_FOUND);
        }
        // The body is above the limit of the route.
        for _ in 0..3000 {
            assert_eq!(link.post(ECHO.path, body.clone()).await, StatusCode::PAYLOAD_TOO_LARGE);
        }
        assert_eq!(link.handler.calls(), 0);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn a_refused_body_is_read_only_to_its_bound() {
        static CHUNK_BYTES: [u8; 16 * KIB] = [7; 16 * KIB];
        let chunk = || Bytes::from_static(&CHUNK_BYTES);

        /// A POST to `path`, and what feeds its body.
        fn post(path: &str) -> (Request<FedBody>, mpsc::UnboundedSender<Bytes>) {
            let (feeder, chunks) = mpsc::unbounded_channel();
            (Request::post(path).body(FedBody(Some(chunks))).unwrap(), feeder)
        }

        let (mut sender, server, handler) = hyper_link(FedBody::default()).await;

        // A body that goes on after more than is read of it. Its end never comes.
        let (request, feeder) = post(UNKNOWN.path);
        for _ in 0..MIB / CHUNK_BYTES.len() + 4 {
            feeder.send(chunk()).unwrap();
        }
        let started = Instant::now();
        let answer = soon(sender.send_request(request)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::NOT_FOUND);
        // The wait for a part of this body is longer than `WAIT`.
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());

        // A body above the limit of its route, of which no more comes.
        let (request, stalled) = post(STALL.path);
        stalled.send(chunk()).unwrap();
        let started = Instant::now();
        let answer = soon(sender.send_request(request)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let waited = started.elapsed();
        assert!((ALMOST_300_MS..Duration::from_secs(1)).contains(&waited), "{waited:?}");
        assert_eq!(handler.calls(), 0);

        let (request, _) = post(ECHO.path);
        let answer = soon(sender.send_request(request)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert!(!server.is_closed());
        drop((feeder, stalled));
    }

    #[tokio::test]
    async fn data_frames_on_forgotten_streams_past_the_limit_end_the_connection() {
        let (mut client, server, handler) = raw_link(&[]).await;
        // A request far above the streams of the frames below: h2 may have had and forgotten those.
        client.skip_to(100_001);
        let id = client.post(UNKNOWN.path, raw::END_STREAM).await;
        assert_eq!(client.answer(id).await.kind, raw::HEADERS);

        // Each frame is on another stream.
        let frames: Vec<u8> =
            (0..MAX_OWN_RESETS as u32 + 100).flat_map(|stream| frame(raw::DATA, 0, 3 + 2 * stream, &[])).collect();
        client.send(&frames).await;
        let ended = async {
            client.ended().await;
            server.closed().await
        };
        let reason = tokio::time::timeout(Duration::from_secs(1), ended).await;
        assert_eq!(reason.ok(), Some(resets_spent()));
        assert_eq!(handler.calls(), 0);
    }

    #[tokio::test]
    async fn a_request_body_cut_by_a_reset_is_not_served() {
        const NO_ERROR: [u8; 4] = [0; 4];

        let (mut client, _server, handler) = raw_link(&[]).await;
        // hyper ends such a body without an error.
        let (id, headers) = client.post_frame(ECHO.path, 0);
        let cut = [headers, frame(raw::DATA, 0, id, b"abc"), frame(raw::RST_STREAM, 0, id, &NO_ERROR)].concat();
        client.send(&cut).await;

        // The first request is given up before the second is answered; only the second reaches the
        // handler.
        let id = client.post(ECHO.path, raw::END_STREAM).await;
        assert_eq!(client.answer(id).await.kind, raw::HEADERS);
        assert_eq!(handler.bodies(), [Bytes::new()]);
    }

    /// Routes whose paths the transport does not carry.
    static NO_SLASH: Route = route("echo");
    static OF_THE_LINK: Route = route("/link/echo");
    static READY: Route = route(READY_PATH);
    static WITH_SPACE: Route = route("/echo x");
    static WITH_FRAGMENT: Route = route("/echo#x");

    #[tokio::test]
    async fn routes_the_transport_cannot_serve_fail_the_start() {
        /// The path of `ECHO` once more.
        static ECHO_AGAIN: Route = route("/echo");

        let invalid: [(Vec<&'static Route>, &str); 7] = [
            (vec![&ECHO, &NO_SLASH], "`echo`"),
            (vec![&ECHO, &OF_THE_LINK], "`/link/echo`"),
            (vec![&ECHO, &WITH_SPACE], "`/echo x`"),
            (vec![&ECHO, &ECHO_WITH_QUERY], "`/echo?x=1`"),
            (vec![&ECHO, &WITH_FRAGMENT], "`/echo#x`"),
            (vec![&ECHO, &NONE, &ECHO_AGAIN], "two routes have the path `/echo`"),
            (vec![&ECHO, &ECHO], "two routes have the path `/echo`"),
        ];
        for (routes, reason) in invalid {
            let routes: &'static [&'static Route] = Box::leak(routes.into_boxed_slice());
            let (_requesting, serving) = ends(Role::Forward).await;
            let start = soon(start_server(serving, PEER_IP, handler(), routes, &Config::default())).await.map(drop);
            assert!(matches!(&start, Err(StartError::Invalid(why)) if why.contains(reason)), "{start:?}");
        }
    }

    #[tokio::test]
    async fn a_route_the_transport_cannot_send_to_is_not_sent() {
        let link = link().await;
        for invalid in [&NO_SLASH, &OF_THE_LINK, &READY, &WITH_SPACE, &ECHO_WITH_QUERY, &WITH_FRAGMENT] {
            let outcome = link.ask(invalid, b"").await;
            assert!(
                matches!(&outcome, Err(RequestError::Invalid(why)) if *why == format!("`{}` is not a path of a request", invalid.path)),
                "{}: {outcome:?}",
                invalid.path
            );
        }
        assert_eq!(link.handler.calls(), 0);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn a_bulk_route_above_the_share_is_not_sent() {
        static ABOVE_THE_SHARE: Route = Route { max_item_bytes: QUARTER_MIB + 1, ..bulk("/bulk/echo") };
        /// A reply of 1,000 bytes has room for the length of an item and 992 bytes.
        static ABOVE_ITS_REPLY: Route = Route { max_response_bytes: 1000, max_item_bytes: 993, ..bulk("/bulk/echo") };
        static WITHIN_ITS_REPLY: Route = Route { max_response_bytes: 1000, max_item_bytes: 992, ..bulk("/bulk/echo") };
        /// A control route may have what a bulk route may not.
        static CONTROL: Route = Route { max_response_bytes: 1000, max_item_bytes: u64::MAX, ..route("/echo") };

        let link = link_charging(&one_mib()).await;
        let no_room = "993, is above its `max_response_bytes` less the 8 bytes of a length";
        for (invalid, reason) in [(&ABOVE_THE_SHARE, "share of 262144"), (&ABOVE_ITS_REPLY, no_room)] {
            let outcome = link.ask(invalid, b"").await;
            assert!(matches!(&outcome, Err(RequestError::Invalid(why)) if why.contains(reason)), "{outcome:?}");
        }
        assert_eq!(link.handler.calls(), 0);
        // The share is the most that a bulk route may allow.
        assert_eq!(BULK_ECHO.max_item_bytes, QUARTER_MIB);
        for valid in [&BULK_ECHO, &WITHIN_ITS_REPLY, &CONTROL] {
            assert_eq!(link.ask(valid, b"abc").await.unwrap(), [&b"abc"[..]]);
        }
    }

    #[tokio::test]
    async fn a_start_with_two_faults_names_the_first() {
        static ROUTES_WITH_A_FAULT: &[&Route] = &[&ECHO, &NO_SLASH];
        let no_streams = Config { max_streams: 0, ..Config::default() };
        let serve = |end, routes, config: Config| async move {
            soon(start_server(end, PEER_IP, handler(), routes, &config)).await.map(drop)
        };

        // The settings come before the routes and the role.
        let (requesting, serving) = ends(Role::Forward).await;
        let start = serve(requesting, ROUTES_WITH_A_FAULT, no_streams.clone()).await;
        assert!(matches!(&start, Err(StartError::Invalid(why)) if why.contains("max_streams")), "{start:?}");
        let start = soon(start_requester(serving, &no_streams, &Budget::default(), Arc::default())).await.map(drop);
        assert!(matches!(&start, Err(StartError::Invalid(why)) if why.contains("max_streams")), "{start:?}");

        // The routes come before the role.
        let (requesting, _serving) = ends(Role::Forward).await;
        let start = serve(requesting, ROUTES_WITH_A_FAULT, Config::default()).await;
        assert!(matches!(&start, Err(StartError::Invalid(why)) if why.contains("`echo`")), "{start:?}");
        let (requesting, _serving) = ends(Role::Forward).await;
        let start = serve(requesting, ROUTES, Config::default()).await;
        assert!(matches!(start, Err(StartError::WrongRole)), "{start:?}");
    }

    #[tokio::test]
    async fn reply_over_the_limit_is_too_large() {
        let link = link().await;
        // The reply is 208 bytes: an item of 200 bytes and its prefix.
        assert!(matches!(link.ask(&BIG, b"").await, Err(RequestError::TooLarge)));
        assert_eq!(link.handler.calls(), 1);
        assert_eq!(link.ask(&BIG_ALLOWED, b"").await.unwrap(), [&[7u8; 200][..]]);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn streamed_reply() {
        let link = link().await;
        let mut response = link.open(&STREAM).await;

        // Unread, the reply holds its producer back.
        reached(&link.handler.sent, |sent| *sent >= 1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(link.handler.sent() < 6, "{} items were sent", link.handler.sent());

        read_stream(&mut response, &link.handler).await;
    }

    /// The outcome of a request to a server that answers 200 with `body`.
    async fn reply_of(body: &'static [u8]) -> Result<Vec<Bytes>, RequestError> {
        let config = Config::default();
        let (requesting, serving) = ends(Role::Forward).await;
        let serve = start_serving(serving, &[], &config, Arc::default(), move |_request| async move {
            Ok(hyper::Response::new(ChunkedBody::new(Bytes::from_static(body))))
        });
        let (requester, _server) = start_both(requesting, serve, &config).await;
        soon(async { requester.request(&ECHO, Bytes::new()).await?.collect().await }).await
    }

    #[tokio::test]
    async fn cut_off_reply_is_not_complete() {
        assert_eq!(reply_of(&TWO_ITEMS).await.unwrap(), [&b"ab"[..], b""]);

        // The body ends inside a prefix: the first, and the second.
        assert!(matches!(reply_of(&TWO_ITEMS[..5]).await, Err(RequestError::Malformed)));
        assert!(matches!(reply_of(&TWO_ITEMS[..15]).await, Err(RequestError::Malformed)));
        // The body ends inside an item.
        assert!(matches!(reply_of(&TWO_ITEMS[..9]).await, Err(RequestError::Malformed)));
    }

    /// The serving end as bare HTTP/2 frames. It answers the ready request, answers the next request
    /// with 200, `data` and a RST_STREAM with NO_ERROR, and then reads until the peer hangs up.
    async fn serve_then_reset(mut stream: impl AsyncRead + AsyncWrite + Unpin, data: &[u8]) {
        const DATA: u8 = 0;
        const HEADERS: u8 = 1;
        const RST_STREAM: u8 = 3;
        const SETTINGS: u8 = 4;
        const ACK: u8 = 0x1;
        const END_STREAM: u8 = 0x1;
        const END_HEADERS: u8 = 0x4;
        /// `:status: 200`, entry 8 of the HPACK static table.
        const STATUS_200: &[u8] = &[0x88];

        fn frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
            let length = &(payload.len() as u32).to_be_bytes()[1..];
            [length, &[kind, flags], &stream_id.to_be_bytes(), payload].concat()
        }

        stream.write_all(&frame(SETTINGS, 0, 0, &[])).await.unwrap();
        // The client preface, then frames.
        let mut preface = [0u8; 24];
        stream.read_exact(&mut preface).await.unwrap();
        let mut requests = 0;
        loop {
            let mut head = [0u8; 9];
            if stream.read_exact(&mut head).await.is_err() {
                return;
            }
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let (kind, flags) = (head[3], head[4]);
            let stream_id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            let mut payload = vec![0u8; length];
            stream.read_exact(&mut payload).await.unwrap();

            let answer = match kind {
                SETTINGS if flags & ACK == 0 => frame(SETTINGS, ACK, 0, &[]),
                HEADERS if requests == 0 => {
                    requests += 1;
                    frame(HEADERS, END_STREAM | END_HEADERS, stream_id, STATUS_200)
                }
                HEADERS => [
                    frame(HEADERS, END_HEADERS, stream_id, STATUS_200),
                    frame(DATA, 0, stream_id, data),
                    // NO_ERROR is code 0.
                    frame(RST_STREAM, 0, stream_id, &[0; 4]),
                ]
                .concat(),
                _ => continue,
            };
            stream.write_all(&answer).await.unwrap();
            stream.flush().await.unwrap();
        }
    }

    // hyper ends a body without an error when its stream is reset with NO_ERROR.
    #[tokio::test]
    async fn reset_reply_is_not_complete() {
        let config = Config::default();
        // One whole item, `b"ab"`: the reset comes where a reply could end.
        let body = &TWO_ITEMS[..10];
        let (requesting, serving) = ends(Role::Forward).await;
        let requests = async {
            let requester = start_requester(requesting, &config, &Budget::default(), Arc::default()).await.unwrap();
            let mut response = soon(requester.request(&ECHO, Bytes::new())).await.unwrap();
            soon(drain(&mut response)).await
        };
        let ((items, last), ()) = tokio::join!(requests, serve_then_reset(serving.stream, body));
        assert!(matches!(last, Err(RequestError::Link(_))), "{last:?} after {items} items");
    }

    #[tokio::test]
    async fn next_after_an_error_is_an_error() {
        let link = link().await;
        let mut response = link.open(&BIG).await;
        assert!(matches!(soon(response.next()).await, Err(RequestError::TooLarge)));
        for _ in 0..2 {
            let next = soon(response.next()).await;
            assert!(matches!(&next, Err(RequestError::Link(error)) if error.kind() == io::ErrorKind::NotConnected));
        }
    }

    #[tokio::test]
    async fn handler_panic_fails_only_its_request() {
        let link = link().await;
        let outcome = link.ask(&PANIC, b"").await;
        assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
        assert_eq!(link.handler.calls(), 1);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn close_during_a_request() {
        for server_closes in [true, false] {
            let link = link().await;
            let request = link.ask(&NEVER, b"");
            let close = async {
                link.called(1).await;
                if server_closes { link.server.close() } else { link.requester.close() }
            };
            let (outcome, ()) = tokio::join!(request, close);
            assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
            // The end that did not close ends too.
            let _ = if server_closes { soon(link.requester.closed()).await } else { soon(link.server.closed()).await };
        }
    }

    #[tokio::test]
    async fn deadline_before_the_reply() {
        let link = link().await;
        let started = Instant::now();
        assert!(matches!(link.ask(&SLEEP, b"").await, Err(RequestError::Deadline)));
        assert!(started.elapsed() >= ALMOST_300_MS);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn progress_bounds_the_wait_for_the_reply() {
        let link = link().await;
        let started = Instant::now();
        assert!(matches!(link.ask(&NEVER_HASTY, b"").await, Err(RequestError::Deadline)));
        assert!(started.elapsed() >= ALMOST_300_MS);
        assert_eq!(link.handler.calls(), 1);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn progress_bounds_a_gap_in_the_body() {
        let link = link().await;
        let mut response = link.open(&HOLD).await;
        assert_eq!(soon(response.next()).await.unwrap().unwrap(), stream_item(0, 1000));
        let started = Instant::now();
        assert!(matches!(soon(response.next()).await, Err(RequestError::Deadline)));
        assert!(started.elapsed() >= ALMOST_300_MS);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn deadline_spans_the_body() {
        let link = link().await;
        let started = Instant::now();
        let mut response = link.open(&DRIP).await;
        // Each wait for an item is far within `progress`; only the deadline ends the reading.
        let (items, last) = soon(drain(&mut response)).await;
        assert!(matches!(last, Err(RequestError::Deadline)), "{last:?}");
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert!(items >= 1);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn deadline_passes_before_the_reply_is_read() {
        let link = link().await;
        let mut response = link.open(&TWO_MIB_HASTY).await;
        // The window of the stream holds half of the item; the rest has to be waited for.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(matches!(soon(response.next()).await, Err(RequestError::Deadline)));
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn a_reply_nobody_reads_is_ended_by_progress() {
        let link = link().await;
        let mut response = link.open(&UNREAD).await;

        // The server gives up on the reply once hyper has taken none of it for `progress`.
        reached(&link.handler.ended, Option::is_some).await;
        let since_last_send = link.handler.ended.borrow().unwrap();
        assert!(since_last_send >= ALMOST_300_MS, "{since_last_send:?}");
        let sent = link.handler.sent();
        assert!((1..6).contains(&sent), "{sent} items were sent");

        // The stream is still open, and other requests are served.
        link.assert_usable().await;

        // The reply is cut off, not complete. An item with its prefix is 8 bytes more than the
        // window of the stream, so a whole item shows that the server resets the stream when hyper
        // next polls the reply, not when `progress` passes.
        let (items, last) = soon(drain(&mut response)).await;
        assert!(matches!(last, Err(RequestError::Link(_))), "{last:?}");
        assert!(items >= 1);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn small_items_read_slowly() {
        for (route, item) in [(&SMALL_ITEMS, Bytes::from_static(b"abc")), (&MEDIUM_ITEMS, stream_item(3, 300))] {
            let link = link().await;
            let mut response = link.open(route).await;
            for index in 0..500 {
                tokio::time::sleep(Duration::from_millis(2)).await;
                let next = soon(response.next()).await;
                assert!(matches!(&next, Ok(Some(next)) if *next == item), "{next:?} at item {index}");
            }
            assert!(matches!(soon(response.next()).await, Ok(None)));
            link.assert_usable().await;
        }
    }

    #[tokio::test]
    async fn small_items_held_then_read() {
        for (route, item) in [(&SMALL_ITEMS, Bytes::from_static(b"abc")), (&MEDIUM_ITEMS, stream_item(3, 300))] {
            let link = link().await;
            let response = link.open(route).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let items = soon(response.collect()).await.unwrap();
            assert!(items == vec![item; 500], "{} items", items.len());
            link.assert_usable().await;
        }
    }

    #[tokio::test]
    async fn a_streamed_item_does_not_wait_for_the_next() {
        // Each producer keeps its sender after its one item. The second item ends in a chunk that
        // is not full; the third is 8 bytes more than a chunk with its prefix.
        for (route, size) in [(&HOLD_PATIENT, 1000), (&HOLD_LARGE, 70_000), (&HOLD_CHUNK, BODY_CHUNK_BYTES)] {
            let link = link().await;
            let mut response = link.open(route).await;
            assert!(soon(response.next()).await.unwrap().unwrap() == stream_item(0, size));
            assert_eq!(link.handler.sent(), 1);
        }
    }

    #[tokio::test]
    async fn a_reply_of_one_small_item_is_not_delayed() {
        let link = link().await;
        assert_eq!(link.ask(&ECHO, b"abc").await.unwrap(), [&b"abc"[..]]);
        assert_eq!(link.ask(&SMALL_THEN_END, b"").await.unwrap(), [stream_item(0, 3)]);
    }

    #[tokio::test]
    async fn a_small_streamed_item_waits_for_the_next() {
        let link = link().await;
        let mut response = link.open(&SMALL_THEN_WAIT).await;
        // The item is shorter than a chunk may be, unless the chunk is the last of the reply.
        assert!(tokio::time::timeout(Duration::from_millis(200), response.next()).await.is_err());

        link.handler.release.send_replace(true);
        assert_eq!(soon(response.next()).await.unwrap().unwrap(), stream_item(0, 3));
        assert!(matches!(soon(response.next()).await, Ok(None)));
    }

    #[tokio::test]
    async fn a_streamed_reply_ends_only_with_its_producer() {
        let link = link().await;
        let mut response = link.open(&ITEM_THEN_WAIT).await;
        // The chunk of the item is sent while the producer may still send more.
        assert_eq!(soon(response.next()).await.unwrap().unwrap(), stream_item(0, 1000));
        assert!(tokio::time::timeout(Duration::from_millis(200), response.next()).await.is_err());

        link.handler.release.send_replace(true);
        assert!(matches!(soon(response.next()).await, Ok(None)));
    }

    #[tokio::test]
    async fn small_replies_held_unread_leave_the_connection_up() {
        let link = link().await;
        let item = Bytes::from_static(b"12345");
        // More replies than a class has slots: the requests go to hyper directly.
        let mut unread = Vec::new();
        for _ in 0..SMALL_REPLIES {
            let request = Request::post(ECHO.path).body(ChunkedBody::new(item.clone())).unwrap();
            unread.push(soon(link.requester.sender.clone().send_request(request)).await.unwrap());
        }

        for response in unread {
            let body = soon(response.into_body().collect()).await.unwrap().to_bytes();
            assert_eq!(body, [&item_prefix(item.len())[..], &item].concat());
        }
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn the_last_chunk_ends_the_stream() {
        fn ends(frame: &RawFrame) -> bool {
            frame.flags & raw::END_STREAM != 0
        }

        let (mut client, _server, _handler) = raw_link(&[]).await;

        // One small item: a single DATA frame.
        let id = client.post_with(ECHO.path, b"12345").await;
        let frames = client.reply_frames(id).await;
        let [headers, data] = &frames[..] else { panic!("{frames:?}") };
        assert_eq!((headers.kind, ends(headers)), (raw::HEADERS, false));
        assert_eq!((data.kind, ends(data)), (raw::DATA, true));
        assert_eq!(data.payload, [&item_prefix(5)[..], b"12345"].concat());

        // An item of more than a chunk: the DATA frame that ends the stream holds the end of it.
        let id = client.post(LARGE.path, raw::END_STREAM).await;
        client.widen(id, MIB as u32).await;
        let frames = client.reply_frames(id).await;
        let (last, others) = frames.split_last().unwrap();
        assert_eq!((others[0].kind, ends(&others[0])), (raw::HEADERS, false));
        assert!(others[1..].iter().all(|frame| frame.kind == raw::DATA && !ends(frame)));
        assert!(last.kind == raw::DATA && ends(last) && !last.payload.is_empty());
        let data: Vec<u8> = frames[1..].iter().flat_map(|frame| frame.payload.clone()).collect();
        assert!(data == [&item_prefix(70_000)[..], &stream_item(0, 70_000)].concat());

        // No items: no DATA frame.
        let id = client.post(NONE.path, raw::END_STREAM).await;
        let frames = client.reply_frames(id).await;
        let [headers] = &frames[..] else { panic!("{frames:?}") };
        assert_eq!((headers.kind, ends(headers)), (raw::HEADERS, true));
    }

    #[tokio::test]
    async fn a_cut_reply_is_not_marked_complete() {
        // Each item is one chunk, so the reply is cut where it could have ended.
        let (mut client, _server, handler) = raw_link(&[]).await;
        let id = client.post(CHUNK_ITEMS.path, raw::END_STREAM).await;
        // The window of the stream is full, and the server gives up on the reply.
        reached(&handler.ended, Option::is_some).await;
        client.widen(id, MIB as u32).await;
        let frames = client.reply_frames(id).await;
        let (last, others) = frames.split_last().unwrap();
        assert_eq!(last.kind, raw::RST_STREAM);
        assert_eq!(others[0].kind, raw::HEADERS);
        assert!(others.len() > 1 && others.iter().all(|frame| frame.flags & raw::END_STREAM == 0));

        let link = link().await;
        let mut response = link.open(&CHUNK_ITEMS).await;
        reached(&link.handler.ended, Option::is_some).await;
        let (items, last) = soon(drain(&mut response)).await;
        assert!(matches!(last, Err(RequestError::Link(_))), "{last:?} after {items} items");
        assert!(items >= 1);
    }

    #[tokio::test]
    async fn the_serving_end_sends_no_item_above_the_limit_of_its_route() {
        /// The paths of `CAPPED_SIZED` and `CAPPED_UNREAD`, for a requester that takes larger items.
        static SIZED_UNCAPPED: Route = route("/capped/sized");
        static UNREAD_UNCAPPED: Route = route("/capped/unread");
        let limit = CAPPED_SIZED.max_item_bytes as usize;
        let lengths = |items: Vec<Bytes>| items.iter().map(Bytes::len).collect::<Vec<_>>();

        // Items at the limit are sent.
        let link = link().await;
        let at_the_limit = [limit, 0, limit];
        assert_eq!(lengths(link.ask(&SIZED_UNCAPPED, &sizes(&at_the_limit)).await.unwrap()), at_the_limit);
        // A reply is cut at an item above it: the first one, or a later one.
        for sent in [vec![limit + 1], vec![limit, limit + 1, limit]] {
            let outcome = link.ask(&SIZED_UNCAPPED, &sizes(&sent)).await.map(lengths);
            assert!(matches!(outcome, Err(RequestError::Link(_))), "{sent:?}: {outcome:?}");
        }
        // The producer of a streamed reply learns of it as of any cut: a `send` fails.
        let outcome = link.ask(&UNREAD_UNCAPPED, b"").await.map(lengths);
        assert!(matches!(outcome, Err(RequestError::Link(_))), "streamed: {outcome:?}");
        reached(&link.handler.ended, Option::is_some).await;
        link.assert_usable().await;

        // Nothing of the item is sent: the stream is reset.
        let (mut client, _server, _handler) = raw_link(&[]).await;
        let id = client.post(CAPPED_UNREAD.path, raw::END_STREAM).await;
        let frames = client.reply_frames(id).await;
        let kinds: Vec<u8> = frames.iter().map(|frame| frame.kind).collect();
        assert!(kinds == [raw::HEADERS, raw::RST_STREAM] || kinds == [raw::RST_STREAM], "{kinds:?}");
    }

    #[tokio::test]
    async fn a_cut_reply_frees_its_items() {
        const STREAMS: usize = 8;

        // The peer lets nothing of any reply through.
        let (mut client, _server, handler) = raw_link(raw::NO_STREAM_WINDOW).await;
        for _ in 0..STREAMS {
            client.post(FOUR_MIB.path, raw::END_STREAM).await;
        }
        reached(&handler.live, |live| *live == STREAMS).await;
        let started = Instant::now();

        // After `progress` the server gives up on each reply. hyper still holds a chunk of each.
        reached(&handler.live, |live| *live == 0).await;
        assert!(started.elapsed() >= ALMOST_300_MS);
        assert_eq!(handler.calls(), STREAMS);
    }

    #[tokio::test]
    async fn an_unread_tail_does_not_keep_the_item() {
        let link = link().await;
        // The window of the stream holds all of the reply but its last chunk, which hyper holds.
        let response = link.open(&TAIL).await;
        assert_eq!(link.handler.calls(), 1);
        reached(&link.handler.live, |live| *live == 0).await;

        let items = soon(response.collect()).await.unwrap();
        assert!(items == [Bytes::from(vec![7; TAIL_ITEM_BYTES])]);
    }

    #[tokio::test]
    async fn a_response_keeps_its_connection_open() {
        let Link { requester, server, handler } = link().await;
        let mut response = soon(requester.request(&STREAM, Bytes::new())).await.unwrap();
        drop(requester);
        read_stream(&mut response, &handler).await;
        assert!(!server.is_closed());

        drop(response);
        soon(server.closed()).await;
    }

    #[tokio::test]
    async fn dropping_the_request_cancels_the_handler() {
        let link = link().await;
        let requester = link.requester.clone();
        let request = tokio::spawn(async move { requester.request(&NEVER, Bytes::new()).await.map(drop) });
        link.called(1).await;
        assert_eq!(*link.handler.dropped.borrow(), 0);

        // Aborting the task drops the future of `request`.
        request.abort();
        reached(&link.handler.dropped, |dropped| *dropped == 1).await;
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn dropping_the_response_ends_the_producer() {
        let link = link().await;
        let response = link.open(&STREAM).await;
        reached(&link.handler.sent, |sent| *sent >= 1).await;

        drop(response);
        reached(&link.handler.ended, Option::is_some).await;
        assert!(link.handler.sent() < 20);
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn cancel_storm_leaves_the_connection_up() {
        const CANCELS: usize = 3000;

        let link = link().await;
        for cancel in 1..=CANCELS {
            let requester = link.requester.clone();
            let request = tokio::spawn(async move { requester.request(&NEVER, Bytes::new()).await.map(drop) });
            // Each request is dropped once its handler has started.
            link.called(cancel).await;
            request.abort();
        }
        reached(&link.handler.dropped, |dropped| *dropped == CANCELS).await;
        link.assert_usable().await;
    }

    #[tokio::test]
    async fn a_burst_of_cancellations_leaves_the_connection_up() {
        let link = link().await;
        for _ in 0..5 {
            // More requests than a class has slots or lets wait: they go to hyper directly.
            let requests: Vec<_> = (0..500)
                .map(|_| {
                    let mut sender = link.requester.sender.clone();
                    let request = Request::post(NEVER.path).body(ChunkedBody::default()).unwrap();
                    tokio::spawn(async move { sender.send_request(request).await.map(drop) })
                })
                .collect();
            // The requests are on their way, and the serving end has accepted few of them or none.
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            requests.iter().for_each(|request| request.abort());
            link.assert_usable().await;
        }
    }

    #[tokio::test]
    async fn flowing_replies_dropped_leave_the_connection_up() {
        let link = link().await;
        for drop_at in 0..3000 {
            let mut response = link.open(&STREAM).await;
            // Every other reply is dropped inside its second item.
            if drop_at % 2 == 0 {
                assert!(matches!(soon(response.next()).await, Ok(Some(_))));
            }
        }
        link.assert_usable().await;
        assert_eq!(link.handler.calls(), 3001);
    }

    #[tokio::test]
    async fn cancelled_replies_leave_the_requesting_end_up() {
        let link = link().await;
        let requests: Vec<_> = (0..4)
            .map(|_| {
                let requester = link.requester.clone();
                tokio::spawn(async move {
                    for _ in 0..750 {
                        let request = requester.request(&BULK_SIZED, sizes(&[KIB, 256 * KIB]));
                        let mut response = soon(request).await.unwrap();
                        // The reply is dropped with its second item on the way.
                        assert!(matches!(soon(response.next()).await, Ok(Some(_))));
                    }
                })
            })
            .collect();
        for request in requests {
            request.await.unwrap();
        }
        assert_eq!(link.handler.calls(), 3000);
        link.assert_usable().await;
    }

    /// The peer of a requester answers 100 requests more than `MAX_OWN_RESETS` and then sends one
    /// frame, a HEADERS or else an empty DATA, on the stream of each of them: the connection ends.
    async fn frames_on_forgotten_streams_past_the_limit(headers: bool) {
        const REQUESTS: u32 = MAX_OWN_RESETS as u32 + 100;

        let (requesting, serving) = ends(Role::Forward).await;
        let server = raw_server(serving.stream);
        let requester =
            soon(start_requester(requesting, &Config::default(), &Budget::default(), Arc::default())).await.unwrap();
        for _ in 0..REQUESTS {
            let reply = soon(async { requester.request(&ECHO, Bytes::new()).await?.collect().await }).await;
            assert!(matches!(&reply, Ok(items) if items.is_empty()), "{reply:?}");
        }

        // The ready request was on stream 1, and each request on the next odd stream.
        let frames = (1..=REQUESTS).flat_map(|request| match headers {
            true => frame(raw::HEADERS, raw::END_HEADERS, 2 * request + 1, raw::STATUS_200),
            false => frame(raw::DATA, 0, 2 * request + 1, &[]),
        });
        server.send(frames.collect());
        let closed = tokio::time::timeout(Duration::from_secs(1), requester.closed()).await;
        assert_eq!(closed.ok(), Some(resets_spent()));
        let outcome = soon(requester.request(&ECHO, Bytes::new())).await.map(drop);
        assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
    }

    #[tokio::test]
    async fn frames_on_forgotten_streams_past_the_limit_end_the_requesting_end() {
        frames_on_forgotten_streams_past_the_limit(true).await;
    }

    #[tokio::test]
    async fn data_frames_on_forgotten_streams_past_the_limit_end_the_requesting_end() {
        frames_on_forgotten_streams_past_the_limit(false).await;
    }

    #[tokio::test]
    async fn a_full_reset_memory_ends_the_connection_and_nothing_else() {
        /// What the requesting end remembers at once.
        const REMEMBERED: usize = MAX_REMEMBERED_RESETS;
        /// More replies than the requesting end can give up once it remembers that many.
        const MARGIN: usize = 4096;

        // The requesting end remembers a reset stream for 40 s: longer than this test takes.
        let (link, _stalls) = link_with(&Config::default(), &Config::default()).await;
        let given_up = Arc::new(AtomicUsize::new(0));
        let started = Instant::now();
        let requests: Vec<_> = (0..4)
            .map(|_| {
                let (requester, given_up) = (link.requester.clone(), given_up.clone());
                tokio::spawn(async move {
                    while given_up.load(Ordering::Relaxed) < REMEMBERED + MARGIN {
                        let request = requester.request(&BULK_SIZED, sizes(&[KIB, 256 * KIB]));
                        // The reply is dropped with its second item on the way.
                        let first = match soon(request).await {
                            Ok(mut response) => soon(response.next()).await,
                            Err(error) => Err(error),
                        };
                        match first {
                            Ok(Some(_)) => given_up.fetch_add(1, Ordering::Relaxed),
                            Err(RequestError::Link(_)) => return,
                            other => panic!("{other:?}"),
                        };
                    }
                })
            })
            .collect();
        for request in requests {
            request.await.unwrap();
        }
        let (given_up, elapsed) = (given_up.load(Ordering::Relaxed), started.elapsed());
        let closed = tokio::time::timeout(Duration::from_secs(1), link.requester.closed()).await;
        assert!(closed.is_ok(), "the connection is up after {given_up} replies in {elapsed:?}");
        assert!(given_up > REMEMBERED, "the connection ended after {given_up} replies");
    }

    #[tokio::test]
    #[ignore = "takes over a minute"]
    async fn a_stall_within_the_reset_memory_costs_nothing() {
        const BULK: usize = 4;
        const CONTROL: usize = 24;
        const EVENTS: usize = 40;

        // The pipe holds a part of every reply while the requesting end reads nothing.
        let config = Config::default();
        let handler = handler();
        let (a, b) = tokio::io::duplex(4 * MIB);
        let (a, stalls) = stall(a);
        let (dialed, accepted) = establish(Role::Forward, a, b).await;
        let serve = start_server(accepted, PEER_IP, handler.clone(), ROUTES, &config);
        let (requester, server) = start_both(dialed, serve, &config).await;
        let link = Link { requester, server, handler };

        for event in 0..EVENTS {
            let started = Arc::new(watch::channel(0).0);
            let requests: Vec<_> = (0..BULK + CONTROL)
                .map(|index| {
                    let (requester, started, stalls) = (link.requester.clone(), started.clone(), stalls.clone());
                    tokio::spawn(async move {
                        let route = if index < BULK { &BULK_SIZED_HASTY } else { &SIZED_HASTY };
                        let mut response = soon(requester.request(route, sizes(&[KIB, 4 * MIB]))).await.unwrap();
                        assert!(matches!(soon(response.next()).await, Ok(Some(_))));
                        // The requesting end stops reading once every reply has started.
                        started.send_modify(|started| *started += 1);
                        if *started.borrow() == BULK + CONTROL {
                            stalls.reads.store(true, Ordering::Relaxed);
                        }
                        soon(response.next()).await.map(drop)
                    })
                })
                .collect();
            reached(&started, |started| *started == BULK + CONTROL).await;
            let stalled = Instant::now();
            // Each request is given up while its reply is on the way.
            for request in requests {
                let outcome = request.await.unwrap();
                assert!(matches!(outcome, Err(RequestError::Deadline)), "event {event}: {outcome:?}");
            }
            // Longer than h2 remembers a reset stream by default.
            tokio::time::sleep(Duration::from_secs(2).saturating_sub(stalled.elapsed())).await;
            stalls.resume_reads();

            // What was on the way has arrived once a request sent after it is answered.
            let reply = link.ask(&SIZED, &sizes(&[10])).await;
            assert!(matches!(&reply, Ok(items) if items.len() == 1), "event {event}: {reply:?}");
            assert!(!link.requester.is_closed() && !link.server.is_closed(), "event {event}");
        }
    }

    /// As many requests, each one cancelled at once, in a single write.
    async fn cancelled_requests(client: &mut RawClient<impl AsyncWrite + Unpin>, requests: usize) {
        let mut bytes = Vec::new();
        for _ in 0..requests {
            let (id, headers) = client.post_frame(NEVER.path, raw::END_STREAM);
            bytes.extend(headers);
            bytes.extend(frame(raw::RST_STREAM, 0, id, &raw::CANCEL));
        }
        client.send(&bytes).await;
    }

    #[tokio::test]
    async fn cancelled_before_served_requests_do_not_reach_the_handler() {
        let (mut client, server, handler) = raw_link(&[]).await;
        for _ in 0..10 {
            cancelled_requests(&mut client, 1000).await;
            // The serving end has dealt with them all once it answers a request sent after them.
            let id = client.post(ECHO.path, raw::END_STREAM).await;
            assert_eq!(client.answer(id).await.kind, raw::HEADERS);
        }
        assert!(handler.calls() < 50, "{} calls", handler.calls());
        assert!(!server.is_closed());
    }

    #[tokio::test]
    async fn resets_past_the_limit_end_the_connection() {
        let (mut client, server, _handler) = raw_link(&[]).await;
        // More than an honest requester cancels at once.
        cancelled_requests(&mut client, 500).await;
        let id = client.post(ECHO.path, raw::END_STREAM).await;
        assert_eq!(client.answer(id).await.kind, raw::HEADERS);
        assert!(!server.is_closed());

        cancelled_requests(&mut client, 1100).await;
        let reason = soon(server.closed()).await;
        assert_eq!(reason, EndReason::LimitReached("too_many_resets".into()));
    }

    #[tokio::test]
    async fn a_trickle_does_not_keep_the_connection() {
        let (link, stalls) = link_with(&Config::default(), &slow_writes_close()).await;
        // Most of the reply waits to be written, and the requester reads what comes.
        let mut response = link.open(&STREAM).await;
        stalls.write_rate.store(300, Ordering::Relaxed);
        let started = Instant::now();
        let _reader = tokio::spawn(async move { drain(&mut response).await });

        let closed = tokio::time::timeout(Duration::from_millis(400), link.server.closed()).await;
        assert!(closed.is_ok(), "open after {:?}", started.elapsed());
        assert!(stalls.dropped.load(Ordering::Relaxed));
        assert!(link.handler.sent() < 20);
    }

    #[tokio::test]
    async fn a_link_below_the_rate_is_closed() {
        let (link, stalls) = link_with(&Config::default(), &slow_writes_close()).await;
        // The serving end writes 40 KiB in each 200 ms.
        stalls.write_rate.store(5 * 40 * KIB, Ordering::Relaxed);
        let size = Bytes::copy_from_slice(&(2 * MIB as u32).to_le_bytes());
        let mut response = soon(link.requester.request(&SIZED, size)).await.unwrap();
        let _reader = tokio::spawn(async move { drain(&mut response).await });

        let closed = tokio::time::timeout(Duration::from_secs(3), link.server.closed()).await;
        assert!(closed.is_ok(), "the connection is up");
        assert!(stalls.dropped.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_link_that_keeps_the_rate_is_not_closed() {
        /// The serving end writes 80 KiB in each 200 ms.
        const RATE: usize = 5 * 80 * KIB;

        async fn reply_of(size: usize) {
            let (link, stalls) = link_with(&Config::default(), &slow_writes_close()).await;
            stalls.write_rate.store(RATE, Ordering::Relaxed);
            let started = Instant::now();
            let items = link.ask(&SIZED, &(size as u32).to_le_bytes()).await.unwrap();
            assert!(items == [stream_item(5, size)]);
            assert!(started.elapsed() >= Duration::from_secs_f64(0.8 * size as f64 / RATE as f64));
            link.assert_usable().await;
        }

        // Each reply ends at another time of its write timer, which must cut the end of none.
        tokio::join!(reply_of(600 * KIB), reply_of(616 * KIB), reply_of(632 * KIB), reply_of(648 * KIB));
    }

    /// The HEADERS and DATA frames of the answer to a POST to `path`, up to the frame that ends the
    /// stream or the RST_STREAM that cuts it. The peer answers the PINGs that the serving end sends
    /// every 100 ms, takes at once what the serving end writes, and lets `window` bytes of each
    /// stream through, and `window` more of this one every `period`.
    async fn paced_reply(path: &str, window: u32, period: Duration) -> Vec<RawFrame> {
        // The setting of the initial window of a stream.
        let settings = [&[0, 4][..], &window.to_be_bytes()].concat();
        let (mut client, server, handler) = raw_link_with(&settings, &fast_keep_alive()).await;
        // The window of the connection is wide open.
        client.send(&frame(raw::WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes())).await;

        let id = client.post(path, raw::END_STREAM).await;
        let mut widen_at = tokio::time::Instant::now() + period;
        let mut frames = Vec::new();
        loop {
            let Ok(next) = tokio::time::timeout_at(widen_at, client.next_frame(|_| true)).await else {
                client.send(&frame(raw::WINDOW_UPDATE, 0, id, &window.to_be_bytes())).await;
                widen_at += period;
                continue;
            };
            if next.kind == raw::PING && next.flags & raw::ACK == 0 {
                client.send(&frame(raw::PING, raw::ACK, 0, &next.payload)).await;
            } else if next.stream_id == id && matches!(next.kind, raw::HEADERS | raw::DATA | raw::RST_STREAM) {
                let last = next.kind == raw::RST_STREAM || next.flags & raw::END_STREAM != 0;
                frames.push(next);
                if last {
                    break;
                }
            }
        }

        // The items of the reply are gone, and the connection serves the next request.
        assert_eq!(*handler.live.borrow(), 0);
        let id = client.post(ECHO.path, raw::END_STREAM).await;
        client.answer_ok(id).await;
        assert!(!server.is_closed());
        frames
    }

    /// The bytes of the DATA frames among `frames`.
    fn data_bytes(frames: &[RawFrame]) -> usize {
        frames.iter().filter(|frame| frame.kind == raw::DATA).map(|frame| frame.payload.len()).sum()
    }

    #[tokio::test]
    async fn a_small_window_trickle_is_cut_by_progress() {
        // The route has a `progress` of 100 ms. The peer lets 32 KiB through every 180 ms.
        let started = Instant::now();
        let frames = soon(paced_reply(BULK_FOUR_MIB.path, 32 * KIB as u32, Duration::from_millis(180))).await;
        assert!(started.elapsed() < Duration::from_millis(1500), "{:?}", started.elapsed());
        assert_eq!(frames.last().unwrap().kind, raw::RST_STREAM);
        assert!(data_bytes(&frames) < MIB, "{} bytes", data_bytes(&frames));
    }

    #[tokio::test]
    async fn a_reader_above_the_floor_gets_the_reply_whole() {
        // The peer lets 64 KiB through every 50 ms.
        let frames = soon(paced_reply(BULK_FOUR_MIB.path, 64 * KIB as u32, Duration::from_millis(50))).await;
        let (last, others) = frames.split_last().unwrap();
        assert!(last.kind == raw::DATA && last.flags & raw::END_STREAM != 0, "{:?}", last.kind);
        assert_eq!((others[0].kind, data_bytes(&frames)), (raw::HEADERS, ITEM_LENGTH_BYTES + 4 * MIB));
    }

    #[tokio::test]
    async fn an_idle_connection_and_an_unread_reply_stay_up() {
        let fast = fast_keep_alive();
        let (link, _stalls) = link_with(&fast, &fast).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        link.assert_usable().await;

        // The window of the stream holds a quarter of the reply: the rest waits for the requester,
        // not to be written.
        let response = soon(link.requester.request(&SIZED, Bytes::copy_from_slice(&(4 * MIB as u32).to_le_bytes())));
        let response = response.await.unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!link.requester.is_closed() && !link.server.is_closed());
        let items = soon(response.collect()).await.unwrap();
        assert!(items == [stream_item(5, 4 * MIB)]);
    }

    #[tokio::test]
    async fn unread_replies_do_not_stop_other_requests() {
        let link = link().await;
        // Every slot but one of the control class.
        let mut unread = Vec::new();
        for route in repeat_n(&BULK_TWO_MIB, 4).chain(repeat_n(&TWO_MIB, 27)) {
            unread.push(link.open(route).await);
        }
        // Each reply is larger than the window of its stream, so all 31 streams are open and stuck.
        link.assert_usable().await;

        for response in unread {
            let items = soon(response.collect()).await.unwrap();
            assert!(items == [stream_item(2, 2 * MIB)]);
        }
        assert_eq!(link.handler.calls(), 32);
    }

    #[tokio::test]
    async fn bulk_in_flight_is_capped() {
        let config = Config { bulk_in_flight: 2, ..Config::default() };
        let link = link_of(&config).await;
        // Both replies have started, and neither is read.
        let first = link.open(&BULK_ECHO).await;
        let _second = link.open(&BULK_ECHO).await;
        assert_eq!(link.handler.calls(), 2);

        let third = link.spawn_ask(&BULK_ECHO, b"third");
        queued(&link, Class::Bulk, &config, 1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(link.handler.calls(), 2);

        // The end of a reply frees its slot.
        assert_eq!(soon(first.collect()).await.unwrap(), [&b""[..]]);
        assert_eq!(soon(third).await.unwrap().unwrap(), [&b"third"[..]]);
        assert_eq!(link.handler.calls(), 3);
    }

    #[tokio::test]
    async fn a_slot_is_freed_on_every_ending() {
        /// Checks that the only slot is free: a request is served.
        async fn assert_free(link: &Link) {
            assert_eq!(link.ask(&BULK_ECHO, b"next").await.unwrap(), [&b"next"[..]]);
        }

        let config = Config { bulk_in_flight: 1, ..Config::default() };
        let link = link_of(&config).await;

        // A reply read to its end. Each `Response` is kept.
        let mut read = link.open(&BULK_ECHO).await;
        assert!(matches!(soon(drain(&mut read)).await, (1, Ok(None))));
        assert_free(&link).await;

        // A reply ended by a time limit.
        let mut late = link.open(&BULK_HOLD).await;
        assert!(matches!(soon(drain(&mut late)).await, (1, Err(RequestError::Deadline))));
        assert_free(&link).await;

        // A reply ended by its size.
        let mut large = link.open(&BULK_BIG_TIGHT).await;
        assert!(matches!(soon(drain(&mut large)).await, (0, Err(RequestError::TooLarge))));
        assert_free(&link).await;

        // A refusal.
        assert!(matches!(link.ask(&BULK_UNKNOWN, b"").await, Err(RequestError::Refused(Refusal::UnknownRoute))));
        assert_free(&link).await;

        // A request dropped while it waits for the reply.
        let calls = link.handler.calls();
        let request = link.spawn_ask(&BULK_NEVER, b"");
        link.called(calls + 1).await;
        request.abort();
        assert_free(&link).await;

        // A reply dropped unread.
        drop(link.open(&BULK_TWO_MIB).await);
        assert_free(&link).await;
        drop((read, late, large));
    }

    #[tokio::test]
    async fn dropping_a_waiting_request_frees_its_place() {
        let config = Config { bulk_in_flight: 1, max_waiting: 1, ..Config::default() };
        let link = link_of(&config).await;
        let held = link.open(&BULK_ECHO).await;
        let waiter = link.spawn_ask(&BULK_ECHO, b"dropped");
        queued(&link, Class::Bulk, &config, 1).await;
        assert!(matches!(link.ask(&BULK_ECHO, b"").await, Err(RequestError::Busy)));

        waiter.abort();
        assert!(soon(waiter).await.unwrap_err().is_cancelled());
        assert_eq!(waiting(&link, Class::Bulk, &config), 0);
        // Its place is free: the next request waits.
        let next = link.spawn_ask(&BULK_ECHO, b"next");
        queued(&link, Class::Bulk, &config, 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!next.is_finished());
        drop(held);
        assert_eq!(soon(next).await.unwrap().unwrap(), [&b"next"[..]]);
        // Only the requests that had the slot were sent.
        assert_eq!(link.handler.calls(), 2);
    }

    #[tokio::test]
    async fn busy_when_the_queue_is_full() {
        let config = Config { bulk_in_flight: 1, max_waiting: 2, ..Config::default() };
        let link = link_of(&config).await;
        let _held = link.open(&BULK_ECHO).await;
        let _waiters = [link.spawn_ask(&BULK_ECHO, b""), link.spawn_ask(&BULK_ECHO, b"")];
        queued(&link, Class::Bulk, &config, 2).await;

        // The route lets a request wait for a minute.
        let started = Instant::now();
        let outcome = link.ask(&BULK_ECHO, b"").await;
        assert!(matches!(outcome, Err(RequestError::Busy)), "{outcome:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(link.handler.calls(), 1);
    }

    #[tokio::test]
    async fn busy_after_max_wait() {
        let config = Config { bulk_in_flight: 1, ..Config::default() };
        let link = link_of(&config).await;
        let _held = link.open(&BULK_ECHO).await;

        let started = Instant::now();
        let outcome = link.ask(&BULK_ECHO_IMPATIENT, b"").await;
        let waited = started.elapsed();
        assert!(matches!(outcome, Err(RequestError::Busy)), "{outcome:?}");
        assert!(waited >= ALMOST_300_MS && waited < Duration::from_millis(600), "{waited:?}");
        assert_eq!(link.handler.calls(), 1);
        assert_eq!(waiting(&link, Class::Bulk, &config), 0);
    }

    #[tokio::test]
    async fn waiters_are_served_in_order() {
        let config = Config { bulk_in_flight: 1, ..Config::default() };
        let link = link_of(&config).await;
        let held = link.open(&BULK_ECHO).await;
        let mut waiters = Vec::new();
        for (index, body) in [&b"1"[..], b"2", b"3"].into_iter().enumerate() {
            waiters.push(link.spawn_ask(&BULK_ECHO, body));
            queued(&link, Class::Bulk, &config, index + 1).await;
        }

        drop(held);
        for waiter in waiters {
            soon(waiter).await.unwrap().unwrap();
        }
        assert_eq!(link.handler.bodies(), [&b""[..], b"1", b"2", b"3"]);
    }

    #[tokio::test]
    async fn control_is_not_held_up_by_bulk() {
        let config = Config::default();
        let link = link_of(&config).await;
        let mut unread = Vec::new();
        for _ in 0..4 {
            unread.push(link.open(&BULK_TWO_MIB).await);
        }
        let waiters: Vec<_> = (0..64).map(|_| link.spawn_ask(&BULK_TWO_MIB, b"")).collect();
        queued(&link, Class::Bulk, &config, 64).await;

        link.assert_usable().await;
        let outcome = soon(link.requester.request(&BULK_TWO_MIB, Bytes::new())).await.map(drop);
        assert!(matches!(outcome, Err(RequestError::Busy)), "{outcome:?}");
        assert_eq!(link.handler.calls(), 5);

        // The requests that wait are served once the replies have ended.
        drop(unread);
        let reply = [stream_item(2, 2 * MIB)];
        for waiter in waiters {
            assert!(soon(waiter).await.unwrap().unwrap() == reply);
        }
        assert_eq!(link.handler.calls(), 69);
    }

    #[tokio::test]
    async fn bulk_is_not_held_up_by_control() {
        // The control class has one slot.
        let config = Config { bulk_in_flight: 31, ..Config::default() };
        let link = link_of(&config).await;
        let _held = link.open(&ECHO).await;
        let waiter = link.spawn_ask(&ECHO, b"");
        queued(&link, Class::Control, &config, 1).await;

        assert_eq!(link.ask(&BULK_ECHO, b"bulk").await.unwrap(), [&b"bulk"[..]]);
        assert!(!waiter.is_finished());
    }

    #[tokio::test]
    async fn the_deadline_starts_with_the_slot() {
        let config = Config { bulk_in_flight: 1, ..Config::default() };
        let link = link_of(&config).await;
        let held = link.open(&BULK_ECHO).await;
        let waiter = link.spawn_ask(&BULK_ECHO_HASTY, b"late");
        queued(&link, Class::Bulk, &config, 1).await;

        // Longer than the time limits of the request that waits.
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(held);
        assert_eq!(soon(waiter).await.unwrap().unwrap(), [&b"late"[..]]);
    }

    #[tokio::test]
    async fn waiting_requests_fail_when_the_connection_closes() {
        let config = Config { bulk_in_flight: 1, ..Config::default() };
        for requester_closes in [true, false] {
            let link = link_of(&config).await;
            let _held = link.open(&BULK_ECHO).await;
            let waiter = link.spawn_ask(&BULK_ECHO, b"");
            queued(&link, Class::Bulk, &config, 1).await;

            if requester_closes {
                link.requester.close()
            } else {
                link.server.close()
            }
            let outcome = soon(waiter).await.unwrap();
            assert!(matches!(outcome, Err(RequestError::Link(_))), "{outcome:?}");
            assert_eq!(link.handler.calls(), 1);
        }
    }

    #[tokio::test]
    async fn held_replies_leave_the_connection_up() {
        let link = link().await;
        let item = Bytes::from_static(b"12345");
        let mut unread = Vec::new();
        for route in repeat_n(&BULK_ECHO, 4).chain(repeat_n(&ECHO, 28)) {
            unread.push(soon(link.requester.request(route, item.clone())).await.unwrap());
        }
        // Every slot of both classes is taken.
        for class in [Class::Bulk, Class::Control] {
            assert_eq!(link.requester.slots.of(class).slots.available_permits(), 0);
        }

        tokio::time::sleep(Duration::from_millis(300)).await;
        for mut response in unread {
            assert_eq!(soon(response.next()).await.unwrap().unwrap(), item);
            assert!(matches!(soon(response.next()).await, Ok(None)));
        }
        link.assert_usable().await;
        assert_eq!(link.ask(&BULK_ECHO, b"bulk").await.unwrap(), [&b"bulk"[..]]);
    }

    /// Checks that `answer` is a refusal that came after the wait for a place, which began at `started`.
    fn assert_refused_after_the_wait(answer: &RawFrame, started: Instant) {
        // No body, and not `:status: 200`.
        assert_eq!((answer.kind, answer.flags & raw::END_STREAM), (raw::HEADERS, raw::END_STREAM));
        assert_ne!(&answer.payload[..1], raw::STATUS_200);
        let waited = started.elapsed();
        assert!((Duration::from_millis(800)..Duration::from_secs(2)).contains(&waited), "{waited:?}");
    }

    #[tokio::test]
    async fn the_serving_end_refuses_a_fifth_bulk_request() {
        /// Four replies of one item of `size` bytes each to a client with `settings`, which reads
        /// nothing, and a fifth request.
        async fn fifth_after(settings: &[u8], size: usize) {
            let (mut client, server, handler) = raw_link(settings).await;
            let mut post = async |served| {
                let id = client.post_with(BULK_SIZED.path, &(size as u32).to_le_bytes()).await;
                let answer = client.answer(id).await;
                assert_eq!(handler.calls(), served);
                answer
            };
            for served in 1..=4 {
                let answer = post(served).await;
                assert_eq!((answer.kind, answer.flags & raw::END_STREAM), (raw::HEADERS, 0));
            }
            let started = Instant::now();
            assert_refused_after_the_wait(&post(4).await, started);
            assert!(!server.is_closed());
        }

        /// A requester that sends one more than the serving end serves gets the refusal.
        async fn requester_over_the_limit() {
            let five = Config { bulk_in_flight: 5, ..Config::default() };
            let (link, _stalls) = link_with(&five, &Config::default()).await;
            let mut unread = Vec::new();
            for _ in 0..4 {
                unread.push(link.open(&BULK_TWO_MIB).await);
            }
            let outcome = soon(link.requester.request(&BULK_TWO_MIB, Bytes::new())).await.map(drop);
            assert!(matches!(outcome, Err(RequestError::Refused(Refusal::NoPlace))), "{outcome:?}");
            assert_eq!(link.handler.calls(), 4);
        }

        // Of 2 MiB the pump still holds most. Of 100,000 bytes to a client that lets nothing through,
        // hyper holds the first chunk and the pump has handed over the last one, and waits for it
        // to be taken.
        tokio::join!(
            fifth_after(&[], 2 * MIB),
            fifth_after(raw::NO_STREAM_WINDOW, 100_000),
            requester_over_the_limit()
        );
    }

    #[tokio::test]
    async fn a_freed_place_goes_to_the_waiting_requests_in_order() {
        let (mut client, _server, handler) = raw_link(&[]).await;
        let in_service = client.post(BULK_TWO_MIB.path, raw::END_STREAM).await;
        assert_eq!(client.answer(in_service).await.kind, raw::HEADERS);
        for _ in 0..3 {
            let id = client.post(BULK_TWO_MIB.path, raw::END_STREAM).await;
            assert_eq!(client.answer(id).await.kind, raw::HEADERS);
        }

        // Two more requests wait for a place, the first one for longer.
        let mut waiting = Vec::new();
        for body in [&b"first"[..], b"second"] {
            waiting.push(client.post_with(BULK_ECHO.path, body).await);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(handler.calls(), 4);

        // One place is freed: the first gets it, and the second gets it when the reply to the
        // first has ended.
        client.send(&frame(raw::RST_STREAM, 0, in_service, &raw::CANCEL)).await;
        for id in waiting {
            client.answer_ok(id).await;
        }
        assert_eq!(handler.bodies()[4..], [&b"first"[..], b"second"]);
    }

    #[tokio::test]
    async fn a_cut_reply_keeps_its_place_until_the_peer_lets_go() {
        let (mut client, server, handler) = raw_link(&[]).await;
        // The peer reads none of four replies, and `progress` cuts them.
        let mut unread = Vec::new();
        for _ in 0..4 {
            unread.push(client.post(BULK_FOUR_MIB.path, raw::END_STREAM).await);
        }
        reached(&handler.live, |live| *live == 4).await;
        reached(&handler.live, |live| *live == 0).await;

        // A fifth request to a bulk route is refused, and a request to a control route is served.
        let started = Instant::now();
        let id = client.post(BULK_FOUR_MIB.path, raw::END_STREAM).await;
        assert_refused_after_the_wait(&client.answer(id).await, started);
        assert_eq!(handler.calls(), 4);
        let id = client.post(ECHO.path, raw::END_STREAM).await;
        client.answer_ok(id).await;
        assert_eq!(handler.calls(), 5);

        // The peer resets one of the four.
        client.send(&frame(raw::RST_STREAM, 0, unread[0], &raw::CANCEL)).await;
        let id = client.post(BULK_FOUR_MIB.path, raw::END_STREAM).await;
        client.answer_ok(id).await;
        assert_eq!(handler.calls(), 6);
        assert!(!server.is_closed());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_requester_at_its_bulk_limit_is_never_refused() {
        const ROUNDS: usize = 500;

        /// `ROUNDS` requests, one after the other, each sent as soon as the one before it has ended
        /// or has been dropped. A refusal and `Busy` fail the `unwrap` of their request.
        async fn requests(requester: Requester, mut random: u64) {
            let reply = vec![stream_item(3, 300); 500];
            for round in 0..ROUNDS {
                random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let (ending, point) = ((random >> 60) % 3, (random >> 32) as usize);
                let request = requester.request(&BULK_MEDIUM_ITEMS, Bytes::new());
                match ending {
                    // Read to its end.
                    0 => {
                        let items = soon(async { request.await.unwrap().collect().await }).await.unwrap();
                        assert!(items == reply, "round {round}: {} items", items.len());
                    }
                    // Dropped before the reply, or as it starts.
                    1 => {
                        let before = async {
                            for _ in 0..point % 64 {
                                tokio::task::yield_now().await;
                            }
                        };
                        tokio::select! {
                            biased;
                            answer = request => drop(answer.unwrap()),
                            () = before => {}
                        }
                    }
                    // Dropped inside the reply.
                    _ => {
                        let mut response = soon(request).await.unwrap();
                        for _ in 0..point % reply.len() {
                            assert!(matches!(soon(response.next()).await, Ok(Some(_))), "round {round}");
                        }
                    }
                }
            }
        }

        // A reply is more than the smallest window of a stream: the serving end holds the rest
        // of it, and its place, until the requester reads or drops it.
        let link = link_of(&Config { stream_window: 128 * KIB as u32, ..Config::default() }).await;
        let requesters: Vec<_> = (1..=4).map(|seed| tokio::spawn(requests(link.requester.clone(), seed))).collect();
        for requester in requesters {
            requester.await.unwrap();
        }
        assert_eq!(link.ask(&BULK_ECHO, b"after").await.unwrap(), [&b"after"[..]]);
    }

    #[tokio::test]
    async fn a_cancelled_bulk_request_frees_its_place_at_once() {
        let (mut client, _server, handler) = raw_link(&[]).await;
        let mut in_service = Vec::new();
        for _ in 0..4 {
            let id = client.post(BULK_TWO_MIB.path, raw::END_STREAM).await;
            assert_eq!(client.answer(id).await.kind, raw::HEADERS);
            in_service.push(id);
        }

        // Each write cancels a request in service and sends a new one, which is served.
        for (cancelled, served) in in_service.into_iter().zip(5..) {
            let (id, headers) = client.post_frame(BULK_TWO_MIB.path, raw::END_STREAM);
            client.send(&[frame(raw::RST_STREAM, 0, cancelled, &raw::CANCEL), headers].concat()).await;
            let answer = client.answer(id).await;
            assert_eq!((answer.kind, answer.flags & raw::END_STREAM), (raw::HEADERS, 0));
            assert_eq!(handler.calls(), served);
        }
    }

    #[tokio::test]
    async fn an_honest_requester_is_never_refused() {
        /// 100 bulk requests, one after the other, that end in four ways in turn. A refusal fails
        /// the `unwrap` of its request. `name` tells the callers apart.
        async fn requests(link: &Link, name: &str) {
            for index in 0..100 {
                match index % 4 {
                    // Read to its end.
                    0 => assert_eq!(link.ask(&BULK_ECHO, b"whole").await.unwrap(), [&b"whole"[..]]),
                    // Dropped inside its second item.
                    1 => {
                        let mut response = link.open(&BULK_STREAM).await;
                        assert!(matches!(soon(response.next()).await, Ok(Some(_))));
                    }
                    // Dropped unread.
                    2 => drop(link.open(&BULK_TWO_MIB).await),
                    // Dropped while it waits for the reply, once its handler has been called.
                    _ => {
                        let body = Bytes::from(format!("{name} {index}"));
                        let request = pin!(link.requester.request(&BULK_NEVER, body.clone()));
                        let called = reached(&link.handler.calls, |calls| calls.iter().any(|call| call.1 == body));
                        tokio::select! {
                            answer = request => panic!("{:?}", answer.map(drop)),
                            () = called => {}
                        }
                    }
                }
            }
        }

        let config = Config { bulk_in_flight: 2, ..Config::default() };
        let link = link_of(&config).await;
        let (first, second) = (requests(&link, "first"), requests(&link, "second"));
        tokio::join!(first, second);
        assert_eq!(link.requester.slots.of(Class::Bulk).slots.available_permits(), 2);
        assert_eq!(link.ask(&BULK_ECHO, b"after").await.unwrap(), [&b"after"[..]]);
    }

    #[tokio::test]
    async fn control_requests_are_not_limited_by_the_serving_end() {
        let link = link().await;
        // Every slot of the control class: more requests than the serving end serves of the bulk
        // class. Each reply is larger than the window of its stream.
        let mut unread = Vec::new();
        for _ in 0..28 {
            unread.push(link.open(&TWO_MIB).await);
        }
        assert_eq!(link.handler.calls(), 28);

        for _ in 0..4 {
            unread.push(link.open(&BULK_TWO_MIB).await);
        }
        assert_eq!(link.handler.calls(), 32);
    }

    #[tokio::test]
    async fn the_serving_end_refuses_a_33rd_stream() {
        let (mut client, server, handler) = raw_link(&[]).await;
        // As many requests as the serving end has streams, none of them answered.
        let mut open = Vec::new();
        for _ in 0..32 {
            open.push(client.post(NEVER.path, raw::END_STREAM).await);
        }
        reached(&handler.calls, |calls| calls.len() == 32).await;

        let refused = client.post(NEVER.path, raw::END_STREAM).await;
        let answer = client.answer(refused).await;
        assert_eq!((answer.kind, &answer.payload[..]), (raw::RST_STREAM, &raw::REFUSED_STREAM[..]));
        assert_eq!(handler.calls(), 32);

        // One of the requests ends, and the next one is served.
        client.send(&frame(raw::RST_STREAM, 0, open[0], &raw::CANCEL)).await;
        let id = client.post(ECHO.path, raw::END_STREAM).await;
        client.answer_ok(id).await;
        assert_eq!(handler.calls(), 33);
        assert!(!server.is_closed());
    }

    /// Feeds the body of one reply.
    type Feeder = mpsc::UnboundedSender<Bytes>;

    /// A connection whose serving end answers every request with a body that the test feeds.
    struct FedLink {
        requester: Requester,
        _server: Server,
        /// The feeders of the replies, in the order of the requests.
        feeders: mpsc::UnboundedReceiver<Feeder>,
        /// What the connection charges.
        budget: Budget,
    }

    /// A connection that charges `budget`, whose serving end answers with bodies that the test feeds.
    async fn fed(budget: &Budget) -> FedLink {
        let config = &Config::default();
        let (replies, feeders) = mpsc::unbounded_channel();
        let (requesting, serving) = ends(Role::Forward).await;
        let serve = start_serving(serving, &[], config, Arc::default(), move |_request| {
            let (feeder, chunks) = mpsc::unbounded_channel();
            let _ = replies.send(feeder);
            async move { Ok(hyper::Response::new(FedBody(Some(chunks)))) }
        });
        let (requester, _server) = start_both_charging(requesting, serve, config, budget).await;
        FedLink { requester, _server, feeders, budget: budget.clone() }
    }

    impl FedLink {
        /// A request to `route` whose reply has started, and the feeder of the reply.
        async fn open(&mut self, route: &'static Route) -> (Response, Feeder) {
            let response = soon(self.requester.request(route, Bytes::new())).await.unwrap();
            (response, self.feeders.try_recv().unwrap())
        }

        /// A request to `route` whose reply is read in a task. The first half of an item of 256 KiB
        /// has arrived, and the item is charged to the budget, which held 1 MiB until then.
        async fn half_read(&mut self, route: &'static Route) -> (Reader, Feeder) {
            let budget = self.budget.clone();
            let (response, feeder) = self.open(route).await;
            assert_eq!(budget.available_bytes(), MIB as u64);
            feeder.send(item_start(256 * KIB, 128 * KIB)).unwrap();
            let reader = reading(response);
            available(&budget, 768 * KIB).await;
            (reader, feeder)
        }
    }

    /// The length prefix of an item of `length` bytes and the first `sent` of them.
    fn item_start(length: usize, sent: usize) -> Bytes {
        [&item_prefix(length)[..], &vec![7; sent]].concat().into()
    }

    /// A task that reads the next item of a reply, and returns the reply with it.
    type Reader = JoinHandle<(Response, Result<Option<Bytes>, RequestError>)>;

    fn reading(mut response: Response) -> Reader {
        tokio::spawn(async move {
            let next = response.next().await;
            (response, next)
        })
    }

    /// Waits until `budget` has `bytes` available.
    async fn available(budget: &Budget, bytes: usize) {
        until(|| budget.available_bytes() == bytes as u64).await;
    }

    /// A budget of 1 MiB.
    fn one_mib() -> Budget {
        Budget::new(MIB as u64)
    }

    #[tokio::test]
    async fn control_replies_are_not_charged() {
        let budget = one_mib();
        let mut link = fed(&budget).await;
        // A bulk item that is being received holds the whole share of the connection.
        let (bulk, bulk_feeder) = link.open(&BULK_ECHO).await;
        bulk_feeder.send(item_start(256 * KIB, KIB)).unwrap();
        let bulk = reading(bulk);
        until(|| link.share() == 0).await;

        // An item of a control reply may be above the share.
        let (control, feeder) = link.open(&ECHO).await;
        feeder.send(item_start(512 * KIB, 512 * KIB)).unwrap();
        drop(feeder);
        assert!(soon(control.collect()).await.unwrap() == [vec![7; 512 * KIB]]);
        assert_eq!((link.share(), budget.available_bytes()), (0, 768 * KIB as u64));
        assert!(!bulk.is_finished());
    }

    #[tokio::test]
    async fn an_item_is_charged_while_it_is_assembled() {
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (reader, feeder) = link.half_read(&BULK_ECHO).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!reader.is_finished());
        assert_eq!(budget.available_bytes(), 768 * KIB as u64);

        feeder.send(Bytes::from(vec![7; 128 * KIB])).unwrap();
        let (response, item) = soon(reader).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 256 * KIB]);
        drop(response);
        assert_eq!(budget.available_bytes(), MIB as u64);
    }

    /// The item that `next` returned stays charged, to the share and to the budget, until the
    /// next call, which gives the charge back before it charges the next item: two items of the
    /// whole share follow each other in one reply.
    #[tokio::test]
    async fn a_returned_item_is_charged_until_the_next_one_is_asked_for() {
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let charged = (0, 768 * KIB as u64);
        let not_charged = (256 * KIB as u64, MIB as u64);
        let (reader, feeder) = link.half_read(&BULK_ECHO).await;
        feeder.send(Bytes::from(vec![7; 128 * KIB])).unwrap();
        let (response, item) = soon(reader).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 256 * KIB]);
        // The caller has the item and has not asked for the next one.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!((link.share(), budget.available_bytes()), charged);

        // The next call gives the charge back, before anything of the next item has come.
        let reader = reading(response);
        until(|| (link.share(), budget.available_bytes()) == not_charged).await;
        assert!(!reader.is_finished());

        // The second item needs the whole share as well.
        feeder.send(item_start(256 * KIB, 256 * KIB)).unwrap();
        let (response, item) = soon(reader).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 256 * KIB]);
        assert_eq!((link.share(), budget.available_bytes()), charged);

        // The end of the reply gives the charge of the last item back.
        drop(feeder);
        let (response, end) = soon(reading(response)).await.unwrap();
        assert!(matches!(end, Ok(None)), "{end:?}");
        assert_eq!((link.share(), budget.available_bytes()), not_charged);
        drop(response);
    }

    #[tokio::test]
    async fn a_reply_counts_the_bytes_that_arrive() {
        let mut link = fed(&one_mib()).await;
        let (response, feeder) = link.open(&BULK_ECHO).await;
        let received = response.received();
        assert_eq!(received.load(Ordering::Relaxed), 0);

        // The first half of an item: the count rises, and `next` has not returned.
        feeder.send(item_start(256 * KIB, 128 * KIB)).unwrap();
        let reader = reading(response);
        let half = (ITEM_LENGTH_BYTES + 128 * KIB) as u64;
        until(|| received.load(Ordering::Relaxed) == half).await;
        assert!(!reader.is_finished());

        // The rest of the item, a second item, and the end of the body.
        feeder.send(Bytes::from(vec![7; 128 * KIB])).unwrap();
        let (mut response, item) = soon(reader).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 256 * KIB]);
        feeder.send(item_start(KIB, KIB)).unwrap();
        drop(feeder);
        assert!(soon(response.next()).await.unwrap().unwrap() == vec![7; KIB]);
        assert!(soon(response.next()).await.unwrap().is_none());
        assert_eq!(received.load(Ordering::Relaxed), (2 * ITEM_LENGTH_BYTES + 257 * KIB) as u64);
    }

    /// Two connections that share a budget of 1 MiB, of which other connections hold 568 KiB.
    struct SharedBudget {
        budget: Budget,
        /// Reads an item of 256 KiB on the first connection, whose first half has arrived.
        first: Reader,
        first_feeder: Feeder,
        /// A reply on the second connection, to a request to the given route. It is not read, and
        /// its only item, of 256 KiB, has been sent whole: the budget has 200 KiB for it.
        second: Response,
        links: [FedLink; 2],
        _elsewhere: Vec<Option<Charge>>,
    }

    /// What `SharedBudget` leaves of the budget when its two items are not charged.
    const SHARED_BYTES: usize = MIB - 568 * KIB;

    async fn shared_budget(second_route: &'static Route) -> SharedBudget {
        let budget = one_mib();
        let mut _elsewhere = Vec::new();
        for bytes in [256 * KIB, 256 * KIB, 56 * KIB] {
            _elsewhere.push(budget.share().charge(bytes as u64).await);
        }
        let mut links = [fed(&budget).await, fed(&budget).await];

        let (first, first_feeder) = links[0].open(&BULK_ECHO).await;
        first_feeder.send(item_start(256 * KIB, 128 * KIB)).unwrap();
        let first = reading(first);
        available(&budget, 200 * KIB).await;

        let (second, second_feeder) = links[1].open(second_route).await;
        second_feeder.send(item_start(256 * KIB, 256 * KIB)).unwrap();
        SharedBudget { budget, first, first_feeder, second, links, _elsewhere }
    }

    #[tokio::test]
    async fn two_connections_share_one_budget() {
        let shared = shared_budget(&BULK_ECHO).await;
        let second = reading(shared.second);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!second.is_finished());

        // The first item is handed over: it is charged until its reply is read on or dropped.
        shared.first_feeder.send(Bytes::from(vec![7; 128 * KIB])).unwrap();
        let (first, item) = soon(shared.first).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 256 * KIB]);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!second.is_finished());

        // The budget covers the second.
        drop(first);
        let (second, item) = soon(second).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 256 * KIB]);
        drop(second);
        assert_eq!(shared.budget.available_bytes(), SHARED_BYTES as u64);
    }

    #[tokio::test]
    async fn waiting_for_budget_is_bounded_by_progress() {
        // The route of the second request lets it wait 300 ms.
        let shared = shared_budget(&BULK_HOLD).await;
        let started = Instant::now();
        let (_second, outcome) = soon(reading(shared.second)).await.unwrap();
        let waited = started.elapsed();
        assert!(matches!(outcome, Err(RequestError::Budget)), "{outcome:?}");
        assert!(waited >= ALMOST_300_MS && waited < Duration::from_millis(600), "{waited:?}");
        assert_eq!(shared.budget.available_bytes(), 200 * KIB as u64);
        assert!(!shared.first.is_finished());
    }

    #[tokio::test]
    async fn the_charge_is_released_on_every_ending() {
        /// A reply of two items of 256 KiB is above the limit of this route.
        static TIGHT: Route =
            Route { max_response_bytes: 2 * QUARTER_MIB, max_item_bytes: QUARTER_MIB, ..bulk("/bulk/echo") };
        let budget = &one_mib();
        let mut link = fed(budget).await;

        // The item handed over is still charged. Each `Response` is kept.
        let (reader, feeder) = link.half_read(&TIGHT).await;
        feeder.send(Bytes::from(vec![7; 128 * KIB])).unwrap();
        let (handed_over, item) = soon(reader).await.unwrap();
        assert!(matches!(item, Ok(Some(_))), "{item:?}");
        assert_eq!(budget.available_bytes(), 768 * KIB as u64);

        // The next item is above what is left of the limit of the route.
        feeder.send(item_start(256 * KIB, 0)).unwrap();
        let (too_large, outcome) = soon(reading(handed_over)).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::TooLarge)), "{outcome:?}");
        assert_eq!(budget.available_bytes(), MIB as u64);

        // The body ends inside the item.
        let (reader, feeder) = link.half_read(&BULK_ECHO).await;
        drop(feeder);
        let (malformed, outcome) = soon(reader).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::Malformed)), "{outcome:?}");
        assert_eq!(budget.available_bytes(), MIB as u64);

        // The rest of the item does not come in time.
        let (reader, _feeder) = link.half_read(&BULK_HOLD).await;
        let (late, outcome) = soon(reader).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::Deadline)), "{outcome:?}");
        assert_eq!(budget.available_bytes(), MIB as u64);

        // The `Response` dropped inside the item.
        let (reader, _feeder) = link.half_read(&BULK_ECHO).await;
        reader.abort();
        assert!(soon(reader).await.is_err_and(|ended| ended.is_cancelled()));
        assert_eq!(budget.available_bytes(), MIB as u64);

        // The `Response` dropped with the item that it handed over.
        let (reader, feeder) = link.half_read(&BULK_ECHO).await;
        feeder.send(Bytes::from(vec![7; 128 * KIB])).unwrap();
        let (handed_over, item) = soon(reader).await.unwrap();
        assert!(matches!(item, Ok(Some(_))), "{item:?}");
        assert_eq!(budget.available_bytes(), 768 * KIB as u64);
        drop(handed_over);
        assert_eq!(budget.available_bytes(), MIB as u64);
        drop((too_large, malformed, late));
    }

    impl FedLink {
        /// A request to `route` whose reply is read in a task, after `start` was fed to it.
        async fn read(&mut self, route: &'static Route, start: Bytes) -> (Reader, Feeder) {
            let (response, feeder) = self.open(route).await;
            feeder.send(start).unwrap();
            (reading(response), feeder)
        }

        /// What the share of the connection has available.
        fn share(&self) -> u64 {
            self.requester.share.available_bytes()
        }
    }

    #[tokio::test]
    async fn an_item_above_the_routes_limit_fails_the_reply() {
        /// A control route whose items are smaller than its reply.
        static SHORT_ITEMS: Route = Route { max_item_bytes: 1000, ..route("/echo") };
        let budget = one_mib();
        let quarter = MIB / 4;
        let mut link = fed(&budget).await;

        // An item at the limit is returned. The length of one above it fails the reply.
        let (mut response, feeder) = link.open(&SHORT_ITEMS).await;
        feeder.send(item_start(1000, 1000)).unwrap();
        feeder.send(item_start(1001, 0)).unwrap();
        assert!(matches!(soon(response.next()).await, Ok(Some(item)) if item.len() == 1000));
        let outcome = soon(response.next()).await;
        assert!(matches!(outcome, Err(RequestError::TooLarge)), "{outcome:?}");

        // On a bulk route it fails before the item is charged: it does not wait for the share,
        // which another item holds.
        let (holder, _holder_feeder) = link.read(&BULK_PATIENT, item_start(quarter, 0)).await;
        until(|| link.share() == 0).await;
        let (reader, _feeder) = link.read(&BULK_PATIENT, item_start(quarter + 1, 0)).await;
        let (_response, outcome) = soon(reader).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::TooLarge)), "{outcome:?}");
        assert_eq!((link.share(), budget.available_bytes()), (0, 3 * quarter as u64));
        assert!(!holder.is_finished());
    }

    /// Four replies to bulk requests on one connection. The serving end has sent the length of an
    /// item of `bytes` on each, and none of the item.
    async fn announced(budget: &Budget, route: &'static Route, bytes: usize) -> (FedLink, Vec<(Reader, Feeder)>) {
        let mut link = fed(budget).await;
        let mut replies = Vec::new();
        for _ in 0..4 {
            replies.push(link.read(route, item_start(bytes, 0)).await);
        }
        (link, replies)
    }

    /// The least that `budget` had available, sampled every millisecond from now on.
    fn lowest(budget: &Budget) -> Arc<AtomicU64> {
        let lowest = Arc::new(AtomicU64::new(u64::MAX));
        let (budget, sampled) = (budget.clone(), lowest.clone());
        tokio::spawn(async move {
            loop {
                sampled.fetch_min(budget.available_bytes(), Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        lowest
    }

    #[tokio::test]
    async fn what_one_connection_can_take_of_the_budget() {
        let budget = one_mib();
        let (total, quarter) = (budget.total_bytes(), MIB / 4);
        let lowest = lowest(&budget);

        // One length above the share, on a route that allows the largest items a bulk route may.
        assert_eq!(BULK_PATIENT.max_item_bytes, budget.share_bytes());
        let mut link = fed(&budget).await;
        let (reader, _feeder) = link.read(&BULK_PATIENT, item_start(quarter + 1, 0)).await;
        let (_response, outcome) = soon(reader).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::TooLarge)), "{outcome:?}");
        assert_eq!((link.share(), budget.available_bytes()), (quarter as u64, total));
        assert!(lowest.load(Ordering::Relaxed) >= total);

        let (_hog, replies) = announced(&budget, &BULK_PATIENT, quarter).await;
        until(|| budget.available_bytes() < total).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(budget.available_bytes(), 3 * quarter as u64);
        assert!(replies.iter().all(|(reader, _)| !reader.is_finished()));

        // Meanwhile a reply of half the budget arrives on another connection, in two items.
        let mut honest = fed(&budget).await;
        let (response, feeder) = honest.open(&BULK_ECHO).await;
        feeder.send(item_start(quarter, quarter)).unwrap();
        feeder.send(item_start(quarter, quarter)).unwrap();
        drop(feeder);
        assert!(soon(response.collect()).await.unwrap() == [vec![7; quarter], vec![7; quarter]]);
        assert_eq!(budget.available_bytes(), 3 * quarter as u64);
        assert!(lowest.swap(u64::MAX, Ordering::Relaxed) >= 2 * quarter as u64);

        // The four items arrive, each after the one before it was handed over.
        for (_, feeder) in &replies {
            feeder.send(Bytes::from(vec![7; quarter])).unwrap();
        }
        for (reader, _) in replies {
            let (_response, item) = soon(reader).await.unwrap();
            assert_eq!(item.unwrap().unwrap().len(), quarter);
        }
        available(&budget, MIB).await;
        assert!(lowest.load(Ordering::Relaxed) >= 3 * quarter as u64);
    }

    #[tokio::test]
    async fn four_connections_can_take_it_all() {
        let budget = one_mib();
        let quarter = MIB / 4;
        let mut hogs = Vec::new();
        for _ in 0..4 {
            hogs.push(announced(&budget, &BULK_PATIENT, quarter).await);
        }
        available(&budget, 0).await;

        // A fifth connection receives no bulk item while that lasts.
        let mut fifth = fed(&budget).await;
        let (response, feeder) = fifth.open(&BULK_HOLD).await;
        feeder.send(item_start(100 * KIB, 100 * KIB)).unwrap();
        let started = Instant::now();
        let outcome = soon(response.collect()).await;
        assert!(matches!(outcome, Err(RequestError::Budget)), "{outcome:?}");
        assert!(started.elapsed() >= ALMOST_300_MS, "{:?}", started.elapsed());
        assert_eq!((fifth.share(), budget.available_bytes()), (quarter as u64, 0));
        assert!(hogs.iter().flat_map(|(_, replies)| replies).all(|(reader, _)| !reader.is_finished()));
    }

    /// A connection with a share of 256 KiB of a budget of 1 MiB. An item of 200 KiB is being
    /// received on it, and one of 100 KiB, which has arrived whole, waits for the share.
    struct FullShare {
        budget: Budget,
        link: FedLink,
        first: Reader,
        first_feeder: Feeder,
        second: Reader,
        _second_feeder: Feeder,
    }

    async fn full_share(second_route: &'static Route) -> FullShare {
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (first, first_feeder) = link.read(&BULK_PATIENT, item_start(200 * KIB, 100 * KIB)).await;
        until(|| link.share() == 56 * KIB as u64).await;
        let (second, _second_feeder) = link.read(second_route, item_start(100 * KIB, 100 * KIB)).await;
        // The first in line holds what the share has left.
        until(|| link.share() == 0).await;
        FullShare { budget, link, first, first_feeder, second, _second_feeder }
    }

    #[tokio::test]
    async fn items_of_one_connection_wait_for_its_share_in_order() {
        let mut full = full_share(&BULK_PATIENT).await;
        // The share would cover the third item. It waits behind the second.
        let (third, _third_feeder) = full.link.read(&BULK_PATIENT, item_start(40 * KIB, 40 * KIB)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!full.second.is_finished() && !third.is_finished());
        // An item that waits for the share holds nothing of the budget.
        assert_eq!(full.budget.available_bytes(), (MIB - 200 * KIB) as u64);

        full.first_feeder.send(Bytes::from(vec![7; 100 * KIB])).unwrap();
        for (reader, bytes) in [(full.first, 200 * KIB), (full.second, 100 * KIB), (third, 40 * KIB)] {
            let (_response, item) = soon(reader).await.unwrap();
            assert_eq!(item.unwrap().unwrap().len(), bytes);
        }
        assert_eq!((full.link.share(), full.budget.available_bytes()), (256 * KIB as u64, MIB as u64));
    }

    #[tokio::test]
    async fn a_wait_for_the_share_is_bounded_by_progress() {
        // The route of the second request lets it wait 300 ms.
        let started = Instant::now();
        let full = full_share(&BULK_HOLD).await;
        let (_second, outcome) = soon(full.second).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::Share)), "{outcome:?}");
        assert!(started.elapsed() >= ALMOST_300_MS, "{:?}", started.elapsed());
        until(|| full.link.share() == 56 * KIB as u64).await;
        assert_eq!(full.budget.available_bytes(), (MIB - 200 * KIB) as u64);
        assert!(!full.first.is_finished());
    }

    #[tokio::test]
    async fn a_wait_for_the_share_or_the_budget_ends_with_its_connection() {
        // The routes let an item wait for longer than the test runs. An item holds the whole
        // share, in a reply that the caller has left: it keeps the share when the connection ends.
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (mut holder, holder_feeder) = link.open(&BULK_PATIENT).await;
        holder_feeder.send(item_start(256 * KIB, 0)).unwrap();
        while link.share() != 0 {
            assert!(polled(holder.next(), 1).await.is_none());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let (waiter, _feeder) = link.read(&BULK_PATIENT, item_start(100 * KIB, 100 * KIB)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!waiter.is_finished());
        link.requester.close();
        let (_waiter, outcome) = soon(waiter).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::Link(_))), "for the share: {outcome:?}");
        assert_eq!(link.share(), 0);

        let shared = shared_budget(&BULK_PATIENT).await;
        let second = reading(shared.second);
        // The item has its share, and holds what the budget has left.
        until(|| (shared.links[1].share(), shared.budget.available_bytes()) == (0, 0)).await;
        shared.links[1].requester.close();
        let (_second, outcome) = soon(second).await.unwrap();
        assert!(matches!(outcome, Err(RequestError::Link(_))), "for the budget: {outcome:?}");
        available(&shared.budget, 200 * KIB).await;
        assert!(!shared.first.is_finished());
    }

    /// How a test ends a connection.
    #[derive(Debug, Clone, Copy)]
    enum Ending {
        ThisEndCloses,
        PeerCloses,
        WireCut,
    }

    const ENDINGS: [Ending; 3] = [Ending::ThisEndCloses, Ending::PeerCloses, Ending::WireCut];

    /// Ends the connection of `requester` and `server` as `ending` says.
    fn end_connection(ending: Ending, requester: &Requester, server: &Server, wire: &WireState) {
        match ending {
            Ending::ThisEndCloses => requester.close(),
            Ending::PeerCloses => server.close(),
            Ending::WireCut => wire.cut(),
        }
    }

    #[tokio::test]
    async fn a_request_that_waits_for_its_reply_ends_with_its_connection() {
        // The route lets the wait for the reply last for longer than the test runs.
        assert!(NEVER.progress >= WAIT);
        for ending in ENDINGS {
            let (config, handler) = (Config::default(), handler());
            let (a, b, wire) = wire();
            let (dialed, accepted) = establish(Role::Forward, a, b).await;
            let (requesting, serving) = if dialed.sends_requests() { (dialed, accepted) } else { (accepted, dialed) };
            let serve = start_server(serving, PEER_IP, handler.clone(), ROUTES, &config);
            let (requester, server) = start_both(requesting, serve, &config).await;
            let asking = requester.clone();
            let ask = tokio::spawn(async move { asking.request(&NEVER, Bytes::new()).await.map(drop) });
            // The serving end holds the request unanswered.
            until(|| handler.calls.borrow().len() == 1).await;
            end_connection(ending, &requester, &server, &wire);
            let outcome = tokio::time::timeout(Duration::from_secs(1), ask).await;
            let outcome = outcome.unwrap_or_else(|_| panic!("{ending:?}: the request is not over after 1 s")).unwrap();
            assert!(matches!(outcome, Err(RequestError::Link(_))), "{ending:?}: {outcome:?}");
        }
    }

    #[tokio::test]
    async fn a_reply_that_waits_for_the_peer_ends_with_its_connection() {
        // A reply that has started, with nothing more fed, on a route whose `progress` is `WAIT`.
        static WAITING: Route = route("/waiting");
        assert!(WAITING.progress >= WAIT);
        for ending in ENDINGS {
            let config = Config::default();
            let (replies, mut feeders) = mpsc::unbounded_channel();
            let (a, b, wire) = wire();
            let (dialed, accepted) = establish(Role::Forward, a, b).await;
            let (requesting, serving) = if dialed.sends_requests() { (dialed, accepted) } else { (accepted, dialed) };
            let serve = start_serving(serving, &[], &config, Arc::default(), move |_request| {
                let (feeder, chunks) = mpsc::unbounded_channel();
                let _ = replies.send(feeder);
                async move { Ok(hyper::Response::new(FedBody(Some(chunks)))) }
            });
            let (requester, server) = start_both(requesting, serve, &config).await;
            let mut response = soon(requester.request(&WAITING, Bytes::new())).await.unwrap();
            let _feeder = feeders.try_recv().unwrap();
            let mut next = std::pin::pin!(response.next());
            // The read has begun its wait for the peer's bytes.
            assert!(std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx).is_pending())).await, "{ending:?}");
            end_connection(ending, &requester, &server, &wire);
            let outcome = tokio::time::timeout(Duration::from_secs(1), next).await;
            let outcome = outcome.unwrap_or_else(|_| panic!("{ending:?}: the read is not over after 1 s")).map(drop);
            assert!(matches!(outcome, Err(RequestError::Link(_))), "{ending:?}: {outcome:?}");
        }
    }

    /// Where the item of a reply is.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Stage {
        WaitsForShare,
        WaitsForBudget,
        InAssembly,
    }

    /// How the item, or its wait, ends.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Exit {
        Returned,
        Failed,
        Dropped,
        Closed,
    }

    #[tokio::test]
    async fn charges_are_given_back_on_every_exit() {
        const ITEM: usize = 64 * KIB;
        let (total, quarter) = (MIB as u64, (MIB / 4) as u64);
        for stage in [Stage::WaitsForShare, Stage::WaitsForBudget, Stage::InAssembly] {
            for exit in [Exit::Returned, Exit::Failed, Exit::Dropped, Exit::Closed] {
                let budget = Budget::new(total);
                let mut link = fed(&budget).await;
                // What the item waits for: an item on its connection that leaves half of what
                // it needs of the share, or other connections that hold the whole budget.
                let (mut before, mut elsewhere) = (None, Vec::new());
                match stage {
                    Stage::WaitsForShare => {
                        before = Some(link.read(&BULK_PATIENT, item_start(MIB / 4 - ITEM / 2, 0)).await);
                        until(|| link.share() == (ITEM / 2) as u64).await;
                    }
                    Stage::WaitsForBudget => {
                        for _ in 0..4 {
                            elsewhere.push(budget.share().charge(quarter).await);
                        }
                        assert_eq!(budget.available_bytes(), 0);
                    }
                    Stage::InAssembly => {}
                }
                // A wait ends by itself only at the `progress` of the route.
                let waits = stage != Stage::InAssembly;
                let hasty = waits && exit == Exit::Failed;
                let route = if hasty { &BULK_HOLD } else { &BULK_PATIENT };
                let (reader, feeder) = link.read(route, item_start(ITEM, ITEM / 2)).await;
                match stage {
                    Stage::WaitsForShare => until(|| link.share() == 0).await,
                    Stage::WaitsForBudget => until(|| link.share() == quarter - ITEM as u64).await,
                    Stage::InAssembly => available(&budget, MIB - ITEM).await,
                }

                let cell = format!("{stage:?}, {exit:?}");
                // Ends what the item waits for.
                let release = async |before: &mut Option<(Reader, Feeder)>, elsewhere: &mut Vec<_>| {
                    elsewhere.clear();
                    if let Some((before, feeder)) = before.take() {
                        drop(feeder);
                        let _ = soon(before).await;
                    }
                };
                // A `Response` that is not dropped is kept until the check.
                let mut asks_on = None;
                let kept = match exit {
                    Exit::Returned => {
                        release(&mut before, &mut elsewhere).await;
                        feeder.send(Bytes::from(vec![7; ITEM / 2])).unwrap();
                        let (response, item) = soon(reader).await.unwrap();
                        assert!(item.unwrap().unwrap() == vec![7; ITEM], "{cell}");
                        // The item is charged until its reply is asked for the next one.
                        until(|| {
                            (link.share(), budget.available_bytes()) == (quarter - ITEM as u64, total - ITEM as u64)
                        })
                        .await;
                        asks_on = Some(reading(response));
                        None
                    }
                    Exit::Failed => {
                        // The wait runs out, or the body ends inside the item.
                        drop(feeder);
                        let (response, outcome) = soon(reader).await.unwrap();
                        let expected = match stage {
                            Stage::WaitsForShare => "Share",
                            Stage::WaitsForBudget => "Budget",
                            Stage::InAssembly => "Malformed",
                        };
                        assert_eq!(format!("{:?}", outcome.unwrap_err()), expected, "{cell}");
                        Some(response)
                    }
                    Exit::Dropped => {
                        reader.abort();
                        assert!(soon(reader).await.is_err_and(|ended| ended.is_cancelled()), "{cell}");
                        None
                    }
                    Exit::Closed => {
                        link.requester.close();
                        let (response, outcome) = soon(reader).await.unwrap();
                        assert!(matches!(outcome, Err(RequestError::Link(_))), "{cell}: {outcome:?}");
                        Some(response)
                    }
                };
                release(&mut before, &mut elsewhere).await;
                let left = || (link.share(), budget.available_bytes());
                let given_back = async {
                    while left() != (quarter, total) {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                let given_back = tokio::time::timeout(WAIT, given_back).await;
                assert!(given_back.is_ok(), "{cell}: the share and the budget have {:?}", left());
                assert!(asks_on.is_none_or(|reader| !reader.is_finished()), "{cell}");
                drop(kept);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_two_items_wait_on_each_other() {
        const REQUESTS: usize = 5000;
        const SHARE: usize = 16 * KIB;
        static SIZED: Route = Route { max_item_bytes: SHARE as u64, ..bulk("/bulk/sized") };
        for seed in [1u64, 2, 3] {
            // Half of the budget is charged elsewhere: two shares are left for four connections.
            let budget = Budget::new(4 * SHARE as u64);
            let elsewhere = [budget.share().charge(SHARE as u64).await, budget.share().charge(SHARE as u64).await];
            assert_eq!(budget.available_bytes(), 2 * SHARE as u64);

            let (mut links, mut callers) = (Vec::new(), Vec::new());
            let asked = Arc::new(AtomicUsize::new(0));
            for connection in 0..4u64 {
                let link = link_charging(&budget).await;
                for stream in 0..4u64 {
                    let (requester, asked) = (link.requester.clone(), asked.clone());
                    callers.push(tokio::spawn(async move {
                        let mut random = seed << 8 | connection << 2 | stream;
                        let mut next = |below: u64| {
                            random = random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                            ((random >> 33) % below) as usize
                        };
                        while asked.fetch_add(1, Ordering::Relaxed) < REQUESTS {
                            let lengths: Vec<usize> = (0..=next(3)).map(|_| next(SHARE as u64 + 1)).collect();
                            let items = requester.request(&SIZED, sizes(&lengths)).await?.collect().await?;
                            assert_eq!(items.iter().map(Bytes::len).collect::<Vec<_>>(), lengths);
                        }
                        Ok::<_, RequestError>(())
                    }));
                }
                links.push(link);
            }
            for caller in callers {
                let outcome = tokio::time::timeout(Duration::from_secs(120), caller).await.unwrap().unwrap();
                assert!(outcome.is_ok(), "seed {seed}: {outcome:?}");
            }
            available(&budget, 2 * SHARE).await;
            assert!(links.iter().all(|link| link.requester.share.available_bytes() == SHARE as u64));
            drop(elsewhere);
        }
    }

    /// Feeds a byte to each of the replies every `period`, until the test ends.
    fn trickle(feeders: Vec<Feeder>, period: Duration) {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(period).await;
                for feeder in &feeders {
                    let _ = feeder.send(Bytes::from_static(&[7]));
                }
            }
        });
    }

    /// Waits for the reply that `reader` reads to fail with `Deadline`: no earlier than four fifths
    /// of `progress` after `since`, and before three halves of it.
    async fn cut(reader: Reader, since: Instant, progress: Duration) {
        let (_response, outcome) = soon(reader).await.unwrap();
        let after = since.elapsed();
        assert!(matches!(outcome, Err(RequestError::Deadline)), "{outcome:?}");
        assert!(
            (progress * 4 / 5..progress * 3 / 2).contains(&after),
            "cut after {after:?}, `progress` is {progress:?}"
        );
    }

    #[tokio::test]
    async fn a_trickle_below_the_rate_is_cut() {
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (reader, feeder) = link.read(&BULK_PACED, item_start(200 * KIB, 0)).await;
        available(&budget, MIB - 200 * KIB).await;
        let charged = Instant::now();
        trickle(vec![feeder], BULK_PACED.progress / 10);
        cut(reader, charged, BULK_PACED.progress).await;
        until(|| (link.share(), budget.available_bytes()) == (256 * KIB as u64, MIB as u64)).await;
    }

    #[tokio::test]
    async fn an_item_at_the_rate_is_kept() {
        const ITEM: usize = 5 * MIN_ITEM_BYTES + 100 * KIB;
        let budget = Budget::new(4 * MIB as u64);
        let mut link = fed(&budget).await;
        let (reader, feeder) = link.read(&BULK_PACED_2_S, item_start(ITEM, 0)).await;
        available(&budget, 4 * MIB - ITEM).await;
        for _ in 0..5 {
            tokio::time::sleep(BULK_PACED_2_S.progress * 4 / 5).await;
            assert!(!reader.is_finished());
            feeder.send(Bytes::from(vec![7; MIN_ITEM_BYTES])).unwrap();
        }
        feeder.send(Bytes::from(vec![7; 100 * KIB])).unwrap();
        let (_response, item) = soon(reader).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; ITEM]);
    }

    #[tokio::test]
    async fn an_item_is_cut_in_a_later_window() {
        let progress = BULK_PACED_1_S.progress;
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (reader, feeder) = link.read(&BULK_PACED_1_S, item_start(200 * KIB, 0)).await;
        available(&budget, MIB - 200 * KIB).await;

        // The item brings 64 KiB in its first window, and a byte now and then from there on.
        tokio::time::sleep(progress / 2).await;
        feeder.send(Bytes::from(vec![7; MIN_ITEM_BYTES])).unwrap();
        let brought = Instant::now();
        trickle(vec![feeder], progress / 10);
        cut(reader, brought, progress).await;
    }

    #[tokio::test]
    async fn a_dropped_wait_is_counted() {
        let progress = BULK_PACED_1_S.progress;
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (mut response, feeder) = link.open(&BULK_PACED_1_S).await;
        feeder.send(item_start(200 * KIB, KIB)).unwrap();
        {
            // The caller waits for the item, leaves that wait unpolled for longer than
            // `progress`, and drops it.
            let mut next = std::pin::pin!(response.next());
            while budget.available_bytes() == budget.total_bytes() {
                assert!(std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx).is_pending())).await);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(progress * 6 / 5).await;
        }
        // The window of the item is used up: its next wait is not given another `progress`.
        let asked = Instant::now();
        let outcome = soon(response.next()).await;
        assert!(matches!(outcome, Err(RequestError::Deadline)), "{outcome:?}");
        assert!(asked.elapsed() < progress / 2, "{:?}", asked.elapsed());
        drop(feeder);
    }

    #[tokio::test]
    async fn the_rate_counts_the_item_not_the_reply() {
        let progress = BULK_PACED_1_S.progress;
        let budget = Budget::new(16 * MIB as u64);
        let mut link = fed(&budget).await;

        // The first item of a reply comes late, with the length of the second and its first
        // byte. The second has a `progress` of its own, in which that length does not count.
        let (reader, feeder) = link.read(&BULK_PACED_1_S, item_start(10 * KIB, 0)).await;
        tokio::time::sleep(progress * 3 / 5).await;
        feeder.send([&[7; 10 * KIB][..], &item_start(200 * KIB, 1)].concat().into()).unwrap();
        let (response, item) = soon(reader).await.unwrap();
        assert_eq!(item.unwrap().unwrap().len(), 10 * KIB);
        let returned = Instant::now();
        trickle(vec![feeder], progress / 10);
        cut(reading(response), returned, progress).await;

        // An item is not kept by the bytes of another reply on its connection, which arrives.
        const FAST: usize = 3 * MIB;
        static PATIENT: Route =
            Route { progress: Duration::from_secs(60), max_item_bytes: FAST as u64, ..bulk("/bulk/patient") };
        let (slow, slow_feeder) = link.read(&BULK_PACED_1_S, item_start(200 * KIB, 0)).await;
        let (fast, fast_feeder) = link.read(&PATIENT, item_start(FAST, 0)).await;
        available(&budget, 16 * MIB - 200 * KIB - FAST).await;
        let charged = Instant::now();
        trickle(vec![slow_feeder], progress / 10);
        let (sent, feeder) = (Arc::new(AtomicUsize::new(0)), fast_feeder.clone());
        let flow = tokio::spawn({
            let sent = sent.clone();
            async move {
                while sent.fetch_add(MIN_ITEM_BYTES, Ordering::Relaxed) < FAST - 2 * MIN_ITEM_BYTES {
                    feeder.send(Bytes::from(vec![7; MIN_ITEM_BYTES])).unwrap();
                    tokio::time::sleep(progress / 10).await;
                }
            }
        });
        cut(slow, charged, progress).await;
        flow.abort();
        assert!(soon(flow).await.is_err_and(|ended| ended.is_cancelled()));
        fast_feeder.send(Bytes::from(vec![7; FAST - sent.load(Ordering::Relaxed)])).unwrap();
        let (response, item) = soon(fast).await.unwrap();
        assert_eq!(item.unwrap().unwrap().len(), FAST);
        drop(response);
        assert_eq!(budget.available_bytes(), 16 * MIB as u64);
    }

    #[tokio::test]
    async fn a_caller_that_comes_back_late_is_not_cut() {
        const SIZES: [usize; 2] = [512 * KIB, 100 * KIB];
        const SENT: usize = 24 * KIB;
        static PACED: Route =
            Route { progress: Duration::from_millis(500), max_item_bytes: SIZES[0] as u64, ..bulk("/bulk/paced") };
        let progress = PACED.progress;
        let budget = Budget::new(4 * MIB as u64);
        let mut link = fed(&budget).await;
        // The peer sends the start of the first item, and stops.
        let (mut response, feeder) = link.open(&PACED).await;
        feeder.send(item_start(SIZES[0], SENT)).unwrap();

        // The caller leaves the reply in the middle of that item, for three times `progress`.
        while budget.available_bytes() == budget.total_bytes() {
            assert!(polled(response.next(), 1).await.is_none());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(3 * progress).await;

        // It comes back, and the rest of the reply arrives a fifth of `progress` later.
        let reader = tokio::spawn(response.collect());
        tokio::time::sleep(progress / 5).await;
        feeder.send(Bytes::from(vec![7; SIZES[0] - SENT])).unwrap();
        feeder.send(item_start(SIZES[1], SIZES[1])).unwrap();
        drop(feeder);
        let items = soon(reader).await.unwrap().unwrap();
        assert_eq!(items.iter().map(Bytes::len).collect::<Vec<_>>(), SIZES);
    }

    #[tokio::test]
    async fn the_rate_is_for_bulk_items_only() {
        let mut link = fed(&one_mib()).await;
        // An item of a control reply may come a byte at a time, for twice `progress` here.
        let (reader, feeder) = link.read(&PACED, item_start(200 * KIB, 0)).await;
        for _ in 0..20 {
            tokio::time::sleep(PACED.progress / 10).await;
            feeder.send(Bytes::from_static(&[7])).unwrap();
        }
        assert!(!reader.is_finished());
        feeder.send(Bytes::from(vec![7; 200 * KIB - 20])).unwrap();
        let (_response, item) = soon(reader).await.unwrap();
        assert!(item.unwrap().unwrap() == vec![7; 200 * KIB]);

        // Each wait for it is bounded by `progress`.
        let (reader, _feeder) = link.read(&PACED, item_start(200 * KIB, 1)).await;
        cut(reader, Instant::now(), PACED.progress).await;
    }

    #[tokio::test]
    async fn hogs_are_cut_and_the_budget_comes_back() {
        let (hog_route, progress) = (&BULK_PACED_1_S, BULK_PACED_1_S.progress);
        let budget = one_mib();
        let quarter = MIB / 4;
        let mut fifth = fed(&budget).await;
        let (mut links, mut opened) = (Vec::new(), Vec::new());
        for _ in 0..4 {
            let mut link = fed(&budget).await;
            for nth in 0..4 {
                opened.push((nth, link.open(hog_route).await));
            }
            links.push(link);
        }
        // On each connection the first reply takes the share, and then the others wait for it.
        let (mut readers, mut charged, mut waiting) = (Vec::new(), Vec::new(), Vec::new());
        let mut announce = |(nth, (response, feeder)): (usize, (Response, Feeder))| {
            feeder.send(item_start(quarter, 0)).unwrap();
            readers.push((nth, reading(response)));
            if nth == 0 { charged.push(feeder) } else { waiting.push(feeder) }
        };
        let (first, others): (Vec<_>, Vec<_>) = opened.into_iter().partition(|(nth, _)| *nth == 0);
        first.into_iter().for_each(&mut announce);
        available(&budget, 0).await;
        let started = Instant::now();
        others.into_iter().for_each(&mut announce);
        trickle(charged, progress / 10);

        // Meanwhile an honest request on a fifth connection waits for the budget, and is told so.
        let (response, feeder) = fifth.open(&BULK_HOLD).await;
        feeder.send(item_start(100 * KIB, 100 * KIB)).unwrap();
        let outcome = soon(response.collect()).await;
        assert!(matches!(outcome, Err(RequestError::Budget)), "{outcome:?}");

        // Every reply of the hogs ends. Those that have the share are cut for all that their
        // bytes keep coming. Of the others, one that gets the share when the first is cut is cut
        // a `progress` later, and the rest give up the wait for the share: none of them waits
        // for the budget.
        for (nth, reader) in readers {
            let (_response, outcome) = soon(reader).await.unwrap();
            let waited = matches!(outcome, Err(RequestError::Share)) && nth != 0;
            assert!(waited || matches!(outcome, Err(RequestError::Deadline)), "{nth}: {outcome:?}");
        }
        assert!(started.elapsed() >= progress * 4 / 5, "{:?}", started.elapsed());
        available(&budget, MIB).await;
        assert!(links.iter().all(|link| link.share() == quarter as u64));

        let (response, feeder) = fifth.open(&BULK_HOLD).await;
        feeder.send(item_start(100 * KIB, 100 * KIB)).unwrap();
        drop(feeder);
        assert!(soon(response.collect()).await.unwrap() == [vec![7; 100 * KIB]]);
        drop(waiting);
    }

    #[tokio::test]
    async fn a_reply_that_has_arrived_is_read_after_its_deadline() {
        const ITEMS: usize = 2000;
        // More items than a task may take from tokio in one poll, on its own or with a send each.
        // In the last case the connection has ended before the reading starts.
        let cases = [
            ("bulk", &BULK_ECHO_HASTY, false, false),
            ("bulk, with a send", &BULK_ECHO_HASTY, true, false),
            ("control", &ECHO_HASTY, false, false),
            ("bulk, with a send, after the close", &BULK_ECHO_HASTY, true, true),
        ];
        let mut readers = Vec::new();
        for (case, route, sends, closes) in cases {
            let mut link = fed(&Budget::default()).await;
            let (mut response, feeder) = link.open(route).await;
            feeder.send(repeat_n(item_start(400, 400), ITEMS).flatten().collect()).unwrap();
            drop(feeder);
            readers.push(tokio::spawn(async move {
                // The reply arrives whole, within the window of its stream, and the deadline passes.
                tokio::time::sleep(Duration::from_secs(1)).await;
                if closes {
                    link.requester.close();
                    let ended = tokio::time::timeout(WAIT, link.requester.closed()).await;
                    assert!(ended.is_ok(), "{case}: the connection did not end");
                }
                let (sender, _receiver) = mpsc::channel(ITEMS);
                let mut items = 0;
                let last = loop {
                    match response.next().await {
                        Ok(Some(item)) if sends => sender.send(item).await.unwrap(),
                        Ok(Some(_)) => {}
                        last => break last,
                    }
                    items += 1;
                };
                assert!(matches!(last, Ok(None)) && items == ITEMS, "{case}: {items} items, then {last:?}");
                drop(link);
            }));
        }
        for reader in readers {
            soon(reader).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_charge_that_needs_no_wait_succeeds_after_the_deadline() {
        let link = fed(&one_mib()).await;
        let (share, lifetime) = (&link.requester.share, &link.requester.lifetime);
        let limits = Limits { progress: Duration::ZERO, deadline: Some(tokio::time::Instant::now()) };
        tokio::time::sleep(Duration::from_millis(50)).await;
        for nth in 0..2000 {
            let charge = limits.charge(share, KIB as u64, lifetime).await;
            assert!(matches!(charge, Ok(Some(_))), "charge {nth}: {:?}", charge.map(drop));
        }
    }

    #[tokio::test]
    async fn an_item_that_has_arrived_is_returned_after_its_window_is_used_up() {
        const ITEM: usize = 60 * KIB;
        let budget = one_mib();
        let mut link = fed(&budget).await;
        let (mut response, feeder) = link.open(&BULK_HOLD).await;
        feeder.send(item_start(ITEM, 10 * KIB)).unwrap();
        {
            // The caller waits for the item, and then leaves that wait unpolled for twice `progress`.
            let mut next = std::pin::pin!(response.next());
            while budget.available_bytes() == budget.total_bytes() {
                assert!(std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx).is_pending())).await);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // The rest of the item arrives meanwhile, in several frames, and less than restarts the window.
            feeder.send(Bytes::from(vec![7; 20 * KIB])).unwrap();
            feeder.send(Bytes::from(vec![7; 30 * KIB])).unwrap();
            tokio::time::sleep(2 * BULK_HOLD.progress).await;
            let item = soon(next).await;
            assert!(
                matches!(&item, Ok(Some(item)) if item.len() == ITEM),
                "{:?}",
                item.map(|item| item.map(|item| item.len()))
            );
        }
        drop(feeder);
        assert!(matches!(soon(response.next()).await, Ok(None)));
        assert_eq!(budget.available_bytes(), budget.total_bytes());
    }
}
