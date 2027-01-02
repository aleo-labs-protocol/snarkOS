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

//! Routes with their limits, and how a request fails.

use crate::{StartError, conn::LINK_PATHS, items::ITEM_LENGTH_BYTES};

use hyper::http::uri::PathAndQuery;
use std::{io, time::Duration};

/// Which requests a request competes with for a place on its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Class {
    /// Small and urgent.
    Control,
    /// Large replies.
    Bulk,
}

/// The least pace at which HTTP/2 takes a reply on the serving end. A reply is cut, and its items
/// are dropped, when in `wait` of waiting for HTTP/2 neither the end of an item nor another
/// `step_bytes` of the reply was taken.
///
/// Only the time in which the reply waits for HTTP/2 to take a chunk counts: the time in which it
/// waits for the next item of the handler does not. What is measured is the bytes that HTTP/2
/// took, which are at most the flow-control windows of the peer and two chunks (64 KiB each) ahead
/// of what the peer has read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// The longest time that a reply waits for HTTP/2, in all, between two of: the end of an item
    /// is taken, and `step_bytes` more of the reply are taken.
    pub wait: Duration,
    /// The bytes of a reply that count as a step when they are taken within one item.
    pub step_bytes: u64,
}

/// A kind of request. The node declares routes as constants.
#[derive(Debug)]
pub struct Route {
    /// The path, such as `"/v1/blocks"`: the whole target of the requests. It starts with `"/"`, and
    /// never with `"/link/"`. It holds no space, no `?` and no `#`.
    pub path: &'static str,
    /// The class: its requests have their own slots on a connection.
    pub class: Class,
    /// The longest wait for a slot of the class.
    pub max_wait: Duration,
    /// The time limit from getting the slot to the end of the reply.
    ///
    /// On the requesting end of a route of `Class::Bulk` the waits for the share, the budget and the
    /// peer's bytes run on this one clock: the error names what the reply waited for last.
    pub deadline: Option<Duration>,
    /// The longest wait for the reply to start, counted from getting the slot (so it covers sending
    /// the request body and the handler's work), and between its bytes.
    ///
    /// On the serving end: the longest wait for each part of the request body, and the longest wait
    /// to hand the next chunk of the reply (64 KiB) over to HTTP/2. A reply that waits longer is
    /// cut and its items are dropped. So the reader of a reply must let about one chunk through per
    /// `progress` on each stream.
    ///
    /// On the requesting end of a route of `Class::Bulk` it also bounds an item's wait for the share
    /// and the budget, and is the time in which an item that is being received must bring 64 KiB or
    /// its end (`Response::next`).
    pub progress: Duration,
    /// On the serving end: the least pace at which HTTP/2 takes a reply, beside `progress`. A
    /// reply below it is cut as one that waits longer than `progress`, and is counted apart
    /// (`LinkStats::replies_cut_below_pace`). `None`: `progress` alone times a reply.
    pub pace: Option<Pace>,
    /// The largest request body.
    pub max_request_bytes: u64,
    /// The largest reply body. Every byte counts, the length prefixes of the items included. A
    /// reply holds at most four times its counted bytes in memory.
    pub max_response_bytes: u64,
    /// The largest item of a reply: a reply fails when the length of a larger one arrives, before
    /// anything is kept for the item. The serving end sends no larger one: it cuts the reply
    /// there.
    ///
    /// On a route of `Class::Bulk` it is at most `max_response_bytes` less the 8 bytes of an
    /// item's length, and at most the share that a connection has of the node's `Budget`
    /// (`Budget::share_bytes`): links do not start with a route that allows more, and a request
    /// to one is not sent.
    pub max_item_bytes: u64,
}

impl Route {
    /// Whether the path starts with `"/"` and not with `"/link/"`, and is, as it is written, the
    /// target of a request without a query.
    pub(crate) fn has_usable_path(&self) -> bool {
        let is_target = |target: PathAndQuery| target.query().is_none() && target.as_str() == self.path;
        self.path.starts_with('/') && !self.path.starts_with(LINK_PATHS) && self.path.parse().is_ok_and(is_target)
    }

    /// Why the items of the replies cannot be charged to a connection's share of `share_bytes`,
    /// if this is a route of `Class::Bulk` and they cannot.
    pub(crate) fn item_limit_fault(&self, share_bytes: u64) -> Option<String> {
        let (path, limit) = (self.path, self.max_item_bytes);
        if self.class != Class::Bulk {
            None
        } else if limit > self.max_response_bytes.saturating_sub(ITEM_LENGTH_BYTES as u64) {
            Some(format!(
                "the `max_item_bytes` of `{path}`, {limit}, is above its `max_response_bytes` less the \
                 {ITEM_LENGTH_BYTES} bytes of a length"
            ))
        } else if limit > share_bytes {
            Some(format!("the `max_item_bytes` of `{path}`, {limit}, is above a connection's share of {share_bytes}"))
        } else {
            None
        }
    }
}

/// Fails for routes that a connection cannot serve.
pub(crate) fn check_routes(routes: &[&Route]) -> Result<(), StartError> {
    for (index, route) in routes.iter().enumerate() {
        if !route.has_usable_path() {
            return Err(StartError::Invalid(format!("the transport cannot serve the path `{}`", route.path)));
        }
        if routes[..index].iter().any(|other| other.path == route.path) {
            return Err(StartError::Invalid(format!("two routes have the path `{}`", route.path)));
        }
    }
    Ok(())
}

/// Fails for bulk routes that allow an item their reply has no room for, or one above
/// `share_bytes`, the share that a connection has of the node's budget.
pub(crate) fn check_item_limits(routes: &[&Route], share_bytes: u64) -> Result<(), StartError> {
    match routes.iter().find_map(|route| route.item_limit_fault(share_bytes)) {
        Some(fault) => Err(StartError::Invalid(fault)),
        None => Ok(()),
    }
}

/// Why a peer refused a request. Travels as the HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// 400: the handler could not read the request.
    BadRequest,
    /// 404: not a POST to a path the server knows.
    UnknownRoute,
    /// 413: the request body is above `max_request_bytes`.
    TooLarge,
    /// 429: too many requests of the peer, or of its IP, were not read to their end of late.
    RateLimited,
    /// 503: the server cannot serve the request now.
    CannotServe,
    /// 529: as many requests of the peer, of its IP or of all peers of the listener are in
    /// service as the server allows. It says nothing of the request: the server did not look at it.
    NoPlace,
    /// Any other status that is not 200. Sent as 500.
    Other(u16),
}

impl Refusal {
    /// The status this refusal is sent as.
    pub(crate) fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::UnknownRoute => 404,
            Self::TooLarge => 413,
            Self::RateLimited => 429,
            Self::CannotServe => 503,
            Self::NoPlace => 529,
            Self::Other(_) => 500,
        }
    }

    /// The refusal a status other than 200 stands for.
    pub(crate) fn from_status(status: u16) -> Self {
        match status {
            400 => Self::BadRequest,
            404 => Self::UnknownRoute,
            413 => Self::TooLarge,
            429 => Self::RateLimited,
            503 => Self::CannotServe,
            529 => Self::NoPlace,
            other => Self::Other(other),
        }
    }
}

/// Why a request did not get its whole reply.
///
/// An error names the peer if the peer's bytes alone cause it, however either end is scheduled.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RequestError {
    /// There is no link to the peer, or it is down.
    #[error("there is no link to the peer")]
    NoLink,
    /// No slot of the class came free within the route's `max_wait`, or too many requests already
    /// wait for one. Nothing was sent. Names nobody: this node's own requests hold the slots,
    /// for as long as the peer takes to answer them and the caller to read the replies.
    #[error("too many requests are waiting, or the wait for a slot ran out")]
    Busy,
    /// The peer answered with a refusal. Names nobody: a handler refuses for its own reasons, a
    /// transport sends `NoPlace` at its limit of bulk requests in service, and `UnknownRoute`
    /// and `TooLarge` come of two nodes whose routes differ.
    #[error("the peer refused the request: {0:?}")]
    Refused(Refusal),
    /// The route's `deadline` passed, or a wait for the peer took longer than its `progress`.
    /// Names nobody: a slow link, a busy peer and a task of this node that was not polled for a
    /// while all end here. On a route of `Class::Bulk` with a `deadline`, the request that runs
    /// out of time fails with what it waited for last: this, `Share` or `Budget`.
    #[error("the request timed out")]
    Deadline,
    /// An item of the reply still waited for its connection's share of the node's `Budget` after
    /// the route's `progress`, or at its `deadline`. Only other replies of the same connection
    /// fill the share: those the peer is slow to send, and those the caller leaves unread. So it
    /// names nobody.
    #[error("the connection's share of the node's budget did not cover an item of the reply in time")]
    Share,
    /// An item of the reply had its share and still waited for the node's `Budget` after the
    /// route's `progress`, or at its `deadline`. The replies of every connection fill the
    /// budget: this does not say that the peer was slow, and names nobody.
    #[error("the node's budget did not cover an item of the reply in time")]
    Budget,
    /// The reply exceeded the route's `max_response_bytes`, or an item of it the route's
    /// `max_item_bytes`. Names the peer, which may be a node of another release with other limits
    /// for the route.
    #[error("the reply is too large")]
    TooLarge,
    /// The reply body is not a sequence of whole items. Names the peer: it sent the body.
    #[error("the reply is malformed")]
    Malformed,
    /// The stream was reset or the connection failed. Names nobody: the peer resets a stream
    /// when it gives a request up or cuts a reply, and a connection ends for many reasons, which
    /// its `EndReason` tells.
    #[error("the connection failed: {0}")]
    Link(io::Error),
    /// The transport does not send to the path of the route, the body is above the route's
    /// `max_request_bytes`, or the route is of `Class::Bulk` and its `max_item_bytes` is above
    /// what `Route::max_item_bytes` allows on the connection. Nothing was sent.
    #[error("the request cannot be sent: {0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usable_paths() {
        let paths = [
            ("/", true),
            ("/a", true),
            ("a", false),
            ("", false),
            ("/link", true),
            ("/link/", false),
            ("/link/x", false),
            ("/links", true),
            ("/a b", false),
            ("/a?b", false),
            ("/a#b", false),
        ];
        for (path, usable) in paths {
            let route = Route {
                path,
                class: Class::Control,
                max_wait: Duration::ZERO,
                deadline: None,
                progress: Duration::ZERO,
                pace: None,
                max_request_bytes: 0,
                max_response_bytes: 0,
                max_item_bytes: 0,
            };
            assert_eq!(route.has_usable_path(), usable, "`{path}`");
        }
    }

    #[test]
    fn refusal_statuses() {
        let named = [
            (400, Refusal::BadRequest),
            (404, Refusal::UnknownRoute),
            (413, Refusal::TooLarge),
            (429, Refusal::RateLimited),
            (503, Refusal::CannotServe),
            (529, Refusal::NoPlace),
        ];
        for (status, refusal) in named {
            assert_eq!(refusal.status(), status);
            assert_eq!(Refusal::from_status(status), refusal);
        }
        assert_eq!(Refusal::Other(418).status(), 500);
        assert_eq!(Refusal::from_status(500), Refusal::Other(500));
        assert_eq!(Refusal::from_status(302), Refusal::Other(302));
    }
}
