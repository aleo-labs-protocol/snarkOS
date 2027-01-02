// Copyright (c) 2019-2027 Provable Inc.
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

pub mod names;

// Expose the names at the crate level for easy access.
pub use names::*;

// Re-export the snarkVM metrics. This includes snarkVM's re-export of the `metrics` crate, which
// this crate uses as `metrics::`.
pub use snarkvm::metrics::*;

use snarkos_utilities::locks::parking_lot::Mutex;
use snarkvm::{
    ledger::puzzle::SolutionID,
    prelude::{Block, Network, Transaction},
};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        Arc,
        OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Instant,
};
use tokio::sync::Notify;

/// Stops the metrics exporter; see [`shut_down_metrics`].
static EXPORTER_STOP: OnceLock<Arc<Notify>> = OnceLock::new();
/// Whether [`shut_down_metrics`] has stopped the metrics exporter.
static EXPORTER_STOPPED: AtomicBool = AtomicBool::new(false);

/// Initializes the metrics and starts the metrics exporter.
///
/// Note: the exporter runs until [`shut_down_metrics`] is called, or until the process exits.
pub fn initialize_metrics(ip: Option<SocketAddr>) {
    // Build the Prometheus recorder and exporter.
    //
    // Seconds-scale latency buckets, shared by all `*_secs` histograms (including `BLOCK_LAG`) plus
    // `TRANSMISSION_LATENCY`.
    // Unitless count buckets, for the `snarkos_bft_subdag_*` histograms.
    //
    // Note: these are first-pass boundaries, not yet tuned against production data.
    const SECS_BUCKETS: &[f64] = &[0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0, 3.0, 5.0, 10.0];
    const COUNT_BUCKETS: &[f64] = &[1.0, 2.0, 3.0, 5.0, 8.0, 13.0, 21.0, 34.0, 55.0, 89.0];
    // Verification buckets, for `verification::TRANSACTION_CHECK_SECS`. They span checks that skip
    // proof verification, up to full checks of deployments, which take seconds.
    const VERIFICATION_SECS_BUCKETS: &[f64] =
        &[0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];
    // Block read buckets, for `link::BLOCK_READ_SECS`: up to the 60 s that a requester waits for an
    // item of a reply (`ITEM_WAIT` in `snarkos-node-sync`).
    const BLOCK_READ_SECS_BUCKETS: &[f64] = &[0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 45.0, 60.0];

    let builder = metrics_exporter_prometheus::PrometheusBuilder::new()
        .set_buckets_for_metric(metrics_exporter_prometheus::Matcher::Suffix("_secs".to_string()), SECS_BUCKETS)
        .expect("can't set the seconds-scale histogram buckets")
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(consensus::TRANSMISSION_LATENCY.to_string()),
            SECS_BUCKETS,
        )
        .expect("can't set the transmission latency histogram buckets")
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(verification::TRANSACTION_CHECK_SECS.to_string()),
            VERIFICATION_SECS_BUCKETS,
        )
        .expect("can't set the verification histogram buckets")
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(link::BLOCK_READ_SECS.to_string()),
            BLOCK_READ_SECS_BUCKETS,
        )
        .expect("can't set the block read histogram buckets")
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Prefix("snarkos_bft_subdag_".to_string()),
            COUNT_BUCKETS,
        )
        .expect("can't set the subdag count histogram buckets");
    let builder = if let Some(ip) = ip { builder.with_http_listener(ip) } else { builder };

    // Run the exporter on a runtime and a thread of its own. `PrometheusBuilder::build` spawns an
    // upkeep task and drops its handle, and the HTTP listener spawns a task for each connection.
    // On the node's runtime, these tasks would outlive the node, and its shutdown would report
    // them as surplus. Stopping this runtime stops all of them; see `shut_down_metrics`.
    let stop = Arc::new(Notify::new());
    let exporter_stop = stop.clone();
    let (recorder_sender, recorder_receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("metrics-exporter".to_string())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("can't build the metrics exporter's runtime");
            runtime.block_on(async move {
                // Note: `build` must run on this runtime, as it spawns the upkeep task.
                let exporter = match builder.build() {
                    Ok((recorder, exporter)) => {
                        let _ = recorder_sender.send(Ok(recorder));
                        exporter
                    }
                    Err(error) => {
                        let _ = recorder_sender.send(Err(error));
                        return;
                    }
                };
                tokio::spawn(async move {
                    if let Err(error) = exporter.await {
                        tracing::error!("The metrics exporter has failed: {error:?}");
                    }
                });
                exporter_stop.notified().await;
            });
            // Note: dropping the runtime here stops the exporter, its upkeep, and its connections.
        })
        .expect("can't start the metrics exporter's thread");
    let recorder = recorder_receiver
        .recv()
        .expect("the metrics exporter's thread stopped")
        .expect("can't build the prometheus exporter");
    if let Err(error) = metrics::set_global_recorder(recorder) {
        // Nothing else holds this exporter's stop handle, so stop it here.
        stop.notify_one();
        panic!("can't install the prometheus recorder: {error:?}");
    }
    if EXPORTER_STOP.set(stop).is_err() {
        // Note: unreachable in practice, as installing the recorder twice fails above.
        tracing::warn!("The metrics exporter was already initialized");
    }

    // Register the snarkVM metrics.
    snarkvm::metrics::register_metrics();

    // Register the metrics so they exist on init.
    for name in crate::names::GAUGE_NAMES {
        register_gauge(name);
    }
    for name in crate::names::COUNTER_NAMES {
        register_counter(name);
    }
    for name in crate::names::HISTOGRAM_NAMES {
        register_histogram(name);
    }

    // Set the build information metric
    set_build_info();
}

/// Stops the metrics exporter, if one was started. Calls after the first do nothing.
pub fn shut_down_metrics() {
    if let Some(stop) = EXPORTER_STOP.get()
        && !EXPORTER_STOPPED.swap(true, Ordering::Relaxed)
    {
        tracing::info!("Shutting down the metrics exporter...");
        // Note: `notify_one` stores a permit, so the exporter stops even if it is not waiting yet.
        stop.notify_one();
    }
}

/// Stops the metrics exporter when dropped; see [`shut_down_metrics`].
///
/// The exporter runs on a thread of its own, which outlives the runtime that started the node. A caller
/// holds this guard so that the exporter stops however the node's startup or run ends.
pub struct MetricsShutdownGuard;

impl Drop for MetricsShutdownGuard {
    fn drop(&mut self) {
        shut_down_metrics();
    }
}

pub fn update_block_metrics<N: Network>(block: &Block<N>) {
    use snarkvm::ledger::ConfirmedTransaction;

    // Hazard: the ledger calls this while it holds its update lock, so `rayon` work here would
    // wait for `rayon` with that lock held.
    let (mut accepted_deploy, mut accepted_execute, mut accepted_signed_execution) = (0usize, 0usize, 0usize);
    let (mut rejected_deploy, mut rejected_execute, mut rejected_signed_execution) = (0usize, 0usize, 0usize);
    let (mut accepted_builtin, mut rejected_builtin) = (0usize, 0usize);
    for transaction in block.transactions().iter() {
        match transaction {
            ConfirmedTransaction::AcceptedDeploy(..) => accepted_deploy += 1,
            ConfirmedTransaction::AcceptedExecute(..) => accepted_execute += 1,
            ConfirmedTransaction::AcceptedSignedExecution(..) => accepted_signed_execution += 1,
            ConfirmedTransaction::AcceptedBuiltin(..) => accepted_builtin += 1,
            ConfirmedTransaction::RejectedDeploy(..) => rejected_deploy += 1,
            ConfirmedTransaction::RejectedExecute(..) => rejected_execute += 1,
            ConfirmedTransaction::RejectedSignedExecution(..) => rejected_signed_execution += 1,
            ConfirmedTransaction::RejectedBuiltin(..) => rejected_builtin += 1,
        }
    }

    increment_gauge(blocks::ACCEPTED_DEPLOY, accepted_deploy as f64);
    increment_gauge(blocks::ACCEPTED_EXECUTE, accepted_execute as f64);
    increment_gauge(blocks::ACCEPTED_SIGNED_EXECUTION, accepted_signed_execution as f64);
    increment_gauge(blocks::ACCEPTED_BUILTIN, accepted_builtin as f64);
    increment_gauge(blocks::REJECTED_DEPLOY, rejected_deploy as f64);
    increment_gauge(blocks::REJECTED_EXECUTE, rejected_execute as f64);
    increment_gauge(blocks::REJECTED_SIGNED_EXECUTION, rejected_signed_execution as f64);
    increment_gauge(blocks::REJECTED_BUILTIN, rejected_builtin as f64);

    // Update aborted transactions and solutions.
    increment_gauge(blocks::ABORTED_TRANSACTIONS, block.aborted_transaction_ids().len() as f64);
    increment_gauge(blocks::ABORTED_SOLUTIONS, block.aborted_solution_ids().len() as f64);

    // Update the active consensus version.
    gauge(consensus::VERSION, N::CONSENSUS_VERSION(block.height()).map_or(0.0, |version| version as u16 as f64));
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrackedId<N: Network> {
    Solution(SolutionID<N>),
    Transaction(N::TransactionID),
}

pub struct TransmissionTracker<N: Network> {
    capacity: usize,
    sequence: u64,
    entries: HashMap<TrackedId<N>, (Instant, u64)>,
    expiry: BTreeMap<(Instant, u64), TrackedId<N>>,
}

const EXPIRY_BUDGET: usize = 32;
const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

impl<N: Network> TransmissionTracker<N> {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, sequence: 0, entries: HashMap::new(), expiry: BTreeMap::new() }
    }

    fn remove(&mut self, id: TrackedId<N>) -> Option<Instant> {
        let key = self.entries.remove(&id)?;
        self.expiry.remove(&key);
        Some(key.0)
    }

    fn retire(&mut self, now: Instant) -> [u64; 2] {
        let mut counts = [0; 2];
        for _ in 0..EXPIRY_BUDGET {
            let Some((&(start, _), &id)) = self.expiry.first_key_value() else { break };
            let expired = now.duration_since(start) > MAX_AGE;
            if self.entries.len() <= self.capacity && !expired {
                break;
            }
            self.remove(id);
            // Only age evictions count as stale; capacity evictions drop the entry silently.
            if expired {
                counts[usize::from(matches!(id, TrackedId::Transaction(_)))] += 1;
            }
        }
        counts
    }

    fn finish(
        &mut self,
        ids: impl IntoIterator<Item = TrackedId<N>>,
        now: Instant,
    ) -> (Vec<(&'static str, f64)>, [u64; 2]) {
        let samples = ids
            .into_iter()
            .filter_map(|id| {
                let start = self.remove(id)?;
                let kind = match id {
                    TrackedId::Solution(_) => "solution",
                    TrackedId::Transaction(_) => "transaction",
                };
                Some((kind, now.duration_since(start).as_secs_f64()))
            })
            .collect::<Vec<_>>();
        (samples, self.retire(now))
    }

    fn untrack_solutions(&mut self) {
        self.entries.retain(|id, _| !matches!(id, TrackedId::Solution(_)));
        self.expiry.retain(|_, id| !matches!(id, TrackedId::Solution(_)));
    }

    fn insert(&mut self, id: TrackedId<N>, now: Instant) -> [u64; 2] {
        self.remove(id);
        let key = (now, self.sequence);
        self.sequence += 1;
        self.entries.insert(id, key);
        self.expiry.insert(key, id);
        self.retire(now)
    }
}

fn record_stale(counts: [u64; 2]) {
    for (name, count) in
        [consensus::STALE_UNCONFIRMED_SOLUTIONS, consensus::STALE_UNCONFIRMED_TRANSACTIONS].into_iter().zip(counts)
    {
        if count > 0 {
            metrics::counter!(name).increment(count);
        }
    }
}

pub fn track_transmission<N: Network>(tracker: &Mutex<TransmissionTracker<N>>, id: TrackedId<N>) {
    let counts = tracker.lock().insert(id, Instant::now());
    record_stale(counts);
}

/// Stops tracking transmissions that left the memory pool without reaching a block (e.g. evicted).
pub fn untrack_transmissions<N: Network>(
    tracker: &Mutex<TransmissionTracker<N>>,
    ids: impl IntoIterator<Item = TrackedId<N>>,
) {
    let mut tracker = tracker.lock();
    for id in ids {
        tracker.remove(id);
    }
}

/// Stops tracking every solution, e.g. when an epoch boundary clears all unconfirmed solutions.
pub fn untrack_solutions<N: Network>(tracker: &Mutex<TransmissionTracker<N>>) {
    tracker.lock().untrack_solutions();
}

pub fn add_transmission_latency_metric<N: Network>(tracker: &Mutex<TransmissionTracker<N>>, block: &Block<N>) {
    let solutions =
        block.solutions().solution_ids().chain(block.aborted_solution_ids()).copied().map(TrackedId::Solution);
    let transactions =
        block.transaction_ids().chain(block.aborted_transaction_ids()).copied().map(TrackedId::Transaction);
    let (samples, counts) = {
        let mut tracker = tracker.lock();
        let now = Instant::now();
        tracker.finish(solutions.chain(transactions), now)
    };
    for (kind, seconds) in samples {
        histogram_label(consensus::TRANSMISSION_LATENCY, "transmission_type", kind.to_owned(), seconds);
    }
    record_stale(counts);
}

/// What the serving ends of the links of a listener counted since their last report, how many
/// requests for blocks they have in service, and the most that they had in service at once since
/// that report.
pub struct LinkServing {
    /// The listener: `[Router]`, or `[MemoryPool]` for the gateway.
    pub listener: &'static str,
    pub served: u64,
    /// Refused for want of a place of the peer or of its IP.
    pub refused_for_place: u64,
    /// Refused for want of a place among those of all peers of the listener.
    pub refused_for_listener: u64,
    pub rate_limited: u64,
    pub not_read: u64,
    pub in_service: u64,
    pub most_in_service: u64,
}

/// Records `serving`. A node has a listener or two, so each adds its own change to the counters.
pub fn record_link_serving(serving: LinkServing) {
    let LinkServing {
        listener,
        served,
        refused_for_place,
        refused_for_listener,
        rate_limited,
        not_read,
        in_service,
        most_in_service,
    } = serving;
    metrics::counter!(link::SERVED_REQUESTS).increment(served);
    counter_1(link::REFUSED_REQUESTS, "why", "place", refused_for_place);
    counter_1(link::REFUSED_REQUESTS, "why", "listener", refused_for_listener);
    counter_1(link::REFUSED_REQUESTS, "why", "rate", rate_limited);
    metrics::counter!(link::UNREAD_REQUESTS).increment(not_read);
    metrics::gauge!(link::REQUESTS_IN_SERVICE, "listener" => listener).set(in_service as f64);
    metrics::gauge!(link::MOST_REQUESTS_IN_SERVICE, "listener" => listener).set(most_in_service as f64);
}

/// Records the time to read and encode a block for a reply over the links of `listener`, and
/// whether it is the first block of its reply.
pub fn record_link_block_read(listener: &'static str, is_first: bool, secs: f64) {
    let first = if is_first { "true" } else { "false" };
    histogram_2(link::BLOCK_READ_SECS, "listener", listener, "first", first, secs);
}

pub fn gauge_label<V: Into<f64>>(name: &'static str, label_key: &'static str, label_value: String, value: V) {
    metrics::gauge!(name, label_key => label_value).set(value.into());
}

pub fn increment_counter_1(name: &'static str, key: &'static str, value: impl Into<metrics::SharedString>) {
    metrics::counter!(name, key => value).increment(1);
}

pub fn counter_1(name: &'static str, key: &'static str, value: impl Into<metrics::SharedString>, amount: u64) {
    metrics::counter!(name, key => value).increment(amount);
}

pub fn increment_counter_2(
    name: &'static str,
    key_a: &'static str,
    value_a: impl Into<metrics::SharedString>,
    key_b: &'static str,
    value_b: impl Into<metrics::SharedString>,
) {
    metrics::counter!(name, key_a => value_a, key_b => value_b).increment(1);
}

pub fn increment_counter_3(
    name: &'static str,
    key_a: &'static str,
    value_a: impl Into<metrics::SharedString>,
    key_b: &'static str,
    value_b: impl Into<metrics::SharedString>,
    key_c: &'static str,
    value_c: impl Into<metrics::SharedString>,
) {
    metrics::counter!(name, key_a => value_a, key_b => value_b, key_c => value_c).increment(1);
}

pub fn histogram_2<V: Into<f64>>(
    name: &'static str,
    key_a: &'static str,
    value_a: impl Into<metrics::SharedString>,
    key_b: &'static str,
    value_b: impl Into<metrics::SharedString>,
    value: V,
) {
    metrics::histogram!(name, key_a => value_a, key_b => value_b).record(value.into());
}

/// Returns the `kind` label value for the given transaction.
pub fn transaction_kind<N: Network>(transaction: &Transaction<N>) -> &'static str {
    match transaction {
        Transaction::Deploy(..) => "deploy",
        Transaction::Execute(..) => "execute",
        Transaction::Fee(..) => "fee",
        Transaction::SignedExecution(..) => "signed_execution",
        Transaction::Builtin(..) => "builtin",
    }
}

/// Times a full transaction check at one site; `finish` records its outcome and duration.
pub struct TransactionCheckTimer {
    site: &'static str,
    kind: &'static str,
    start: Instant,
}

impl TransactionCheckTimer {
    /// Starts timing a check of `transaction` at `site`.
    pub fn start<N: Network>(site: &'static str, transaction: &Transaction<N>) -> Self {
        Self { site, kind: transaction_kind(transaction), start: Instant::now() }
    }

    /// Records the check's outcome and the time since `start`.
    pub fn finish<T, E>(self, result: &Result<T, E>) {
        let Self { site, kind, start } = self;
        let outcome = if result.is_ok() { "ok" } else { "err" };
        increment_counter_3(verification::TRANSACTION_CHECKS, "site", site, "kind", kind, "outcome", outcome);
        histogram_2(verification::TRANSACTION_CHECK_SECS, "site", site, "kind", kind, start.elapsed().as_secs_f64());
    }
}

/// Records the outcome of a solution check at the given site.
pub fn record_solution_check(site: &'static str, is_ok: bool) {
    let outcome = if is_ok { "ok" } else { "err" };
    increment_counter_2(verification::SOLUTION_CHECKS, "site", site, "outcome", outcome);
}

/// Records the outcome of offering a transaction to the memory pool.
pub fn record_mempool_transaction(kind: &'static str, outcome: &'static str) {
    increment_counter_2(consensus::MEMPOOL_TRANSACTIONS, "kind", kind, "outcome", outcome);
}

// Include the generated build information
mod built_info {
    include!(concat!(env!("OUT_DIR"), "/built.rs"));
}

/// Sets the build information metric with version details as labels.
/// The resulting metric will show as:
/// snarkos_build_info{version="4.2.1",git_commit="abc123",git_branch="main",features="cuda,metrics"} 1
pub fn set_build_info() {
    let version = env!("SNARKOS_VERSION");
    let git_commit = built_info::GIT_COMMIT_HASH.unwrap_or("unknown");
    let git_branch = built_info::GIT_HEAD_REF.unwrap_or("unknown");
    let features = built_info::FEATURES_LOWERCASE_STR.replace(' ', "");

    metrics::gauge!(build::BUILD_INFO, "version" => version.to_string()).set(1.0);
    metrics::gauge!(build::BUILD_INFO, "git_commit" => git_commit.to_string()).set(1.0);
    metrics::gauge!(build::BUILD_INFO, "git_branch" => git_branch.to_string()).set(1.0);
    metrics::gauge!(build::BUILD_INFO, "features" => features).set(1.0);
}

#[cfg(test)]
mod transmission_tracker {
    use super::*;
    use snarkvm::prelude::{Field, MainnetV0};
    use std::time::Duration;

    #[test]
    fn bounds_and_retires_each_admission_once() {
        let capacity = EXPIRY_BUDGET + 5;
        let mut tracker = TransmissionTracker::<MainnetV0>::new(capacity);
        let solution = |n| TrackedId::Solution(SolutionID::from(n));
        let transaction = |n| TrackedId::Transaction(Field::<MainnetV0>::from_u64(n).into());
        let start = Instant::now();
        for n in 0..capacity as u64 {
            tracker.insert(solution(n), start);
        }
        for n in 0..3 {
            assert_eq!(tracker.insert(transaction(n), start), [0, 0]);
        }
        let refreshed = start + Duration::from_millis(250);
        for _ in 0..3 {
            tracker.insert(transaction(0), refreshed);
        }
        assert_eq!(tracker.entries.len(), capacity);
        assert_eq!(tracker.expiry.len(), capacity);
        let now = refreshed + MAX_AGE + Duration::from_millis(500);
        let (samples, stale) =
            tracker.finish([solution(0), solution(3), solution(4), transaction(0), transaction(1)], now);
        assert_eq!(samples, [
            ("solution", 1800.75),
            ("solution", 1800.75),
            ("transaction", 1800.5),
            ("transaction", 1800.75)
        ]);
        assert_eq!(stale, [EXPIRY_BUDGET as u64, 0]);
        assert_eq!(tracker.retire(now), [0, 1]);
        assert_eq!(tracker.finish([transaction(2)], now), (vec![], [0, 0]));
    }

    #[test]
    fn untracked_transmissions_are_neither_sampled_nor_stale() {
        let tracker = Mutex::new(TransmissionTracker::<MainnetV0>::new(16));
        let solution = |n| TrackedId::Solution(SolutionID::from(n));
        let transaction = |n| TrackedId::Transaction(Field::<MainnetV0>::from_u64(n).into());
        for n in 0..3 {
            track_transmission(&tracker, solution(n));
            track_transmission(&tracker, transaction(n));
        }

        // An evicted transaction is dropped; untracking an unknown ID is a no-op.
        untrack_transmissions(&tracker, [transaction(1), transaction(7)]);
        // An epoch boundary drops every solution.
        untrack_solutions(&tracker);

        let mut tracker = tracker.lock();
        assert_eq!(tracker.entries.len(), 2);
        assert_eq!(tracker.expiry.len(), 2);
        let now = Instant::now() + MAX_AGE + Duration::from_secs(1);
        let (samples, stale) = tracker.finish([solution(0), transaction(1)], now);
        assert!(samples.is_empty());
        // Only the two transactions that were still tracked age out as stale.
        assert_eq!(stale, [0, 2]);
        assert!(tracker.entries.is_empty() && tracker.expiry.is_empty());
    }
}

#[cfg(test)]
mod exporter {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        time::Duration,
    };

    /// Tests the histogram of the block reads as the exporter serves it: its name, its labels
    /// `listener` and `first`, and the buckets of its own, which reach 60 s and are not those of
    /// the other `_secs` histograms. The test installs the recorder of the process.
    #[test]
    fn the_block_reads_are_scraped_with_their_labels_and_their_buckets() {
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        initialize_metrics(Some(addr));
        record_link_block_read("[Router]", true, 0.3);
        record_link_block_read("[Router]", false, 45.5);
        record_link_block_read("[MemoryPool]", true, 70.0);

        let scrape = || {
            let mut stream = TcpStream::connect(addr).ok()?;
            stream.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
            stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").ok()?;
            let mut page = String::new();
            let _ = stream.read_to_string(&mut page);
            Some(page)
        };
        let mut page = String::new();
        for _ in 0..50 {
            page = scrape().unwrap_or_default();
            if page.contains("snarkos_link_block_read_secs_bucket") {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        shut_down_metrics();

        let buckets: Vec<&str> =
            page.lines().filter(|line| line.starts_with("snarkos_link_block_read_secs_bucket")).collect();
        // The count of the bucket up to `le` of the series with the two labels, if there is one.
        let bucket = |listener: &str, first: &str, le: &str| {
            let labels = [format!("listener=\"{listener}\""), format!("first=\"{first}\""), format!("le=\"{le}\"")];
            let found: Vec<_> = buckets.iter().filter(|line| labels.iter().all(|label| line.contains(label))).collect();
            assert!(found.len() <= 1, "{found:?}");
            found.first().map(|line| line.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
        };
        // Buckets of its own: 0.25 and 0.5 around the read of 0.3 s, 45 and 60 around that of 45.5 s.
        assert_eq!((bucket("[Router]", "true", "0.25"), bucket("[Router]", "true", "0.5")), (Some(0), Some(1)));
        assert_eq!((bucket("[Router]", "false", "45"), bucket("[Router]", "false", "60")), (Some(0), Some(1)));
        // A read of 70 s is above every bucket but the last.
        assert_eq!((bucket("[MemoryPool]", "true", "60"), bucket("[MemoryPool]", "true", "+Inf")), (Some(0), Some(1)));
        // No bucket of the other `_secs` histograms.
        assert_eq!((bucket("[Router]", "true", "0.75"), bucket("[Router]", "true", "3")), (None, None));
    }

    /// Tests the counter of refused requests as it is rendered: each of the three counts of a
    /// report goes to the series of its own reason. The recorder is this thread's own.
    #[test]
    fn the_refusals_of_a_report_are_counted_by_their_reason() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let serving = LinkServing {
            listener: "[Router]",
            served: 2,
            refused_for_place: 3,
            refused_for_listener: 5,
            rate_limited: 7,
            not_read: 11,
            in_service: 13,
            most_in_service: 17,
        };
        metrics::with_local_recorder(&recorder, || record_link_serving(serving));

        let page = recorder.handle().render();
        let refused = |why: &str| {
            let series = format!("{}{{why=\"{why}\"}} ", link::REFUSED_REQUESTS);
            let counts: Vec<&str> = page.lines().filter_map(|line| line.strip_prefix(series.as_str())).collect();
            assert_eq!(counts.len(), 1, "{page}");
            counts[0].parse::<u64>().unwrap()
        };
        assert_eq!(["place", "listener", "rate"].map(refused), [3, 5, 7]);
    }
}
