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

#![forbid(unsafe_code)]

#[macro_use]
extern crate tracing;

#[cfg(feature = "metrics")]
extern crate snarkos_node_metrics as metrics;

mod helpers;
// Imports custom `Path` type, to be used instead of `axum`'s.
pub use helpers::*;

mod history_compat;
use history_compat::*;

mod routes;

mod version;

use snarkos_node_bft_ledger_service::{AdmissionClass, AdmissionPolicyCache, check_if_admissible, is_policy_refusal};
use snarkos_node_cdn::CdnBlockSync;
use snarkos_node_consensus::Consensus;
use snarkos_node_router::{
    Routing,
    messages::{Message, UnconfirmedTransaction},
};
use snarkos_node_sync::BlockSync;
use snarkos_utilities::{cfg_into_iter, locks::parking_lot::Mutex};
use snarkvm::{
    console::{program::ProgramID, types::Field},
    ledger::narwhal::Data,
    prelude::{Ledger, Network, VM, store::ConsensusStorage},
};

use anyhow::{Context, Result, ensure};
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Query, State},
    http::{
        HeaderName,
        HeaderValue,
        Method,
        Request,
        StatusCode,
        header::{CONTENT_TYPE, LINK, RETRY_AFTER},
    },
    middleware,
    response::Response,
    routing::{get, post},
};
use axum_extra::response::ErasedJson;
use lru::LruCache;
use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
use tower_governor::{GovernorError, GovernorLayer, governor::GovernorConfigBuilder};
use tower_http::{
    compression::CompressionLayer,
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};
use tracing::Span;

/// The default port used for the REST API
pub const DEFAULT_REST_PORT: u16 = 3030;

/// Concurrent REST verification limits for unconfirmed deployments, executions, and solutions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestVerificationLimits {
    /// Maximum number of concurrent REST deploy transaction verifications.
    pub num_verifying_deploys: usize,
    /// Maximum number of concurrent REST execute transaction verifications.
    pub num_verifying_executions: usize,
    /// Maximum number of concurrent REST solution verifications.
    ///
    /// This has no effect, as the solution routes are retired and verify nothing. It exists so
    /// that `--num-verifying-solutions` is accepted.
    pub num_verifying_solutions: usize,
}

impl RestVerificationLimits {
    /// Returns the protocol maximums, which are also the defaults.
    pub fn max<N: Network, C: ConsensusStorage<N>>() -> Self {
        Self {
            num_verifying_deploys: VM::<N, C>::MAX_PARALLEL_DEPLOY_VERIFICATIONS,
            num_verifying_executions: VM::<N, C>::MAX_PARALLEL_EXECUTE_VERIFICATIONS,
            num_verifying_solutions: N::MAX_SOLUTIONS,
        }
    }

    /// Constructs limits, rejecting values above the protocol maximums.
    pub fn new<N: Network, C: ConsensusStorage<N>>(
        num_verifying_deploys: usize,
        num_verifying_executions: usize,
        num_verifying_solutions: usize,
    ) -> Result<Self> {
        ensure!(
            num_verifying_deploys <= VM::<N, C>::MAX_PARALLEL_DEPLOY_VERIFICATIONS,
            "`num_verifying_deploys` ({num_verifying_deploys}) cannot exceed MAX_PARALLEL_DEPLOY_VERIFICATIONS ({})",
            VM::<N, C>::MAX_PARALLEL_DEPLOY_VERIFICATIONS
        );
        ensure!(
            num_verifying_executions <= VM::<N, C>::MAX_PARALLEL_EXECUTE_VERIFICATIONS,
            "`num_verifying_executions` ({num_verifying_executions}) cannot exceed MAX_PARALLEL_EXECUTE_VERIFICATIONS ({})",
            VM::<N, C>::MAX_PARALLEL_EXECUTE_VERIFICATIONS
        );
        ensure!(
            num_verifying_solutions <= N::MAX_SOLUTIONS,
            "`num_verifying_solutions` ({num_verifying_solutions}) cannot exceed MAX_SOLUTIONS ({})",
            N::MAX_SOLUTIONS
        );
        Ok(Self { num_verifying_deploys, num_verifying_executions, num_verifying_solutions })
    }
}

/// The API version prefixes.
pub const API_VERSION_V1: &str = "v1";
pub const API_VERSION_V2: &str = "v2";

/// The capacity of the LRU holding recently requested blocks.
const BLOCK_CACHE_SIZE: usize = 128;

/// Recently requested blocks, serialized, with their heights.
type BlockCache<N> = LruCache<<N as Network>::BlockHash, (u32, ErasedJson)>;

/// Permits that keep a REST verification in a type's queue and in a concurrent slot.
///
/// Move the slot into the blocking task that performs the verification, so the permits are
/// held until the work finishes even if the client disconnects and the handler is dropped.
#[derive(Debug)]
pub(crate) struct VerificationSlot {
    _queued: OwnedSemaphorePermit,
    _concurrent: OwnedSemaphorePermit,
}

/// Concurrent and queued REST verification permits for deployments and executions.
pub(crate) struct VerificationSlots {
    pub(crate) deploys: VerificationLane,
    pub(crate) executions: VerificationLane,
}

/// A concurrent semaphore and a queued semaphore for one kind of REST verification.
pub(crate) struct VerificationLane {
    /// Maximum number of verifications of this kind that may run at once.
    pub(crate) concurrent: Arc<Semaphore>,
    /// Maximum number of verifications of this kind that may be waiting or in progress.
    ///
    /// Capacity is twice that of `concurrent`.
    pub(crate) queued: Arc<Semaphore>,
}

impl VerificationSlots {
    fn new(limits: RestVerificationLimits) -> Self {
        Self {
            deploys: VerificationLane::new(limits.num_verifying_deploys),
            executions: VerificationLane::new(limits.num_verifying_executions),
        }
    }
}

impl VerificationLane {
    fn new(concurrent_limit: usize) -> Self {
        Self {
            concurrent: Arc::new(Semaphore::new(concurrent_limit)),
            queued: Arc::new(Semaphore::new(concurrent_limit.saturating_mul(2))),
        }
    }

    /// Rejects immediately when this lane's queue is already full.
    #[cfg(test)]
    pub(crate) async fn acquire(&self) -> Result<VerificationSlot, RestError> {
        self.reserve()?.start().await
    }

    /// Takes a place in this lane's queue without waiting, or rejects when the queue is already full.
    pub(crate) fn reserve(&self) -> Result<QueuedVerification, RestError> {
        let queued = self.queued.clone().try_acquire_owned().map_err(|_| verification_busy())?;
        Ok(QueuedVerification { queued, concurrent: self.concurrent.clone() })
    }
}

/// The error for a verification that finds its lane full.
fn verification_busy() -> RestError {
    RestError::too_many_requests(anyhow::anyhow!("Too many verifications in progress"))
        .with_code(codes::VERIFICATION_BUSY)
}

/// A place in a verification lane's queue, held while a verification waits to start.
#[derive(Debug)]
pub(crate) struct QueuedVerification {
    queued: OwnedSemaphorePermit,
    concurrent: Arc<Semaphore>,
}

impl QueuedVerification {
    /// Waits for a concurrent slot in the lane, keeping the place in its queue.
    pub(crate) async fn start(self) -> Result<VerificationSlot, RestError> {
        let concurrent = self.concurrent.acquire_owned().await.map_err(|_| verification_busy())?;
        Ok(VerificationSlot { _queued: self.queued, _concurrent: concurrent })
    }
}

/// The latest `programs/summary` response body, built at most once per block height.
pub(crate) struct ProgramsSummaryCache {
    /// The height and serialized JSON body of the latest summary.
    latest: Mutex<Option<(u32, Bytes)>>,
    /// One permit, so only one build runs at a time. Requests wait for it asynchronously.
    build: Arc<Semaphore>,
}

impl Default for ProgramsSummaryCache {
    fn default() -> Self {
        Self { latest: Default::default(), build: Arc::new(Semaphore::new(1)) }
    }
}

impl ProgramsSummaryCache {
    /// Returns the cached body if it was built at `min_height` or later.
    fn get(&self, min_height: u32) -> Option<Bytes> {
        self.latest.lock().as_ref().filter(|(h, _)| *h >= min_height).map(|(_, body)| body.clone())
    }

    /// Call only while holding the build permit.
    fn set(&self, height: u32, body: Bytes) {
        *self.latest.lock() = Some((height, body));
    }

    async fn acquire_build(&self) -> Result<OwnedSemaphorePermit, RestError> {
        self.build.clone().acquire_owned().await.map_err(|err| RestError::internal_server_error(anyhow::anyhow!(err)))
    }
}

/// A REST API server for the ledger.
#[derive(Clone)]
pub struct Rest<N: Network, C: ConsensusStorage<N>, R: Routing<N>> {
    /// CDN sync (only if node is using the CDN to sync).
    cdn_sync: Option<Arc<CdnBlockSync>>,
    /// The consensus module.
    consensus: Option<Consensus<N>>,
    /// The ledger.
    ledger: Ledger<N, C>,
    /// The node (routing).
    routing: Arc<R>,
    /// The server handles.
    handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// A reference to BlockSync,
    block_sync: Arc<BlockSync<N>>,
    /// Concurrent and queued REST verification slots for deploys and executions.
    verification_slots: Arc<VerificationSlots>,
    /// A cache containing recently requested blocks.
    block_cache: Arc<Mutex<BlockCache<N>>>,
    /// The latest `programs/summary` body, shared by all route prefixes.
    programs_summary: Arc<ProgramsSummaryCache>,
    /// The upstream for the routes of the removed `history` feature, if `--history-compat-mode` is set.
    history_compat: Option<Arc<HistoryCompat>>,
    /// The deployment freeze policy, read at most once per block.
    admission_policy: Arc<AdmissionPolicyCache<N>>,
}

impl<N: Network, C: 'static + ConsensusStorage<N>, R: Routing<N>> Rest<N, C, R> {
    /// Initializes a new instance of the server.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        rest_ip: SocketAddr,
        rest_rps: u32,
        history_api_url: Option<String>,
        consensus: Option<Consensus<N>>,
        ledger: Ledger<N, C>,
        routing: Arc<R>,
        cdn_sync: Option<Arc<CdnBlockSync>>,
        block_sync: Arc<BlockSync<N>>,
        rest_verification_limits: RestVerificationLimits,
        admission_policy: Arc<AdmissionPolicyCache<N>>,
    ) -> Result<Self> {
        let rest_verification_limits = RestVerificationLimits::new::<N, C>(
            rest_verification_limits.num_verifying_deploys,
            rest_verification_limits.num_verifying_executions,
            rest_verification_limits.num_verifying_solutions,
        )?;

        // Initialize the history compatibility upstream, if requested.
        let history_compat = match history_api_url {
            Some(url) => Some(Arc::new(HistoryCompat::new(&url, N::SHORT_NAME)?)),
            None => None,
        };
        // Initialize the server.
        let mut server = Self {
            consensus,
            ledger,
            routing,
            cdn_sync,
            block_sync,
            handles: Default::default(),
            verification_slots: Arc::new(VerificationSlots::new(rest_verification_limits)),
            block_cache: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(BLOCK_CACHE_SIZE).unwrap()))),
            programs_summary: Default::default(),
            history_compat,
            admission_policy,
        };
        // Spawn the server.
        server.spawn_server(rest_ip, rest_rps).await?;
        // Return the server.
        Ok(server)
    }
}

impl<N: Network, C: ConsensusStorage<N>, R: Routing<N>> Rest<N, C, R> {
    /// Returns the ledger.
    pub const fn ledger(&self) -> &Ledger<N, C> {
        &self.ledger
    }

    /// Returns the handles.
    pub const fn handles(&self) -> &Arc<Mutex<Vec<JoinHandle<()>>>> {
        &self.handles
    }

    /// Shuts down the REST instance.
    pub fn shut_down(&self) {
        self.handles.lock().iter().for_each(|handle| handle.abort());
    }
}

impl<N: Network, C: ConsensusStorage<N>, R: Routing<N>> Rest<N, C, R> {
    fn build_routes(&self, rest_rps: u32) -> axum::Router {
        let cors = CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
            .allow_headers([CONTENT_TYPE])
            // Let browser clients read the v1 deprecation notice, how a broadcast transaction was admitted, and when
            // to retry.
            .expose_headers([DEPRECATION, LINK, RETRY_AFTER, routes::ADMISSION]);

        // Prepare the rate limiting setup.
        let governor_config = GovernorConfigBuilder::default()
            .per_nanosecond((1_000_000_000 / rest_rps) as u64)
            .burst_size(rest_rps)
            .finish()
            .expect("Couldn't set up rate limiting for the REST server!");
        let governor_layer = GovernorLayer::new(governor_config).error_handler(|error| {
            // Properly return a 429 Too Many Requests error.
            // Match on the variant rather than the message, which is upstream's to reword,
            // and keep the `retry-after` headers the rate limiter has already computed.
            let mut response = Response::new(error.to_string().into());
            match error {
                GovernorError::TooManyRequests { headers, .. } => {
                    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                    if let Some(headers) = headers {
                        *response.headers_mut() = headers;
                    }
                }
                _ => *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR,
            }
            response
        });

        // Build the JWT auth-protected endpoints.
        let auth_routes = axum::Router::new()
            .route("/node/address", get(Self::get_node_address))
            .route("/program/{id}/mapping/{name}", get(Self::get_mapping_values))
            .route("/db_backup", post(Self::db_backup));

        let routes = axum::Router::new()
            .merge(auth_routes.route_layer(middleware::from_fn(auth_middleware)))

            // All endpoints declared after here are not protected

             // Get ../consensus_version
            .route("/consensus_version", get(Self::get_consensus_version))

            // GET ../block/..
            .route("/block/height/latest", get(Self::get_block_height_latest))
            .route("/block/hash/latest", get(Self::get_block_hash_latest))
            .route("/block/latest", get(Self::get_block_latest))
            .route("/block/{height_or_hash}", get(Self::get_block))
            // The path param here is actually only the height, but the name must match the route
            // above, otherwise there'll be a conflict at runtime.
            .route("/block/{height_or_hash}/header", get(Self::get_block_header))
            .route("/block/{height_or_hash}/transactions", get(Self::get_block_transactions))

            // GET and POST ../transaction/..
            .route("/transaction/{id}", get(Self::get_transaction))
            .route("/transaction/confirmed/{id}", get(Self::get_confirmed_transaction))
            .route("/transaction/unconfirmed/{id}", get(Self::get_unconfirmed_transaction))
            .route("/transaction/rejected/{id}/reason", get(Self::get_transaction_rejection_reason))
            .route("/transaction/broadcast", post(Self::transaction_broadcast))

            // GET and POST ../solution/..
            // The prover puzzle is retired from `ConsensusVersion::V25`; these routes are gone at every height.
            .route("/solution/limits/{prover_address}", get(Self::solution_routes_gone))
            .route("/solution/broadcast", post(Self::solution_routes_gone))

            // GET ../find/..
            .route("/find/blockHash/{tx_id}", get(Self::find_block_hash))
            .route("/find/blockHeight/{state_root}", get(Self::find_block_height_from_state_root))
            .route("/find/transactionID/deployment/{program_id}", get(Self::find_latest_transaction_id_from_program_id))
            .route("/find/transactionID/deployment/{program_id}/{edition}", get(Self::find_latest_transaction_id_from_program_id_and_edition))
            .route("/find/transactionID/deployment/{program_id}/{edition}/original", get(Self::find_original_deployment_transaction_id))
            .route("/find/transactionID/deployment/{program_id}/{edition}/{amendment}", get(Self::find_transaction_id_from_program_id_edition_and_amendment))
            .route("/find/transactionID/{transition_id}", get(Self::find_transaction_id_from_transition_id))
            .route("/find/transitionID/{input_or_output_id}", get(Self::find_transition_id))

            // GET ../connections/p2p/.. (with deprecated ../peers/.. aliases)
            .route("/peers/count", get(Self::get_peers_count))
            .route("/peers/all", get(Self::get_peers_all))
            .route("/peers/all/metrics", get(Self::get_peers_all_metrics))
            .route("/connections/p2p/count", get(Self::get_peers_count))
            .route("/connections/p2p/all", get(Self::get_peers_all))
            .route("/connections/p2p/all/metrics", get(Self::get_peers_all_metrics))

            // GET ../program/..
            .route("/program/{id}", get(Self::get_program))
            .route("/program/{id}/latest_edition", get(Self::get_latest_program_edition))
            .route("/program/{id}/{edition}", get(Self::get_program_for_edition))
            .route("/program/{id}/mappings", get(Self::get_mapping_names))
            .route("/program/{id}/mapping/{name}/{key}", get(Self::get_mapping_value))
            .route("/program/{id}/amendment_count", get(Self::get_program_amendment_count))
            .route("/program/{id}/{edition}/amendment_count", get(Self::get_program_amendment_count_for_edition))
            .route("/programs/summary", get(Self::get_programs_summary))

            // GET ../sync/.. (with the deprecated ../sync_status alias)
            .route("/sync_status", get(Self::get_sync_status))
            .route("/sync/status", get(Self::get_sync_status))
            .route("/sync/peers", get(Self::get_sync_peers))
            .route("/sync/requests", get(Self::get_sync_requests_summary))
            .route("/sync/requests/list", get(Self::get_sync_requests_list))

            // GET misc endpoints.
            .route("/version", get(Self::get_version))
            .route("/blocks", get(Self::get_blocks))
            .route("/blocks/hashes", get(Self::get_block_hashes))
            .route("/blocks/headers", get(Self::get_block_headers))
            .route("/blocks/stateRoots", get(Self::get_block_state_roots))
            .route("/blocks/transactions", get(Self::get_block_transactions_range))
            .route("/height/{hash}", get(Self::get_height))
            .route("/memoryPool/transmissions", get(Self::get_memory_pool_transmissions))
            .route("/memoryPool/solutions", get(Self::get_memory_pool_solutions))
            .route("/memoryPool/transactions", get(Self::get_memory_pool_transactions))
            .route("/commitmentPaths", get(Self::get_commitment_paths))
            .route("/commitmentsRoot/latest", get(Self::get_commitments_root_latest))
            .route("/commitmentsUpgradeLeafIndex", get(Self::get_commitments_upgrade_leaf_index))
            .route("/statePath/{commitment}", get(Self::get_state_path_for_commitment))
            .route("/statePaths", get(Self::get_state_paths_for_commitments))
            .route("/stateRoot/latest", get(Self::get_state_root_latest))
            .route("/stateRoot/{height}", get(Self::get_state_root))
            .route("/committee/latest", get(Self::get_committee_latest))
            .route("/committee/{height}", get(Self::get_committee))
            .route("/delegators/{validator}", get(Self::get_delegators_for_validator));

        // If the node is a validator, enable the BFT connections endpoints.
        let routes = match self.consensus {
            Some(_) => routes
                .route("/connections/bft/count", get(Self::get_bft_connections_count))
                .route("/connections/bft/all", get(Self::get_bft_connections_all)),
            None => routes,
        };

        // If the node is a validator and `telemetry` features is enabled, enable the additional endpoint.
        #[cfg(feature = "metrics")]
        let routes = match self.consensus {
            Some(_) => routes.route("/validators/participation", get(Self::get_validator_participation_scores)),
            None => routes,
        };

        // Register the view-at-latest-height endpoint (always available, no history required).
        let routes = routes.route("/program/{id}/view/{function}", post(Self::evaluate_view_latest));

        // The legacy credits JSON route.
        let routes = routes.route("/block/{height}/history/{mapping}", get(Self::get_block_history));

        // In history compatibility mode, serve the routes of the removed `history` feature from the
        // upstream historical API (see `history_compat`).
        let routes = if self.history_compat.is_some() {
            routes
                .route("/program/{id}/mapping/{name}/{key}/history/{height}", get(Self::get_history_compat))
                .route("/program/{id}/mapping/{name}/history/{height}", get(Self::get_history_batch_compat))
                .route("/program/{id}/view/{function}/{height}", post(Self::evaluate_view_at_height_compat))
                .route("/staking/rewards/{address}/{height}", get(Self::get_staking_reward_compat))
        } else {
            // Local program history routes share paths with the upstream compatibility routes.
            routes
                .route("/program/{id}/history/ranges", get(Self::get_program_history_ranges))
                .route("/program/{id}/mapping/{name}/{key}/history/{height}", get(Self::get_program_history))
                .route("/program/{id}/mapping/{name}/history/{height}", get(Self::get_program_history_batch))
                .route("/program/{id}/mapping/{name}/history/{height}/all", get(Self::get_program_history_page))
        };

        let trace_layer = TraceLayer::new_for_http()
            .make_span_with(|request: &Request<_>| {
                let addr = request
                    .extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|ConnectInfo(addr)| addr.to_string())
                    .unwrap_or_else(|| "unknown".to_string());

                // Create a span that includes method, path, and our extracted IP
                tracing::info_span!(
                    "REST",
                    method = %request.method(),
                    uri = %request.uri().path(),
                    addr = %addr,
                )
            })
            .on_request(|_request: &Request<_>, _span: &Span| {
                info!("Received a request");
            })
            .on_response(|_response: &Response<_>, latency: Duration, _span: &Span| {
                info!("Finished request in {:?}", latency);
            });

        #[cfg(feature = "metrics")]
        let routes = routes.route_layer(middleware::from_fn(record_rest_request));

        routes
            // Pass in `Rest` to make things convenient.
            .with_state(self.clone())
            // JSON encodings of transactions can exceed the binary size, so this is 2x
            // `LATEST_MAX_TRANSACTION_SIZE`.
            .layer(DefaultBodyLimit::max(2 * N::LATEST_MAX_TRANSACTION_SIZE()))
            .layer(governor_layer)
            // Outside the rate and body limits, so that their rejections carry the notice too.
            .layer(middleware::from_fn(deprecated_alias_middleware))
            // Enable CORS.
            .layer(cors)
            // Enable tower-http tracing.
            .layer(trace_layer)
    }

    /// Builds the router served by `spawn_server`: the routes under the default, `/v1` and `/v2`
    /// prefixes, with the v1 error middleware applied to the first two.
    ///
    /// This is separate from `spawn_server` so that the version prefixes can be exercised in tests
    /// without binding a port.
    fn build_versioned_router(&self, rest_rps: u32) -> axum::Router {
        // Add the v1 API as default and under "/v1". Both are deprecated; the deprecation headers
        // are layered last, i.e. outermost, so that the error middleware cannot drop them.
        let v1_routes = || {
            self.build_routes(rest_rps)
                .layer(middleware::map_response(v1_error_middleware))
                .layer(middleware::map_response(deprecation_middleware))
        };
        let default_router = axum::Router::new().nest(&format!("/{}", N::SHORT_NAME), v1_routes());
        let v1_router = axum::Router::new().nest(&format!("/{API_VERSION_V1}/{}", N::SHORT_NAME), v1_routes());

        // Add the v2 API under "/v2".
        let v2_router =
            axum::Router::new().nest(&format!("/{API_VERSION_V2}/{}", N::SHORT_NAME), self.build_routes(rest_rps));

        // The v1 error middleware reads and converts response bodies before compression.
        default_router.merge(v1_router).merge(v2_router).layer(CompressionLayer::new())
    }

    async fn spawn_server(&mut self, rest_ip: SocketAddr, rest_rps: u32) -> Result<()> {
        // Log the REST rate limit per IP.
        debug!("REST rate limit per IP - {rest_rps} RPS");

        let router = self.build_versioned_router(rest_rps);

        let rest_listener =
            TcpListener::bind(rest_ip).await.with_context(|| "Failed to bind TCP port for REST endpoints")?;

        let handle = tokio::spawn(async move {
            axum::serve(rest_listener, router.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .expect("couldn't start rest server");
        });

        self.handles.lock().push(handle);
        Ok(())
    }
}

/// Counts a REST request by method, matched route, and status, and records its latency.
#[cfg(feature = "metrics")]
async fn record_rest_request(request: Request<Body>, next: middleware::Next) -> Response {
    let method = match request.method().as_str() {
        method @ ("GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH") => {
            method.to_owned()
        }
        _ => "OTHER".to_owned(),
    };
    let endpoint = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".to_owned());
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    metrics::increment_counter_3(
        metrics::rest::REQUESTS,
        "method",
        method.clone(),
        "endpoint",
        endpoint.clone(),
        "status",
        status,
    );
    metrics::histogram_2(
        metrics::rest::REQUEST_DURATION,
        "method",
        method,
        "endpoint",
        endpoint,
        started.elapsed().as_secs_f64(),
    );
    response
}

/// When the v1 API (served under `/v1/<network>` and the unprefixed `/<network>`) and the alias
/// routes were deprecated, as seconds since the Unix epoch: 2026-11-08T00:00:00Z.
const DEPRECATION_TIMESTAMP: i64 = 1_794_096_000;

/// Where a client of a deprecated route learns how to migrate.
const MIGRATION_GUIDE_URL: &str =
    "https://github.com/aleo-labs-protocol/snarkOS/blob/staging/node/rest/MIGRATING_TO_V2.md";

/// The `Deprecation` response header field (RFC 9745).
const DEPRECATION: HeaderName = HeaderName::from_static("deprecation");

/// Marks a response as deprecated (RFC 9745): a `Deprecation` header with the date, and a `Link`
/// to the migration guide with relation type `deprecation`. Applying it twice, as happens to an
/// alias route under v1, adds the headers once.
///
/// On v1 this must be layered outside `v1_error_middleware`, which rebuilds error responses from
/// scratch and would drop any header set before it.
async fn deprecation_middleware(mut response: Response) -> Response {
    static DEPRECATION_VALUE: LazyLock<HeaderValue> = LazyLock::new(|| {
        HeaderValue::from_str(&format!("@{DEPRECATION_TIMESTAMP}")).expect("the deprecation date is ASCII")
    });
    static LINK_VALUE: LazyLock<HeaderValue> = LazyLock::new(|| {
        HeaderValue::from_str(&format!("<{MIGRATION_GUIDE_URL}>; rel=\"deprecation\""))
            .expect("the migration guide link is ASCII")
    });

    let headers = response.headers_mut();
    headers.insert(DEPRECATION, DEPRECATION_VALUE.clone());
    if !headers.get_all(LINK).iter().any(|value| value == *LINK_VALUE) {
        headers.append(LINK, LINK_VALUE.clone());
    }
    response
}

/// The alias routes, which duplicate other routes and are deprecated on every API version.
const DEPRECATED_ALIASES: [&str; 4] = ["/peers/count", "/peers/all", "/peers/all/metrics", "/sync_status"];

/// Marks every response to a request for an alias route as deprecated, including rejections by
/// the layers it wraps.
async fn deprecated_alias_middleware(request: Request<Body>, next: middleware::Next) -> Response {
    let is_alias = DEPRECATED_ALIASES.contains(&request.uri().path());
    let response = next.run(request).await;
    if is_alias { deprecation_middleware(response).await } else { response }
}

/// Converts errors to the old style for the v1 API.
/// The error code will always be 500 and the content a simple string.
async fn v1_error_middleware(response: Response) -> Response {
    // The status code used by all v1 errors
    const V1_STATUS_CODE: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

    if response.status().is_success() {
        return response;
    }

    // The status the route or a layer actually produced. v1 replaces it with a 500, so it has to
    // be carried in the message: without it a rate-limit rejection is indistinguishable from a
    // fault or from missing data, which is what made `--rest-rps` failures read as a data problem.
    let original_status = response.status();

    // Builds a v1 error response with the given message.
    let build = |message: String| {
        let mut response = Response::new(Body::from(message));
        *response.status_mut() = V1_STATUS_CODE;
        response
    };

    // Returns an opaque error instead of panicking, naming the status that was replaced.
    let fallback = |body: Option<&[u8]>| {
        // Not every non-success response carries a `SerializedRestError`: the rate limiting layer
        // emits a plain string, and some layers emit nothing at all. Keep whatever text there is.
        let text = body.map(|bytes| String::from_utf8_lossy(bytes).trim().to_string()).unwrap_or_default();
        let status = original_status.as_u16();

        build(if text.is_empty() {
            format!("Failed to convert error (HTTP {status})")
        } else {
            format!("{text} (HTTP {status})")
        })
    };

    let Ok(bytes) = axum::body::to_bytes(response.into_body(), usize::MAX).await else {
        return fallback(None);
    };

    // Deserialize REST error so we can convert it to a string
    let Ok(json_err) = serde_json::from_slice::<SerializedRestError>(&bytes) else {
        return fallback(Some(&bytes));
    };

    let mut message = json_err.message;
    for next in json_err.chain.into_iter() {
        message = format!("{message} — {next}");
    }

    build(message)
}

/// Formats an ID into a truncated identifier (for logging purposes).
pub fn fmt_id(id: impl ToString) -> String {
    let id = id.to_string();
    let mut formatted_id = id.chars().take(16).collect::<String>();
    if id.chars().count() > 16 {
        formatted_id.push_str("..");
    }
    formatted_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode},
        middleware,
        routing::get,
    };
    use tower::ServiceExt; // for `oneshot`

    fn test_app() -> Router {
        let build_routes = || {
            Router::new()
                .route("/not_found", get(|| async { Err::<(), RestError>(RestError::not_found(anyhow!("missing"))) }))
                .route("/bad_request", get(|| async { Err::<(), RestError>(RestError::bad_request(anyhow!("bad"))) }))
                .route("/gone", get(|| async { Err::<(), RestError>(RestError::gone(anyhow!("pruned"))) }))
                .route(
                    "/service_unavailable",
                    get(|| async { Err::<(), RestError>(RestError::service_unavailable(anyhow!("gone"))) }),
                )
        };
        let router_v1 = build_routes().route_layer(middleware::map_response(v1_error_middleware));
        let router_v2 = Router::new().nest(&format!("/{API_VERSION_V2}"), build_routes());
        router_v1.merge(router_v2)
    }

    #[tokio::test]
    async fn v1_routes_force_internal_server_error() {
        let app = test_app();

        let res = app.clone().oneshot(Request::builder().uri("/not_found").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let res =
            app.clone().oneshot(Request::builder().uri("/bad_request").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let res = app.clone().oneshot(Request::builder().uri("/gone").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let res =
            app.oneshot(Request::builder().uri("/service_unavailable").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn v2_routes_return_specific_errors() {
        let app = test_app();

        let res =
            app.clone().oneshot(Request::builder().uri("/v2/not_found").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let res =
            app.clone().oneshot(Request::builder().uri("/v2/bad_request").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let res = app.clone().oneshot(Request::builder().uri("/v2/gone").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::GONE);

        let res =
            app.oneshot(Request::builder().uri("/v2/service_unavailable").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn queued_capacity_is_twice_the_concurrent_limit() {
        let slots = VerificationSlots::new(RestVerificationLimits {
            num_verifying_deploys: 1,
            num_verifying_executions: 3,
            num_verifying_solutions: 4,
        });

        for (lane, queued_capacity) in [(&slots.deploys, 2), (&slots.executions, 6)] {
            let held: Vec<_> = (0..queued_capacity).map(|_| lane.queued.try_acquire().expect("queue permit")).collect();
            assert!(lane.queued.try_acquire().is_err(), "queue should be full at {queued_capacity}");
            drop(held);
            assert!(lane.queued.try_acquire().is_ok());
        }
    }

    #[tokio::test]
    async fn a_full_verification_queue_is_too_many_requests() {
        let lane = VerificationLane::new(1);
        let _held: Vec<_> = (0..2).map(|_| lane.queued.try_acquire().expect("queue permit")).collect();

        let err = lane.acquire().await.unwrap_err();
        assert_eq!(err, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_slot_moved_into_a_detached_blocking_task_holds_its_permits() {
        let lane = VerificationLane::new(1);
        let slot = lane.acquire().await.expect("verification slot");

        // Simulate a client disconnect: the handler drops the join handle while the task still runs.
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (finished, on_finish) = tokio::sync::oneshot::channel();
        drop(tokio::task::spawn_blocking(move || {
            wait.recv().unwrap();
            drop(slot);
            finished.send(()).unwrap();
        }));

        assert_eq!(lane.concurrent.available_permits(), 0);
        assert_eq!(lane.queued.available_permits(), 1);

        release.send(()).unwrap();
        on_finish.await.unwrap();
        assert_eq!(lane.concurrent.available_permits(), 1);
        assert_eq!(lane.queued.available_permits(), 2);
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use snarkos_node_bft_ledger_service::{AdmissionPolicy, MockLedgerService};
    use snarkos_node_network::ConnectionMode;
    use snarkos_node_router::{
        Outbound,
        test_helpers::{TestRouter, client, sample_genesis_block},
    };
    use snarkvm::{
        ledger::{
            block::{Block, Execution, Header, InclusionRoot, Transaction, Transactions},
            committee::test_helpers::sample_committee,
            query::{QueryTrait, RestQuery},
            store::{
                BlockStore,
                StorageMode,
                helpers::memory::{BlockMemory, ConsensusMemory},
            },
            test_helpers::{
                sample_genesis_committee,
                sample_signed_execution_transaction_of,
                sample_transfer_public_call,
            },
        },
        prelude::{
            Address,
            COMMITMENTS_DEPTH,
            CommitmentsRoot,
            Identifier,
            MainnetV0,
            One,
            Plaintext,
            PrivateKey,
            Program,
            ToBits,
            Uniform,
            Value,
        },
        synthesizer::{
            process::aleo_protocol_controls::{FreezeWindow, PROTOCOL_CONTROLS_PROGRAM_ID},
            program::FinalizeStoreTrait,
        },
        utilities::TestRng,
    };

    #[cfg(feature = "dev-network")]
    use snarkvm::ledger::store::helpers::rocksdb::{BlockDB, ConsensusDB};

    use axum::body::to_bytes;
    use std::str::FromStr;
    use tower::ServiceExt; // for `oneshot`

    type CurrentNetwork = MainnetV0;
    type CurrentRest = Rest<CurrentNetwork, ConsensusMemory<CurrentNetwork>, TestRouter<CurrentNetwork>>;

    /// The rate limit given to the router under test. The governor layer is applied by
    /// `build_routes`, so this is set high enough that a test making several requests in quick
    /// succession is never the thing that trips it.
    const TEST_RPS: u32 = 1_000;

    /// Builds a `Rest` over an in-memory ledger containing only the genesis block.
    ///
    /// This constructs the struct directly rather than calling `Rest::start`, which would bind a
    /// port and spawn a server. None of the routes exercised here touch `consensus`, `cdn_sync`,
    /// `routing` or `block_sync`; those fields exist only to satisfy the type.
    async fn sample_rest() -> CurrentRest {
        // `Ledger::load` reaches snarkVM's sequential-operation thread and blocks on the reply,
        // which panics if called from an async context. Production always drives these from a
        // blocking task, so do the same here.
        let ledger = tokio::task::spawn_blocking(|| {
            Ledger::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::load(
                sample_genesis_block::<CurrentNetwork>(),
                StorageMode::new_test(None),
            )
        })
        .await
        .expect("the ledger task panicked")
        .expect("couldn't load the test ledger");

        sample_rest_with(ledger).await
    }

    /// Builds a `Rest` over the given ledger, as `sample_rest` does.
    async fn sample_rest_with<C: ConsensusStorage<CurrentNetwork>>(
        ledger: Ledger<CurrentNetwork, C>,
    ) -> Rest<CurrentNetwork, C, TestRouter<CurrentNetwork>> {
        let rng = &mut TestRng::default();

        let ledger_service = Arc::new(MockLedgerService::new(sample_committee(rng)));

        Rest {
            cdn_sync: None,
            consensus: None,
            ledger,
            routing: Arc::new(client(0, 10, rng).await),
            handles: Default::default(),
            block_sync: Arc::new(BlockSync::new(ledger_service, ConnectionMode::Router)),
            verification_slots: Arc::new(VerificationSlots::new(RestVerificationLimits {
                num_verifying_deploys: 1,
                num_verifying_executions: 1,
                num_verifying_solutions: 1,
            })),
            block_cache: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(BLOCK_CACHE_SIZE).unwrap()))),
            programs_summary: Default::default(),
            history_compat: None,
            admission_policy: Default::default(),
        }
    }

    /// Issues a GET request against the routes, without the network prefix that `spawn_server`
    /// nests them under.
    async fn get(rest: &CurrentRest, uri: &str) -> (StatusCode, String) {
        request(rest, Method::GET, uri).await
    }

    /// Issues a request against the routes, without the network prefix that `spawn_server` nests
    /// them under.
    ///
    /// The governor layer keys on the peer IP taken from `ConnectInfo`, which a request built by
    /// hand does not carry, so this attaches one; without it every request fails the rate limiter's
    /// key extractor rather than reaching a handler.
    async fn request(rest: &CurrentRest, method: Method, uri: &str) -> (StatusCode, String) {
        let request = Request::builder().method(method).uri(uri).body(Body::empty()).unwrap();
        send_request(rest.build_routes(TEST_RPS), request).await
    }

    /// Issues a POST request with a JSON body against the routes, as [`request`] does.
    async fn post_json<T: serde::Serialize>(rest: &CurrentRest, uri: &str, body: &T) -> (StatusCode, String) {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        send_request(rest.build_routes(TEST_RPS), request).await
    }

    /// Sends the request through the router, with the `ConnectInfo` that the governor layer needs,
    /// and returns the status and the body.
    async fn send_request(router: axum::Router, mut request: Request<Body>) -> (StatusCode, String) {
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));

        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

        (status, String::from_utf8_lossy(&body).to_string())
    }

    const FREEZE: FreezeWindow = FreezeWindow { start: 20, end: 30 };
    const DISABLED: FreezeWindow = FreezeWindow { start: 20, end: u32::MAX };

    /// While proofs are disabled, the broadcast route refuses a deployment, an execution and a fee
    /// transaction at once, with a code of its own. After an enable, the policy no longer refuses them.
    #[tokio::test]
    async fn transaction_broadcast_refuses_proof_carrying_transactions_while_proofs_are_disabled() {
        use snarkvm::ledger::test_helpers::{
            sample_deployment_transaction,
            sample_execution_transaction_with_fee,
            sample_fee_public_transaction,
        };
        let rest = sample_rest().await;
        let rng = &mut TestRng::default();
        let transactions = [
            sample_deployment_transaction(2, 0, false, true, rng),
            sample_execution_transaction_with_fee(true, rng, 0),
            sample_fee_public_transaction(rng),
        ];

        // The refusal comes before the route takes a verification lane or waits for a global state root.
        let disabled = AdmissionPolicy::proofs_disabled(DISABLED);
        let disabled_and_frozen =
            AdmissionPolicy { deployments: Some(FREEZE), proofs: Some(DISABLED), ..Default::default() };
        for policy in [disabled, disabled_and_frozen] {
            rest.admission_policy.set_policy_at(rest.ledger.latest_hash(), policy);
            for transaction in &transactions {
                let started = std::time::Instant::now();
                let (status, body) = post_json(&rest, "/transaction/broadcast", transaction).await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
                assert_eq!(error_code(&body).as_deref(), Some(codes::PROOFS_DISABLED), "{body}");
                assert!(body.contains("Proofs are disabled"), "{body}");
                assert!(started.elapsed() < routes::STATE_ROOT_WAIT, "the route waited for a global state root");
            }
        }

        // After an enable, the policy no longer refuses them. This ledger doesn't know the samples' global
        // state root, so the route then refuses them for that reason.
        rest.admission_policy.set_policy_at(rest.ledger.latest_hash(), AdmissionPolicy::default());
        for transaction in &transactions {
            let (_, body) = post_json(&rest, "/transaction/broadcast", transaction).await;
            assert_ne!(error_code(&body).as_deref(), Some(codes::PROOFS_DISABLED), "{body}");
        }
    }

    #[tokio::test]
    async fn transaction_broadcast_refuses_deployments_while_frozen() {
        let rest = sample_rest().await;
        let rng = &mut TestRng::default();
        let deployment = snarkvm::ledger::test_helpers::sample_deployment_transaction(2, 0, false, true, rng);

        // During a freeze, a deployment is refused at once, before the route waits for its global state root,
        // with the end height and its own code.
        rest.admission_policy.set_policy_at(rest.ledger.latest_hash(), AdmissionPolicy::deployments_frozen(FREEZE));
        let (status, body) = post_json(&rest, "/transaction/broadcast", &deployment).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::DEPLOYMENTS_FROZEN), "{body}");
        assert!(body.contains("30"), "{body}");

        // After a thaw or expiry, the freeze no longer refuses it. This ledger doesn't know the sample's global
        // state root, so the route then refuses it as invalid, after waiting for that root.
        rest.admission_policy.set_policy_at(rest.ledger.latest_hash(), AdmissionPolicy::default());
        let (status, body) = post_json(&rest, "/transaction/broadcast", &deployment).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::INVALID_TRANSACTION), "{body}");
    }

    /// A signed execution takes the executions' verification lane and is checked in full. Before `V25`
    /// the VM refuses it; this ledger is at its genesis block, which is before `V25` on every network.
    #[tokio::test]
    async fn transaction_broadcast_checks_a_signed_execution_in_full() {
        let rest = sample_rest().await;
        let rng = &mut TestRng::default();
        let call = sample_transfer_public_call(Uniform::rand(rng), 1);
        let signed_execution = sample_signed_execution_transaction_of(
            rest.ledger.latest_hash(),
            rest.ledger.latest_state_root(),
            call,
            rng,
        );

        // Neither a deployment freeze nor disabled proofs refuse it.
        rest.admission_policy.set_policy_at(rest.ledger.latest_hash(), AdmissionPolicy {
            deployments: Some(FREEZE),
            proofs: Some(DISABLED),
            ..Default::default()
        });
        let executions_queued = rest.verification_slots.executions.queued.available_permits();
        let deploys_queued = rest.verification_slots.deploys.queued.available_permits();
        let (status, body) = post_json(&rest, "/transaction/broadcast", &signed_execution).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::INVALID_TRANSACTION), "{body}");
        assert!(body.contains("Signed executions are inactive at height 1"), "{body}");
        // The lanes are given back.
        assert_eq!(rest.verification_slots.executions.queued.available_permits(), executions_queued);
        assert_eq!(rest.verification_slots.deploys.queued.available_permits(), deploys_queued);
    }

    /// On a validator whose ledger is at `V25`, a payer has one pending transaction whose fee a signature authorizes.
    /// A transaction with an invalid signature that names the payer is rejected, and does not count as that one.
    #[cfg(feature = "dev-network")]
    #[tokio::test(flavor = "multi_thread")]
    async fn transaction_broadcast_admits_one_signature_authorized_transaction_per_payer() {
        use rand::RngExt;
        use snarkos_node_bft_ledger_service::CoreLedgerService;
        use snarkos_node_sync::Ping;
        use snarkos_utilities::{NodeDataDir, SimpleStoppable};
        use snarkvm::{
            ledger::{
                block::{Fee, FeeAuthorization, SignedExecution, SignedExecutionBody},
                test_helpers::sample_genesis_block_and_components,
            },
            prelude::ConsensusVersion,
        };

        // Advance a ledger to `V25`. The key of its genesis block has a public balance.
        let (ledger, key, execution) = tokio::task::spawn_blocking(|| {
            let rng = &mut TestRng::default();
            let (genesis, _, key) = sample_genesis_block_and_components(rng);
            let storage_mode = StorageMode::new_test(None);
            let ledger =
                Ledger::<CurrentNetwork, ConsensusMemory<CurrentNetwork>>::load(genesis, storage_mode).unwrap();
            while ledger.latest_height() < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap() {
                let block = ledger.prepare_advance_to_next_beacon_block(&key, vec![], vec![], vec![], rng).unwrap();
                ledger.advance_to_next_block(&block).unwrap();
            }
            // An execution whose public fee the signature of the key authorizes.
            let inputs = [Address::try_from(&key).unwrap().to_string(), "1u64".to_string()];
            let inputs = inputs.iter().map(|input| Value::<CurrentNetwork>::from_str(input).unwrap());
            let function = ("credits.aleo", "transfer_public");
            let execution = ledger.vm().execute(&key, function, inputs, None, 0, None, rng).unwrap();
            assert!(execution.fee_transition().unwrap().authorization().is_signature());
            (ledger, key, execution)
        })
        .await
        .unwrap();
        let rng = &mut TestRng::default();
        let sample_signed = |rng: &mut TestRng| {
            let call = sample_transfer_public_call(Uniform::rand(rng), 1);
            let (genesis, state_root) = (ledger.get_hash(0).unwrap(), ledger.latest_state_root());
            let signer = Address::try_from(&key).unwrap();
            let body = SignedExecutionBody::new(genesis, state_root, 1_000, 0, rng.random(), signer, call).unwrap();
            SignedExecution::sign_legacy(body, &key, rng).unwrap()
        };

        // Run a validator over the ledger.
        let mut rest = sample_rest_with(ledger.clone()).await;
        let ledger_service = Arc::new(CoreLedgerService::new(ledger.clone(), SimpleStoppable::new()));
        let consensus = Consensus::new(
            PrivateKey::new(rng).unwrap().try_into().unwrap(),
            ledger_service.clone(),
            Arc::new(BlockSync::new(ledger_service, ConnectionMode::Gateway)),
            Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            &[],
            false,
            StorageMode::new_test(None),
            NodeDataDir::new_test(None),
            Arc::new(Ping::new_nosync((*client(0, 10, rng).await).clone())),
            None,
            1,
        )
        .await
        .unwrap();
        consensus.start_consensus_handlers().await.unwrap();
        rest.consensus = Some(consensus);
        let post = |transaction: Transaction<CurrentNetwork>| {
            let rest = &rest;
            async move { post_json(rest, "/transaction/broadcast", &transaction).await }
        };

        // A signed execution with the signature of another body, and an execution with the fee signature of another
        // fee. Both name the payer.
        let (valid, mut invalid) = (sample_signed(rng), sample_signed(rng));
        invalid.body = valid.body.clone();
        let id = Transaction::from_signed_execution(valid).unwrap().id();
        let (status, body) = post(Transaction::SignedExecution(id, Box::new(invalid))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let Transaction::Execute(_, _, inner, Some(fee)) = execution.clone() else { unreachable!() };
        let (_, tvk) = fee.signature().unwrap();
        let signature = key.sign(&[*tvk], rng).unwrap();
        let authorization = FeeAuthorization::new_signature(signature, *tvk);
        let invalid_fee = Fee::from_unchecked(fee.transition().clone(), fee.inclusion_root(), authorization);
        let (status, body) = post(Transaction::from_execution(*inner, Some(invalid_fee)).unwrap()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::INVALID_TRANSACTION), "{body}");

        // The payer is still free, and the first valid transaction takes it.
        let first = Transaction::from_signed_execution(sample_signed(rng)).unwrap();
        let (status, body) = post(first.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // Another one of either form is rejected.
        for second in [Transaction::from_signed_execution(sample_signed(rng)).unwrap(), execution.clone()] {
            let (status, body) = post(second).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
            assert_eq!(error_code(&body).as_deref(), Some(codes::PAYER_PENDING), "{body}");
            assert!(body.contains(&first.id().to_string()), "{body}");
        }

        // A block settles the first, and the payer is free again.
        let first_id = first.id();
        tokio::task::spawn_blocking(move || {
            let rng = &mut TestRng::default();
            let block = ledger.prepare_advance_to_next_beacon_block(&key, vec![], vec![], vec![first], rng).unwrap();
            assert!(block.transaction_ids().any(|id| *id == first_id));
            ledger.advance_to_next_block(&block).unwrap();
        })
        .await
        .unwrap();
        let (status, body) = post(execution).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        rest.consensus.as_ref().unwrap().shut_down().await;
    }

    #[tokio::test]
    async fn program_history_ranges_are_visible() {
        let rest = sample_rest().await;
        let (status, body) = get(&rest, "/program/credits.aleo/history/ranges").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "[]");
    }

    #[tokio::test]
    async fn program_routes_serve_the_built_in_freeze_program() {
        let rest = sample_rest().await;
        let id = PROTOCOL_CONTROLS_PROGRAM_ID;

        // The program is built in and never deployed, so the routes serve the VM's copy at edition 0.
        let (status, body) = get(&rest, &format!("/program/{id}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("submit_votes"), "{body}");
        let (status, body) = get(&rest, &format!("/program/{id}?metadata=true")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains(r#""edition":0"#) && body.contains(r#""transaction_id":null"#), "{body}");
        let (status, body) = get(&rest, &format!("/program/{id}/latest_edition")).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "0"));
        let (status, body) = get(&rest, &format!("/program/{id}/0")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = get(&rest, &format!("/program/{id}/amendment_count")).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // It has no other edition, and other programs that are not deployed are still not found.
        let (status, body) = get(&rest, &format!("/program/{id}/1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, body) = get(&rest, "/program/not_deployed.aleo").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn responses_are_compact_json() {
        let rest = sample_rest().await;

        // Clients such as `snarkos developer scan` parse this body directly as an integer.
        let (status, body) = get(&rest, "/block/height/latest").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "0");

        let (status, body) = get(&rest, "/block/latest").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains('\n'), "the block was served with line breaks: {body}");
    }

    #[tokio::test]
    async fn block_hashes_returns_the_hashes_in_the_range() {
        let rest = sample_rest().await;

        // The test ledger holds only the genesis block, so this is the one height available.
        let (status, body) = get(&rest, "/blocks/hashes?start=0&end=1").await;
        assert_eq!(status, StatusCode::OK);

        let hashes: Vec<<CurrentNetwork as Network>::BlockHash> = serde_json::from_str(&body).unwrap();
        assert_eq!(hashes, vec![sample_genesis_block::<CurrentNetwork>().hash()]);
    }

    #[tokio::test]
    async fn block_headers_returns_the_headers_in_the_range() {
        let rest = sample_rest().await;

        let (status, body) = get(&rest, "/blocks/headers?start=0&end=1").await;
        assert_eq!(status, StatusCode::OK);

        let headers: Vec<Header<CurrentNetwork>> = serde_json::from_str(&body).unwrap();
        assert_eq!(headers, vec![*sample_genesis_block::<CurrentNetwork>().header()]);
    }

    #[tokio::test]
    async fn block_state_roots_returns_the_state_roots_in_the_range() {
        let rest = sample_rest().await;

        let (status, body) = get(&rest, "/blocks/stateRoots?start=0&end=1").await;
        assert_eq!(status, StatusCode::OK);

        // The state root at a height is the root *after* that block, so it is not the genesis
        // header's `previous_state_root`. Compare against what the ledger reports for the height.
        let state_roots: Vec<<CurrentNetwork as Network>::StateRoot> = serde_json::from_str(&body).unwrap();
        assert_eq!(state_roots, vec![rest.ledger.get_state_root(0).unwrap().unwrap()]);
    }

    #[tokio::test]
    async fn block_transactions_returns_the_transactions_in_the_range() {
        let rest = sample_rest().await;

        let (status, body) = get(&rest, "/blocks/transactions?start=0&end=1").await;
        assert_eq!(status, StatusCode::OK);

        // One element per block asked for, each the confirmed transactions of that block. Genesis
        // confirms the bootstrap deployments, so this is a real payload rather than an empty one.
        let per_block: Vec<Transactions<CurrentNetwork>> = serde_json::from_str(&body).unwrap();
        assert_eq!(per_block.len(), 1);
        assert_eq!(per_block[0], *sample_genesis_block::<CurrentNetwork>().transactions());
        assert!(!per_block[0].is_empty(), "genesis should confirm transactions");
    }

    #[tokio::test]
    async fn block_transactions_omits_the_authority() {
        let rest = sample_rest().await;

        // The reason this route exists. `authority` is the AleoBFT subdag and its signatures, 97%
        // of mainnet's block bytes in aggregate, and no transaction tree touches it. A consumer
        // that needs transaction contents should not have to download it to throw it away.
        let (status, projection) = get(&rest, "/blocks/transactions?start=0&end=1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!projection.contains("authority"), "the projection carries the authority");

        let (status, whole) = get(&rest, "/blocks?start=0&end=1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(whole.contains("authority"), "a whole block should carry the authority");

        // The same confirmed transactions are in both, so the projection cannot be larger.
        assert!(
            projection.len() < whole.len(),
            "the projection ({}) is not smaller than the whole block ({})",
            projection.len(),
            whole.len()
        );
    }

    #[tokio::test]
    async fn an_empty_range_returns_an_empty_array() {
        let rest = sample_rest().await;

        for route in ["hashes", "headers", "stateRoots", "transactions"] {
            let (status, body) = get(&rest, &format!("/blocks/{route}?start=0&end=0")).await;
            assert_eq!(status, StatusCode::OK, "{route} rejected an empty range");
            assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&body).unwrap(), Vec::<serde_json::Value>::new());
        }
    }

    #[tokio::test]
    async fn a_range_past_the_tip_is_not_found() {
        let rest = sample_rest().await;

        // The test ledger holds only the genesis block, so height 1 does not exist. The whole
        // request fails rather than returning a short array, matching `/blocks`.
        for route in ["hashes", "headers", "stateRoots", "transactions"] {
            let (status, _) = get(&rest, &format!("/blocks/{route}?start=0&end=2")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{route} did not report a missing height");
        }
    }

    /// Every route that serves a range of block heights.
    const RANGE_ROUTES: [&str; 5] =
        ["/blocks", "/blocks/hashes", "/blocks/headers", "/blocks/stateRoots", "/blocks/transactions"];

    #[tokio::test]
    async fn a_partial_range_past_the_tip_is_clamped_to_the_tip() {
        let rest = sample_rest().await;

        // The test ledger holds only the genesis block, so height 1 does not exist. Each route
        // serves the one height it has rather than failing the request.
        for route in RANGE_ROUTES {
            let (status, body) = get(&rest, &format!("{route}?start=0&end=2&allow_partial=true")).await;
            assert_eq!(status, StatusCode::OK, "{route} did not clamp a range past the tip");
            assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&body).unwrap().len(), 1, "{route}");
        }
    }

    #[tokio::test]
    async fn a_partial_range_starting_past_the_tip_returns_an_empty_array() {
        let rest = sample_rest().await;

        for route in RANGE_ROUTES {
            let (status, body) = get(&rest, &format!("{route}?start=1&end=3&allow_partial=true")).await;
            assert_eq!(status, StatusCode::OK, "{route} did not clamp a range past the tip");
            assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&body).unwrap(), Vec::<serde_json::Value>::new());
        }
    }

    #[tokio::test]
    async fn a_clamped_range_matches_the_same_range_asked_for_exactly() {
        let rest = sample_rest().await;

        for route in RANGE_ROUTES {
            let (_, exact) = get(&rest, &format!("{route}?start=0&end=1")).await;
            let (_, clamped) = get(&rest, &format!("{route}?start=0&end=2&allow_partial=true")).await;
            assert_eq!(exact, clamped, "{route} served a different prefix for a clamped range");
        }
    }

    #[tokio::test]
    async fn a_range_past_the_tip_is_not_found_unless_partial_is_allowed() {
        let rest = sample_rest().await;

        for route in RANGE_ROUTES {
            for query in ["", "&allow_partial=false"] {
                let (status, _) = get(&rest, &format!("{route}?start=0&end=2{query}")).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{route}{query} did not report a missing height");
            }
        }
    }

    #[tokio::test]
    async fn an_inverted_range_is_rejected() {
        let rest = sample_rest().await;

        for route in ["hashes", "headers", "stateRoots", "transactions"] {
            let (status, _) = get(&rest, &format!("/blocks/{route}?start=10&end=0")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route} accepted an inverted range");
        }
    }

    #[tokio::test]
    async fn a_range_over_the_maximum_is_rejected() {
        let rest = sample_rest().await;

        // One past each route's maximum. These are rejected before any lookup, so the fact that
        // the test ledger has a single block does not matter.
        for (route, over_max) in [("hashes", 5_001), ("headers", 321), ("stateRoots", 5_001), ("transactions", 161)] {
            let (status, body) = get(&rest, &format!("/blocks/{route}?start=0&end={over_max}")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route} accepted a range over its maximum");
            assert!(body.contains("Cannot request more than"), "{route} gave an unexpected error: {body}");
        }
    }

    #[tokio::test]
    async fn a_range_at_the_maximum_is_accepted() {
        let rest = sample_rest().await;

        // Exactly each route's maximum passes the range check. The lookups then fail on the test
        // ledger's single block, so a 404 here still proves the maximum itself was not the reason.
        for (route, max) in [("hashes", 5_000), ("headers", 320), ("stateRoots", 5_000), ("transactions", 160)] {
            let (status, body) = get(&rest, &format!("/blocks/{route}?start=0&end={max}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{route} rejected a range at its maximum");
            assert!(!body.contains("Cannot request more than"), "{route} rejected its own maximum: {body}");
        }
    }

    #[tokio::test]
    async fn missing_or_invalid_range_parameters_are_rejected() {
        let rest = sample_rest().await;

        for query in ["", "?start=0", "?end=1", "?start=abc&end=1", "?start=0&end=-1"] {
            let (status, _) = get(&rest, &format!("/blocks/hashes{query}")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "the query '{query}' was not rejected");
        }
    }

    /// Sends a request through the full versioned router, so the version prefixes apply.
    async fn get_versioned(rest: &CurrentRest, uri: &str) -> (StatusCode, String) {
        send(&rest.build_versioned_router(TEST_RPS), uri).await
    }

    /// Tests the `/v2` block routes on a ledger that prunes with snarkVM's smallest window: a block or
    /// a range below the watermark is gone, also when the block is cached, and everything from the
    /// watermark on is served.
    #[tokio::test]
    async fn pruned_blocks_are_gone() {
        use snarkvm::{
            ledger::{LoadOptions, store::min_authority_retention_blocks},
            prelude::{PrivateKey, VM, store::ConsensusStore},
        };
        type PrunedLedger = Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>;

        const TIP: u32 = 110;
        let window = min_authority_retention_blocks::<CurrentNetwork>();
        let advance = |ledger: PrunedLedger, private_key: PrivateKey<CurrentNetwork>, to: u32| {
            tokio::task::spawn_blocking(move || {
                let rng = &mut TestRng::default();
                while ledger.latest_height() < to {
                    let block = ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], vec![], rng);
                    ledger.advance_to_next_block(&block.unwrap()).unwrap();
                }
                ledger
            })
        };
        let (ledger, private_key) = tokio::task::spawn_blocking(move || {
            let rng = &mut TestRng::default();
            let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
            let store = ConsensusStore::<CurrentNetwork, ConsensusMemory<_>>::open(StorageMode::new_test(None));
            let genesis = VM::from(store.unwrap()).unwrap().genesis_beacon(&private_key, rng).unwrap();
            let options = LoadOptions::default().with_authority_retention(Some(window));
            (PrunedLedger::load_with_options(genesis, StorageMode::new_test(None), options).unwrap(), private_key)
        })
        .await
        .unwrap();

        // Cache block 1 while it is the latest, then advance until it is pruned.
        let ledger = advance(ledger, private_key, 1).await.unwrap();
        let rest = sample_rest_with(ledger.clone()).await;
        assert_eq!(get_versioned(&rest, "/v2/mainnet/block/latest").await.0, StatusCode::OK);
        let ledger = advance(ledger, private_key, TIP).await.unwrap();
        let w = ledger.vm().block_store().authority_pruned_below().unwrap().unwrap();
        assert_eq!(w, TIP - (window - 1));

        let status = async |uri: &str| get_versioned(&rest, uri).await.0;
        let hash = |height: u32| ledger.get_hash(height).unwrap();
        // The cached block, by height and by hash.
        assert!(rest.block_cache.lock().contains(&hash(1)));
        assert_eq!(status("/v2/mainnet/block/1").await, StatusCode::GONE);
        assert_eq!(status(&format!("/v2/mainnet/block/{}", hash(1))).await, StatusCode::GONE);
        // Uncached blocks below the watermark.
        assert_eq!(status("/v2/mainnet/block/2").await, StatusCode::GONE);
        assert_eq!(status(&format!("/v2/mainnet/block/{}", w - 1)).await, StatusCode::GONE);
        assert_eq!(status(&format!("/v2/mainnet/block/{}", hash(w - 1))).await, StatusCode::GONE);
        // Ranges that start below the watermark, or straddle it.
        assert_eq!(status("/v2/mainnet/blocks?start=1&end=5").await, StatusCode::GONE);
        assert_eq!(status(&format!("/v2/mainnet/blocks?start={}&end={}", w - 1, w + 1)).await, StatusCode::GONE);
        // Genesis and everything from the watermark on are served.
        assert_eq!(status("/v2/mainnet/block/0").await, StatusCode::OK);
        assert_eq!(status("/v2/mainnet/blocks?start=0&end=1").await, StatusCode::OK);
        assert_eq!(status(&format!("/v2/mainnet/block/{w}")).await, StatusCode::OK);
        assert_eq!(status(&format!("/v2/mainnet/block/{}", hash(w))).await, StatusCode::OK);
        assert_eq!(status(&format!("/v2/mainnet/blocks?start={w}&end={}", w + 5)).await, StatusCode::OK);
    }

    /// Sends a request through an already-built router, so that state held by its layers -- the
    /// rate limiter in particular -- persists across calls.
    async fn send(router: &axum::Router, uri: &str) -> (StatusCode, String) {
        send_request(router.clone(), Request::builder().uri(uri).body(Body::empty()).unwrap()).await
    }

    #[tokio::test]
    async fn an_unknown_route_is_not_found_on_every_prefix() {
        let rest = sample_rest().await;

        // An unmatched path is answered by the outer router, above where the v1 middleware is
        // layered, so it is a plain 404 with an empty body on every prefix rather than a 500.
        for prefix in ["/mainnet", "/v1/mainnet", "/v2/mainnet"] {
            let (status, body) = get_versioned(&rest, &format!("{prefix}/no-such-route")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{prefix} did not 404 an unknown route");
            assert!(body.is_empty(), "{prefix} returned a body for an unknown route: {body}");
        }

        // An unknown network prefix is equally unmatched.
        let (status, _) = get_versioned(&rest, "/nosuchnet/block/height/latest").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_known_route_rejects_the_wrong_method() {
        let rest = sample_rest().await;

        let mut request =
            Request::builder().method("DELETE").uri("/v2/mainnet/block/height/latest").body(Body::empty()).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));

        let response = rest.build_versioned_router(TEST_RPS).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn rate_limiting_reports_429_on_v2() {
        let rest = sample_rest().await;
        // A burst of one, so the second request through this router is over the limit.
        let router = rest.build_versioned_router(1);

        let (status, _) = send(&router, "/v2/mainnet/block/height/latest").await;
        assert_eq!(status, StatusCode::OK, "the first request should be within the limit");

        let (status, body) = send(&router, "/v2/mainnet/block/height/latest").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(body.contains("Too Many Requests"), "unexpected rate limit body: {body}");
    }

    #[tokio::test]
    async fn rate_limiting_sets_retry_after_on_v2() {
        let rest = sample_rest().await;
        // A burst of one, so the second request through this router is over the limit.
        let router = rest.build_versioned_router(1);

        let (status, _) = send(&router, "/v2/mainnet/block/height/latest").await;
        assert_eq!(status, StatusCode::OK, "the first request should be within the limit");

        // `send` drops the headers, and the headers are the point here, so issue this one directly.
        let mut request = Request::builder().uri("/v2/mainnet/block/height/latest").body(Body::empty()).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

        // The wait the rate limiter computed has to reach the client as a header, not only as prose
        // in the body: a client cannot be expected to parse an English sentence to find it.
        let retry_after = response.headers().get("retry-after").expect("the 429 carried no retry-after header");
        let seconds = retry_after.to_str().expect("retry-after was not valid ASCII");
        assert!(seconds.parse::<u64>().is_ok(), "retry-after was not a number of seconds: {seconds:?}");
    }

    #[tokio::test]
    async fn rate_limiting_is_identifiable_on_v1() {
        let rest = sample_rest().await;
        let router = rest.build_versioned_router(1);

        let (status, _) = send(&router, "/mainnet/block/height/latest").await;
        assert_eq!(status, StatusCode::OK);

        // v1 replaces every error status with a 500 by design, so a rate-limited caller cannot
        // learn what happened from the status. The message has to say so instead; it previously
        // read only "Failed to convert error", which is what made `--rest-rps` rejections look
        // like missing data. See aleo-labs-protocol/snarkOS#4443.
        let (status, body) = send(&router, "/mainnet/block/height/latest").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.contains("429"), "the v1 rate limit message does not name the status: {body}");
        assert!(body.contains("Too Many Requests"), "the v1 rate limit message lost the reason: {body}");
    }

    #[tokio::test]
    async fn a_missing_block_is_not_found_rather_than_a_fault() {
        let rest = sample_rest().await;

        // The ledger holds only the genesis block. `get_block` wraps the ledger's "Missing block
        // hash" in its own context, which used to hide the marker from the error mapping and
        // produce a 500 for a height the node simply did not have. See aleo-labs-protocol/snarkOS#4337.
        let (status, _) = get_versioned(&rest, "/v2/mainnet/block/1").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // An unknown block hash resolves through a different getter, which also reports a missing
        // resource rather than a fault.
        let unknown_hash = "ab1jsexppseyf8f9ymgqxmalnehwnhk75pv4agv7vsdl4nudvayy5rscjnfpx";
        let (status, _) = get_versioned(&rest, &format!("/v2/mainnet/height/{unknown_hash}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = get_versioned(&rest, "/v2/mainnet/program/nonexistent.aleo").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_same_routes_are_served_on_every_prefix_with_different_error_shapes() {
        let rest = sample_rest().await;

        // There is no per-route versioning: `build_versioned_router` mounts one route set under
        // the default, `/v1` and `/v2` prefixes, so every route is reachable on all three. What
        // differs is only how an error is represented, which a consumer has to plan for.
        for prefix in ["/mainnet", "/v1/mainnet", "/v2/mainnet"] {
            let (status, body) = get_versioned(&rest, &format!("{prefix}/blocks/hashes?start=0&end=1")).await;
            assert_eq!(status, StatusCode::OK, "{prefix} does not serve the route");
            assert!(body.contains("ab1"), "{prefix} returned an unexpected body: {body}");
        }

        // The same missing height is a 404 with a json body on v2, and a 500 with a flattened
        // string on v1 and the default prefix. A consumer that needs to tell "not yet synced"
        // apart from a fault has to use `/v2`.
        let (status, body) = get_versioned(&rest, "/v2/mainnet/blocks/hashes?start=0&end=2").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.starts_with('{'), "v2 should carry a serialized error: {body}");

        for prefix in ["/mainnet", "/v1/mainnet"] {
            let (status, body) = get_versioned(&rest, &format!("{prefix}/blocks/hashes?start=0&end=2")).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{prefix} no longer forces a 500");
            assert!(!body.starts_with('{'), "{prefix} should flatten the error to a string: {body}");
        }
    }

    #[tokio::test]
    async fn v1_responses_carry_the_deprecation_notice_and_v2_responses_do_not() {
        let rest = sample_rest().await;
        let router = rest.build_versioned_router(TEST_RPS);

        // `send` drops the headers, and the headers are the point here, so issue requests directly.
        let headers_of = |uri: String| {
            let router = router.clone();
            async move {
                let mut request = Request::builder().uri(uri.as_str()).body(Body::empty()).unwrap();
                request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));
                let response = router.oneshot(request).await.unwrap();
                (response.status(), response.headers().clone())
            }
        };

        let expected_link = format!("<{MIGRATION_GUIDE_URL}>; rel=\"deprecation\"");
        for prefix in ["/mainnet", "/v1/mainnet"] {
            // A success, and an error, which `v1_error_middleware` rebuilds from scratch: the notice
            // has to survive that rebuild.
            for (route, status) in [
                ("blocks/hashes?start=0&end=1", StatusCode::OK),
                ("blocks/hashes?start=0&end=2", StatusCode::INTERNAL_SERVER_ERROR),
            ] {
                let uri = format!("{prefix}/{route}");
                let (actual, headers) = headers_of(uri.clone()).await;
                assert_eq!(actual, status, "{uri} returned an unexpected status");
                assert_eq!(
                    headers.get(DEPRECATION).and_then(|value| value.to_str().ok()),
                    Some(format!("@{DEPRECATION_TIMESTAMP}").as_str()),
                    "{uri} did not carry the Deprecation header"
                );
                assert!(
                    headers.get_all(LINK).iter().any(|value| value.to_str().ok() == Some(expected_link.as_str())),
                    "{uri} did not link the migration guide"
                );
            }
        }

        for route in ["blocks/hashes?start=0&end=1", "blocks/hashes?start=0&end=2"] {
            let uri = format!("/v2/mainnet/{route}");
            let (_, headers) = headers_of(uri.clone()).await;
            assert!(headers.get(DEPRECATION).is_none(), "{uri} is not deprecated but said it was");
            assert!(headers.get(LINK).is_none(), "{uri} linked a deprecation notice");
        }
    }

    #[tokio::test]
    async fn alias_routes_carry_the_deprecation_notice_once_and_their_targets_do_not() {
        let rest = sample_rest().await;
        let router = rest.build_versioned_router(TEST_RPS);

        let headers_of = |uri: String| {
            let router = router.clone();
            async move {
                let mut request = Request::builder().uri(uri.as_str()).body(Body::empty()).unwrap();
                request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));
                router.oneshot(request).await.unwrap().headers().clone()
            }
        };

        let expected_link = format!("<{MIGRATION_GUIDE_URL}>; rel=\"deprecation\"");
        // Under v1 the alias is deprecated twice over, by the route and by the version.
        for prefix in ["/v2/mainnet", "/v1/mainnet", "/mainnet"] {
            for alias in ["sync_status", "peers/count", "peers/all", "peers/all/metrics"] {
                let uri = format!("{prefix}/{alias}");
                let headers = headers_of(uri.clone()).await;
                assert_eq!(
                    headers.get(DEPRECATION).and_then(|value| value.to_str().ok()),
                    Some(format!("@{DEPRECATION_TIMESTAMP}").as_str()),
                    "{uri} did not carry the Deprecation header"
                );
                let links: Vec<_> = headers.get_all(LINK).iter().filter_map(|value| value.to_str().ok()).collect();
                assert_eq!(links, [expected_link.as_str()], "{uri} should link the migration guide exactly once");
            }
        }

        for target in ["sync/status", "connections/p2p/count", "connections/p2p/all", "connections/p2p/all/metrics"] {
            let uri = format!("/v2/mainnet/{target}");
            let headers = headers_of(uri.clone()).await;
            assert!(headers.get(DEPRECATION).is_none(), "{uri} is not deprecated but said it was");
            assert!(headers.get(LINK).is_none(), "{uri} linked a deprecation notice");
        }
    }

    #[tokio::test]
    async fn a_rate_limited_alias_route_carries_the_deprecation_notice() {
        let rest = sample_rest().await;
        let router = rest.build_versioned_router(1);

        let mut statuses = vec![];
        for _ in 0..2 {
            let mut request = Request::builder().uri("/v2/mainnet/peers/count").body(Body::empty()).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));
            let response = router.clone().oneshot(request).await.unwrap();
            assert!(response.headers().contains_key(DEPRECATION), "a {} lacked the notice", response.status());
            statuses.push(response.status());
        }
        assert_eq!(statuses, [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
    }

    #[tokio::test]
    async fn a_malformed_block_identifier_is_a_bad_request() {
        let rest = sample_rest().await;

        // Neither a height nor a hash, so this is rejected before any lookup.
        let (status, _) = get_versioned(&rest, "/v2/mainnet/block/not-a-height-or-hash").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn state_root_serves_null_for_a_missing_height() {
        let rest = sample_rest().await;

        // This pins current behavior rather than endorsing it: the singular state root route
        // answers a height it does not have with `200 null`, while the range route and most other
        // routes report a missing resource as a 404. Changing it needs a version bump, so it is
        // recorded here to keep the inconsistency visible. See aleo-labs-protocol/snarkOS#4097.
        for prefix in ["/mainnet", "/v2/mainnet"] {
            let (status, body) = get_versioned(&rest, &format!("{prefix}/stateRoot/1")).await;
            assert_eq!(status, StatusCode::OK, "{prefix} changed the missing state root status");
            assert_eq!(body.trim(), "null", "{prefix} changed the missing state root body");
        }
    }

    #[tokio::test]
    async fn routes_needing_consensus_are_unavailable_without_it() {
        let rest = sample_rest().await;

        // The harness builds a `Rest` with no consensus, as a client node has, so the routes that
        // read the memory pool report that they do not apply to this node type.
        for route in ["memoryPool/transmissions", "memoryPool/solutions", "memoryPool/transactions"] {
            let (status, _) = get_versioned(&rest, &format!("/v2/mainnet/{route}")).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route} did not report being unavailable");
        }
    }

    /// The solution routes refuse every request as soon as the release runs: `410 Gone` on v2, and
    /// the 500 that v1 uses for every error on the v1 and unversioned prefixes. The test ledger is at
    /// genesis, on a network that has not scheduled V25, so this is neither the solution cutoff
    /// nor V25 taking effect.
    #[tokio::test]
    async fn the_solution_routes_are_gone_at_every_height() {
        let rest = sample_rest().await;
        assert_eq!(rest.ledger.latest_height(), 0);
        let router = rest.build_versioned_router(TEST_RPS);

        let prover_address = "aleo1vfukg8ky2mhfprw63s0k0hl4vvd8573s6fkn8cv9y0ca6q27eq8qwdnxls";
        for (prefix, expected_status) in [
            ("/mainnet", StatusCode::INTERNAL_SERVER_ERROR),
            ("/v1/mainnet", StatusCode::INTERNAL_SERVER_ERROR),
            ("/v2/mainnet", StatusCode::GONE),
        ] {
            // The broadcast route answers without reading the body, which here is not a solution.
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("{prefix}/solution/broadcast?check_solution=true"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("not a solution"))
                .unwrap();
            let (status, _) = send_request(router.clone(), request).await;
            assert_eq!(status, expected_status, "{prefix} still serves the broadcast route");

            // The limits route answers without parsing the address.
            for address in [prover_address, "not-an-address"] {
                let (status, body) = send(&router, &format!("{prefix}/solution/limits/{address}")).await;
                assert_eq!(status, expected_status, "{prefix} still serves the limits route");
                assert!(body.contains("retired"), "{prefix} does not say why the route is gone: {body}");
            }
        }
    }

    #[tokio::test]
    async fn the_genesis_ledger_answers_the_latest_block_routes() {
        let rest = sample_rest().await;

        let (status, body) = get_versioned(&rest, "/v2/mainnet/block/height/latest").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.trim(), "0");

        let (status, body) = get_versioned(&rest, "/v2/mainnet/block/hash/latest").await;
        assert_eq!(status, StatusCode::OK);
        let hash: <CurrentNetwork as Network>::BlockHash = serde_json::from_str(&body).unwrap();
        assert_eq!(hash, sample_genesis_block::<CurrentNetwork>().hash());
    }

    #[tokio::test]
    async fn latest_block_hash_is_the_genesis_hash() {
        let rest = sample_rest().await;

        // The test ledger holds only the genesis block.
        let (status, body) = get(&rest, "/block/hash/latest").await;
        assert_eq!(status, StatusCode::OK);

        let hash: <CurrentNetwork as Network>::BlockHash = serde_json::from_str(&body).unwrap();
        assert_eq!(hash, sample_genesis_block::<CurrentNetwork>().hash());
    }

    /// Returns a test ledger and the key its genesis funds, since the mainnet genesis funds no key
    /// we hold.
    async fn funded_ledger() -> (Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>, PrivateKey<CurrentNetwork>) {
        // Ledger and VM calls panic in an async context.
        tokio::task::spawn_blocking(|| {
            let (private_keys, genesis) = sample_genesis_committee();
            (Ledger::load(genesis, StorageMode::new_test(None)).unwrap(), private_keys[0])
        })
        .await
        .expect("the ledger task panicked")
    }

    /// Advances the ledger by one block holding the given transactions.
    async fn advance(
        ledger: &Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>,
        private_key: &PrivateKey<CurrentNetwork>,
        transactions: Vec<Transaction<CurrentNetwork>>,
    ) {
        let (ledger, private_key) = (ledger.clone(), *private_key);
        tokio::task::spawn_blocking(move || {
            let rng = &mut TestRng::default();
            let block =
                ledger.prepare_advance_to_next_beacon_block(&private_key, vec![], vec![], transactions, rng).unwrap();
            ledger.advance_to_next_block(&block).unwrap();
        })
        .await
        .expect("the ledger task panicked");
    }

    /// Returns a transaction for the next block of the ledger, which creates one record.
    async fn record_transaction(
        ledger: &Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>,
        private_key: &PrivateKey<CurrentNetwork>,
    ) -> Transaction<CurrentNetwork> {
        let (ledger, private_key) = (ledger.clone(), *private_key);
        tokio::task::spawn_blocking(move || {
            let rng = &mut TestRng::default();
            let inputs = [
                Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap(),
                Value::from_str("1u64").unwrap(),
            ];
            let locator = ("credits.aleo", "transfer_public_to_private");
            ledger.vm().execute(&private_key, locator, inputs.into_iter(), None, 0, None, rng).unwrap()
        })
        .await
        .expect("the transaction task panicked")
    }

    /// The most commitments that one `commitmentPaths` request may hold.
    const MAX_COMMITMENT_PATHS: usize = BlockStore::<CurrentNetwork, BlockMemory<CurrentNetwork>>::MAX_COMMITMENT_PATHS;

    #[tokio::test]
    async fn commitments_root_latest_is_the_root_of_the_tree_over_the_record_commitments() {
        let (ledger, _) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;

        // The ledger holds only the genesis block, so its record commitments are all the leaves.
        let leaves = ledger.latest_block().commitments().map(|commitment| commitment.to_bits_le()).collect::<Vec<_>>();
        assert!(!leaves.is_empty(), "the genesis block has no record commitment");
        let tree = CurrentNetwork::merkle_tree_bhp::<COMMITMENTS_DEPTH>(&leaves).unwrap();

        for prefix in ["/mainnet", "/v1/mainnet", "/v2/mainnet"] {
            let (status, body) = get_versioned(&rest, &format!("{prefix}/commitmentsRoot/latest")).await;
            assert_eq!(status, StatusCode::OK, "{prefix}: {body}");
            let root = serde_json::from_str::<CommitmentsRoot<CurrentNetwork>>(&body).unwrap();
            assert_eq!(*root, *tree.root(), "{prefix}");
        }
    }

    #[tokio::test]
    async fn commitment_paths_are_unavailable_while_no_root_is_an_anchor() {
        let (ledger, _) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let block_store = ledger.vm().block_store();
        let root = block_store.current_commitments_root().unwrap();
        assert!(!block_store.contains_commitments_root(&root).unwrap());

        // The store checks the root before it looks for a commitment, so a commitment of the genesis
        // block and a commitment of no block get the same answer.
        let known = *ledger.latest_block().commitments().next().expect("the genesis block has no record commitment");
        let unknown = Field::<CurrentNetwork>::from_u64(1);
        for commitment in [known, unknown] {
            let uri = format!("/v2/mainnet/commitmentPaths?commitments={commitment}");
            let (status, body) = get_versioned(&rest, &uri).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert!(body.contains("is not an anchor"), "{body}");
        }
    }

    #[tokio::test]
    async fn commitment_paths_rejects_absent_malformed_and_too_many_commitments() {
        let (ledger, _) = funded_ledger().await;
        let rest = sample_rest_with(ledger).await;
        let commitments = |count: usize| format!("?commitments={}", vec!["1field"; count].join(","));

        for (query, expected) in [
            (String::new(), StatusCode::BAD_REQUEST),
            (commitments(0), StatusCode::UNPROCESSABLE_ENTITY),
            ("?commitments=1field,1".to_string(), StatusCode::UNPROCESSABLE_ENTITY),
            (commitments(MAX_COMMITMENT_PATHS + 1), StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            let (status, body) = get_versioned(&rest, &format!("/v2/mainnet/commitmentPaths{query}")).await;
            assert_eq!(status, expected, "the query '{query}' got: {body}");
        }

        // A request at the maximum reaches the store, which holds no anchor.
        let uri = format!("/v2/mainnet/commitmentPaths{}", commitments(MAX_COMMITMENT_PATHS));
        let (status, body) = get_versioned(&rest, &uri).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("is not an anchor"), "{body}");
    }

    #[tokio::test]
    async fn commitments_upgrade_leaf_index_counts_the_record_commitments_up_to_the_upgrade_height() {
        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let upgrade_height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT().unwrap();

        // A ledger below the upgrade height holds no count for it.
        assert!(ledger.latest_height() < upgrade_height);
        let (status, body) = get_versioned(&rest, "/v2/mainnet/commitmentsUpgradeLeafIndex").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains(&format!("no record commitment count for block {upgrade_height}")), "{body}");

        // Only a `dev-network` build puts the upgrade height within reach of a test ledger.
        if cfg!(feature = "dev-network") {
            while ledger.latest_height() < upgrade_height {
                advance(&ledger, &private_key, vec![]).await;
            }
            // A block up to the upgrade height accepts only version 0 records, which `VM::execute` does
            // not write. So below the next block, only the genesis block holds records.
            let count = |height| ledger.get_block(height).unwrap().commitments().count();
            let leaf_index = (0..=upgrade_height).map(count).sum::<usize>();
            assert_ne!(leaf_index, 0);

            // A record in each of the next two blocks does not change the answer.
            for height in upgrade_height..=upgrade_height + 2 {
                if height > upgrade_height {
                    let transaction = record_transaction(&ledger, &private_key).await;
                    advance(&ledger, &private_key, vec![transaction]).await;
                    assert_eq!(count(height), 1, "block {height}");
                }
                assert_eq!(ledger.latest_height(), height);

                for prefix in ["/mainnet", "/v1/mainnet", "/v2/mainnet"] {
                    let (status, body) = get_versioned(&rest, &format!("{prefix}/commitmentsUpgradeLeafIndex")).await;
                    assert_eq!(status, StatusCode::OK, "{prefix} at block {height}: {body}");
                    assert_eq!(serde_json::from_str::<usize>(&body).unwrap(), leaf_index, "{prefix} at block {height}");
                }
            }
        }
    }

    /// Serves the routes of `rest` over HTTP, as `spawn_server` does, and returns the address of the server.
    async fn serve_over_http(rest: &CurrentRest) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = rest.build_versioned_router(TEST_RPS);
        tokio::spawn(async move {
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap()
        });
        address
    }

    /// Serves the routes over HTTP to snarkVM's REST query. Each commitment of its largest request has
    /// the longest text a commitment can have.
    #[tokio::test]
    async fn a_snarkvm_rest_query_reads_the_record_commitments_routes() {
        let (ledger, _) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let address = serve_over_http(&rest).await;

        // The query blocks on its requests.
        tokio::task::spawn_blocking(move || {
            let block_store = ledger.vm().block_store();
            let commitments = vec![-Field::<CurrentNetwork>::one(); MAX_COMMITMENT_PATHS];

            let query = RestQuery::<CurrentNetwork>::from_str(&format!("http://{address}")).unwrap();
            assert_eq!(query.current_commitments_root().unwrap(), block_store.current_commitments_root().unwrap());

            // The largest request reaches the store, which holds no anchor.
            let error = query.get_commitment_paths(&commitments).unwrap_err();
            assert!(format!("{error:#}").contains("is not an anchor"), "{error:#}");

            let error = query.upgrade_leaf_index().unwrap_err();
            assert!(format!("{error:#}").contains("no record commitment count"), "{error:#}");
        })
        .await
        .expect("the query task panicked");
    }

    /// Asks the node at `address` for the paths of `MAX_COMMITMENT_PATHS` commitments, which repeat
    /// the record commitments of the ledger in the order of their leaves, through the `/v2` routes.
    /// Checks the answer against the store, and each distinct path against the root of the answer.
    /// Then checks that a request with a commitment of no block is not found.
    #[cfg(feature = "dev-network")]
    async fn check_commitment_paths_over_http(
        ledger: &Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>,
        address: SocketAddr,
    ) {
        let ledger = ledger.clone();
        // The query blocks on its requests.
        tokio::task::spawn_blocking(move || {
            let block_store = ledger.vm().block_store();
            let height = ledger.latest_height();
            let leaves = (0..=height)
                .flat_map(|height| ledger.get_block(height).unwrap().commitments().copied().collect::<Vec<_>>())
                .collect::<Vec<_>>();
            let mut commitments = leaves.iter().copied().cycle().take(MAX_COMMITMENT_PATHS).collect::<Vec<_>>();
            assert!(leaves.len() < commitments.len(), "the request repeats no commitment");

            let query = RestQuery::<CurrentNetwork>::from_str(&format!("http://{address}/v2")).unwrap();
            let (root, paths) = query.get_commitment_paths(&commitments).unwrap();
            let (store_root, store_paths) = block_store.get_commitment_paths(&commitments).unwrap();
            assert_eq!(root, store_root);
            // Not `assert_eq`, which prints every path of both answers.
            assert!(paths == store_paths, "the paths differ from the paths of the store");
            assert_eq!(block_store.get_commitments_root(height).unwrap(), Some(root), "block {height}");
            assert_eq!(paths.len(), commitments.len());
            for (index, (commitment, path)) in commitments.iter().zip(&paths).enumerate() {
                match index < leaves.len() {
                    true => {
                        assert_eq!(*path.leaf_index(), index as u64);
                        assert!(CurrentNetwork::verify_merkle_path_bhp(path, &root, &commitment.to_bits_le()));
                    }
                    false => assert_eq!(path, &paths[index % leaves.len()], "the path of commitment {index}"),
                }
            }

            commitments[1] = Field::from_u64(1);
            let error = query.get_commitment_paths(&commitments).unwrap_err();
            assert!(format!("{error:#}").contains("not_found: Commitment '1field' does not exist"), "{error:#}");
        })
        .await
        .expect("the query task panicked");
    }

    /// Serves `commitmentPaths` over HTTP to snarkVM's REST query around the first anchor: the root
    /// after the block below `ConsensusVersion::V25`. A transaction of the first block of that version
    /// proves against this root.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn a_snarkvm_rest_query_reads_commitment_paths_from_the_first_anchor() {
        use snarkvm::prelude::ConsensusVersion;

        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let address = serve_over_http(&rest).await;
        let anchor_height = ledger.vm().block_store().commitments_anchor_height().expect("no root is an anchor");
        assert_eq!(anchor_height + 1, CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap());

        // The root after the block below the anchor height is not an anchor.
        while ledger.latest_height() < anchor_height - 1 {
            advance(&ledger, &private_key, vec![]).await;
        }
        let known = *ledger.get_block(0).unwrap().commitments().next().expect("the genesis block has no record");
        let error = tokio::task::spawn_blocking(move || {
            let query = RestQuery::<CurrentNetwork>::from_str(&format!("http://{address}/v2")).unwrap();
            query.get_commitment_paths(&[known]).unwrap_err()
        })
        .await
        .expect("the query task panicked");
        let message = format!("{error:#}");
        assert!(message.contains("service_unavailable: The record commitments root"), "{message}");
        assert!(message.contains("is not an anchor"), "{message}");

        // The block at the anchor height and the first block of `ConsensusVersion::V25` each hold a record.
        for height in [anchor_height, anchor_height + 1] {
            let transaction = record_transaction(&ledger, &private_key).await;
            advance(&ledger, &private_key, vec![transaction]).await;
            assert_eq!(ledger.latest_height(), height);
            assert_eq!(ledger.latest_block().commitments().count(), 1, "block {height}");
            check_commitment_paths_over_http(&ledger, address).await;
        }
    }

    /// Ensures a failed read of the record commitments tree keeps the status of its cause when the store
    /// advances before the response is built.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn a_failed_commitments_lookup_keeps_its_status_after_the_store_advances() {
        use snarkvm::ledger::query::Query as LedgerQuery;

        let (ledger, private_key) = funded_ledger().await;
        let block_store = ledger.vm().block_store();
        let anchor_height = block_store.commitments_anchor_height().expect("no root is an anchor");
        let upgrade_height = CurrentNetwork::INCLUSION_UPGRADE_HEIGHT().unwrap();
        let known = *ledger.latest_block().commitments().next().expect("the genesis block has no record commitment");

        // The store holds no block at the upgrade height, and its root is not an anchor.
        assert!(ledger.latest_height() < upgrade_height && upgrade_height <= anchor_height);
        let no_count = LedgerQuery::upgrade_leaf_index_from_block_store(block_store).unwrap_err();
        let not_anchor = block_store.get_commitment_paths(&[known]).unwrap_err();

        // From the block at the anchor height on, both reads succeed.
        while ledger.latest_height() < anchor_height {
            advance(&ledger, &private_key, vec![]).await;
        }
        LedgerQuery::upgrade_leaf_index_from_block_store(block_store).unwrap();
        block_store.get_commitment_paths(&[known]).unwrap();

        assert_eq!(routes::commitments_tree_error(no_count), StatusCode::NOT_FOUND);
        assert_eq!(routes::commitments_tree_error(not_anchor), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn programs_summary_lists_deployed_programs() {
        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let before = rest.programs_summary_body().await.unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&before).unwrap()["height"], 0);

        let deployment = {
            let ledger = ledger.clone();
            tokio::task::spawn_blocking(move || {
                // Named to sort before `credits.aleo`.
                let program = Program::<CurrentNetwork>::from_str(
                    "program aaa_summary.aleo;\n\nfunction hello:\n    input r0 as u32.private;\n    input r1 as u32.private;\n    add r0 r1 into r2;\n    output r2 as u32.private;\n",
                )
                .unwrap();
                ledger.vm().deploy(&private_key, &program, None, 600_000, None, &mut TestRng::default()).unwrap()
            })
            .await
            .expect("the deploy task panicked")
        };
        advance(&ledger, &private_key, vec![deployment]).await;

        // The new height replaces the cached body.
        for prefix in ["/mainnet", "/v1/mainnet", "/v2/mainnet"] {
            let (status, body) = get_versioned(&rest, &format!("{prefix}/programs/summary")).await;
            assert_eq!(status, StatusCode::OK, "{prefix}: {body}");
            assert_eq!(
                body,
                r#"{"height":1,"programs":[{"program_id":"aaa_summary.aleo","edition":0,"amendment_count":0},{"program_id":"credits.aleo","edition":0,"amendment_count":0}]}"#,
                "{prefix}"
            );
        }
    }

    #[tokio::test]
    async fn programs_summary_is_cached_per_height() {
        let rest = sample_rest().await;
        let first = rest.programs_summary_body().await.unwrap();
        let second = rest.programs_summary_body().await.unwrap();
        // The same allocation: the second request reused the cached body instead of rescanning.
        assert_eq!(first.as_ptr(), second.as_ptr());
    }

    #[tokio::test]
    async fn programs_summary_builds_once_for_concurrent_requests() {
        let rest = sample_rest().await;

        // Both requests miss the empty cache and wait for the permit, which is dropped after them.
        let permit = rest.programs_summary.acquire_build().await.unwrap();
        let (first, second, ()) = tokio::join!(
            biased;
            rest.programs_summary_body(),
            rest.programs_summary_body(),
            async { drop(permit) },
        );
        assert_eq!(first.unwrap().as_ptr(), second.unwrap().as_ptr());
    }

    #[tokio::test]
    async fn programs_summary_waiter_accepts_a_newer_build() {
        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let built = Bytes::from_static(b"built at height 1");

        // The request is polled first, so it sees height 0, misses the cache and waits for the
        // permit. Meanwhile another build finishes at height 1, and the ledger moves to height 2.
        let permit = rest.programs_summary.acquire_build().await.unwrap();
        let (body, ()) = tokio::join!(biased; rest.programs_summary_body(), async {
            advance(&ledger, &private_key, vec![]).await;
            rest.programs_summary.set(1, built.clone());
            advance(&ledger, &private_key, vec![]).await;
            drop(permit);
        });

        // The waiter returns the height-1 body instead of rebuilding.
        assert_eq!(body.unwrap(), built);
    }

    /// Posts `body` to `transaction/broadcast` on v2, with the given query string.
    async fn broadcast<C: ConsensusStorage<CurrentNetwork>>(
        rest: &Rest<CurrentNetwork, C, TestRouter<CurrentNetwork>>,
        query: &str,
        body: String,
    ) -> (StatusCode, http::HeaderMap, String) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/v2/mainnet/transaction/broadcast{query}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4130))));

        let response = rest.build_versioned_router(TEST_RPS).oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, headers, String::from_utf8_lossy(&body).to_string())
    }

    /// Returns the `code` of a v2 error body.
    fn error_code(body: &str) -> Option<String> {
        serde_json::from_str::<SerializedRestError>(body).ok()?.code
    }

    /// Returns a transaction that is not in the genesis ledger and whose proof cannot verify: the transitions
    /// of two genesis transactions under one proof.
    fn sample_unverifiable_transaction() -> Transaction<CurrentNetwork> {
        let genesis = sample_genesis_block::<CurrentNetwork>();
        let mut executions = genesis.transactions().iter().filter_map(|confirmed| match confirmed.transaction() {
            Transaction::Execute(_, _, execution, _) => Some(execution.clone()),
            _ => None,
        });
        let (first, second) = (executions.next().unwrap(), executions.next().unwrap());
        let transitions = first.transitions().chain(second.transitions()).cloned().collect::<Vec<_>>();
        let execution =
            Execution::from(transitions.into_iter(), first.inclusion_root(), first.proof().cloned()).unwrap();
        Transaction::from_execution(execution, None).unwrap()
    }

    /// Returns the transitions of a genesis execution under a global state root that the ledger does not contain.
    fn sample_transaction_with_unknown_state_root() -> Transaction<CurrentNetwork> {
        // Not `1field`, which is the global state root of the genesis block under `dev-network`.
        let state_root = InclusionRoot::State(Field::<CurrentNetwork>::from_u64(2).into());
        transaction_with_root(&sample_genesis_block::<CurrentNetwork>(), state_root)
    }

    /// Returns the transitions of an execution of `block` under the given root.
    fn transaction_with_root(
        block: &Block<CurrentNetwork>,
        root: InclusionRoot<CurrentNetwork>,
    ) -> Transaction<CurrentNetwork> {
        let execution = block
            .transactions()
            .iter()
            .find_map(|confirmed| match confirmed.transaction() {
                Transaction::Execute(_, _, execution, _) => Some(execution.clone()),
                _ => None,
            })
            .unwrap();
        let execution = Execution::from(execution.transitions().cloned(), root, execution.proof().cloned()).unwrap();
        Transaction::from_execution(execution, None).unwrap()
    }

    #[tokio::test]
    async fn broadcasting_an_accepted_transaction_is_an_idempotent_success() {
        let rest = sample_rest().await;
        let genesis = sample_genesis_block::<CurrentNetwork>();
        let transaction = genesis.transactions().iter().next().unwrap().transaction().clone();

        // `check_transaction=false` is ignored, so it gets the same answer.
        for query in ["", "?check_transaction=true", "?check_transaction=false"] {
            let (status, headers, body) = broadcast(&rest, query, serde_json::to_string(&transaction).unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{query}: {body}");
            assert_eq!(headers.get(routes::ADMISSION).unwrap(), "in_ledger", "{query}");
            let id: <CurrentNetwork as Network>::TransactionID = serde_json::from_str(&body).unwrap();
            assert_eq!(id, transaction.id(), "{query}");
        }
    }

    #[tokio::test]
    async fn broadcasting_an_invalid_transaction_is_unprocessable_even_without_check_transaction() {
        let rest = sample_rest().await;
        let transaction = sample_unverifiable_transaction();

        for query in ["", "?check_transaction=false"] {
            let (status, headers, body) = broadcast(&rest, query, serde_json::to_string(&transaction).unwrap()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{query}: {body}");
            assert_eq!(error_code(&body).as_deref(), Some(codes::INVALID_TRANSACTION), "{query}: {body}");
            // Verification rejected it; it was not merely a body that failed to deserialize.
            let message = serde_json::from_str::<SerializedRestError>(&body).unwrap().message;
            assert_eq!(message, "Invalid transaction", "{query}: {body}");
            assert!(headers.get(routes::ADMISSION).is_none(), "{query}");
        }
    }

    #[tokio::test]
    async fn broadcasting_waits_for_an_unknown_state_root_then_rejects_the_transaction() {
        let rest = sample_rest().await;
        let transaction = sample_transaction_with_unknown_state_root();

        let start = std::time::Instant::now();
        let (status, _, body) = broadcast(&rest, "", serde_json::to_string(&transaction).unwrap()).await;
        assert!(start.elapsed() >= routes::STATE_ROOT_WAIT);
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::INVALID_TRANSACTION), "{body}");
        assert!(body.contains("refers to a global state root that this node does not know"), "{body}");
    }

    /// Before `ConsensusVersion::V25`, a transaction with a record commitments root is rejected without a wait: the
    /// next block does not accept the kind of its root.
    #[tokio::test]
    async fn broadcasting_a_root_of_the_wrong_kind_is_rejected_without_a_wait() {
        let rest = sample_rest().await;
        let root = InclusionRoot::Commitments(Field::<CurrentNetwork>::from_u64(2).into());
        let transaction = transaction_with_root(&sample_genesis_block::<CurrentNetwork>(), root);

        for query in ["", "?check_transaction=true"] {
            let start = std::time::Instant::now();
            let (status, headers, body) = broadcast(&rest, query, serde_json::to_string(&transaction).unwrap()).await;
            assert!(start.elapsed() < routes::STATE_ROOT_WAIT, "{query}: the broadcast waited for a root");
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{query}: {body}");
            assert_eq!(error_code(&body).as_deref(), Some(codes::INVALID_TRANSACTION), "{query}: {body}");
            assert!(body.contains("has a root of a kind that the next block does not accept"), "{query}: {body}");
            assert!(!body.contains("does not know"), "{query}: {body}");
            assert!(headers.get(routes::ADMISSION).is_none(), "{query}");
            assert!(headers.get(RETRY_AFTER).is_none(), "{query}");
        }
    }

    /// The kind of a root is judged for the next block. A record commitments root is rejected without a wait while
    /// the next block is below `ConsensusVersion::V25`. Once the next block is the first of that version, the route
    /// waits for the root as for any root that this node does not know.
    #[cfg(feature = "dev-network")]
    #[tokio::test]
    async fn a_commitments_root_is_of_the_wrong_kind_until_the_next_block_is_of_v25() {
        use snarkvm::prelude::ConsensusVersion;

        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let root = InclusionRoot::Commitments(Field::<CurrentNetwork>::from_u64(2).into());
        let body = serde_json::to_string(&transaction_with_root(&sample_genesis_committee().1, root)).unwrap();
        let v25_height = CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap();

        // The next block is the last one below `ConsensusVersion::V25`.
        while ledger.latest_height() + 2 < v25_height {
            advance(&ledger, &private_key, vec![]).await;
        }
        let start = std::time::Instant::now();
        let (status, _, text) = broadcast(&rest, "", body.clone()).await;
        assert!(start.elapsed() < routes::STATE_ROOT_WAIT, "the broadcast waited for a root");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
        assert!(text.contains("has a root of a kind that the next block does not accept"), "{text}");

        // The next block is the first one of `ConsensusVersion::V25`.
        advance(&ledger, &private_key, vec![]).await;
        assert_eq!(ledger.latest_height() + 1, v25_height);
        let start = std::time::Instant::now();
        let (status, _, text) = broadcast(&rest, "", body).await;
        assert!(start.elapsed() >= routes::STATE_ROOT_WAIT, "the broadcast did not wait for the root");
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
        assert!(text.contains("refers to a global state root that this node does not know"), "{text}");
    }

    /// Returns a RocksDB ledger whose next block is the first of `ConsensusVersion::V25`, and whose record
    /// commitments tree is behind until `release_commitments_build`.
    #[cfg(feature = "dev-network")]
    fn sample_ledger_with_commitments_tree_behind() -> Ledger<CurrentNetwork, ConsensusDB<CurrentNetwork>> {
        use snarkvm::{
            ledger::store::{BlockMetadataKey, BlockStorage, helpers::Map},
            prelude::ConsensusVersion,
        };

        let rng = &mut TestRng::default();
        let (private_keys, genesis) = sample_genesis_committee();
        let storage_mode = StorageMode::new_test(None);

        let ledger = Ledger::<_, ConsensusDB<_>>::load(genesis.clone(), storage_mode.clone()).unwrap();
        let mut next_block =
            || ledger.prepare_advance_to_next_beacon_block(&private_keys[0], vec![], vec![], vec![], rng).unwrap();
        while ledger.latest_height() + 1 < CurrentNetwork::CONSENSUS_HEIGHT(ConsensusVersion::V25).unwrap() {
            ledger.advance_to_next_block(&next_block()).unwrap();
        }
        let next_block = next_block();
        drop(ledger);

        // The build cannot end while a block is between its insert and its commit. It can end before the insert
        // below, so this tries again until the insert comes first.
        for _ in 0..100 {
            // Without the watermark, the next load builds the tree from the first block.
            let storage = BlockDB::<CurrentNetwork>::open(storage_mode.clone()).unwrap();
            storage.block_metadata_map().remove(&BlockMetadataKey::CommitmentsTree).unwrap();
            drop(storage);

            let ledger = Ledger::<_, ConsensusDB<_>>::load(genesis.clone(), storage_mode.clone()).unwrap();
            let block_store = ledger.vm().block_store();
            block_store.pause_atomic_writes().unwrap();
            block_store.insert_deferring_block_tree(&next_block).unwrap();
            if !block_store.commitments_progress().unwrap().ready {
                return ledger;
            }
            release_commitments_build(&ledger);
        }
        panic!("the build of the record commitments tree always ended before the insert");
    }

    /// Discards the block that `sample_ledger_with_commitments_tree_behind` inserted, so that the build of the
    /// record commitments tree can end.
    #[cfg(feature = "dev-network")]
    fn release_commitments_build(ledger: &Ledger<CurrentNetwork, ConsensusDB<CurrentNetwork>>) {
        let block_store = ledger.vm().block_store();
        block_store.abort_atomic();
        block_store.discard_prepared_block_tree();
        block_store.unpause_atomic_writes::<true>().unwrap();
    }

    /// While the record commitments tree is behind, a transaction whose root needs the tree gets a `503` at once.
    #[cfg(feature = "dev-network")]
    #[tokio::test(flavor = "multi_thread")]
    async fn transaction_broadcast_is_unavailable_while_the_commitments_tree_is_behind() {
        // Ledger and VM calls panic in an async context.
        let (ledger, transaction) = tokio::task::spawn_blocking(|| {
            let ledger = sample_ledger_with_commitments_tree_behind();
            // The next block accepts a record commitments root, so the lookup asks the tree for an anchor.
            let root = InclusionRoot::Commitments(Field::<CurrentNetwork>::from_u64(2).into());
            let transaction = transaction_with_root(&ledger.get_block(0).unwrap(), root);
            (ledger, transaction)
        })
        .await
        .expect("the ledger task panicked");
        let rest = sample_rest_with(ledger.clone()).await;

        let start = std::time::Instant::now();
        let (status, headers, body) = broadcast(&rest, "", serde_json::to_string(&transaction).unwrap()).await;
        assert!(start.elapsed() < routes::STATE_ROOT_WAIT, "the broadcast waited for a root");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("The record commitments tree is still being built"), "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::COMMITMENTS_TREE_BEHIND), "{body}");
        assert!(headers.get(RETRY_AFTER).is_none());

        tokio::task::spawn_blocking(move || release_commitments_build(&ledger)).await.expect("the release panicked");
    }

    #[tokio::test]
    async fn a_broadcast_takes_a_place_in_the_verification_queue_before_it_waits_for_a_state_root() {
        let rest = sample_rest().await;
        let transaction = sample_transaction_with_unknown_state_root();

        // Fill the queue of the execution lane.
        let queued = rest.verification_slots.executions.queued.available_permits();
        let _held: Vec<_> =
            (0..queued).map(|_| rest.verification_slots.executions.queued.try_acquire().unwrap()).collect();

        let start = std::time::Instant::now();
        let (status, _, body) = broadcast(&rest, "", serde_json::to_string(&transaction).unwrap()).await;
        assert!(start.elapsed() < routes::STATE_ROOT_WAIT, "the broadcast waited before it was rejected");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::VERIFICATION_BUSY), "{body}");
    }

    #[tokio::test]
    async fn a_broadcast_that_a_block_takes_while_it_waits_is_answered_from_the_ledger() {
        use snarkvm::prelude::{Address, Identifier, Literal, Plaintext, ProgramID, U64, Value};

        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        // A transfer that leaves its payer less than its fee, so that its fee check fails once a block takes it.
        let transaction = {
            let ledger = ledger.clone();
            tokio::task::spawn_blocking(move || {
                let rng = &mut TestRng::default();
                let payer = Address::try_from(&private_key).unwrap();
                let recipient = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
                let credits = ProgramID::<CurrentNetwork>::from_str("credits.aleo").unwrap();
                let account = Identifier::<CurrentNetwork>::from_str("account").unwrap();
                let key = Plaintext::<CurrentNetwork>::from_str(&payer.to_string()).unwrap();
                let balance = match ledger.vm().finalize_store().get_value_confirmed(credits, account, &key).unwrap() {
                    Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => *balance,
                    other => panic!("the payer has no public balance: {other:?}"),
                };
                let mut transfer = |amount: u64| {
                    let inputs =
                        [Value::from(Literal::Address(recipient)), Value::from(Literal::U64(U64::new(amount)))];
                    let locator = ("credits.aleo", "transfer_public");
                    ledger.vm().execute(&private_key, locator, inputs.into_iter(), None, 0, None, rng).unwrap()
                };
                let fee = *transfer(1).fee_amount().unwrap();
                transfer(balance - fee - fee / 2)
            })
            .await
            .expect("the ledger task panicked")
        };

        // Hold the only concurrent slot, so the broadcast waits for it in the queue.
        let held = rest.verification_slots.executions.acquire().await.unwrap();
        let queued = rest.verification_slots.executions.queued.available_permits();
        let pending = tokio::spawn({
            let (rest, body) = (rest.clone(), serde_json::to_string(&transaction).unwrap());
            async move { broadcast(&rest, "", body).await }
        });
        tokio::time::timeout(Duration::from_secs(60), async {
            while rest.verification_slots.executions.queued.available_permits() != queued - 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the broadcast never queued");

        // A block takes the transaction, then the check runs.
        advance(&ledger, &private_key, vec![transaction.clone()]).await;
        drop(held);
        let (status, headers, body) = pending.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(headers.get(routes::ADMISSION).unwrap(), "in_ledger");
    }

    /// A resend of a transaction that a block rejected or aborted is a conflict: a rejected execution gets
    /// `already_rejected`, and an aborted one `already_aborted`. A resend of an accepted one is answered from the
    /// ledger. A later block that aborts the ID of any of the three changes none of the answers.
    #[tokio::test]
    async fn broadcasting_a_rejected_or_aborted_transaction_is_a_conflict() {
        use snarkvm::prelude::{Address, Identifier, Literal, Plaintext, ProgramID, U64, Value};

        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let [accepted, rejected, aborted] = {
            let ledger = ledger.clone();
            tokio::task::spawn_blocking(move || {
                let rng = &mut TestRng::default();
                let payer = Address::try_from(&private_key).unwrap();
                let recipient = Address::try_from(PrivateKey::<CurrentNetwork>::new(rng).unwrap()).unwrap();
                let credits = ProgramID::<CurrentNetwork>::from_str("credits.aleo").unwrap();
                let account = Identifier::<CurrentNetwork>::from_str("account").unwrap();
                let key = Plaintext::<CurrentNetwork>::from_str(&payer.to_string()).unwrap();
                let balance = match ledger.vm().finalize_store().get_value_confirmed(credits, account, &key).unwrap() {
                    Some(Value::Plaintext(Plaintext::Literal(Literal::U64(balance), _))) => *balance,
                    other => panic!("the payer has no public balance: {other:?}"),
                };
                let mut transfer = |amount: u64, priority_fee: u64| {
                    let inputs =
                        [Value::from(Literal::Address(recipient)), Value::from(Literal::U64(U64::new(amount)))];
                    let locator = ("credits.aleo", "transfer_public");
                    ledger
                        .vm()
                        .execute(&private_key, locator, inputs.into_iter(), None, priority_fee, None, rng)
                        .unwrap()
                };
                // A transfer of more than the balance fails in its finalize, so the block rejects it and charges its
                // fee. A fee of more than the balance cannot be paid, so the block aborts its transaction.
                [transfer(1, 0), transfer(balance + 1, 0), transfer(1, balance + 1)]
            })
            .await
            .expect("the ledger task panicked")
        };
        // Block 1 accepts, rejects and aborts. Block 2 gets the same transactions and aborts each of them, as the
        // ledger holds their IDs.
        for height in 1..=2 {
            advance(&ledger, &private_key, vec![accepted.clone(), rejected.clone(), aborted.clone()]).await;
            if height == 2 {
                let block = ledger.get_block(height).unwrap();
                for transaction in [&accepted, &rejected, &aborted] {
                    assert!(block.aborted_transaction_ids().contains(&transaction.id()));
                }
            }

            let (status, headers, body) = broadcast(&rest, "", serde_json::to_string(&accepted).unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(headers.get(routes::ADMISSION).unwrap(), "in_ledger");
            for (transaction, code) in [(&rejected, codes::ALREADY_REJECTED), (&aborted, codes::ALREADY_ABORTED)] {
                let (status, headers, body) = broadcast(&rest, "", serde_json::to_string(transaction).unwrap()).await;
                assert_eq!(status, StatusCode::CONFLICT, "{body}");
                assert_eq!(error_code(&body).as_deref(), Some(code), "{body}");
                assert!(body.contains(" in block 1 "), "{body}");
                assert!(headers.get(routes::ADMISSION).is_none());
            }
        }
    }

    #[tokio::test]
    async fn a_broadcast_runs_to_the_end_after_its_client_disconnects() {
        let rest = sample_rest().await;
        let queued = rest.verification_slots.executions.queued.available_permits();
        let wait_for_queued = |permits: usize| {
            let rest = rest.clone();
            tokio::time::timeout(Duration::from_secs(120), async move {
                while rest.verification_slots.executions.queued.available_permits() != permits {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        };

        // Hold the only concurrent permit, so the broadcast queues for it.
        let held = rest.verification_slots.executions.acquire().await.unwrap();
        let body = serde_json::to_string(&sample_unverifiable_transaction()).unwrap();
        let client = tokio::spawn({
            let rest = rest.clone();
            async move { broadcast(&rest, "", body).await }
        });
        wait_for_queued(queued - 2).await.expect("the broadcast never queued to verify");

        // The client disconnects, but the broadcast stays queued.
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(rest.verification_slots.executions.queued.available_permits(), queued - 2);

        // It verifies, and then gives its permit back.
        drop(held);
        wait_for_queued(queued).await.expect("the broadcast did not finish after its client disconnected");
    }

    #[tokio::test]
    async fn a_broadcast_is_admitted_on_its_fee() {
        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let transaction = tokio::task::spawn_blocking(move || {
            let rng = &mut TestRng::default();
            let inputs = [
                Value::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap(),
                Value::from_str("1u64").unwrap(),
            ];
            let valid = ledger
                .vm()
                .execute(&private_key, ("credits.aleo", "transfer_public"), inputs.into_iter(), None, 0, None, rng)
                .unwrap();
            // The proof of a genesis execution: the fee stays valid, and the execution proof cannot verify.
            let proof = ledger
                .get_block(0)
                .unwrap()
                .transactions()
                .iter()
                .find_map(|confirmed| {
                    confirmed.transaction().execution().and_then(|execution| execution.proof().cloned())
                })
                .unwrap();
            let execution = valid.execution().unwrap();
            let execution =
                Execution::from(execution.transitions().cloned(), execution.inclusion_root(), Some(proof)).unwrap();
            let transaction = Transaction::from_execution(execution, valid.fee_transition()).unwrap();
            assert!(ledger.check_transaction_basic(&transaction, None, rng).is_err());
            transaction
        })
        .await
        .expect("the transaction task panicked");

        // The fee check passes, and the test client has no peer to relay to.
        let (status, _, body) = broadcast(&rest, "", serde_json::to_string(&transaction).unwrap()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::NO_PEERS), "{body}");
    }

    #[tokio::test]
    async fn broadcasting_a_malformed_body_is_a_bad_request_with_a_code() {
        let rest = sample_rest().await;
        let (status, _, body) = broadcast(&rest, "", "{ not json".to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_code(&body).as_deref(), Some(codes::MALFORMED_BODY), "{body}");
    }

    #[tokio::test]
    async fn a_client_with_no_peers_reaches_none() {
        let rest = sample_rest().await;
        let genesis = sample_genesis_block::<CurrentNetwork>();
        let transaction = genesis.transactions().iter().next().unwrap().transaction().clone();
        let message = Message::UnconfirmedTransaction(UnconfirmedTransaction {
            transaction_id: transaction.id(),
            transaction: Data::Object(transaction),
        });
        assert!(rest.routing.propagate_submission(message).is_empty());
    }

    #[tokio::test]
    async fn browser_clients_can_read_retry_after() {
        let rest = sample_rest().await;
        let request = Request::builder()
            .method(Method::GET)
            .uri("/v2/mainnet/block/height/latest")
            .header("origin", "https://wallet.example")
            .body(Body::empty())
            .unwrap();
        let response = rest.build_versioned_router(TEST_RPS).oneshot(request).await.unwrap();
        let exposed = response.headers().get("access-control-expose-headers").unwrap().to_str().unwrap().to_lowercase();
        assert!(exposed.split(',').any(|header| header.trim() == "retry-after"), "{exposed}");
    }

    #[tokio::test]
    async fn a_relay_succeeds_once_one_write_succeeds() {
        use tokio::sync::oneshot;
        let timeout = Duration::from_millis(200);

        assert!(!routes::any_write_succeeds(vec![], timeout).await);

        // A failed write and a dropped one.
        let (failed, failed_rx) = oneshot::channel();
        let (dropped, dropped_rx) = oneshot::channel::<std::io::Result<()>>();
        failed.send(Err(std::io::Error::other("the peer disconnected"))).unwrap();
        drop(dropped);
        assert!(!routes::any_write_succeeds(vec![failed_rx, dropped_rx], timeout).await);

        // A write that never finishes, and one that succeeds.
        let (_pending, pending_rx) = oneshot::channel();
        let (written, written_rx) = oneshot::channel();
        written.send(Ok(())).unwrap();
        assert!(routes::any_write_succeeds(vec![pending_rx, written_rx], timeout).await);

        // A write that never finishes.
        let (_pending, pending_rx) = oneshot::channel();
        assert!(!routes::any_write_succeeds(vec![pending_rx], timeout).await);
    }

    #[tokio::test]
    async fn program_history_batch_accepts_composite_keys() {
        let rest = sample_rest().await;
        let (status, body) = get(
            &rest,
            "/program/credits.aleo/mapping/bonded/history/0?keys=%5B1u8%2C%202u8%5D&keys=%7Bfirst%3A%201u8%2C%20second%3A%202u8%7D",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("No program history"), "{body}");
    }

    #[tokio::test]
    async fn program_history_page_requires_history() {
        let rest = sample_rest().await;
        let (status, body) = get(&rest, "/program/credits.aleo/mapping/bonded/history/0/all").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("No program history"), "{body}");
    }

    #[tokio::test]
    async fn program_history_page_rejects_invalid_queries() {
        let rest = sample_rest().await;
        for query in [
            "limit=0",
            "limit=1025",
            "limit=abc",
            "limit=-1",
            "limit=99999999999999999999999999",
            "limit=%2B5",
            "limit=1&limit=2",
            "after=not_a_plaintext",
            "after=1u8&after=2u8",
        ] {
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/bonded/history/0/all?{query}")).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{query}: {body}");
        }
    }

    #[tokio::test]
    async fn program_history_page_serves_every_entry() {
        let rest = sample_rest().await;
        let program_id = ProgramID::<CurrentNetwork>::from_str("credits.aleo").unwrap();
        let mapping = Identifier::<CurrentNetwork>::from_str("committee").unwrap();
        let store = rest.ledger.vm().finalize_store();
        store.configure_history(vec![program_id], false).unwrap();
        store.prepare_history_baseline(0).unwrap();

        let mut expected: Vec<_> = store
            .get_mapping_confirmed(program_id, mapping)
            .unwrap()
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        expected.sort();
        assert!(expected.len() > 1);

        let pages = read_history_pages(&rest, "credits.aleo", "committee", 0).await;
        assert!(pages.iter().all(|page| page.len() <= 1), "{pages:?}");
        let mut found: Vec<_> = pages.into_iter().flatten().collect();
        found.sort();
        assert_eq!(found, expected);

        let (status, body) = get(&rest, "/program/credits.aleo/mapping/missing/history/0/all").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("No mapping"), "{body}");
    }

    /// Reads a mapping at a height one key for each page, and returns the entries of each page.
    /// Every page but the last names a key to resume after.
    async fn read_history_pages(
        rest: &CurrentRest,
        program: &str,
        mapping: &str,
        height: u32,
    ) -> Vec<Vec<(String, String)>> {
        let mut pages = Vec::new();
        let mut query = String::from("limit=1");
        loop {
            let (status, body) =
                get(rest, &format!("/program/{program}/mapping/{mapping}/history/{height}/all?{query}")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let page: serde_json::Value = serde_json::from_str(&body).unwrap();
            let entry = |entry: &serde_json::Value| {
                (entry["key"].as_str().unwrap().to_string(), entry["value"].as_str().unwrap().to_string())
            };
            pages.push(page["entries"].as_array().unwrap().iter().map(entry).collect());
            match page["next"].as_str() {
                // The key of a struct or an array holds spaces, line breaks, braces and commas.
                Some(next) => {
                    let after: String = next.bytes().map(|byte| format!("%{byte:02X}")).collect();
                    query = format!("limit=1&after={after}");
                }
                None => return pages,
            }
        }
    }

    #[tokio::test]
    async fn program_history_page_serves_the_state_at_each_height() {
        let rest = sample_rest().await;
        let program_id = ProgramID::<CurrentNetwork>::from_str("hello.aleo").unwrap();
        let mapping = Identifier::<CurrentNetwork>::from_str("records").unwrap();
        let key = |key: &str| Plaintext::<CurrentNetwork>::from_str(key).unwrap();
        let value = |value: &str| Value::<CurrentNetwork>::from_str(value).unwrap();
        let store = rest.ledger.vm().finalize_store();
        store.configure_history(vec![program_id], false).unwrap();
        store.prepare_history_baseline(0).unwrap();

        // Block 1 creates the mapping with three keys.
        store.start_atomic();
        store.initialize_mapping(program_id, mapping).unwrap();
        store.insert_key_value(program_id, mapping, key("0u8"), value("10u64")).unwrap();
        store.insert_key_value(program_id, mapping, key("1u8"), value("11u64")).unwrap();
        store.insert_key_value(program_id, mapping, key("3u8"), value("13u64")).unwrap();
        store.record_program_history(1).unwrap();
        store.finish_atomic().unwrap();

        // Block 2 updates one key, removes one key and inserts a key between two stored keys.
        store.start_atomic();
        store.update_key_value(program_id, mapping, key("0u8"), value("20u64")).unwrap();
        store.remove_key_value(program_id, mapping, &key("1u8")).unwrap();
        store.insert_key_value(program_id, mapping, key("2u8"), value("22u64")).unwrap();
        store.record_program_history(2).unwrap();
        store.finish_atomic().unwrap();

        let entry = |key: &str, value: &str| vec![(key.to_string(), value.to_string())];
        // The page for `2u8` is empty at block 1, because block 2 inserts that key. The read continues after it.
        assert_eq!(read_history_pages(&rest, "hello.aleo", "records", 1).await, vec![
            entry("0u8", "10u64"),
            entry("1u8", "11u64"),
            vec![],
            entry("3u8", "13u64"),
        ]);
        // The page for `1u8` is empty at block 2, because block 2 removes that key.
        assert_eq!(read_history_pages(&rest, "hello.aleo", "records", 2).await, vec![
            entry("0u8", "20u64"),
            vec![],
            entry("2u8", "22u64"),
            entry("3u8", "13u64"),
        ]);

        // The history of the program starts at block 1.
        let (status, body) = get(&rest, "/program/hello.aleo/mapping/records/history/0/all").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("No program history"), "{body}");
    }

    #[tokio::test]
    async fn program_history_page_resumes_after_struct_and_array_keys() {
        let rest = sample_rest().await;
        let program_id = ProgramID::<CurrentNetwork>::from_str("hello.aleo").unwrap();
        let mapping = Identifier::<CurrentNetwork>::from_str("records").unwrap();
        let store = rest.ledger.vm().finalize_store();
        store.configure_history(vec![program_id], false).unwrap();
        store.prepare_history_baseline(0).unwrap();

        let keys = ["{ owner: 1u8, id: 2field }", "{ owner: 1u8, id: 3field }", "[1u8, 2u8]", "[3u8, 4u8]", "5u8"];
        let mut expected = Vec::with_capacity(keys.len());
        store.start_atomic();
        store.initialize_mapping(program_id, mapping).unwrap();
        for (index, key) in keys.into_iter().enumerate() {
            let key = Plaintext::<CurrentNetwork>::from_str(key).unwrap();
            let value = Value::<CurrentNetwork>::from_str(&format!("{index}u64")).unwrap();
            expected.push((key.to_string(), value.to_string()));
            store.insert_key_value(program_id, mapping, key, value).unwrap();
        }
        store.record_program_history(1).unwrap();
        store.finish_atomic().unwrap();
        expected.sort();
        // The display of a struct key spans more than one line.
        assert!(expected.iter().any(|(key, _)| key.contains('\n')));

        let pages = read_history_pages(&rest, "hello.aleo", "records", 1).await;
        assert!(pages.iter().all(|page| page.len() <= 1), "{pages:?}");
        let mut found: Vec<_> = pages.into_iter().flatten().collect();
        found.sort();
        assert_eq!(found, expected);
    }

    #[tokio::test]
    async fn program_history_batch_validates_each_query_key() {
        let rest = sample_rest().await;
        for (query, expected) in [
            ("", "No keys provided"),
            ("?keys=", "Invalid key at index 0"),
            ("?keys=1u8&keys=2u8%5D", "Invalid key at index 1: 2u8]"),
        ] {
            let (status, body) = get(&rest, &format!("/program/credits.aleo/mapping/bonded/history/0{query}")).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(body.contains(expected), "{body}");
        }
        let query = std::iter::repeat_n("keys=1u8", 129).collect::<Vec<_>>().join("&");
        let (status, body) = get(&rest, &format!("/program/credits.aleo/mapping/bonded/history/0?{query}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("Too many keys provided"), "{body}");
    }

    #[tokio::test]
    async fn program_history_routes_serve_recorded_values() {
        use snarkvm::prelude::{Address, Identifier, Plaintext, ProgramID, Value};
        type Recorded = Vec<Option<Value<CurrentNetwork>>>;

        /// Selects the recorded programs and prepares the baseline at the ledger tip.
        async fn record(
            ledger: &Ledger<CurrentNetwork, ConsensusMemory<CurrentNetwork>>,
            programs: Vec<ProgramID<CurrentNetwork>>,
        ) {
            let ledger = ledger.clone();
            tokio::task::spawn_blocking(move || {
                let store = ledger.vm().finalize_store();
                store.configure_history(programs, false).unwrap();
                store.prepare_history_baseline(ledger.latest_height()).unwrap();
            })
            .await
            .expect("the ledger task panicked");
        }

        let (ledger, private_key) = funded_ledger().await;
        let rest = sample_rest_with(ledger.clone()).await;
        let credits = ProgramID::<CurrentNetwork>::from_str("credits.aleo").unwrap();
        let mapping = Identifier::<CurrentNetwork>::from_str("bonded").unwrap();
        let key = Plaintext::<CurrentNetwork>::from_str(&Address::try_from(&private_key).unwrap().to_string()).unwrap();
        // The latest value of the key, which is its value at the latest height.
        let latest = |recorded: &mut Recorded| {
            recorded.push(ledger.vm().finalize_store().get_value_confirmed(credits, mapping, &key).unwrap());
        };

        // Record blocks 0 and 1, skip block 2, then record blocks 3 and 4.
        let mut recorded = Recorded::new();
        record(&ledger, vec![credits]).await;
        latest(&mut recorded);
        advance(&ledger, &private_key, vec![]).await;
        latest(&mut recorded);
        record(&ledger, vec![]).await;
        advance(&ledger, &private_key, vec![]).await;
        latest(&mut recorded);
        advance(&ledger, &private_key, vec![]).await;
        record(&ledger, vec![credits]).await;
        latest(&mut recorded);
        advance(&ledger, &private_key, vec![]).await;
        latest(&mut recorded);
        assert!(recorded.iter().all(Option::is_some), "the genesis committee member is bonded");
        assert_ne!(recorded[0], recorded[1], "a block reward changes the bonded amount");

        let (status, body) = get(&rest, "/program/credits.aleo/history/ranges").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, "[[0,1],[3,4]]");

        for height in [0, 1, 3, 4] {
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/bonded/{key}/history/{height}")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, serde_json::to_string(&recorded[height]).unwrap(), "block {height}");
        }

        // A covered height answers `null` for a key that the mapping does not hold.
        let absent = Address::<CurrentNetwork>::try_from(&PrivateKey::new(&mut TestRng::default()).unwrap()).unwrap();
        let (status, body) = get(&rest, &format!("/program/credits.aleo/mapping/bonded/{absent}/history/1")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, "null");

        // The batch route keeps the order and the spelling of the requested keys.
        let (status, body) =
            get(&rest, &format!("/program/credits.aleo/mapping/bonded/history/1?keys={absent}&keys={key}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let expected = serde_json::json!([
            { "key": absent.to_string(), "value": null },
            { "key": key.to_string(), "value": recorded[1] },
        ]);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap(), expected);

        // Block 2 was not recorded.
        for uri in [
            format!("/program/credits.aleo/mapping/bonded/{key}/history/2"),
            format!("/program/credits.aleo/mapping/bonded/history/2?keys={key}"),
        ] {
            let (status, body) = get(&rest, &uri).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("No program history"), "{body}");
        }

        let (status, body) = get(&rest, &format!("/program/credits.aleo/mapping/absent/{key}/history/1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("No mapping"), "{body}");
    }

    /// The routes of the removed `history` feature, in history compatibility mode.
    mod history_compat {
        use super::*;
        use crate::history_compat::fixtures;

        /// A stand-in for the upstream historical API: serves the block-1,000,000 fixtures at every
        /// height for the mappings it has, and for `withdraw` the 500 that the real upstream answers
        /// for a height it has no snapshot of.
        async fn spawn_upstream() -> String {
            async fn snapshot(Path((_height, mapping)): Path<(u32, String)>) -> (StatusCode, &'static str) {
                match mapping.as_str() {
                    "unbonding" => (StatusCode::OK, fixtures::UNBONDING),
                    "bonded" => (StatusCode::OK, fixtures::BONDED),
                    "stakingrewards" => (StatusCode::OK, fixtures::STAKING_REWARDS),
                    "metadata" => (StatusCode::OK, fixtures::METADATA),
                    _ => (StatusCode::INTERNAL_SERVER_ERROR, fixtures::MISSING),
                }
            }
            let app =
                axum::Router::new().route("/mainnet/block/{height}/history/{mapping}", axum::routing::get(snapshot));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            format!("http://{address}")
        }

        /// A `Rest` in history compatibility mode against the stub upstream.
        async fn sample_compat_rest() -> CurrentRest {
            let mut rest = sample_rest().await;
            rest.history_compat = Some(Arc::new(HistoryCompat::new(&spawn_upstream().await, "mainnet").unwrap()));
            rest
        }

        const UNBONDING_STAKER: &str = "aleo1sdjqhlcm9qltpu74ek0vxewt52zsdmn6swmpjn6m0tp9xf57dvpq740r8j";
        const BONDED_STAKER: &str = "aleo1qy4qufq03wcph05fdf5aj09ez67vcmmlrzqf0zza352qwaq43gyqt3wdf6";
        const VALIDATOR: &str = "aleo1vfukg8ky2mhfprw63s0k0hl4vvd8573s6fkn8cv9y0ca6q27eq8qwdnxls";

        #[tokio::test]
        async fn history_serves_the_value_from_the_upstream_snapshot() {
            let rest = sample_compat_rest().await;
            // The test ledger is at height 0, so that is the one height the upstream is asked for.
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/unbonding/{UNBONDING_STAKER}/history/0")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            // The body is the value's plaintext string, as the removed feature returned it.
            let value: Option<String> = serde_json::from_str(&body).unwrap();
            assert_eq!(value.as_deref(), Some("{\n  microcredits: 10113730488u64,\n  height: 621255u32\n}"));
        }

        #[tokio::test]
        async fn history_answers_null_for_an_absent_key() {
            let rest = sample_compat_rest().await;
            // A key absent from the snapshot: e.g. an unbond that was claimed.
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/unbonding/{BONDED_STAKER}/history/0")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body.trim(), "null");
        }

        #[tokio::test]
        async fn history_is_served_regardless_of_the_node_height() {
            // The test ledger is at height 0; the upstream is the source of truth, so a height far
            // above the node's is answered from it all the same.
            let rest = sample_compat_rest().await;
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/unbonding/{UNBONDING_STAKER}/history/1000000"))
                    .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let value: Option<String> = serde_json::from_str(&body).unwrap();
            assert!(value.is_some());
            let (status, body) = get(&rest, &format!("/staking/rewards/{BONDED_STAKER}/1000000")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_ne!(body.trim(), "null");
        }

        #[tokio::test]
        async fn history_batch_serves_every_key_from_one_snapshot() {
            let rest = sample_compat_rest().await;
            let (status, body) = get(
                &rest,
                &format!("/program/credits.aleo/mapping/unbonding/history/0?keys={UNBONDING_STAKER},{BONDED_STAKER}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let values: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
            assert_eq!(values.len(), 2);
            assert_eq!(values[0]["key"], UNBONDING_STAKER);
            assert_eq!(values[0]["value"], "{\n  microcredits: 10113730488u64,\n  height: 621255u32\n}");
            assert_eq!(values[1]["key"], BONDED_STAKER);
            assert_eq!(values[1]["value"], serde_json::Value::Null);
        }

        #[tokio::test]
        async fn history_rejects_what_the_upstream_does_not_record() {
            let rest = sample_compat_rest().await;
            // A `credits.aleo` mapping the upstream has no snapshot of.
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/committee/{VALIDATOR}/history/0")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("credits.aleo/committee"), "{body}");
            // Another program.
            let (status, body) = get(&rest, "/program/other.aleo/mapping/bonded/1field/history/0").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("other.aleo/bonded"), "{body}");
            // A supported mapping for which the upstream has no snapshot at that height (which it
            // reports as a 500, not a 404).
            let (status, body) =
                get(&rest, &format!("/program/credits.aleo/mapping/withdraw/{VALIDATOR}/history/0")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("No snapshot of 'withdraw'"), "{body}");
            // A view at a past height.
            let (status, body) = request(&rest, Method::POST, "/program/credits.aleo/view/anything/0").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("latest height"), "{body}");
        }

        #[tokio::test]
        async fn staking_reward_joins_the_rewards_and_bonded_snapshots() {
            let rest = sample_compat_rest().await;
            let (status, body) = get(&rest, &format!("/staking/rewards/{BONDED_STAKER}/0")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            // `[validator, reward, new_stake]`, as the `history-staking-rewards` feature returned it.
            let reward: (String, u64, u64) = serde_json::from_str(&body).unwrap();
            assert_eq!(reward, (VALIDATOR.to_string(), 6477, 141_347_021_440));
            // A staker with no reward at that height.
            let (status, body) = get(&rest, &format!("/staking/rewards/{UNBONDING_STAKER}/0")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body.trim(), "null");
        }

        #[tokio::test]
        async fn history_routes_are_absent_without_compatibility_mode() {
            let rest = sample_rest().await;
            let (status, _) =
                get(&rest, &format!("/program/credits.aleo/mapping/unbonding/{UNBONDING_STAKER}/history/0")).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }
}
