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

use anyhow::{Error as AnyhowError, anyhow};
use axum::{
    extract::rejection::JsonRejection,
    http::{
        HeaderValue,
        StatusCode,
        header::{CONTENT_TYPE, RETRY_AFTER},
    },
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use snarkos_node_bft_ledger_service::{DeploymentsFrozen, ProofsDisabled};
use std::{fmt, time::Duration};

/// The machine-readable `code` values of `SerializedRestError`.
///
/// A code refines the status of the error it is sent with and never contradicts it. Clients branch
/// on the code, so a code, once released, keeps its name and meaning.
pub mod codes {
    /// 400: the request body is not valid JSON, or not of the expected shape.
    pub const MALFORMED_BODY: &str = "malformed_body";
    /// 400: the transaction exceeds the size limit.
    pub const TOO_LARGE: &str = "too_large";
    /// 409: the transaction is in the ledger as rejected. Resubmitting it cannot succeed.
    pub const ALREADY_REJECTED: &str = "already_rejected";
    /// 409: the transaction is in the ledger as aborted. Resubmitting it cannot succeed.
    pub const ALREADY_ABORTED: &str = "already_aborted";
    /// 422: the transaction failed verification.
    pub const INVALID_TRANSACTION: &str = "invalid_transaction";
    /// 422: the transaction is a deployment, and deployments are frozen by validator vote. Create the
    /// deployment transaction again once the freeze ends.
    pub const DEPLOYMENTS_FROZEN: &str = "deployments_frozen";
    /// 422: the transaction carries a proof (a deployment, an execution or a fee transaction), and the
    /// `varuna` proof system, which every proof is of, is disabled by validator vote. Send it again once
    /// validators have enabled `varuna`.
    pub const PROOFS_DISABLED: &str = "proofs_disabled";
    /// 429: too many verifications are in progress on this node.
    pub const VERIFICATION_BUSY: &str = "verification_busy";
    /// 429: a signature authorizes the fee, and its payer has another such transaction pending on this node.
    /// Retry after `Retry-After`, once the other transaction settles or expires.
    pub const PAYER_PENDING: &str = "payer_pending";
    /// 503: the node is syncing and cannot verify against the latest state.
    pub const NODE_SYNCING: &str = "node_syncing";
    /// 503: the node is still building its record commitments tree, and cannot read it.
    pub const COMMITMENTS_TREE_BEHIND: &str = "commitments_tree_behind";
    /// 503: the memory pool is full. Retry after `Retry-After`.
    pub const POOL_FULL: &str = "pool_full";
    /// 503: the node could not send the transaction to any peer.
    pub const NO_PEERS: &str = "no_peers";
}

/// An enum of error handlers for the REST API server.
#[derive(Debug)]
pub enum RestError {
    /// 400 Bad Request - Invalid input, malformed parameters, validation errors
    BadRequest(AnyhowError),
    /// 404 Not Found - Resource not found
    NotFound(AnyhowError),
    /// 409 Conflict - The request conflicts with the state of the ledger
    Conflict(AnyhowError),
    /// 410 Gone - Resource existed but this node no longer serves it (pruned)
    Gone(AnyhowError),
    /// 422 Unprocessable Entity - Business logic validation errors
    UnprocessableEntity(AnyhowError),
    /// 429 Too Many Requests - Rate limiting
    TooManyRequests(AnyhowError),
    /// 503 Service Unavailable - Temporary service issues (node syncing, feature unavailable)
    ServiceUnavailable(AnyhowError),
    /// 500 Internal Server Error - Actual server errors, unexpected failures
    InternalServerError(AnyhowError),
    /// One of the errors above, with a machine-readable code (see `codes`) and a `Retry-After`.
    Detailed { error: Box<RestError>, code: Option<&'static str>, retry_after: Option<Duration> },
}

/// The serialized REST error sent over the network.
#[derive(Debug, Serialize, Deserialize)]
pub struct SerializedRestError {
    pub message: String,
    pub error_type: String,
    /// A machine-readable refinement of `error_type`, from `codes`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub code: Option<String>,
    /// Does not include error chain in message if it is empty, and generates an empty error chain if none is given.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub chain: Vec<String>,
}

impl RestError {
    /// Create a BadRequest error
    pub fn bad_request(inner: anyhow::Error) -> Self {
        Self::BadRequest(inner)
    }

    /// Create a NotFound error
    pub fn not_found(inner: anyhow::Error) -> Self {
        Self::NotFound(inner)
    }

    /// Create a Conflict error
    pub fn conflict(inner: anyhow::Error) -> Self {
        Self::Conflict(inner)
    }

    /// Create a Gone error
    pub fn gone(inner: anyhow::Error) -> Self {
        Self::Gone(inner)
    }

    /// Create an UnprocessableEntity error
    pub fn unprocessable_entity(inner: anyhow::Error) -> Self {
        Self::UnprocessableEntity(inner)
    }

    /// Create a TooManyRequests error
    pub fn too_many_requests(inner: anyhow::Error) -> Self {
        Self::TooManyRequests(inner)
    }

    /// Create a ServiceUnavailable error
    pub fn service_unavailable(inner: anyhow::Error) -> Self {
        Self::ServiceUnavailable(inner)
    }

    /// Create an InternalServerError error
    pub fn internal_server_error(inner: anyhow::Error) -> Self {
        Self::InternalServerError(inner)
    }

    /// Attaches a machine-readable code from `codes`, replacing any previous one.
    pub fn with_code(self, code: &'static str) -> Self {
        match self {
            Self::Detailed { error, retry_after, .. } => Self::Detailed { error, code: Some(code), retry_after },
            error => Self::Detailed { error: Box::new(error), code: Some(code), retry_after: None },
        }
    }

    /// Attaches a `Retry-After` header, in whole seconds rounded up.
    pub fn with_retry_after(self, retry_after: Duration) -> Self {
        match self {
            Self::Detailed { error, code, .. } => Self::Detailed { error, code, retry_after: Some(retry_after) },
            error => Self::Detailed { error: Box::new(error), code: None, retry_after: Some(retry_after) },
        }
    }

    /// Returns the machine-readable code, if any.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Detailed { code, .. } => *code,
            _ => None,
        }
    }

    /// Returns the `Retry-After` delay, if any.
    fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Detailed { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// Returns the HTTP status and the `error_type` sent with it.
    fn status_and_type(&self) -> (StatusCode, &'static str) {
        match self {
            RestError::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            RestError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            RestError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            RestError::Gone(_) => (StatusCode::GONE, "gone"),
            RestError::UnprocessableEntity(_) => (StatusCode::UNPROCESSABLE_ENTITY, "unprocessable_entity"),
            RestError::TooManyRequests(_) => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            RestError::ServiceUnavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
            RestError::InternalServerError(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_server_error"),
            RestError::Detailed { error, .. } => error.status_and_type(),
        }
    }

    /// Returns the underlying error.
    fn inner(&self) -> &AnyhowError {
        match self {
            RestError::BadRequest(err)
            | RestError::NotFound(err)
            | RestError::Conflict(err)
            | RestError::Gone(err)
            | RestError::UnprocessableEntity(err)
            | RestError::TooManyRequests(err)
            | RestError::ServiceUnavailable(err)
            | RestError::InternalServerError(err) => err,
            RestError::Detailed { error, .. } => error.inner(),
        }
    }

    /// Extract the full chain of errors from the `anyhow::Error`.
    /// (excludes the top-level error)
    fn error_chain(error: &AnyhowError) -> Vec<String> {
        let mut chain = vec![];
        let mut source = error.source();
        while let Some(err) = source {
            chain.push(err.to_string());
            source = err.source();
        }
        chain
    }
}

impl IntoResponse for RestError {
    fn into_response(self) -> Response {
        let (status, error_type) = self.status_and_type();
        let (code, retry_after) = (self.code(), self.retry_after());
        let error = self.inner();

        // Convert to JSON and include the chain of causes (if any).
        let json_body = serde_json::to_string(&SerializedRestError {
            message: error.to_string(),
            error_type: error_type.to_string(),
            code: code.map(str::to_string),
            chain: Self::error_chain(error),
        })
        .unwrap_or_else(|err| format!("Failed to serialize error: {err}"));

        info!("Returning REST error: {json_body}");

        let mut response = Response::new(json_body.into());
        *response.status_mut() = status;
        response.headers_mut().insert(CONTENT_TYPE, "application/json".parse().unwrap());
        if let Some(retry_after) = retry_after {
            let seconds = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
            response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

impl fmt::Display for RestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.inner())
    }
}

impl PartialEq<StatusCode> for RestError {
    fn eq(&self, other: &StatusCode) -> bool {
        self.status_and_type().0 == *other
    }
}

impl From<anyhow::Error> for RestError {
    fn from(err: anyhow::Error) -> Self {
        // A deployment refused because deployments are frozen is a policy refusal, not a server error.
        if DeploymentsFrozen::is_in(&err) {
            return Self::UnprocessableEntity(err).with_code(codes::DEPLOYMENTS_FROZEN);
        }
        // So is a transaction refused because proofs are disabled.
        if ProofsDisabled::is_in(&err) {
            return Self::UnprocessableEntity(err).with_code(codes::PROOFS_DISABLED);
        }
        // Default to 500 Internal Server Error
        Self::InternalServerError(err)
    }
}

impl From<String> for RestError {
    fn from(msg: String) -> Self {
        // Default to 500 Internal Server Error
        Self::InternalServerError(anyhow::anyhow!(msg))
    }
}

impl From<&str> for RestError {
    fn from(msg: &str) -> Self {
        // Default to 500 Internal Server Error
        Self::InternalServerError(anyhow::anyhow!(msg.to_string()))
    }
}

/// Implement `From<JsonRejection>` for `RestError` to enable automatic conversion
impl From<JsonRejection> for RestError {
    fn from(rejection: JsonRejection) -> Self {
        let error = match rejection {
            JsonRejection::JsonDataError(err) => {
                RestError::bad_request(anyhow!(err).context("Invalid JSON data in request body"))
            }
            JsonRejection::JsonSyntaxError(err) => {
                RestError::bad_request(anyhow!(err).context("Invalid JSON syntax in request body"))
            }
            JsonRejection::MissingJsonContentType(_) => {
                RestError::bad_request(anyhow!("Content-Type must be `application/json`"))
            }
            JsonRejection::BytesRejection(err) => {
                RestError::bad_request(anyhow!(err).context("Failed to read request body"))
            }
            _ => RestError::bad_request(anyhow!("Invalid JSON request")),
        };
        error.with_code(codes::MALFORMED_BODY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn a_detailed_error_keeps_its_status_and_sends_its_code_and_retry_after() {
        let error = RestError::service_unavailable(anyhow!("full"))
            .with_code(codes::POOL_FULL)
            .with_retry_after(Duration::from_millis(1500));
        assert_eq!(error, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code(), Some(codes::POOL_FULL));

        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "2");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: SerializedRestError = serde_json::from_slice(&body).unwrap();
        assert_eq!(body.message, "full");
        assert_eq!(body.error_type, "service_unavailable");
        assert_eq!(body.code.as_deref(), Some(codes::POOL_FULL));
    }

    #[tokio::test]
    async fn a_plain_error_sends_no_code_field_and_no_retry_after() {
        let response = RestError::conflict(anyhow!("rejected")).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(response.headers().get(RETRY_AFTER).is_none());
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error_type"], "conflict");
        assert!(body.get("code").is_none(), "an error without a code should not send the field: {body}");
    }

    #[test]
    fn a_later_code_replaces_an_earlier_one() {
        let error = RestError::bad_request(anyhow!("bad")).with_code(codes::MALFORMED_BODY).with_code(codes::TOO_LARGE);
        assert_eq!(error.code(), Some(codes::TOO_LARGE));
        assert_eq!(error, StatusCode::BAD_REQUEST);
    }
}
