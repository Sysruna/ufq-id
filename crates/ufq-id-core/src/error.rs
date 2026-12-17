use serde::{Deserialize, Serialize};
use thiserror::Error;

/// RFC 9457 Problem Details payload (never contains secrets, seeds, or raw tokens).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resync_url: Option<String>,
}

#[derive(Debug, Error)]
pub enum UfqError {
    #[error("initial registration key has already been claimed")]
    AlreadyClaimed,

    #[error("identifier replay detected or signature verification failed")]
    ReplayOrInvalidSignature,

    #[error("time bucket or counter window out of sync")]
    WindowOutOfSync,

    #[error("policy guard denied access")]
    PolicyDenied,

    #[error("cryptographic operation failed")]
    CryptoFailure,

    #[error("engine has been destroyed")]
    Destroyed,

    #[error("invalid input parameter")]
    InvalidInput,
}

impl UfqError {
    pub fn to_problem_details(&self, instance: Option<String>) -> ProblemDetails {
        match self {
            UfqError::AlreadyClaimed => ProblemDetails {
                problem_type: "https://ufq-id.dev/problems/k-init-already-claimed".into(),
                title: "Conflict".into(),
                status: 409,
                detail: "Initial registration key has already been consumed.".into(),
                instance,
                resync_url: None,
            },
            UfqError::ReplayOrInvalidSignature => ProblemDetails {
                problem_type: "https://ufq-id.dev/problems/replay-or-invalid-signature".into(),
                title: "Unauthorized".into(),
                status: 401,
                detail: "Identifier is replayed, expired, or failed verification.".into(),
                instance,
                resync_url: None,
            },
            UfqError::WindowOutOfSync => ProblemDetails {
                problem_type: "https://ufq-id.dev/problems/window-out-of-sync".into(),
                title: "Unprocessable Entity".into(),
                status: 422,
                detail: "Time bucket or counter drifted outside the allowed sliding window.".into(),
                instance,
                resync_url: Some("/v1/resync".into()),
            },
            UfqError::PolicyDenied => ProblemDetails {
                problem_type: "https://ufq-id.dev/problems/policy-denied".into(),
                title: "Forbidden".into(),
                status: 403,
                detail: "Access denied by AuthZEN policy guard.".into(),
                instance,
                resync_url: None,
            },
            UfqError::CryptoFailure | UfqError::Destroyed | UfqError::InvalidInput => {
                ProblemDetails {
                    problem_type: "https://ufq-id.dev/problems/invalid-request".into(),
                    title: "Bad Request".into(),
                    status: 400,
                    detail: "Request could not be processed due to invalid cryptographic state."
                        .into(),
                    instance,
                    resync_url: None,
                }
            }
        }
    }
}
