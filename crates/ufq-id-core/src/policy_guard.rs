use serde::{Deserialize, Serialize};
use crate::error::UfqError;

/// OpenID AuthZEN 1.0 compatible authorization evaluation request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenRequest {
    pub subject_type: String,
    pub subject_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthZenDecision {
    pub decision: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Decoupled policy evaluation hook — strictly separated from UFQ-ID cryptographic validation.
pub trait PolicyGuard: Send + Sync {
    fn evaluate(&self, request: &AuthZenRequest) -> Result<AuthZenDecision, UfqError>;
}

/// Default allow-list policy guard for reference and testing.
pub struct AllowListPolicyGuard {
    allowed_actions: Vec<String>,
}

impl AllowListPolicyGuard {
    pub fn new(allowed_actions: Vec<String>) -> Self {
        Self { allowed_actions }
    }
}

impl PolicyGuard for AllowListPolicyGuard {
    fn evaluate(&self, request: &AuthZenRequest) -> Result<AuthZenDecision, UfqError> {
        let allowed = self.allowed_actions.iter().any(|a| a == &request.action);
        Ok(AuthZenDecision {
            decision: allowed,
            reason: if allowed {
                None
            } else {
                Some("action_not_permitted".into())
            },
        })
    }
}
