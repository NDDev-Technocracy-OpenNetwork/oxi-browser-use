//! Shared error type for host-side components.

use std::path::Path;

use oxi_browser_use_client::ClientError;
use oxi_browser_use_contract::Refusal;
use oxi_browser_use_transport::TransportError;
use thiserror::Error;

/// Failure of a host-side operation.
#[derive(Debug, Error)]
pub enum HostError {
    /// Filesystem or socket failure with the operation that caused it.
    #[error("{context}: {source}")]
    Io {
        /// Operation that failed.
        context: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A path failed ownership, permission, or symlink checks.
    #[error("path failed safety checks: {0}")]
    UnsafePath(String),
    /// Framing or codec failure.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// JSON encoding or decoding failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Structured fail-closed refusal.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// Invalid configuration, arguments, or peer behavior.
    #[error("{0}")]
    Invalid(String),
}

impl HostError {
    /// Wrap an I/O error with the operation and path that failed.
    pub fn io(operation: &str, path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            context: format!("{operation} {}", path.display()),
            source,
        }
    }

    /// Convert into a refusal suitable for the control protocol.
    #[must_use]
    pub fn into_refusal(self) -> Refusal {
        match self {
            Self::Refused(refusal) => refusal,
            other => Refusal::InvalidConfiguration {
                detail: other.to_string(),
            },
        }
    }
}

impl From<ClientError> for HostError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Transport(err) => Self::Transport(err),
            ClientError::Refused(refusal) => Self::Refused(refusal),
            other => Self::Invalid(other.to_string()),
        }
    }
}

/// Return the stable machine-readable code of a refusal.
#[must_use]
pub fn refusal_code(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::DeviceSleeping { .. } => "device_sleeping",
        Refusal::UnauthorizedCaller { .. } => "unauthorized_caller",
        Refusal::BrowserUnavailable { .. } => "browser_unavailable",
        Refusal::ProtectedDomain => "protected_domain",
        Refusal::CookiePolicyBlocked { .. } => "cookie_policy_blocked",
        Refusal::CleanupUnconfirmed { .. } => "cleanup_unconfirmed",
        Refusal::OwnerReviewRequired { .. } => "owner_review_required",
        Refusal::PolicyUnreadable { .. } => "policy_unreadable",
        Refusal::HandoffInProgress => "handoff_in_progress",
        Refusal::InvalidConfiguration { .. } => "invalid_configuration",
        Refusal::Timeout { .. } => "timeout",
        Refusal::TargetNotFound { .. } => "target_not_found",
    }
}

/// Build a `browser_unavailable` refusal.
#[must_use]
pub fn unavailable(reason: &str) -> Refusal {
    Refusal::BrowserUnavailable {
        reason: reason.to_owned(),
    }
}
