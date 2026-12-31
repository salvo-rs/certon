//! Error types for the certon ACME certificate management library.
//!
//! This module defines a hierarchy of error types used throughout certon:
//!
//! - [`AcmeError`] -- failures during ACME protocol interactions (directory fetch, account
//!   management, orders, authorizations, challenges).
//! - [`StorageError`] -- failures reading from or writing to persistent storage.
//! - [`CryptoError`] -- failures in key generation, signing, or PEM encoding/decoding.
//! - [`CertError`] -- certificate-specific validation issues (expiration, revocation, domain
//!   validation).
//! - [`enum@Error`] -- the top-level error that wraps all of the above, plus general-purpose
//!   `Config`, `Timeout`, and `Other` variants.
//!
//! A convenience [`Result<T>`] type alias is also provided.

use std::time::Duration;

use thiserror::Error;

/// A specialized `Result` type for certon operations.
pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------------------
// ACME protocol errors
// ---------------------------------------------------------------------------

/// Errors arising from ACME protocol interactions with a Certificate Authority.
#[derive(Debug, Error)]
pub enum AcmeError {
    /// Failed to fetch the ACME directory resource.
    #[error("failed to fetch ACME directory: {0}")]
    Directory(String),

    /// Failed to obtain or use a replay nonce.
    #[error("nonce error: {0}")]
    Nonce(String),

    /// Account creation or loading failed.
    #[error("account error: {0}")]
    Account(String),

    /// Order creation or finalization failed.
    #[error("order error: {0}")]
    Order(String),

    /// An unsuccessful HTTP response to a signed ACME request.
    ///
    /// `status` is the actual HTTP status, never the optional status in the
    /// provider's problem document. Protocol-specific recovery is attempted
    /// before returning this error. See `MIGRATION.md` for match migration.
    #[error("ACME HTTP {status}: {message}")]
    HttpResponse {
        /// Actual HTTP response status code.
        status: u16,
        /// Full problem type URI, if the bounded response is a problem document.
        problem_type: Option<String>,
        /// Diagnostic endpoint origin and bounded provider detail/read error.
        message: String,
    },

    /// Authorization failed.
    #[error("authorization error: {0}")]
    Authorization(String),

    /// A specific challenge type failed.
    #[error("challenge `{challenge_type}` failed: {message}")]
    Challenge {
        /// The ACME challenge type (e.g. `"http-01"`, `"dns-01"`, `"tls-alpn-01"`).
        challenge_type: String,
        /// Human-readable description of the failure.
        message: String,
    },

    /// Certificate download failed.
    #[error("certificate download failed: {0}")]
    Certificate(String),

    /// An ARI endpoint is temporarily unavailable (for example HTTP 5xx).
    #[error("temporary ARI failure: {0}")]
    RenewalInfoTemporary(String),

    /// The CA rate-limited the request.
    #[error("rate limited by CA (retry after {retry_after:?}): {message}")]
    RateLimited {
        /// Suggested duration to wait before retrying, if the CA provided one.
        retry_after: Option<Duration>,
        /// Human-readable description from the CA.
        message: String,
    },
}

// ---------------------------------------------------------------------------
// Storage errors
// ---------------------------------------------------------------------------

/// Errors that occur during storage operations (loading, saving, locking).
#[derive(Debug, Error)]
pub enum StorageError {
    /// The requested key was not found in storage.
    #[error("key not found: {0}")]
    NotFound(String),

    /// Could not acquire a storage lock.
    #[error("failed to acquire lock: {0}")]
    LockFailed(String),

    /// An underlying I/O error occurred.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Serialization of data for storage failed.
    #[error("serialization error: {0}")]
    Serialize(String),

    /// Deserialization of data from storage failed.
    #[error("deserialization error: {0}")]
    Deserialize(String),
}

// ---------------------------------------------------------------------------
// Cryptographic errors
// ---------------------------------------------------------------------------

/// Errors related to cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Key generation failed.
    #[error("key generation failed: {0}")]
    KeyGeneration(String),

    /// A signing operation failed.
    #[error("signing failed: {0}")]
    Signing(String),

    /// The provided key data is invalid or unsupported.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// The provided certificate data is invalid or could not be parsed.
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),

    /// PEM encoding failed.
    #[error("PEM encoding error: {0}")]
    PemEncode(String),

    /// PEM decoding failed.
    #[error("PEM decoding error: {0}")]
    PemDecode(String),
}

// ---------------------------------------------------------------------------
// Certificate-specific errors
// ---------------------------------------------------------------------------

/// Errors specific to certificate validation and status.
#[derive(Debug, Error)]
pub enum CertError {
    /// The certificate has expired.
    #[error("certificate has expired: {0}")]
    Expired(String),

    /// The certificate is not yet valid (its `notBefore` date is in the future).
    #[error("certificate is not yet valid: {0}")]
    NotYetValid(String),

    /// The certificate has been revoked.
    #[error("certificate was revoked: {0}")]
    Revoked(String),

    /// An OCSP status check failed.
    #[error("OCSP check failed: {0}")]
    OcspFailed(String),

    /// Domain name validation failed.
    #[error("invalid domain name: {0}")]
    InvalidDomain(String),
}

// ---------------------------------------------------------------------------
// Top-level error
// ---------------------------------------------------------------------------

/// The top-level error type for the certon library.
///
/// This enum wraps every category-specific error and adds a few
/// general-purpose variants (`Config`, `Timeout`, `Other`, `NoRetry`).
#[derive(Debug)]
pub enum Error {
    /// An ACME protocol error.
    Acme(AcmeError),

    /// A storage error.
    Storage(StorageError),

    /// A cryptographic error.
    Crypto(CryptoError),

    /// A certificate validation error.
    Cert(CertError),

    /// A configuration error.
    Config(String),

    /// An operation timed out.
    Timeout(String),

    /// Catch-all for errors that do not fit another variant.
    Other(String),

    /// An error that should not be retried, wrapping the original error while
    /// preserving its [`std::error::Error::source`] chain. Used to explicitly
    /// signal that retrying would be futile.
    NoRetry(Box<Error>),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acme(err) => std::fmt::Display::fmt(err, f),
            Self::Storage(err) => std::fmt::Display::fmt(err, f),
            Self::Crypto(err) => std::fmt::Display::fmt(err, f),
            Self::Cert(err) => std::fmt::Display::fmt(err, f),
            Self::Config(msg) => write!(f, "configuration error: {msg}"),
            Self::Timeout(msg) => write!(f, "operation timed out: {msg}"),
            Self::Other(msg) => f.write_str(msg),
            Self::NoRetry(err) => write!(f, "no retry: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Acme(err) => Some(err),
            Self::Storage(err) => Some(err),
            Self::Crypto(err) => Some(err),
            Self::Cert(err) => Some(err),
            Self::NoRetry(err) => Some(err.as_ref()),
            Self::Config(_) | Self::Timeout(_) | Self::Other(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Convenience conversions
// ---------------------------------------------------------------------------

impl From<AcmeError> for Error {
    fn from(err: AcmeError) -> Self {
        Self::Acme(err)
    }
}

impl From<StorageError> for Error {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<CryptoError> for Error {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<CertError> for Error {
    fn from(err: CertError) -> Self {
        Self::Cert(err)
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Storage(StorageError::Io(err))
    }
}
