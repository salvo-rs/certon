//! ACME certificate issuer — the main certificate acquisition orchestrator.
//!
//! This module implements the [`CertIssuer`] and [`Revoker`] traits via
//! [`AcmeIssuer`], which coordinates the full ACME challenge/finalize flow
//! to obtain TLS certificates from an ACME-compatible Certificate Authority
//! such as Let's Encrypt.

use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};
use x509_parser::prelude::FromDer;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::rate_limiter::RateLimiter;

const CA_RATE_WINDOW: Duration = Duration::from_secs(10);
const CA_REAP_BATCH: usize = 8;

/// One queue record per CA/account, regardless of how often it is used.
/// Recheck in insertion order, at most once per window per entry. A burst
/// of new accounts cannot turn the next lookup into a full registry scan.
#[derive(Default)]
struct CaRateLimiters {
    limiters: HashMap<Arc<str>, Arc<RateLimiter>>,
    checks: VecDeque<(Instant, Arc<str>)>,
}

impl CaRateLimiters {
    fn get(&mut self, ca_url: &str, email: &str) -> Arc<RateLimiter> {
        let now = Instant::now();
        for _ in 0..CA_REAP_BATCH {
            let Some((_, key)) = self.checks.pop_front_if(|(checked, _)| {
                now.saturating_duration_since(*checked) >= CA_RATE_WINDOW
            }) else {
                break;
            };
            // A caller may still be waiting, or may record a new event
            // long after its lookup. Only inspect an exclusively owned
            // limiter, and use its actual event history for the cutoff.
            if self
                .limiters
                .get_mut(&key)
                .and_then(Arc::get_mut)
                .is_some_and(|limiter| limiter.window_is_empty(now))
            {
                self.limiters.remove(&key);
            } else {
                self.checks.push_back((now, key));
            }
        }

        let key = format!("{ca_url},{email}");
        if let Some(limiter) = self.limiters.get(key.as_str()) {
            return Arc::clone(limiter);
        }

        let key: Arc<str> = key.into();
        let limiter = Arc::new(RateLimiter::new(10, CA_RATE_WINDOW));
        self.checks.push_back((now, Arc::clone(&key)));
        self.limiters.insert(key, Arc::clone(&limiter));
        limiter
    }
}

/// Throttle issuance independently for each CA and account.
fn get_ca_rate_limiter(ca_url: &str, email: &str) -> Arc<RateLimiter> {
    static LIMITERS: std::sync::LazyLock<std::sync::Mutex<CaRateLimiters>> =
        std::sync::LazyLock::new(Default::default);
    LIMITERS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(ca_url, email)
}

use crate::account::{
    AcmeAccount, delete_account_for_email, get_account, get_or_create_account, get_primary_contact,
    migrate_contact_account, same_account_slot, same_registered_account, save_account_for_email,
};
use crate::acme_client::{
    AcmeClient, ExternalAccountBinding, LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING,
    NewOrderOutcome,
};
use crate::crypto::{
    KeyType, encode_private_key_pem, generate_csr, generate_private_key_async,
    parse_certs_from_pem_bundle,
};
use crate::error::{AcmeError, Error, Result};
use crate::solvers::{DistributedSolver, Solver};
use crate::storage::{Storage, acquire, issuer_key};

/// Callback invoked on newly created accounts before CA registration.
type NewAccountFunc = Arc<dyn Fn(&mut AcmeAccount) + Send + Sync>;

/// Challenge cleanup must also run when the obtain timeout cancels this future.
struct PresentedChallenge {
    solver: Arc<dyn Solver>,
    domain: String,
    token: String,
    key_auth: String,
    armed: bool,
}

impl PresentedChallenge {
    async fn cleanup(mut self) -> Result<()> {
        let result = self
            .solver
            .cleanup(&self.domain, &self.token, &self.key_auth)
            .await;
        self.armed = false;
        result
    }
}

impl Drop for PresentedChallenge {
    fn drop(&mut self) {
        if self.armed
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let solver = Arc::clone(&self.solver);
            let domain = self.domain.clone();
            let token = self.token.clone();
            let key_auth = self.key_auth.clone();
            runtime.spawn(async move {
                if let Err(error) = solver.cleanup(&domain, &token, &key_auth).await {
                    warn!(%domain, %error, "failed to clean up cancelled challenge");
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Well-known CA constants (re-exported for convenience)
// ---------------------------------------------------------------------------

/// Default Let's Encrypt production CA directory URL.
pub const DEFAULT_CA: &str = LETS_ENCRYPT_PRODUCTION;

/// Default Let's Encrypt staging CA directory URL.
pub const DEFAULT_TEST_CA: &str = LETS_ENCRYPT_STAGING;

// ---------------------------------------------------------------------------
// ACME challenge type constants
// ---------------------------------------------------------------------------

/// ACME HTTP-01 challenge type identifier.
const CHALLENGE_TYPE_HTTP01: &str = "http-01";

/// ACME DNS-01 challenge type identifier.
const CHALLENGE_TYPE_DNS01: &str = "dns-01";

/// ACME TLS-ALPN-01 challenge type identifier.
const CHALLENGE_TYPE_TLSALPN01: &str = "tls-alpn-01";

/// Default timeout for the entire certificate obtain operation.
const DEFAULT_CERT_OBTAIN_TIMEOUT: Duration = Duration::from_secs(300);

/// Default timeout for polling a single authorization.
const DEFAULT_AUTHZ_POLL_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout for polling the order after finalization.
const DEFAULT_ORDER_POLL_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum number of independent authorization groups processed concurrently
/// within a single ACME order.
const MAX_CONCURRENT_AUTHZ: usize = 8;

/// Compute the coordination group key for an ACME identifier so that
/// authorizations sharing a validation target (such as `example.com` and
/// `*.example.com` sharing `_acme-challenge.example.com`) execute sequentially
/// within one group while distinct domains execute concurrently across groups.
fn authz_coordination_key(identifier: &crate::acme_client::AcmeIdentifier) -> String {
    if identifier.id_type == "ip" {
        return identifier.value.parse::<std::net::IpAddr>().map_or_else(
            |_| format!("ip:{}", identifier.value.to_ascii_lowercase()),
            |ip| format!("ip:{ip}"),
        );
    }
    let clean = identifier.value.trim_end_matches('.');
    let clean = clean.strip_prefix("*.").unwrap_or(clean);
    let normalized = idna::domain_to_ascii_strict(clean)
        .unwrap_or_else(|_| clean.to_ascii_lowercase())
        .to_ascii_lowercase();
    format!("dns:{normalized}")
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

// ---------------------------------------------------------------------------
// CertIssuer / Revoker traits
// ---------------------------------------------------------------------------

/// Identifies the predecessor of a renewal order and its account, when known.
#[derive(Clone, Copy, Debug)]
pub struct ReplacementHint<'a> {
    /// RFC 9773 certificate identifier for the predecessor.
    pub certificate_id: &'a str,
    /// ACME account URL recorded at issuance, if available.
    pub account_location: Option<&'a str>,
}

/// Abstract interface for certificate issuers.
///
/// Implementors know how to obtain a certificate for a set of domain names
/// given a CSR (Certificate Signing Request) in DER format. Multiple issuers
/// can be configured in a [`CertManager`](crate::manager::CertManager) -- they are
/// tried in order until one succeeds.
///
/// The built-in implementations are [`AcmeIssuer`] (Let's Encrypt and other
/// generic ACME CAs) and `ZeroSslIssuer` (with the `zerossl` feature).
#[async_trait]
pub trait CertIssuer: Send + Sync {
    /// Issue a certificate for the given CSR.
    ///
    /// `csr_der` is a DER-encoded PKCS#10 CSR. `domains` lists the subject
    /// names (SANs) the certificate should cover.
    ///
    /// Returns an [`IssuedCertificate`] on success.
    async fn issue(&self, csr_der: &[u8], domains: &[String]) -> Result<IssuedCertificate>;

    /// Issue a replacement certificate for an existing certificate identified
    /// by an ARI certificate ID (`replaces`, RFC 9773 §5).
    ///
    /// The default implementation delegates to [`Self::issue`], preserving
    /// backward compatibility for issuers that do not support ARI replacement
    /// hints.
    async fn issue_replacement(
        &self,
        csr_der: &[u8],
        domains: &[String],
        _replaces: Option<ReplacementHint<'_>>,
    ) -> Result<IssuedCertificate> {
        self.issue(csr_der, domains).await
    }

    /// Return a unique key identifying this issuer.
    ///
    /// The key is used to partition storage paths so that certificates from
    /// different issuers do not collide.
    fn issuer_key(&self) -> String;

    /// A pre-upgrade storage namespace requiring explicit operator migration.
    ///
    /// Managers reject an old resource when the new namespace is absent rather
    /// than silently issuing again. Custom issuers keep their existing identity
    /// unless they explicitly advertise such a legacy namespace.
    fn legacy_issuer_key(&self) -> Option<String> {
        None
    }

    /// Fetch advisory renewal information for this issuer's leaf certificate.
    /// The default means unsupported. Implementations must not require account
    /// registration: ARI uses an unauthenticated request.
    async fn renewal_info(&self, _leaf_der: &[u8]) -> Result<Option<crate::RenewalInfo>> {
        Ok(None)
    }

    /// Return the optional check to run before issuing or renewing a certificate.
    ///
    /// Implementors of [`PreChecker`] can return `Some(self)` to opt in.
    fn as_pre_checker(&self) -> Option<&dyn PreChecker> {
        None
    }

    /// Return this issuer as a [`Revoker`], if it supports certificate
    /// revocation.
    ///
    /// The default implementation returns `None`. Issuers that also implement
    /// [`Revoker`] (such as [`AcmeIssuer`]) should override this to return
    /// `Some(self)`.
    fn as_revoker(&self) -> Option<&dyn Revoker> {
        None
    }
}

/// Abstract interface for certificate revokers.
///
/// Implementors know how to revoke a previously-issued certificate with
/// the CA. This is typically done via the ACME `revokeCert` endpoint.
#[async_trait]
pub trait Revoker: Send + Sync {
    /// Revoke a PEM-encoded certificate.
    ///
    /// `cert_pem` is the PEM-encoded certificate (chain) to revoke.
    /// `reason` is the optional RFC 5280 revocation reason code (0–10).
    async fn revoke(&self, cert_pem: &[u8], reason: Option<u8>) -> Result<()>;

    /// Revoke using the complete stored resource. Existing revokers continue
    /// receiving PEM through the default implementation; REST issuers may use
    /// `issuer_data` without changing the PEM contract of [`Self::revoke`].
    async fn revoke_resource(
        &self,
        resource: &crate::CertificateResource,
        reason: Option<u8>,
    ) -> Result<()> {
        self.revoke(&resource.certificate_pem, reason).await
    }
}

// ---------------------------------------------------------------------------
// PreChecker trait
// ---------------------------------------------------------------------------

/// Optional pre-check interface for certificate issuers.
///
/// Implementors can validate that the requested domain names are suitable
/// for issuance *before* any ACME operations are attempted. This allows
/// early failure with a clear error message rather than a cryptic CA
/// rejection after a potentially expensive ACME flow.
///
/// For example, a pre-checker might verify that DNS is configured correctly,
/// or that the domain resolves to the expected IP address.
#[async_trait]
pub trait PreChecker: Send + Sync {
    /// Pre-check whether the given domain names are ready for certificate
    /// issuance.
    ///
    /// `interactive` indicates whether user interaction (e.g. prompts) is
    /// permitted. Some checks may be skipped in non-interactive mode.
    ///
    /// Returns `Ok(())` if all names pass the pre-check. Returns an error
    /// describing which name failed and why otherwise.
    async fn pre_check(&self, names: &[String], interactive: bool) -> Result<()>;
}

// ---------------------------------------------------------------------------
// Manager trait
// ---------------------------------------------------------------------------

/// An external certificate manager that can provide certificates for TLS
/// handshakes.
///
/// Unlike [`CertIssuer`], which obtains certificates via the ACME protocol,
/// a `Manager` represents an external or custom source of certificates.
/// This is useful for integrating with existing certificate infrastructure,
/// hardware security modules, or other certificate management systems.
///
/// Register managers with [`crate::CertManagerBuilder::certificate_managers`].
/// The asynchronous listener looks them up in order after a cache miss and
/// before on-demand issuance. A lookup can be cancelled when its time budget
/// expires. Certificates remain owned and maintained by the source.
#[async_trait]
pub trait Manager: Send + Sync {
    /// Attempt to provide a TLS certificate for the given server name.
    ///
    /// `server_name` is the normalized SNI or the configured default name.
    ///
    /// Returns `Ok(Some(cert))` if the manager can provide a certificate,
    /// `Ok(None)` if this manager does not handle the given name, or
    /// `Err(_)` on failure.
    async fn get_certificate(
        &self,
        server_name: &str,
    ) -> Result<Option<crate::certificates::Certificate>>;
}

// ---------------------------------------------------------------------------
// IssuedCertificate
// ---------------------------------------------------------------------------

/// The result of a successful certificate issuance.
///
/// Contains the PEM-encoded certificate chain, the private key (if one was
/// generated during issuance), and arbitrary issuer-specific metadata
/// (such as the ACME order URL and certificate URL).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IssuedCertificate {
    /// PEM-encoded certificate chain.
    #[zeroize(skip)]
    pub certificate_pem: Vec<u8>,
    /// PEM-encoded private key (if one was generated during issuance).
    pub private_key_pem: Vec<u8>,
    /// Arbitrary issuer-specific metadata (e.g. the ACME certificate URL,
    /// order details, etc.).
    #[zeroize(skip)]
    pub metadata: serde_json::Value,
}

impl std::fmt::Debug for IssuedCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCertificate")
            .field("certificate_pem_len", &self.certificate_pem.len())
            .field("private_key_pem", &"[REDACTED]")
            .field("private_key_pem_len", &self.private_key_pem.len())
            .field("metadata", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// ChainPreference
// ---------------------------------------------------------------------------

/// Preferences for selecting an alternate certificate chain when the CA
/// offers more than one.
///
/// Root Common Names are tried in preference order, then any issuer Common
/// Names, then the size preference. If no criterion matches, the default chain
/// is used. Certificate order within the selected chain is preserved.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainPreference {
    /// When `true`, prefer chains with the fewest bytes.
    /// When `false`, prefer chains with the most bytes.
    /// When `None`, no size preference is applied (ordering is preserved).
    pub smallest: Option<bool>,

    /// Select the first chain whose root certificate has one of these
    /// Common Names (the issuer CN of the final certificate, since ACME
    /// servers usually omit the self-signed root).
    #[serde(default)]
    pub root_common_name: Vec<String>,

    /// Select the first chain where *any* certificate has one of these
    /// Common Names (as the issuer CN).
    #[serde(default)]
    pub any_common_name: Vec<String>,
}

// ---------------------------------------------------------------------------
// AcmeIssuer
// ---------------------------------------------------------------------------

/// An ACME-based certificate issuer.
///
/// Orchestrates the full ACME certificate acquisition flow:
/// 1. Lazily initialise an [`AcmeClient`] (fetching the CA directory).
/// 2. Lazily obtain (or create) an [`AcmeAccount`] under a distributed lock.
/// 3. Create an ACME order for the requested domains.
/// 4. For each authorization, select and present the appropriate challenge.
/// 5. Finalize the order with the CSR.
/// 6. Download and return the issued certificate.
///
/// Use [`AcmeIssuer::builder()`] to construct an instance.
pub struct AcmeIssuer {
    /// CA directory URL (default: Let's Encrypt production).
    pub ca: String,
    /// Test CA URL. Equal to the production URL when fallback is disabled.
    pub test_ca: String,
    /// Contact email address for the ACME account.
    pub email: String,
    /// Whether the CA's terms of service are agreed to.
    pub agreed: bool,
    /// External Account Binding credentials (for CAs like ZeroSSL).
    pub external_account: Option<ExternalAccountBinding>,

    /// Disable HTTP-01 challenges.
    pub disable_http_challenge: bool,
    /// Disable TLS-ALPN-01 challenges.
    pub disable_tlsalpn_challenge: bool,

    /// Custom DNS-01 solver (if DNS challenges are desired).
    pub dns01_solver: Option<Arc<dyn Solver>>,
    /// Custom HTTP-01 solver override.
    pub http01_solver: Option<Arc<dyn Solver>>,
    /// Custom TLS-ALPN-01 solver override.
    pub tlsalpn01_solver: Option<Arc<dyn Solver>>,

    /// Alternate port for the HTTP-01 challenge server (instead of 80).
    pub alt_http_port: Option<u16>,
    /// Alternate port for the TLS-ALPN-01 challenge server (instead of 443).
    pub alt_tlsalpn_port: Option<u16>,
    /// Host to bind challenge servers on.
    pub listen_host: Option<String>,
    /// When true, do not wrap solvers in DistributedSolver.
    pub disable_distributed_solvers: bool,
    /// Pre-existing account key PEM (bypasses key generation).
    pub account_key_pem: Option<String>,
    /// Custom CA root certificates (DER-encoded).
    pub trusted_roots: Option<Vec<u8>>,

    /// Key type for generated certificate private keys.
    pub cert_key_type: KeyType,
    /// Chain preference for selecting among alternate certificate chains.
    pub preferred_chains: Option<ChainPreference>,

    /// Timeout for the entire certificate obtain operation.
    pub cert_obtain_timeout: Duration,

    /// Custom DNS resolver address (e.g. "8.8.8.8:53") for DNS-01 challenges.
    pub resolver: Option<String>,

    /// Callback invoked on newly created accounts before CA registration.
    ///
    /// This allows the caller to modify the account (e.g. set external
    /// account binding, change contacts) before it is registered.
    pub new_account_func: Option<NewAccountFunc>,

    /// Offset from now for the `notBefore` field of the certificate.
    pub not_before: Option<Duration>,
    /// Offset from now for the `notAfter` field of the certificate.
    pub not_after: Option<Duration>,

    /// ACME profile selection (draft-aaron-acme-profiles).
    pub profile: Option<String>,

    /// Shared storage for accounts and challenge coordination.
    pub storage: Arc<dyn Storage>,

    /// Optional custom rate limiter for ACME certificate issuance attempts.
    rate_limiter: Option<Arc<RateLimiter>>,

    /// Lazily-initialised ACME client (for the production CA).
    client: Mutex<Option<Arc<AcmeClient>>>,
    /// Lazily-initialised ACME client (for the test CA, if different).
    test_client: Mutex<Option<Arc<AcmeClient>>>,
    /// Lazily-initialised ACME account (for the production CA).
    account: Mutex<Option<AcmeAccount>>,
    /// Lazily-initialised ACME account (for the test CA).
    test_account: Mutex<Option<AcmeAccount>>,
}

impl std::fmt::Debug for AcmeIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeIssuer")
            .field("ca", &crate::http::diagnostic_endpoint(&self.ca))
            .field("test_ca", &crate::http::diagnostic_endpoint(&self.test_ca))
            .field("email", &self.email)
            .field("agreed", &self.agreed)
            .field("disable_http_challenge", &self.disable_http_challenge)
            .field("disable_tlsalpn_challenge", &self.disable_tlsalpn_challenge)
            .field("cert_key_type", &self.cert_key_type)
            .field("preferred_chains", &self.preferred_chains)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// AcmeIssuerBuilder
// ---------------------------------------------------------------------------

/// Builder for constructing an [`AcmeIssuer`] with sensible defaults.
///
/// Created via [`AcmeIssuer::builder()`]. At a minimum, a [`Storage`]
/// implementation must be provided before calling [`build()`](AcmeIssuerBuilder::build).
pub struct AcmeIssuerBuilder {
    ca: String,
    test_ca: Option<String>,
    email: String,
    agreed: bool,
    external_account: Option<ExternalAccountBinding>,
    disable_http_challenge: bool,
    disable_tlsalpn_challenge: bool,
    dns01_solver: Option<Arc<dyn Solver>>,
    http01_solver: Option<Arc<dyn Solver>>,
    tlsalpn01_solver: Option<Arc<dyn Solver>>,
    alt_http_port: Option<u16>,
    alt_tlsalpn_port: Option<u16>,
    listen_host: Option<String>,
    disable_distributed_solvers: bool,
    account_key_pem: Option<Zeroizing<String>>,
    trusted_roots: Option<Vec<u8>>,
    cert_key_type: KeyType,
    preferred_chains: Option<ChainPreference>,
    cert_obtain_timeout: Duration,
    resolver: Option<String>,
    new_account_func: Option<NewAccountFunc>,
    not_before: Option<Duration>,
    not_after: Option<Duration>,
    profile: Option<String>,
    rate_limiter: Option<Arc<RateLimiter>>,
    storage: Option<Arc<dyn Storage>>,
}

impl AcmeIssuerBuilder {
    /// Set the production CA directory URL.
    pub fn ca(mut self, ca: impl Into<String>) -> Self {
        self.ca = ca.into();
        self
    }

    /// Set the test/staging CA directory URL. Custom CAs and accounts
    /// with external bindings have no cross-CA fallback unless configured.
    /// Only choose a CA trusted with the same names and account details.
    pub fn test_ca(mut self, test_ca: impl Into<String>) -> Self {
        self.test_ca = Some(test_ca.into());
        self
    }

    /// Set the contact email address.
    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = email.into();
        self
    }

    /// Set whether the CA's terms of service are agreed to.
    pub fn agreed(mut self, agreed: bool) -> Self {
        self.agreed = agreed;
        self
    }

    /// Set External Account Binding credentials.
    pub fn external_account(mut self, eab: ExternalAccountBinding) -> Self {
        self.external_account = Some(eab);
        self
    }

    /// Disable HTTP-01 challenges.
    pub fn disable_http_challenge(mut self, disabled: bool) -> Self {
        self.disable_http_challenge = disabled;
        self
    }

    /// Disable TLS-ALPN-01 challenges.
    pub fn disable_tlsalpn_challenge(mut self, disabled: bool) -> Self {
        self.disable_tlsalpn_challenge = disabled;
        self
    }

    /// Set a custom DNS-01 solver.
    pub fn dns01_solver(mut self, solver: Arc<dyn Solver>) -> Self {
        self.dns01_solver = Some(solver);
        self
    }

    /// Set a custom HTTP-01 solver.
    pub fn http01_solver(mut self, solver: Arc<dyn Solver>) -> Self {
        self.http01_solver = Some(solver);
        self
    }

    /// Set a custom TLS-ALPN-01 solver.
    pub fn tlsalpn01_solver(mut self, solver: Arc<dyn Solver>) -> Self {
        self.tlsalpn01_solver = Some(solver);
        self
    }

    /// Set an alternate port for the HTTP-01 challenge server.
    pub fn alt_http_port(mut self, port: u16) -> Self {
        self.alt_http_port = Some(port);
        self
    }

    /// Set an alternate port for the TLS-ALPN-01 challenge server.
    pub fn alt_tlsalpn_port(mut self, port: u16) -> Self {
        self.alt_tlsalpn_port = Some(port);
        self
    }

    /// Set the host to bind challenge servers on.
    pub fn listen_host(mut self, host: impl Into<String>) -> Self {
        self.listen_host = Some(host.into());
        self
    }

    /// Disable automatic wrapping of solvers in DistributedSolver.
    pub fn disable_distributed_solvers(mut self, disabled: bool) -> Self {
        self.disable_distributed_solvers = disabled;
        self
    }

    /// Set a pre-existing account key PEM.
    pub fn account_key_pem(mut self, pem: impl Into<String>) -> Self {
        self.account_key_pem = Some(Zeroizing::new(pem.into()));
        self
    }

    /// Set custom CA root certificates (DER-encoded).
    pub fn trusted_roots(mut self, roots: Vec<u8>) -> Self {
        self.trusted_roots = Some(roots);
        self
    }

    /// Set the key type for generated certificate private keys.
    pub fn cert_key_type(mut self, key_type: KeyType) -> Self {
        self.cert_key_type = key_type;
        self
    }

    /// Set the chain preference for selecting alternate certificate chains.
    pub fn preferred_chains(mut self, pref: ChainPreference) -> Self {
        self.preferred_chains = Some(pref);
        self
    }

    /// Set the timeout for the certificate obtain operation.
    pub fn cert_obtain_timeout(mut self, timeout: Duration) -> Self {
        self.cert_obtain_timeout = timeout;
        self
    }

    /// This setting cannot configure an arbitrary custom solver. Set
    /// `Dns01Solver::resolvers` on the DNS solver instead.
    /// A nonempty value is rejected before issuance rather than silently ignored.
    #[deprecated(note = "configure Dns01Solver.resolvers directly")]
    pub fn resolver(mut self, resolver: impl Into<String>) -> Self {
        self.resolver = Some(resolver.into());
        self
    }

    /// Set a callback invoked on newly created accounts before CA registration.
    pub fn new_account_func(mut self, func: NewAccountFunc) -> Self {
        self.new_account_func = Some(func);
        self
    }

    /// Set the `notBefore` offset from now for certificate validity.
    pub fn not_before(mut self, offset: Duration) -> Self {
        self.not_before = Some(offset);
        self
    }

    /// Set the `notAfter` offset from now for certificate validity.
    pub fn not_after(mut self, offset: Duration) -> Self {
        self.not_after = Some(offset);
        self
    }

    /// Set the ACME profile name (draft-aaron-acme-profiles).
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Set a custom rate limiter for ACME certificate issuance attempts.
    ///
    /// When not configured, [`AcmeIssuer`] falls back to its built-in per-CA,
    /// per-account sliding-window rate limiter.
    pub fn rate_limiter(mut self, rate_limiter: Arc<RateLimiter>) -> Self {
        self.rate_limiter = Some(rate_limiter);
        self
    }

    /// Set the shared storage backend (required).
    pub fn storage(mut self, storage: Arc<dyn Storage>) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Build the [`AcmeIssuer`].
    ///
    /// # Panics
    ///
    /// Panics if no `storage` has been provided.
    pub fn build(self) -> AcmeIssuer {
        self.try_build()
            .expect("AcmeIssuer requires a Storage implementation — call .storage() on the builder")
    }

    /// Build an issuer, reporting missing storage as a configuration error.
    pub fn try_build(self) -> Result<AcmeIssuer> {
        let storage = self
            .storage
            .ok_or_else(|| Error::Config("AcmeIssuer requires storage".into()))?;

        let http01_solver = self.http01_solver.or_else(|| {
            if !self.disable_http_challenge
                && (self.alt_http_port.is_some() || self.listen_host.is_some())
            {
                let mut solver =
                    crate::solvers::Http01Solver::new(self.alt_http_port.unwrap_or(80));
                if let Some(ref host) = self.listen_host {
                    solver = solver.with_listen_host(host);
                }
                Some(Arc::new(solver) as Arc<dyn Solver>)
            } else {
                None
            }
        });

        let tlsalpn01_solver = self.tlsalpn01_solver.or_else(|| {
            if !self.disable_tlsalpn_challenge
                && (self.alt_tlsalpn_port.is_some() || self.listen_host.is_some())
            {
                let mut solver =
                    crate::solvers::TlsAlpn01Solver::new(self.alt_tlsalpn_port.unwrap_or(443));
                if let Some(ref host) = self.listen_host {
                    solver = solver.with_listen_host(host);
                }
                Some(Arc::new(solver) as Arc<dyn Solver>)
            } else {
                None
            }
        });

        Ok(AcmeIssuer {
            test_ca: self.test_ca.unwrap_or_else(|| {
                if self.ca == DEFAULT_CA && self.external_account.is_none() {
                    DEFAULT_TEST_CA.to_owned()
                } else {
                    self.ca.clone()
                }
            }),
            ca: self.ca,
            email: self.email,
            agreed: self.agreed,
            external_account: self.external_account,
            disable_http_challenge: self.disable_http_challenge,
            disable_tlsalpn_challenge: self.disable_tlsalpn_challenge,
            dns01_solver: self.dns01_solver,
            http01_solver,
            tlsalpn01_solver,
            alt_http_port: self.alt_http_port,
            alt_tlsalpn_port: self.alt_tlsalpn_port,
            listen_host: self.listen_host,
            disable_distributed_solvers: self.disable_distributed_solvers,
            account_key_pem: self
                .account_key_pem
                .map(|mut pem| std::mem::take(&mut *pem)),
            trusted_roots: self.trusted_roots,
            cert_key_type: self.cert_key_type,
            preferred_chains: self.preferred_chains,
            cert_obtain_timeout: self.cert_obtain_timeout,
            resolver: self.resolver,
            new_account_func: self.new_account_func,
            not_before: self.not_before,
            not_after: self.not_after,
            profile: self.profile,
            storage,
            rate_limiter: self.rate_limiter,
            client: Mutex::new(None),
            test_client: Mutex::new(None),
            account: Mutex::new(None),
            test_account: Mutex::new(None),
        })
    }
}

// ---------------------------------------------------------------------------
// AcmeIssuer — construction helpers
// ---------------------------------------------------------------------------

impl AcmeIssuer {
    /// Create a new [`AcmeIssuerBuilder`] with default settings.
    ///
    /// Defaults:
    /// - CA: Let's Encrypt production
    /// - Test CA: Let's Encrypt staging only for the default CA without EAB
    /// - Key type: ECDSA P-256
    /// - Timeout: 300 seconds
    pub fn builder() -> AcmeIssuerBuilder {
        AcmeIssuerBuilder {
            ca: DEFAULT_CA.to_owned(),
            test_ca: None,
            email: String::new(),
            agreed: false,
            external_account: None,
            disable_http_challenge: false,
            disable_tlsalpn_challenge: false,
            dns01_solver: None,
            http01_solver: None,
            tlsalpn01_solver: None,
            alt_http_port: None,
            alt_tlsalpn_port: None,
            listen_host: None,
            disable_distributed_solvers: false,
            account_key_pem: None,
            trusted_roots: None,
            cert_key_type: KeyType::default(),
            preferred_chains: None,
            cert_obtain_timeout: DEFAULT_CERT_OBTAIN_TIMEOUT,
            resolver: None,
            new_account_func: None,
            not_before: None,
            not_after: None,
            profile: None,
            rate_limiter: None,
            storage: None,
        }
    }

    /// Return the custom rate limiter configured on this issuer, if any.
    pub fn rate_limiter(&self) -> Option<&Arc<RateLimiter>> {
        self.rate_limiter.as_ref()
    }

    /// Determine whether the production CA and test CA are the same URL.
    fn using_test_ca(&self, ca_url: &str) -> bool {
        ca_url == self.test_ca && self.ca != self.test_ca
    }

    // -----------------------------------------------------------------------
    // Lazy client initialisation
    // -----------------------------------------------------------------------

    /// Get or lazily initialise the ACME client for the given CA URL.
    async fn get_client(&self, use_test: bool) -> Result<Arc<AcmeClient>> {
        let ca_url = if use_test { &self.test_ca } else { &self.ca };
        let mutex = if use_test {
            &self.test_client
        } else {
            &self.client
        };

        let mut guard = mutex.lock().await;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
        info!(ca = %crate::http::diagnostic_endpoint(ca_url), "initialising ACME client");
        let mut http = crate::http::client_builder();
        if let Some(roots) = &self.trusted_roots {
            let root = reqwest::Certificate::from_der(roots)
                .map_err(|e| Error::Config(format!("invalid custom CA root certificate: {e}")))?;
            http = http.add_root_certificate(root);
        }
        let client = Arc::new(AcmeClient::with_http_client_builder(ca_url, http).await?);
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }

    // -----------------------------------------------------------------------
    // Lazy account initialisation
    // -----------------------------------------------------------------------

    /// Get or lazily initialise the ACME account for the given CA URL.
    ///
    /// If no account exists in storage, a new one is created and registered
    /// with the CA. A distributed lock is used to avoid duplicate
    /// registration in clustered deployments.
    async fn get_account(&self, client: &AcmeClient, use_test: bool) -> Result<AcmeAccount> {
        let ca_url = if use_test { &self.test_ca } else { &self.ca };
        let mutex = if use_test {
            &self.test_account
        } else {
            &self.account
        };

        // Fast path: already cached.
        {
            let guard = mutex.lock().await;
            if let Some(ref acct) = *guard {
                return Ok(acct.clone());
            }
        }

        // Slow path: load from storage or register new account.
        let lock_key = format!("acme_account_{}", issuer_key(ca_url));
        // The `?` on the old `unlock` reported a failure to release in place
        // of the failure that mattered, and a cancelled future never reached
        // it at all.
        let _lock = acquire(Arc::clone(&self.storage), &lock_key).await?;

        let acct = self.get_account_inner(client, ca_url).await?;

        // Cache the account.
        let mut guard = mutex.lock().await;
        *guard = Some(acct.clone());

        Ok(acct)
    }

    /// Inner account initialisation logic (called under the distributed lock).
    async fn get_account_inner(&self, client: &AcmeClient, ca_url: &str) -> Result<AcmeAccount> {
        let (mut acct, is_new) = get_or_create_account(
            self.storage.as_ref(),
            ca_url,
            &self.email,
            KeyType::EcdsaP256, // Account keys are always P-256 for ACME JWS.
        )
        .await?;

        if is_new {
            if let Some(key) = &self.account_key_pem {
                let private_key = crate::crypto::decode_private_key_pem(key)?;
                if private_key.key_type() != KeyType::EcdsaP256 {
                    return Err(Error::Config(
                        "ACME account keys must use ECDSA P-256".into(),
                    ));
                }
                acct.private_key_pem = key.clone();
                acct.key_type = private_key.key_type();
            }
            // Invoke the new-account callback (if configured) before
            // registering with the CA, allowing the caller to modify
            // the account (e.g. set EAB, change contacts).
            if let Some(ref func) = self.new_account_func {
                func(&mut acct);
            }

            if let Some(legacy) =
                migrate_contact_account(self.storage.as_ref(), ca_url, &self.email, &acct).await?
            {
                return Ok(legacy);
            }

            // Register the account with the CA.
            info!(
                email = %self.email,
                ca = %crate::http::diagnostic_endpoint(ca_url),
                "registering new ACME account with CA"
            );

            let eab = self.external_account.clone();
            let private_key = crate::crypto::decode_private_key_pem(&acct.private_key_pem)
                .map_err(|e| AcmeError::Account(format!("failed to decode account key: {e}")))?;

            let (resp, location) = client
                .new_account(&private_key, &acct.contact, self.agreed, eab)
                .await?;

            acct.status = resp.status;
            acct.location = location;
            acct.terms_of_service_agreed = self.agreed;

            save_account_for_email(self.storage.as_ref(), ca_url, &self.email, &acct).await?;

            info!(
                location = %crate::http::diagnostic_endpoint(&acct.location),
                "ACME account registered and saved"
            );
        } else {
            debug!(
                location = %crate::http::diagnostic_endpoint(&acct.location),
                "using existing ACME account"
            );
        }

        Ok(acct)
    }

    // -----------------------------------------------------------------------
    // Challenge selection
    // -----------------------------------------------------------------------

    /// Select the most appropriate challenge from an authorization's
    /// challenge list.
    ///
    /// Preference order:
    /// 1. `dns-01` if a DNS solver is configured, for DNS identifiers only
    /// 2. `http-01` if enabled and a solver is configured
    /// 3. `tls-alpn-01` if enabled and a solver is configured
    fn select_challenge<'a>(
        &self,
        challenges: &'a [crate::acme_client::AcmeChallenge],
        ip_identifier: bool,
    ) -> Result<&'a crate::acme_client::AcmeChallenge> {
        // Prefer dns-01 if a DNS solver is available.
        if !ip_identifier
            && self.dns01_solver.is_some()
            && let Some(c) = challenges
                .iter()
                .find(|c| c.challenge_type == CHALLENGE_TYPE_DNS01)
        {
            return Ok(c);
        }

        // Try http-01.
        if !self.disable_http_challenge
            && self.http01_solver.is_some()
            && let Some(c) = challenges
                .iter()
                .find(|c| c.challenge_type == CHALLENGE_TYPE_HTTP01)
        {
            return Ok(c);
        }

        // Try tls-alpn-01.
        if !self.disable_tlsalpn_challenge
            && self.tlsalpn01_solver.is_some()
            && let Some(c) = challenges
                .iter()
                .find(|c| c.challenge_type == CHALLENGE_TYPE_TLSALPN01)
        {
            return Ok(c);
        }

        let available: Vec<&str> = challenges
            .iter()
            .map(|c| c.challenge_type.as_str())
            .collect();
        Err(AcmeError::Challenge {
            challenge_type: "none".into(),
            message: format!(
                "no suitable challenge type found among {:?} \
                 (dns01_solver={}, http01_solver={}, tlsalpn01_solver={}, \
                 http_disabled={}, tlsalpn_disabled={})",
                available,
                self.dns01_solver.is_some(),
                self.http01_solver.is_some(),
                self.tlsalpn01_solver.is_some(),
                self.disable_http_challenge,
                self.disable_tlsalpn_challenge,
            ),
        }
        .into())
    }

    /// Get the solver for a given challenge type.
    fn solver_for(&self, challenge_type: &str) -> Result<Arc<dyn Solver>> {
        match challenge_type {
            CHALLENGE_TYPE_DNS01 => self.dns01_solver.clone().ok_or_else(|| {
                Error::Config("dns-01 challenge selected but no DNS solver is configured".into())
            }),
            CHALLENGE_TYPE_HTTP01 => self.http01_solver.clone().ok_or_else(|| {
                Error::Config("http-01 challenge selected but no HTTP solver is configured".into())
            }),
            CHALLENGE_TYPE_TLSALPN01 => self.tlsalpn01_solver.clone().ok_or_else(|| {
                Error::Config(
                    "tls-alpn-01 challenge selected but no TLS-ALPN solver is configured".into(),
                )
            }),
            other => Err(Error::Config(format!(
                "unsupported challenge type: {other}"
            ))),
        }
    }

    // -----------------------------------------------------------------------
    // Core issuance logic
    // -----------------------------------------------------------------------

    /// Perform the actual certificate issuance using the ACME protocol.
    ///
    /// This is the workhorse method that drives the full ACME order flow.
    /// `attempt` is the 1-based attempt number for logging purposes.
    async fn do_issue(
        &self,
        csr_der: &[u8],
        domains: &[String],
        use_test_ca: bool,
        attempt: usize,
        replaces: Option<ReplacementHint<'_>>,
        deadline: Instant,
    ) -> Result<(IssuedCertificate, bool)> {
        let ca_url = if use_test_ca { &self.test_ca } else { &self.ca };
        let is_test = self.using_test_ca(ca_url);

        debug!(
            attempt = attempt,
            domains = ?domains,
            ca = %crate::http::diagnostic_endpoint(ca_url),
            "ACME issuance attempt"
        );

        // Per-CA (or custom) rate limiting: wait before issuing to avoid overwhelming the CA.
        let waited = match &self.rate_limiter {
            Some(limiter) => limiter.wait().await,
            None => get_ca_rate_limiter(ca_url, &self.email).wait().await,
        };
        if !waited.is_zero() {
            debug!(
                waited_ms = waited.as_millis(),
                ca = %crate::http::diagnostic_endpoint(ca_url),
                "waited for per-CA rate limiter"
            );
        }

        // Step 1: get ACME client.
        let client = self.get_client(use_test_ca).await?;

        // Step 2: get ACME account.
        let mut acct = self.get_account(&client, use_test_ca).await?;

        let mut account_key = crate::crypto::decode_private_key_pem(&acct.private_key_pem)
            .map_err(|e| AcmeError::Account(format!("failed to decode account key: {e}")))?;

        info!(
            domains = ?domains,
            ca = %crate::http::diagnostic_endpoint(ca_url),
            account = %crate::http::diagnostic_endpoint(&acct.location),
            "starting ACME certificate issuance"
        );

        // Step 3: create order (with account-does-not-exist recovery).
        let now = jiff::Timestamp::now();
        let offset = |duration: Duration| -> Result<String> {
            jiff::SignedDuration::try_from(duration)
                .ok()
                .and_then(|delta| now.checked_add(delta).ok())
                .map(|date| date.to_string())
                .ok_or_else(|| Error::Config("certificate validity offset is out of range".into()))
        };
        let options = crate::acme_client::OrderOptions {
            profile: self.profile.clone(),
            not_before: self.not_before.map(offset).transpose()?,
            not_after: self.not_after.map(offset).transpose()?,
            replaces: replaces
                .filter(|hint| {
                    !use_test_ca
                        && client.directory().renewal_info.is_some()
                        && hint
                            .account_location
                            .is_none_or(|previous| previous == acct.location)
                })
                .map(|hint| hint.certificate_id.to_owned()),
        };
        let order_result = client
            .new_order_for_issuer(&account_key, &acct.location, domains, &options)
            .await;

        let (order, order_url) = match order_result {
            Ok(NewOrderOutcome::Created(order, url)) => (*order, url),
            Ok(NewOrderOutcome::AccountDoesNotExist) => {
                warn!(
                    ca = %crate::http::diagnostic_endpoint(ca_url),
                    "account does not exist on CA, deleting local account and retrying"
                );
                self.delete_account_and_clear_cache(ca_url, &acct, use_test_ca)
                    .await?;

                // Re-obtain account (will create a new one).
                let new_acct = self.get_account(&client, use_test_ca).await?;
                let new_account_key = crate::crypto::decode_private_key_pem(
                    &new_acct.private_key_pem,
                )
                .map_err(|e| AcmeError::Account(format!("failed to decode account key: {e}")))?;

                // A replacement hint belongs to the predecessor's account.
                let new_account_options = crate::acme_client::OrderOptions {
                    replaces: None,
                    ..options
                };
                let order = client
                    .new_order_with_options(
                        &new_account_key,
                        &new_acct.location,
                        domains,
                        &new_account_options,
                    )
                    .await?;
                acct = new_acct;
                account_key = new_account_key;
                order
            }
            Err(e) => return Err(e),
        };

        debug!(
            order_url = %crate::http::diagnostic_endpoint(&order_url),
            status = %order.status,
            authorizations = order.authorizations.len(),
            "ACME order created"
        );

        // Step 4: process authorizations with bounded concurrency across
        // distinct challenge coordination groups while serializing
        // authorizations that share a validation record (e.g. `example.com`
        // and `*.example.com`).
        struct PreparedAuthz {
            authz_url: String,
            authz: crate::acme_client::AcmeAuthorization,
            retry_after: Option<Duration>,
            fetched_at: Instant,
            challenge: crate::acme_client::AcmeChallenge,
            key_auth: String,
            solver: Arc<dyn Solver>,
        }

        if !order.authorizations.is_empty() {
            let fetch_semaphore = Semaphore::new(MAX_CONCURRENT_AUTHZ);
            type FetchFuture<'a> = Pin<
                Box<
                    dyn Future<
                            Output = Result<(
                                usize,
                                String,
                                crate::acme_client::AcmeAuthorization,
                                Option<Duration>,
                                Instant,
                            )>,
                        > + Send
                        + 'a,
                >,
            >;
            let mut fetches: Vec<FetchFuture<'_>> = order
                .authorizations
                .iter()
                .enumerate()
                .map(|(idx, authz_url)| {
                    let authz_url = authz_url.clone();
                    let semaphore = &fetch_semaphore;
                    let client = &client;
                    let account_key = &account_key;
                    let account_location = acct.location.as_str();
                    Box::pin(async move {
                        let _permit = semaphore
                            .acquire()
                            .await
                            .map_err(|_| Error::Other("authorization semaphore closed".into()))?;
                        let (authz, retry_after) = client
                            .get_authorization_with_retry(account_key, account_location, &authz_url)
                            .await?;
                        Ok((idx, authz_url, authz, retry_after, Instant::now()))
                    }) as FetchFuture<'_>
                })
                .collect();

            let mut fetched = Vec::with_capacity(fetches.len());
            while !fetches.is_empty() {
                let (completed_idx, outcome) = poll_fn(|cx| {
                    for (i, fut) in fetches.iter_mut().enumerate() {
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready((i, res));
                        }
                    }
                    Poll::Pending
                })
                .await;
                drop(fetches.swap_remove(completed_idx));
                fetched.push(outcome?);
            }
            fetched.sort_by_key(|(idx, ..)| *idx);

            let mut pending_authzs = Vec::with_capacity(fetched.len());

            for (idx, authz_url, authz, retry_after, fetched_at) in fetched {
                if authz.status == "valid" {
                    debug!(
                        identifier = %authz.identifier.value,
                        "authorization already valid, skipping"
                    );
                    continue;
                }

                if authz.status != "pending" {
                    return Err(AcmeError::Authorization(format!(
                        "cannot present a challenge for an authorization with status {}",
                        authz.status
                    ))
                    .into());
                }

                let challenge = self
                    .select_challenge(&authz.challenges, authz.identifier.id_type == "ip")?
                    .clone();

                debug!(
                    identifier = %authz.identifier.value,
                    challenge_type = %challenge.challenge_type,
                    "selected challenge"
                );

                let key_auth =
                    crate::acme_client::key_authorization(&challenge.token, &account_key)?;

                let solver = self.solver_for(&challenge.challenge_type)?;
                let solver: Arc<dyn Solver> = if !self.disable_distributed_solvers {
                    let prefix = issuer_key(ca_url);
                    Arc::new(DistributedSolver::with_prefix(
                        Box::new(SolverWrapper(solver)),
                        self.storage.clone(),
                        prefix,
                    ))
                } else {
                    solver
                };

                pending_authzs.push((
                    idx,
                    PreparedAuthz {
                        authz_url,
                        authz,
                        retry_after,
                        fetched_at,
                        challenge,
                        key_auth,
                        solver,
                    },
                ));
            }

            // Resolve solver coordination keys with bounded concurrency (so
            // DNS-01 CNAME delegation targets are discovered before grouping).
            type CoordFuture<'a> =
                Pin<Box<dyn Future<Output = (usize, String, PreparedAuthz)> + Send + 'a>>;
            let coord_semaphore = Semaphore::new(MAX_CONCURRENT_AUTHZ);
            let mut coord_futs: Vec<CoordFuture<'_>> = pending_authzs
                .into_iter()
                .map(|(idx, prepared)| {
                    let semaphore = &coord_semaphore;
                    Box::pin(async move {
                        let _permit = semaphore.acquire().await;
                        let coord_key = prepared
                            .solver
                            .coordination_key(&prepared.authz.identifier.value)
                            .await
                            .unwrap_or_else(|| authz_coordination_key(&prepared.authz.identifier));
                        (idx, coord_key, prepared)
                    }) as CoordFuture<'_>
                })
                .collect();

            let mut resolved_authzs = Vec::with_capacity(coord_futs.len());
            while !coord_futs.is_empty() {
                let (completed_idx, item) = poll_fn(|cx| {
                    for (i, fut) in coord_futs.iter_mut().enumerate() {
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready((i, res));
                        }
                    }
                    Poll::Pending
                })
                .await;
                drop(coord_futs.swap_remove(completed_idx));
                resolved_authzs.push(item);
            }
            resolved_authzs.sort_by_key(|(idx, ..)| *idx);

            let mut groups: Vec<Vec<PreparedAuthz>> = Vec::new();
            let mut group_indices: HashMap<String, usize> = HashMap::new();
            for (_, coord_key, prepared_authz) in resolved_authzs {
                if let Some(&group_idx) = group_indices.get(&coord_key) {
                    groups[group_idx].push(prepared_authz);
                } else {
                    let group_idx = groups.len();
                    group_indices.insert(coord_key, group_idx);
                    groups.push(vec![prepared_authz]);
                }
            }

            if !groups.is_empty() {
                let group_semaphore = Semaphore::new(MAX_CONCURRENT_AUTHZ);
                let (cancel_tx, cancel_rx) = watch::channel(false);
                type GroupFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
                let mut active_groups: Vec<GroupFuture<'_>> = groups
                    .into_iter()
                    .map(|group| {
                        let semaphore = &group_semaphore;
                        let cancel_tx = &cancel_tx;
                        let mut cancel_rx = cancel_rx.clone();
                        let client = &client;
                        let account_key = &account_key;
                        let account_location = acct.location.as_str();
                        Box::pin(async move {
                            let permit = tokio::select! {
                                biased;
                                _ = wait_for_cancel(&mut cancel_rx) => return Ok(()),
                                permit = semaphore.acquire() => {
                                    permit.map_err(|_| Error::Other("authorization semaphore closed".into()))?
                                }
                            };
                            let _permit = permit;

                            for item in group {
                                if *cancel_rx.borrow() {
                                    return Ok(());
                                }

                                let presented = PresentedChallenge {
                                    solver: Arc::clone(&item.solver),
                                    domain: item.authz.identifier.value.clone(),
                                    token: item.challenge.token.clone(),
                                    key_auth: item.key_auth.clone(),
                                    armed: true,
                                };

                                let present_outcome = tokio::select! {
                                    biased;
                                    _ = wait_for_cancel(&mut cancel_rx) => None,
                                    res = item.solver.present(
                                        &item.authz.identifier.value,
                                        &item.challenge.token,
                                        &item.key_auth,
                                    ) => Some(res),
                                };

                                match present_outcome {
                                    Some(Ok(())) => {}
                                    Some(Err(e)) => {
                                        let _ = cancel_tx.send(true);
                                        if let Err(cleanup_err) = presented.cleanup().await {
                                            warn!(
                                                identifier = %item.authz.identifier.value,
                                                error = %cleanup_err,
                                                "failed to clean up challenge solver"
                                            );
                                        }
                                        return Err(AcmeError::Challenge {
                                            challenge_type: item.challenge.challenge_type,
                                            message: format!("failed to present challenge: {e}"),
                                        }
                                        .into());
                                    }
                                    None => {
                                        if let Err(cleanup_err) = presented.cleanup().await {
                                            warn!(
                                                identifier = %item.authz.identifier.value,
                                                error = %cleanup_err,
                                                "failed to clean up cancelled challenge presentation"
                                            );
                                        }
                                        return Ok(());
                                    }
                                }

                                let wait_and_poll = async {
                                    item.solver
                                        .wait(
                                            &item.authz.identifier.value,
                                            &item.challenge.token,
                                            &item.key_auth,
                                        )
                                        .await
                                        .map_err(|e| {
                                            Error::from(AcmeError::Challenge {
                                                challenge_type: item
                                                    .challenge
                                                    .challenge_type
                                                    .clone(),
                                                message: format!("solver wait failed: {e}"),
                                            })
                                        })?;

                                    let (accepted, challenge_delay) = client
                                        .accept_challenge_with_retry(
                                            account_key,
                                            account_location,
                                            &item.challenge.url,
                                        )
                                        .await?;
                                    // Solver presentation and propagation already consumed some
                                    // or all of the delay requested by the authorization URL.
                                    let mut delay = item
                                        .retry_after
                                        .and_then(|d| d.checked_sub(item.fetched_at.elapsed()));
                                    if matches!(accepted.status.as_str(), "pending" | "processing")
                                    {
                                        delay = delay.max(challenge_delay);
                                    }
                                    client
                                        .poll_authorization_after(
                                            account_key,
                                            account_location,
                                            &item.authz_url,
                                            DEFAULT_AUTHZ_POLL_TIMEOUT.min(
                                                deadline.saturating_duration_since(Instant::now()),
                                            ),
                                            delay,
                                        )
                                        .await?;
                                    Ok::<(), Error>(())
                                };

                                let outcome = tokio::select! {
                                    biased;
                                    _ = wait_for_cancel(&mut cancel_rx) => None,
                                    res = wait_and_poll => Some(res),
                                };

                                // Cleanup the challenge deterministically before returning.
                                if let Err(cleanup_err) = presented.cleanup().await {
                                    warn!(
                                        identifier = %item.authz.identifier.value,
                                        error = %cleanup_err,
                                        "failed to clean up challenge solver"
                                    );
                                }

                                match outcome {
                                    Some(Ok(())) => {
                                        debug!(
                                            identifier = %item.authz.identifier.value,
                                            "authorization validated"
                                        );
                                    }
                                    Some(Err(err)) => {
                                        let _ = cancel_tx.send(true);
                                        return Err(err);
                                    }
                                    None => return Ok(()),
                                }
                            }

                            Ok(())
                        }) as GroupFuture<'_>
                    })
                    .collect();

                let mut first_error: Option<Error> = None;
                while !active_groups.is_empty() {
                    let (completed_idx, res) = poll_fn(|cx| {
                        for (i, fut) in active_groups.iter_mut().enumerate() {
                            if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                                return Poll::Ready((i, res));
                            }
                        }
                        Poll::Pending
                    })
                    .await;
                    drop(active_groups.swap_remove(completed_idx));
                    if let Err(err) = res
                        && first_error.is_none()
                    {
                        first_error = Some(err);
                    }
                }

                if let Some(err) = first_error {
                    return Err(err);
                }
            }
        }

        // Finalization and polling share one budget, including same-order
        // recovery when the CA has not yet made the order ready.
        let order_deadline = deadline.min(Instant::now() + DEFAULT_ORDER_POLL_TIMEOUT);
        let completed = client
            .complete_order_for_issuer(
                &account_key,
                &acct.location,
                &order_url,
                &order.finalize,
                csr_der,
                order_deadline,
            )
            .await?;

        // Step 7: download the certificate.
        let cert_url = completed.certificate.ok_or_else(|| {
            AcmeError::Certificate("order is valid but has no certificate URL".into())
        })?;

        let final_pem = if let Some(ref preference) = self.preferred_chains {
            let chains = client
                .download_certificate_chains_with_deadline(
                    &account_key,
                    &acct.location,
                    &cert_url,
                    crate::acme_client::MAX_ALTERNATE_CHAINS,
                    Some(deadline),
                )
                .await?;
            self.select_preferred_chain(&chains, preference)
        } else {
            client
                .download_certificate(&account_key, &acct.location, &cert_url)
                .await?
        };

        info!(domains = ?domains, ca = %crate::http::diagnostic_endpoint(ca_url), cert_url = %crate::http::diagnostic_endpoint(&cert_url), "certificate issued successfully");

        let metadata = serde_json::json!({
            "ca": ca_url,
            "account_location": acct.location,
            "order_url": order_url,
            "certificate_url": cert_url,
        });

        let issued = IssuedCertificate {
            certificate_pem: final_pem.into_bytes(),
            private_key_pem: Vec::new(), // CSR was provided externally.
            metadata,
        };

        Ok((issued, is_test))
    }

    // -----------------------------------------------------------------------
    // Chain preference selection
    // -----------------------------------------------------------------------

    /// Select a complete independent chain; never reorder its certificates.
    /// Root CN preferences take priority, followed by any issuer CN, then size.
    fn select_preferred_chain(&self, chains: &[String], preference: &ChainPreference) -> String {
        let inspected: Vec<_> = chains
            .iter()
            .filter_map(|pem| {
                let certificates = parse_certs_from_pem_bundle(pem).ok()?;
                let mut names = Vec::new();
                for der in &certificates {
                    let (_, certificate) =
                        x509_parser::certificate::X509Certificate::from_der(der).ok()?;
                    names.push(
                        certificate
                            .issuer()
                            .iter_common_name()
                            .filter_map(|attribute| attribute.as_str().ok().map(str::to_owned))
                            .collect::<Vec<_>>(),
                    );
                }
                Some((pem, names))
            })
            .collect();
        for wanted in &preference.root_common_name {
            if let Some((pem, _)) = inspected
                .iter()
                .find(|(_, names)| names.last().is_some_and(|root| root.contains(wanted)))
            {
                return (*pem).clone();
            }
        }
        for wanted in &preference.any_common_name {
            if let Some((pem, _)) = inspected
                .iter()
                .find(|(_, names)| names.iter().flatten().any(|name| name == wanted))
            {
                return (*pem).clone();
            }
        }
        if let Some(smallest) = preference.smallest {
            let selected = inspected.iter().min_by(|(a, _), (b, _)| {
                if smallest {
                    a.len().cmp(&b.len())
                } else {
                    b.len().cmp(&a.len())
                }
            });
            if let Some((pem, _)) = selected {
                return (*pem).clone();
            }
        }
        chains.first().cloned().unwrap_or_default()
    }

    // -----------------------------------------------------------------------
    // Account deletion (for account-does-not-exist recovery)
    // -----------------------------------------------------------------------

    /// Delete the locally stored account data and clear the in-memory cache.
    ///
    /// This is used when the CA reports that an account no longer exists
    /// (e.g. after a CA reinstall), allowing recovery by creating a fresh
    /// account on the next issuance attempt.
    async fn delete_account_and_clear_cache(
        &self,
        ca_url: &str,
        acct: &AcmeAccount,
        use_test: bool,
    ) -> Result<()> {
        // Match get_account's lock order: CA storage lock, then cache mutex.
        // The failed request carries its own snapshot; a newer registration
        // published while it was in flight must never be deleted or cleared.
        let lock_key = format!("acme_account_{}", issuer_key(ca_url));
        let _lock = acquire(Arc::clone(&self.storage), &lock_key).await?;
        let current = get_account(self.storage.as_ref(), ca_url, &self.email).await?;
        let unchanged = match &current {
            Some(current) => same_registered_account(current, acct)?,
            None => true,
        };
        if unchanged {
            if let Some(current) = &current {
                // A readable legacy pair needs an atomic proof before any
                // component is deleted; a partial cleanup must stay retryable.
                save_account_for_email(self.storage.as_ref(), ca_url, &self.email, current).await?;
            }
            let contact = get_primary_contact(acct);
            if !same_account_slot(ca_url, &self.email, &contact)
                && let Some(alias) = get_account(self.storage.as_ref(), ca_url, &contact).await?
                && same_registered_account(&alias, acct)?
            {
                save_account_for_email(self.storage.as_ref(), ca_url, &contact, &alias).await?;
                // Remove a known-invalid contact alias before its canonical
                // slot, so failure/cancellation cannot resurrect it by migration.
                delete_account_for_email(self.storage.as_ref(), ca_url, &contact).await?;
            }
            delete_account_for_email(self.storage.as_ref(), ca_url, &self.email).await?;
        }

        // Clear the cached account.
        let mutex = if use_test {
            &self.test_account
        } else {
            &self.account
        };
        let mut guard = mutex.lock().await;
        if let Some(cached) = guard.as_ref()
            && same_registered_account(cached, acct)?
        {
            *guard = None;
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CertIssuer trait implementation
// ---------------------------------------------------------------------------

impl AcmeIssuer {
    async fn issue_inner(
        &self,
        csr_der: &[u8],
        domains: &[String],
        replaces: Option<ReplacementHint<'_>>,
        deadline: Instant,
    ) -> Result<IssuedCertificate> {
        if self.resolver.is_some() {
            return Err(Error::Config("AcmeIssuer.resolver is not supported by arbitrary solvers; configure DNS resolution on Dns01Solver instead".into()));
        }
        let mut attempt: usize = 0;

        // First attempt: production CA.
        attempt += 1;
        info!(attempt = attempt, domains = ?domains, "starting certificate issuance");
        let result = self
            .do_issue(csr_der, domains, false, attempt, replaces, deadline)
            .await;

        match result {
            Ok((cert, _used_test)) => Ok(cert),
            Err(first_err) => {
                if matches!(
                    &first_err,
                    Error::Acme(
                        AcmeError::RateLimited { .. } | AcmeError::HttpResponse { status: 429, .. }
                    )
                ) {
                    return Err(first_err);
                }
                // If a test CA is configured and different from production,
                // try the test CA as a fallback to verify our setup is
                // correct.
                if self.ca != self.test_ca {
                    warn!(
                        error = %first_err,
                        "production CA issuance failed, trying test CA to verify setup"
                    );

                    attempt += 1;
                    info!(attempt = attempt, "retrying with test CA");
                    match self
                        .do_issue(csr_der, domains, true, attempt, None, deadline)
                        .await
                    {
                        Ok((_test_cert, _)) => {
                            info!("test CA issuance succeeded; retrying production CA once more");
                            // Test CA worked, so our setup is valid.
                            // Retry production CA once more.
                            attempt += 1;
                            info!(attempt = attempt, "retrying production CA");
                            let (cert, _) = self
                                .do_issue(csr_der, domains, false, attempt, replaces, deadline)
                                .await?;
                            return Ok(cert);
                        }
                        Err(test_err) => {
                            warn!(
                                error = %test_err,
                                "test CA issuance also failed"
                            );
                            // Both failed — return the original production error.
                            return Err(first_err);
                        }
                    }
                }

                Err(first_err)
            }
        }
    }
}

#[async_trait]
impl CertIssuer for AcmeIssuer {
    async fn issue(&self, csr_der: &[u8], domains: &[String]) -> Result<IssuedCertificate> {
        self.issue_replacement(csr_der, domains, None).await
    }

    async fn issue_replacement(
        &self,
        csr_der: &[u8],
        domains: &[String],
        replaces: Option<ReplacementHint<'_>>,
    ) -> Result<IssuedCertificate> {
        let deadline = Instant::now() + self.cert_obtain_timeout;
        tokio::time::timeout_at(
            deadline,
            self.issue_inner(csr_der, domains, replaces, deadline),
        )
        .await
        .map_err(|_| {
            Error::Timeout(format!(
                "certificate issuance exceeded {:?}",
                self.cert_obtain_timeout
            ))
        })?
    }

    async fn renewal_info(&self, leaf_der: &[u8]) -> Result<Option<crate::RenewalInfo>> {
        let id = crate::acme_client::ari_cert_id(leaf_der)?;
        self.get_client(false).await?.fetch_renewal_info(&id).await
    }

    fn issuer_key(&self) -> String {
        issuer_key(&self.ca)
    }

    fn legacy_issuer_key(&self) -> Option<String> {
        Some(crate::storage::legacy_issuer_key(&self.ca))
    }

    fn as_revoker(&self) -> Option<&dyn Revoker> {
        Some(self)
    }
}

// ---------------------------------------------------------------------------
// Revoker trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl Revoker for AcmeIssuer {
    async fn revoke(&self, cert_pem: &[u8], reason: Option<u8>) -> Result<()> {
        let cert_pem_str = std::str::from_utf8(cert_pem)
            .map_err(|e| AcmeError::Certificate(format!("cert PEM is not valid UTF-8: {e}")))?;

        let cert_ders = parse_certs_from_pem_bundle(cert_pem_str)?;
        if cert_ders.is_empty() {
            return Err(
                AcmeError::Certificate("no certificates found in PEM bundle".into()).into(),
            );
        }

        // Use the first (leaf) certificate for revocation.
        let leaf_der = &cert_ders[0];

        let client = self.get_client(false).await?;
        let acct = self.get_account(&client, false).await?;

        let account_key = crate::crypto::decode_private_key_pem(&acct.private_key_pem)
            .map_err(|e| AcmeError::Account(format!("failed to decode account key: {e}")))?;

        client
            .revoke_certificate(&account_key, &acct.location, leaf_der, reason)
            .await?;

        info!("certificate revoked");

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Convenience: issue with auto-generated key + CSR
// ---------------------------------------------------------------------------

impl AcmeIssuer {
    /// A convenience method that generates a private key and CSR, then issues
    /// the certificate.
    ///
    /// Returns an [`IssuedCertificate`] whose `private_key_pem` field is
    /// populated with the generated key.
    pub async fn issue_for_domains(&self, domains: &[String]) -> Result<IssuedCertificate> {
        if domains.is_empty() {
            return Err(Error::Config(
                "at least one domain is required for certificate issuance".into(),
            ));
        }

        // Generate a private key for the certificate.
        let private_key = generate_private_key_async(self.cert_key_type).await?;
        let mut private_key_pem = Zeroizing::new(encode_private_key_pem(&private_key)?);

        // Generate CSR.
        let csr_der = generate_csr(&private_key, domains, false)?;

        // Issue via the ACME protocol.
        let mut issued = self.issue(&csr_der, domains).await?;

        // Attach the generated private key.
        issued.private_key_pem = std::mem::take(&mut *private_key_pem).into_bytes();

        Ok(issued)
    }
}

// ---------------------------------------------------------------------------
// SolverWrapper — bridge Arc<dyn Solver> to Box<dyn Solver>
// ---------------------------------------------------------------------------

/// A simple wrapper that allows an `Arc<dyn Solver>` to be used where a
/// `Box<dyn Solver>` is expected (e.g. by [`DistributedSolver`]).
struct SolverWrapper(Arc<dyn Solver>);

#[async_trait]
impl Solver for SolverWrapper {
    async fn present(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        self.0.present(domain, token, key_auth).await
    }

    async fn wait(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        self.0.wait(domain, token, key_auth).await
    }

    async fn cleanup(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        self.0.cleanup(domain, token, key_auth).await
    }

    async fn coordination_key(&self, domain: &str) -> Option<String> {
        self.0.coordination_key(domain).await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod account_identity_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn ca_limiter_preserves_events_recorded_after_lookup() {
        let mut registry = CaRateLimiters::default();
        let limiter = registry.get("ca", "late");
        tokio::time::advance(Duration::from_secs(9)).await;
        for _ in 0..10 {
            assert!(limiter.try_allow_sync());
        }
        drop(limiter);

        // The entry is old enough for inspection, but the events are not.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!registry.get("ca", "late").try_allow_sync());
        assert!(registry.get("other", "late").try_allow_sync());
        assert!(registry.get("ca", "other").try_allow_sync());
        tokio::time::advance(CA_RATE_WINDOW).await;
        registry.get("ca", "fresh");
        assert_eq!(registry.limiters.len(), 1);
        assert_eq!(registry.checks.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn ca_limiter_keeps_active_handles_and_waiters_after_expiry() {
        let mut registry = CaRateLimiters::default();
        let active = registry.get("ca", "active");
        let full = registry.get("ca", "waiting");
        for _ in 0..10 {
            assert!(full.try_allow_sync());
        }
        // Keep only the suspended waiter and the registry's reference.
        let mut waiting = std::pin::pin!(async move { full.wait().await });
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(waiting.as_mut().poll(&mut context).is_pending());

        tokio::time::advance(CA_RATE_WINDOW).await;
        assert!(Arc::ptr_eq(&active, &registry.get("ca", "active")));
        let same = registry.get("ca", "waiting");
        assert_eq!(waiting.await, CA_RATE_WINDOW);
        for _ in 0..9 {
            assert!(same.try_allow_sync());
        }
        assert!(!same.try_allow_sync());
    }

    #[tokio::test(start_paused = true)]
    async fn ca_limiter_reclaims_churn_in_bounded_batches() {
        let mut registry = CaRateLimiters::default();
        for i in 0..3 * CA_REAP_BATCH {
            registry.get("ca", &i.to_string());
        }
        tokio::time::advance(CA_RATE_WINDOW).await;
        for remaining in [2, 1, 0] {
            registry.get("ca", "current");
            assert_eq!(registry.limiters.len(), remaining * CA_REAP_BATCH + 1);
            assert_eq!(registry.checks.len(), registry.limiters.len());
        }
    }

    #[test]
    fn test_issuer_key_lets_encrypt() {
        let ik = issuer_key(LETS_ENCRYPT_PRODUCTION);
        assert!(ik.starts_with("_certon-ca-v2/"));
        assert_eq!(ik.len(), "_certon-ca-v2/".len() + 64);
        assert_eq!(
            crate::storage::legacy_issuer_key(LETS_ENCRYPT_PRODUCTION),
            "acme-v02.api.letsencrypt.org-directory"
        );
    }

    #[test]
    fn test_issuer_key_staging() {
        let ik = issuer_key(LETS_ENCRYPT_STAGING);
        assert_ne!(ik, issuer_key(LETS_ENCRYPT_PRODUCTION));
        assert_eq!(
            crate::storage::legacy_issuer_key(LETS_ENCRYPT_STAGING),
            "acme-staging-v02.api.letsencrypt.org-directory"
        );
    }

    #[test]
    fn test_chain_preference_default() {
        let pref = ChainPreference::default();
        assert!(pref.smallest.is_none());
        assert!(pref.root_common_name.is_empty());
        assert!(pref.any_common_name.is_empty());
    }

    #[test]
    fn test_issued_certificate_fields() {
        let ic = IssuedCertificate {
            certificate_pem: b"cert data".to_vec(),
            private_key_pem: b"key data".to_vec(),
            metadata: serde_json::json!({"url": "https://example.com"}),
        };
        assert_eq!(ic.certificate_pem, b"cert data");
        assert_eq!(ic.private_key_pem, b"key data");
        assert!(ic.metadata.is_object());
    }

    #[test]
    fn test_challenge_type_constants() {
        assert_eq!(CHALLENGE_TYPE_HTTP01, "http-01");
        assert_eq!(CHALLENGE_TYPE_DNS01, "dns-01");
        assert_eq!(CHALLENGE_TYPE_TLSALPN01, "tls-alpn-01");
    }

    #[test]
    fn custom_ca_fallback_requires_explicit_configuration() {
        assert!(matches!(
            AcmeIssuer::builder().try_build(),
            Err(Error::Config(_))
        ));
        let storage = Arc::new(crate::FileStorage::new("unused"));
        let bound = AcmeIssuer::builder()
            .external_account(ExternalAccountBinding {
                kid: "account".into(),
                hmac_key: vec![42],
            })
            .storage(storage.clone())
            .try_build()
            .unwrap();
        assert_eq!(bound.test_ca, bound.ca);
        let issuer = AcmeIssuer::builder()
            .storage(storage.clone())
            .ca("https://private.example")
            .build();
        assert_eq!(issuer.test_ca, issuer.ca);
        let issuer = AcmeIssuer::builder()
            .test_ca("https://stage.example")
            .storage(storage.clone())
            .ca("https://private.example")
            .build();
        assert_eq!(issuer.test_ca, "https://stage.example");
        assert_eq!(
            AcmeIssuer::builder().storage(storage).build().test_ca,
            DEFAULT_TEST_CA
        );
    }

    #[test]
    fn test_default_ca_urls() {
        assert_eq!(DEFAULT_CA, LETS_ENCRYPT_PRODUCTION);
        assert_eq!(DEFAULT_TEST_CA, LETS_ENCRYPT_STAGING);
    }

    #[test]
    fn authz_coordination_key_groups_apex_and_wildcard_and_normalizes_ips() {
        let dns = |value: &str| crate::acme_client::AcmeIdentifier {
            id_type: "dns".into(),
            value: value.into(),
        };
        let ip = |value: &str| crate::acme_client::AcmeIdentifier {
            id_type: "ip".into(),
            value: value.into(),
        };

        let base = authz_coordination_key(&dns("example.com"));
        assert_eq!(base, authz_coordination_key(&dns("*.example.com")));
        assert_eq!(base, authz_coordination_key(&dns("EXAMPLE.COM.")));
        assert_eq!(base, authz_coordination_key(&dns("*.Example.Com.")));

        assert_ne!(base, authz_coordination_key(&dns("a.example.com")));
        assert_ne!(
            authz_coordination_key(&dns("a.example.com")),
            authz_coordination_key(&dns("b.example.com"))
        );
        assert_eq!(
            authz_coordination_key(&dns("a.example.com")),
            authz_coordination_key(&dns("*.a.example.com"))
        );

        assert_eq!(
            authz_coordination_key(&ip("2001:0db8:0:0::1")),
            authz_coordination_key(&ip("2001:db8::1"))
        );
        assert_ne!(
            authz_coordination_key(&ip("192.0.2.1")),
            authz_coordination_key(&ip("192.0.2.2"))
        );
    }
}
