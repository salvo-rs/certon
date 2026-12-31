//! # Certon
//!
//! Automatic HTTPS/TLS certificate management using the ACME protocol.
//!
//! Certon provides production-grade automatic certificate management.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use certon::CertManager;
//!
//! #[tokio::main]
//! async fn main() -> certon::Result<()> {
//!     let domains = vec!["example.com".into()];
//!     let tls_config = certon::manage(&domains).await?;
//!     // Use tls_config with your server...
//!     Ok(())
//! }
//! ```
//!
//! ## Architecture
//!
//! - [`CertManager`] runs the certificate lifecycle: obtain, renew, revoke, cache, serve.
//! - [`Policy`] holds certificate management settings.
//! - [`AcmeIssuer`] and `ZeroSslIssuer` (with `zerossl`) implement [`CertIssuer`].
//! - [`CertCache`] provides an in-memory certificate store indexed by domain name for fast TLS
//!   handshake lookups.
//! - [`CertResolver`] implements [`rustls::server::ResolvesServerCert`] and plugs directly into a
//!   `rustls::ServerConfig`.
//! - [`CertStore`] holds certificates; [`KeyValueCertStore`] adapts a [`Storage`].
//! - [`Storage`] provides key-value persistence and cluster locks.
//! - [`http`] owns the shared outbound HTTP client.
//! - [`start_maintenance`] runs background loops that renew certificates and refresh OCSP staples.
//! - [`Manager`] is an external certificate provider trait for custom sources.
//! - [`PreChecker`] validates domains before ACME issuance is attempted.
//! - [`HttpsRedirectHandler`] redirects HTTP traffic to HTTPS.

#![forbid(unsafe_code)]

#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
compile_error!("Either the `aws-lc-rs` (default) or `ring` feature must be enabled");

use std::sync::Arc;

#[cfg(all(feature = "aws-lc-rs", feature = "ring"))]
use p521 as _;
#[cfg(all(feature = "aws-lc-rs", feature = "rsa-keys"))]
use rsa as _;

/// Install a default rustls provider while preserving an embedder's choice.
///
/// Useful when building rustls configurations with both provider features enabled.
pub fn install_default_crypto_provider() {
    http::install_crypto_provider();
}

pub mod account;
pub mod acme_client;
pub mod acme_issuer;
mod ari;
pub mod async_jobs;
pub mod cache;
pub mod cert_store;
pub mod certificates;
mod challenge;
pub mod crypto;
#[cfg(feature = "dns-01")]
pub mod dns_util;
pub mod error;
pub mod file_storage;
pub mod handshake;
pub mod http;
pub mod http_handler;
pub mod maintain;
pub mod manager;
pub mod ocsp;
pub mod policy;
pub mod rate_limiter;
pub mod redirect;
pub mod solvers;
pub mod storage;
mod tls_listener;
#[cfg(feature = "zerossl")]
pub mod zerossl_issuer;

// ---------------------------------------------------------------------------
// Re-exports of key public types
// ---------------------------------------------------------------------------

pub use account::{prompt_user_agreement, prompt_user_for_email};
pub use acme_client::{
    LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING, RenewalInfo, RenewalWindow, ZEROSSL_PRODUCTION,
    ari_cert_id,
};
pub use acme_issuer::{
    AcmeIssuer, AcmeIssuerBuilder, CertIssuer, IssuedCertificate, Manager, PreChecker,
    ReplacementHint, Revoker,
};
pub use cache::{CacheOptions, CertCache};
pub use cert_store::{CertStore, KeyValueCertStore};
pub use certificates::{Certificate, CertificatePrivateKey, PrivateKeyKind};
pub use crypto::{CertificateKeySource, KeyType, PrivateKey};
pub use error::{Error, Result};
pub use file_storage::FileStorage;
pub use handshake::{CertResolver, OnDemandConfig};
pub use http::set_user_agent;
pub use maintain::{MaintenanceConfig, MaintenanceHandle};
pub use manager::{CertManager, CertManagerBuilder, MaintenanceSelector};
pub use ocsp::OcspConfig;
pub use policy::{CertificateSelector, IssuerPolicy, Policy};
pub use rate_limiter::{RateLimiter, cert_obtain_limiter, cert_renew_limiter};
pub use redirect::{
    HttpsRedirectHandler, RedirectLimits, start_https_redirect, start_https_redirect_to_host,
};
pub use solvers::{
    DistributedSolver, EmbeddedHttp01Solver, EmbeddedTlsAlpn01Solver, Http01Solver, Solver,
    TlsAlpn01Solver,
};
#[cfg(feature = "dns-01")]
pub use solvers::{Dns01Solver, DnsProvider};
pub use storage::{
    CertificateResource, KeyInfo, LockGuard, LockToken, Storage, StorageKeys, acquire, try_acquire,
};
pub use tls_listener::{BoundTlsListener, TlsListenerLimits};
#[cfg(feature = "zerossl")]
pub use zerossl_issuer::{ZeroSslApiIssuer, ZeroSslIssuer};

// ---------------------------------------------------------------------------
// High-level convenience functions
// ---------------------------------------------------------------------------

/// Manage certificates for the given domains using a default configuration.
///
/// This is the highest-level entry point. It:
///
/// 1. Creates a [`CertManager`] backed by the default [`FileStorage`].
/// 2. Calls [`CertManager::manage`] to obtain (or load from storage) and cache certificates for
///    every domain.
/// 3. Returns a [`rustls::ServerConfig`] wired up with a [`CertResolver`] that serves the managed
///    certificates.
///
/// # Errors
///
/// Returns an error if rustls rejects the process provider for the default
/// protocol versions or certificate management fails (e.g. no ACME issuers
/// configured, network errors during issuance, storage errors). New default
/// accounts require explicit consent via [`manage_with_agreement`].
/// This function obtains/loads certificates; use a [`CertManager`] and
/// [`start_maintenance`] for automatic periodic renewal.
///
/// # Example
///
/// ```rust,no_run
/// #[tokio::main]
/// async fn main() -> certon::Result<()> {
///     let domains = vec!["example.com".into()];
///     let tls_config = certon::manage(&domains).await?;
///     // Use tls_config with a tokio-rustls TlsAcceptor, hyper, axum, etc.
///     Ok(())
/// }
/// ```
pub async fn manage(domains: &[String]) -> Result<rustls::ServerConfig> {
    manage_with_agreement(domains, false).await
}

/// Like [`manage`], with explicit consent to the CA's terms for a new account.
/// Set `agreed` only after reviewing the CA's terms of service.
pub async fn manage_with_agreement(
    domains: &[String],
    agreed: bool,
) -> Result<rustls::ServerConfig> {
    // Validate TLS before issuing certificates or spawning maintenance.
    let builder = crypto::try_tls_server_builder()?;
    let config = default_manager(agreed);
    ensure_default_agreement(&config, domains, agreed).await?;
    config.manage(domains).await?;

    let maintenance = start_maintenance(&config);
    Ok(config.server_config_with_maintenance(builder, maintenance))
}

/// Obtain/load certificates for `domains` and bind a TLS listener on `addr`.
///
/// Returns a [`BoundTlsListener`] that owns the bound TCP socket and TLS
/// acceptor. This is a convenience function that combines certificate
/// management with listener setup.
///
/// # Errors
///
/// Returns an error if TLS configuration, certificate management or address binding fails.
pub async fn listen(domains: &[String], addr: &str) -> Result<BoundTlsListener> {
    listen_with_agreement(domains, addr, false).await
}

/// Like [`listen`], with explicit CA terms consent for a new account.
pub async fn listen_with_agreement(
    domains: &[String],
    addr: &str,
    agreed: bool,
) -> Result<BoundTlsListener> {
    let tls_cfg = manage_with_agreement(domains, agreed).await?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::Other(format!("failed to bind listener on {addr}: {e}")))?;
    Ok(BoundTlsListener::new(
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg)),
    ))
}

/// Obtain or load certificates for `domains`, and wait for it.
///
/// Use this when you already have a `rustls::ServerConfig` and only need the
/// certificates to exist; [`manage`] is the one that hands you a server
/// configuration as well.
///
/// # Errors
///
/// Returns an error if certificate management fails.
pub async fn obtain(domains: &[String]) -> Result<()> {
    obtain_with_agreement(domains, false).await
}

/// Like [`obtain`], with explicit agreement to the CA's terms for a new account.
pub async fn obtain_with_agreement(domains: &[String], agreed: bool) -> Result<()> {
    let manager = default_manager(agreed);
    ensure_default_agreement(&manager, domains, agreed).await?;
    manager.manage(domains).await
}

async fn ensure_default_agreement(
    manager: &CertManager,
    domains: &[String],
    agreed: bool,
) -> Result<()> {
    if agreed || domains.is_empty() {
        return Ok(());
    }
    let issuer = storage::issuer_key(LETS_ENCRYPT_PRODUCTION);
    let mut needs_account = false;
    for domain in domains {
        let resource = match manager.issuers.iter().find(|ca| ca.issuer_key() == issuer) {
            Some(ca) => {
                manager
                    .load_issuer_resource(ca.as_ref(), &domain.to_lowercase())
                    .await?
            }
            None => None,
        };
        match resource {
            None => {
                needs_account = true;
                break;
            }
            Some(resource) => {
                let mut certificate =
                    Certificate::from_pem(&resource.certificate_pem, &resource.private_key_pem)?;
                certificate.issuer_key = issuer.clone();
                ari::attach_cached(
                    manager.storage.as_ref(),
                    &manager.cache,
                    &mut certificate,
                    manager.policy.disable_ari,
                )
                .await;
                if ari::needs_renewal(
                    &certificate,
                    manager.policy.renewal_window_ratio,
                    manager.policy.disable_ari,
                ) {
                    needs_account = true;
                    break;
                }
            }
        }
    }
    if needs_account
        && account::get_account(manager.storage.as_ref(), LETS_ENCRYPT_PRODUCTION, "")
            .await?
            .is_none()
    {
        return Err(Error::Config("registering a new CA account requires explicit agreement to its terms: use manage_with_agreement/obtain_with_agreement after reviewing the terms, or configure AcmeIssuer::agreed(true)".into()));
    }

    Ok(())
}

fn default_manager(agreed: bool) -> CertManager {
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::default());
    let issuer = AcmeIssuer::builder()
        .storage(storage.clone())
        .agreed(agreed)
        .http01_solver(Arc::new(Http01Solver::default()))
        .tlsalpn01_solver(Arc::new(TlsAlpn01Solver::default()))
        .build();
    CertManager::builder()
        .storage(storage)
        .issuers(vec![Arc::new(issuer)])
        .build()
}

/// Obtain or load certificates for `domains` without waiting.
///
/// The returned handle can be awaited if you later decide you do want to
/// know how it went.
pub fn obtain_in_background(domains: &[String]) -> tokio::task::JoinHandle<Result<()>> {
    let domains = domains.to_vec();
    tokio::spawn(async move { obtain(&domains).await })
}

/// Start background certificate maintenance for a [`CertManager`].
///
/// Spawns a tokio task that periodically:
/// - Checks all managed certificates in the config's cache for renewal.
/// - Refreshes OCSP staples for cached certificates.
///
/// Uses the cache's current [`CacheOptions`] renewal and OCSP intervals and
/// follows [`CertCache::set_options`] updates. A changed timer waits one full
/// new interval from adoption; the other timer and independent ARI/OCSP
/// deadlines retain their schedules. Low-level maintenance entry points use
/// their explicit [`MaintenanceConfig`] instead.
///
/// The returned [`tokio::task::JoinHandle`] can be used to monitor the
/// maintenance task. To stop maintenance, call [`CertCache::stop`] on
/// the config's cache, which signals the task to exit gracefully.
///
/// # Example
///
/// ```rust,no_run
/// # use std::sync::Arc;
/// # use certon::{CertManager, FileStorage, Storage};
/// # fn example() {
/// let storage: Arc<dyn Storage> = Arc::new(FileStorage::default());
/// let config = CertManager::builder().storage(storage).build();
/// let handle = certon::start_maintenance(&config);
/// // ... later, to stop:
/// // config.cache.stop();
/// # }
/// ```
pub fn start_maintenance(config: &CertManager) -> tokio::task::JoinHandle<()> {
    let manager = Arc::new(config.detached());
    let renew = renewal_callback(manager.clone());
    maintain::start_maintenance_following_cache(manager, renew)
}

/// Start background certificate maintenance for a [`CertManager`], returning a
/// [`MaintenanceHandle`] with an isolated stop signal.
///
/// Stopping, dropping, or calling [`MaintenanceHandle::shutdown`] on the
/// returned handle stops only this maintenance loop without calling
/// [`CertCache::stop`] on the shared cache.
pub fn start_maintenance_managed(config: &CertManager) -> MaintenanceHandle {
    let manager = Arc::new(config.detached());
    let renew = renewal_callback(manager.clone());
    maintain::start_maintenance_following_cache_managed(manager, renew)
}

fn maintenance_renewal(config: &CertManager) -> Arc<maintain::ReasonedRenewFn> {
    renewal_callback(Arc::new(config.detached()))
}

fn renewal_callback(manager: Arc<CertManager>) -> Arc<maintain::ReasonedRenewFn> {
    Arc::new(move |domain: String, reason: maintain::RenewalReason| {
        let manager = Arc::clone(&manager);
        Box::pin(async move {
            match reason {
                maintain::RenewalReason::Expiring => manager.renew(&domain, false).await,
                maintain::RenewalReason::Revoked { leaf_hash } => {
                    manager.renew_observed_revocation(&domain, &leaf_hash).await
                }
            }
        })
    })
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;

    struct Issuer;
    #[async_trait::async_trait]
    impl CertIssuer for Issuer {
        async fn issue(&self, _: &[u8], _: &[String]) -> Result<IssuedCertificate> {
            Err(Error::Other("configured issuer reached".into()))
        }
        fn issuer_key(&self) -> String {
            "test".into()
        }
    }

    #[tokio::test]
    async fn maintenance_keeps_the_issuer_and_renewal_policy() {
        let directory = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(directory.path()));
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        storage::store_certificate(
            storage.as_ref(),
            "test",
            &CertificateResource {
                sans: vec!["example.com".into()],
                certificate_pem: cert.cert.pem().into_bytes(),
                private_key_pem: cert.signing_key.serialize_pem().into_bytes(),
                issuer_key: "test".into(),
                issuer_data: None,
            },
        )
        .await
        .unwrap();
        let config = CertManager::builder()
            .storage(storage)
            .issuers(vec![Arc::new(Issuer)])
            .interactive(true)
            .renewal_window_ratio(1.0)
            .build();
        let error =
            maintenance_renewal(&config)("example.com".into(), maintain::RenewalReason::Expiring)
                .await
                .unwrap_err();
        assert!(
            error.to_string().contains("configured issuer reached"),
            "{error}"
        );
    }
    #[tokio::test]
    async fn revoked_maintenance_bypasses_the_regular_renewal_window() {
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::cert_store::tests::InMemory::default());
        let certificate = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        store
            .save(
                "test",
                &CertificateResource {
                    sans: vec!["example.com".into()],
                    certificate_pem: certificate.cert.pem().into_bytes(),
                    private_key_pem: certificate.signing_key.serialize_pem().into_bytes(),
                    issuer_key: "test".into(),
                    issuer_data: None,
                },
            )
            .await
            .unwrap();
        let manager = CertManager::builder()
            .storage(Arc::new(FileStorage::new(directory.path())))
            .certificates(store)
            .issuers(vec![Arc::new(Issuer)])
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();
        assert!(
            maintenance_renewal(&manager)("example.com".into(), maintain::RenewalReason::Expiring)
                .await
                .is_ok()
        );
        let cert = manager.cache_certificate("example.com").await.unwrap();
        let leaf_hash = crate::storage::certificate_leaf_hash(&cert).unwrap();
        let reason = maintain::RenewalReason::Revoked { leaf_hash };
        maintenance_renewal(&manager)("example.com".into(), reason.clone())
            .await
            .unwrap();
        manager
            .cache
            .update_ocsp_if_present(&cert.hash, Some(crate::ocsp::OcspStatus::Revoked), None)
            .await
            .unwrap();
        let error = maintenance_renewal(&manager)("example.com".into(), reason)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("configured issuer reached"),
            "{error}"
        );
    }
    #[tokio::test]
    async fn new_default_accounts_require_explicit_consent_before_network_io() {
        let directory = tempfile::tempdir().unwrap();
        let manager = CertManager::builder()
            .storage(Arc::new(FileStorage::new(directory.path())))
            .build();
        let error = ensure_default_agreement(&manager, &["example.com".into()], false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("manage_with_agreement"));
        ensure_default_agreement(&manager, &["example.com".into()], true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn start_maintenance_managed_shuts_down_without_stopping_cache() {
        let directory = tempfile::tempdir().unwrap();
        let manager = Arc::new(
            CertManager::builder()
                .storage(Arc::new(FileStorage::new(directory.path())))
                .build(),
        );
        let handle = start_maintenance_managed(&manager);
        assert!(!handle.is_stopped());
        tokio::task::yield_now().await;
        handle.shutdown().await;
        assert!(!*manager.cache.subscribe_stop().borrow());
    }
}
