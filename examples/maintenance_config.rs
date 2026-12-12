//! Select a maintenance configuration by certificate using a shared cache.
//!
//! Run with `cargo run --example maintenance_config`. The example observes one
//! maintenance pass using a local test certificate. No CA is contacted.

use std::sync::Arc;
use std::time::Duration;

use certon::{CacheOptions, CertCache, CertManager, Certificate, FileStorage, OcspConfig};
use tokio::sync::Notify;

const TENANT_HOST: &str = "tenant.example.test";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    certon::install_default_crypto_provider();
    let directory = tempfile::tempdir()?;
    let cache = CertCache::new(CacheOptions {
        ocsp_check_interval: Duration::from_millis(100),
        ..Default::default()
    });

    let tenant_manager = Arc::new(
        CertManager::builder()
            .cache(cache.clone())
            .storage(Arc::new(FileStorage::new(directory.path().join("tenant"))))
            .renewal_window_ratio(0.5)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .disable_ari(true)
            .try_build()?,
    );
    let selected = Arc::new(Notify::new());
    let default_manager = CertManager::builder()
        .cache(cache.clone())
        .storage(Arc::new(FileStorage::new(directory.path().join("default"))))
        .disable_ari(true)
        .maintenance_selector(Arc::new({
            let selected = selected.clone();
            move |certificate| {
                if certificate.names.iter().any(|name| name == TENANT_HOST) {
                    println!(
                        "Selected maintenance for {TENANT_HOST} (renewal ratio: {})",
                        tenant_manager.policy().renewal_window_ratio,
                    );
                    selected.notify_one();
                    Some(tenant_manager.clone())
                } else {
                    // Other certificates use the manager that starts maintenance.
                    None
                }
            }
        }))
        .try_build()?;

    // This local credential lets the maintenance scan exercise the selector
    // without setting up a public domain or testing ACME renewal.
    let generated = rcgen::generate_simple_self_signed(vec![TENANT_HOST.into()])?;
    cache
        .add(Certificate::from_pem(
            generated.cert.pem().as_bytes(),
            generated.signing_key.serialize_pem().as_bytes(),
        )?)
        .await;

    let maintenance = certon::start_maintenance(&default_manager);
    let result = tokio::time::timeout(Duration::from_secs(5), selected.notified()).await;
    cache.stop_and_wait().await;
    maintenance.await?;
    result?;

    Ok(())
}
