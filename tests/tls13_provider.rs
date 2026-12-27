// Exercise an embedder's valid restricted provider in a dedicated process.
use std::sync::Arc;

use certon::{CertManager, FileStorage, crypto};

#[test]
fn tls13_only_provider_is_preserved_by_fallible_and_legacy_apis() {
    #[cfg(feature = "aws-lc-rs")]
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(not(feature = "aws-lc-rs"))]
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    assert!(!provider.cipher_suites.is_empty());
    provider.install_default().unwrap();
    let installed = rustls::crypto::CryptoProvider::get_default().unwrap();

    for builder in [
        crypto::try_tls_client_builder().unwrap(),
        crypto::tls_client_builder(),
    ] {
        let client = builder
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(Arc::ptr_eq(client.crypto_provider(), installed));
    }
    let directory = tempfile::tempdir().unwrap();
    let manager = CertManager::builder()
        .storage(Arc::new(FileStorage::new(directory.path())))
        .build();
    let config = manager.try_server_config().unwrap();
    let legacy = manager.server_config();
    assert!(Arc::ptr_eq(config.crypto_provider(), installed));
    assert!(Arc::ptr_eq(legacy.crypto_provider(), installed));
    assert_eq!(config.alpn_protocols, legacy.alpn_protocols);
}
