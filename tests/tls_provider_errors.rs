// A process-wide provider cannot be replaced. Keep this fixture isolated
// from tests that need a working rustls configuration.
use std::sync::Arc;

use certon::{CertManager, Error, FileStorage, Solver, TlsAlpn01Solver, TlsListenerLimits, crypto};

fn assert_config_error<T>(result: certon::Result<T>) {
    match result {
        Err(Error::Config(message)) => assert!(message.contains("TLS versions"), "{message}"),
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("accepted an incompatible provider"),
    }
}

#[tokio::test]
async fn incompatible_provider_returns_config_errors_before_starting_tls_services() {
    #[cfg(feature = "aws-lc-rs")]
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(not(feature = "aws-lc-rs"))]
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.clear();
    provider.install_default().unwrap();

    assert_config_error(crypto::try_tls_server_builder());
    assert_config_error(crypto::try_tls_client_builder());
    let directory = tempfile::tempdir().unwrap();
    let manager = CertManager::builder()
        .storage(Arc::new(FileStorage::new(directory.path())))
        .build();
    assert_config_error(manager.try_server_config());
    assert_config_error(
        manager
            .bind_tls("127.0.0.1:0", TlsListenerLimits::default())
            .await,
    );
    assert_config_error(
        manager
            .client_config("example.com", rustls::RootCertStore::empty())
            .await,
    );
    assert_config_error(certon::manage(&[]).await);
    assert_config_error(certon::listen(&[], "127.0.0.1:0").await);
    let solver = TlsAlpn01Solver::new(0).with_listen_host("127.0.0.1");
    assert_config_error(solver.present("example.com", "token", "token.thumb").await);
}
