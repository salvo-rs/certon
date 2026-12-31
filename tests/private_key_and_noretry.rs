use std::error::Error as StdError;
use std::io::{ErrorKind, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use certon::acme_client::AcmeClient;
use certon::async_jobs::{RetryConfig, do_with_retry, no_retry, should_retry};
use certon::error::StorageError;
use certon::handshake::cert_to_certified_key;
use certon::{
    CacheOptions, CertCache, CertManager, Certificate, CertificatePrivateKey, Error, FileStorage,
    PrivateKeyKind,
};
use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn certificate_private_key_rejects_empty_der_and_redacts_debug() {
    for kind in [
        PrivateKeyKind::Pkcs8,
        PrivateKeyKind::Pkcs1,
        PrivateKeyKind::Sec1,
    ] {
        assert!(CertificatePrivateKey::try_new(kind, Vec::new()).is_err());
    }
    assert!(CertificatePrivateKey::from_der(PrivatePkcs8KeyDer::from(&[][..]).into()).is_err());
    assert!(CertificatePrivateKey::from_der(PrivatePkcs1KeyDer::from(&[][..]).into()).is_err());
    assert!(CertificatePrivateKey::from_der(PrivateSec1KeyDer::from(&[][..]).into()).is_err());

    let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let empty_key_pem = "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
    assert!(
        Certificate::from_pem(generated.cert.pem().as_bytes(), empty_key_pem.as_bytes()).is_err(),
        "from_pem must reject empty private key DER blocks upfront"
    );

    let secret = vec![0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe];
    let pk = CertificatePrivateKey::try_new(PrivateKeyKind::Pkcs8, secret).unwrap();
    let debug = format!("{pk:?}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
    assert!(!debug.contains("222"), "{debug}");
    assert!(!debug.contains("deadbeef"), "{debug}");
}

#[test]
fn certificate_private_key_is_format_tagged_storage_and_defers_asn1_parsing_to_signing_key() {
    certon::install_default_crypto_provider();

    let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let valid_cert = Certificate::from_pem(
        generated.cert.pem().as_bytes(),
        generated.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let pkcs8_bytes = valid_cert.private_key_der().unwrap().secret_der().to_vec();

    // Non-empty opaque bytes are accepted by format-tagged storage, then
    // rejected when converted to a cryptographic signing key.
    let mut malformed = valid_cert.clone();
    malformed.replace_private_key(Some(
        CertificatePrivateKey::try_new(PrivateKeyKind::Pkcs8, vec![0xde, 0xad, 0xbe, 0xef])
            .unwrap(),
    ));
    assert!(cert_to_certified_key(&malformed).is_err());

    // Valid EC PKCS#8 DER bytes tagged as RSA PKCS#1 are stored verbatim and
    // rejected when parsed as an RSA key during CertifiedKey creation.
    let mut mismatched = valid_cert;
    mismatched.replace_private_key(Some(
        CertificatePrivateKey::try_new(PrivateKeyKind::Pkcs1, pkcs8_bytes).unwrap(),
    ));
    assert!(cert_to_certified_key(&mismatched).is_err());
}

#[tokio::test]
async fn certificate_key_borrowing_and_owned_client_credentials_work_end_to_end() {
    certon::install_default_crypto_provider();

    let generated = rcgen::generate_simple_self_signed(vec!["client.example.com".into()]).unwrap();
    let cert = Certificate::from_pem(
        generated.cert.pem().as_bytes(),
        generated.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();

    // Clone shares the underlying key allocation without copying DER bytes.
    let cloned = cert.clone();
    assert_eq!(
        cert.private_key_der().unwrap().secret_der().as_ptr(),
        cloned.private_key_der().unwrap().secret_der().as_ptr()
    );

    // Server handshake key conversion borrows directly.
    let certified = cert_to_certified_key(&cert).unwrap();
    certified.keys_match().unwrap();

    // Client credentials return an owned PrivateKeyDer<'static> snapshot.
    let dir = tempfile::tempdir().unwrap();
    let cache = CertCache::new(CacheOptions::default());
    cache.add(cert.clone()).await;
    let manager = CertManager::builder()
        .storage(Arc::new(FileStorage::new(dir.path())))
        .cache(cache)
        .build();
    let (chain, owned_key) = manager
        .client_credentials("client.example.com")
        .await
        .unwrap();
    assert_eq!(chain, cert.cert_chain);
    assert_eq!(
        owned_key.secret_der(),
        cert.private_key_der().unwrap().secret_der()
    );
}

#[tokio::test]
async fn no_retry_stops_retries_and_preserves_storage_and_io_error_sources() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let cfg = RetryConfig {
        intervals: vec![Duration::from_millis(5)],
        max_duration: Duration::from_secs(1),
        max_retries: 5,
    };

    let err = do_with_retry(&cfg, |_| {
        let attempts = Arc::clone(&attempts);
        async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            let io_err = std::io::Error::new(ErrorKind::PermissionDenied, "secret");
            let wrapped = no_retry(Error::from(io_err));
            assert!(!should_retry(&wrapped));
            Err(wrapped)
        }
    })
    .await
    .unwrap_err();

    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert!(!should_retry(&err));

    let mut saw_inner_certon_error = false;
    let mut saw_storage_io = false;
    let mut saw_permission_denied = false;
    let mut cursor = err.source();
    while let Some(src) = cursor {
        if let Some(Error::Storage(StorageError::Io(_))) = src.downcast_ref::<Error>() {
            saw_inner_certon_error = true;
        }
        if let Some(StorageError::Io(_)) = src.downcast_ref::<StorageError>() {
            saw_storage_io = true;
        }
        if let Some(io_err) = src.downcast_ref::<std::io::Error>()
            && io_err.kind() == ErrorKind::PermissionDenied
        {
            saw_permission_denied = true;
        }
        cursor = src.source();
    }

    assert!(saw_inner_certon_error);
    assert!(saw_storage_io);
    assert!(saw_permission_denied);
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn no_retry_preserves_diagnostic_url_redaction_in_display_debug_sources_and_logs() {
    const USER: &str = "NORETRY_SECRET_USER";
    const PASS: &str = "NORETRY_SECRET_PASS";
    const PATH_SECRET: &str = "NORETRY_SECRET_TENANT";
    const QUERY_SECRET: &str = "NORETRY_SECRET_TOKEN";
    const FRAG_SECRET: &str = "NORETRY_SECRET_FRAG";

    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"type":"urn:ietf:params:acme:error:serverInternal","detail":"boom"}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let directory_url = format!(
        "http://{USER}:{PASS}@{addr}/{PATH_SECRET}/directory?token={QUERY_SECRET}#{FRAG_SECRET}"
    );
    let acme_err = AcmeClient::new(&directory_url).await.unwrap_err();
    server.await.unwrap();

    // Normally a directory failure is retriable; wrapping in no_retry marks it
    // permanent while preserving the causal source chain and URL redaction.
    assert!(should_retry(&acme_err));
    let wrapped = no_retry(acme_err);
    assert!(!should_retry(&wrapped));
    tracing::error!(error = %wrapped, debug = ?wrapped, "permanent failure recorded");

    let mut texts = vec![
        wrapped.to_string(),
        format!("{wrapped:?}"),
        String::from_utf8(logs.0.lock().unwrap().clone()).unwrap(),
    ];
    let mut cursor = wrapped.source();
    while let Some(src) = cursor {
        texts.push(src.to_string());
        texts.push(format!("{src:?}"));
        cursor = src.source();
    }

    let basic_auth = base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{PASS}"));
    for text in &texts {
        for secret in [
            USER,
            PASS,
            PATH_SECRET,
            QUERY_SECRET,
            FRAG_SECRET,
            basic_auth.as_str(),
        ] {
            assert!(
                !text.contains(secret),
                "redacted diagnostic leaked secret `{secret}` in: {text}"
            );
        }
    }
}
