use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use certon::{
    AcmeIssuer, CertIssuer, CertManager, CertificateResource, FileStorage, IssuedCertificate,
    OcspConfig, RateLimiter, Result, Storage, acquire, cert_obtain_limiter, cert_renew_limiter,
};
use jiff::Timestamp;
use rcgen::{CertificateParams, KeyPair, PublicKeyData};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x509_parser::prelude::FromDer;

struct CsrPublicKey(Vec<u8>);

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

struct CountingIssuer {
    calls: AtomicUsize,
}

impl CountingIssuer {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl CertIssuer for CountingIssuer {
    async fn issue(&self, csr_der: &[u8], domains: &[String]) -> Result<IssuedCertificate> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (_, csr) =
            x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
                .unwrap();
        let public = CsrPublicKey(
            csr.certification_request_info
                .subject_pki
                .subject_public_key
                .data
                .to_vec(),
        );
        let mut params = CertificateParams::new(domains.to_vec()).unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        let now = Timestamp::now().as_second();
        params.not_before = epoch + Duration::from_secs((now - 3600) as u64);
        params.not_after = epoch + Duration::from_secs((now + 90 * 86400) as u64);

        let mut ca_params = CertificateParams::new(vec!["rate-limit-test-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::Issuer::new(ca_params, KeyPair::generate().unwrap());
        let cert = params.signed_by(&public, &ca).unwrap();

        Ok(IssuedCertificate {
            certificate_pem: cert.pem().into_bytes(),
            private_key_pem: Vec::new(),
            metadata: serde_json::Value::Null,
        })
    }

    fn issuer_key(&self) -> String {
        "counting-ca".into()
    }
}

fn build_resource(domain: &str, valid_days_remaining: i64, total_days: i64) -> CertificateResource {
    let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let now = Timestamp::now().as_second();
    let elapsed_days = total_days - valid_days_remaining;
    params.not_before = epoch + Duration::from_secs((now - elapsed_days * 86400) as u64);
    params.not_after = epoch + Duration::from_secs((now + valid_days_remaining * 86400) as u64);
    let key = KeyPair::generate().unwrap();
    let signed = params.self_signed(&key).unwrap();
    CertificateResource {
        sans: vec![domain.to_owned()],
        certificate_pem: signed.pem().into_bytes(),
        private_key_pem: key.serialize_pem().into_bytes(),
        issuer_key: "counting-ca".into(),
        issuer_data: None,
    }
}

#[tokio::test]
async fn crate_root_rate_limiter_reexports_are_accessible() {
    let _ = cert_obtain_limiter().max_events().await;
    let _ = cert_renew_limiter().window().await;
    let custom = RateLimiter::new(2, Duration::from_secs(5));
    assert_eq!(custom.max_events().await, 2);
}

#[tokio::test(start_paused = true)]
async fn obtain_and_renew_limiters_skip_storage_hits_and_throttle_actual_ca_calls() {
    certon::install_default_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let issuer = Arc::new(CountingIssuer::new());

    let obtain_limiter = Arc::new(RateLimiter::new(1, Duration::from_secs(30)));
    let renew_limiter = Arc::new(RateLimiter::new(1, Duration::from_secs(30)));

    let manager = Arc::new(
        CertManager::builder()
            .storage(storage.clone())
            .issuers(vec![issuer.clone()])
            .obtain_rate_limiter(obtain_limiter.clone())
            .renew_rate_limiter(renew_limiter.clone())
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build(),
    );

    assert!(Arc::ptr_eq(
        manager.obtain_rate_limiter().unwrap(),
        &obtain_limiter
    ));
    assert!(Arc::ptr_eq(
        manager.renew_rate_limiter().unwrap(),
        &renew_limiter
    ));

    // 1. Pre-lock storage hit on `obtain` / `manage` must consume 0 tokens.
    let pre_stored = build_resource("prestored.example", 80, 90);
    manager
        .certificates()
        .save("counting-ca", &pre_stored)
        .await
        .unwrap();
    manager.obtain("prestored.example").await.unwrap();
    manager.manage(&["prestored.example".into()]).await.unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 0);

    // 2. Post-lock storage hit (coalescing behind another node holding the lock) must also consume
    //    0 obtain tokens!
    let domain_lock = acquire(storage.clone(), "issue_cert_coalesced.example")
        .await
        .unwrap();
    let coalesced_manager = manager.clone();
    let coalesced_task =
        tokio::spawn(async move { coalesced_manager.obtain("coalesced.example").await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let coalesced_res = build_resource("coalesced.example", 80, 90);
    manager
        .certificates()
        .save("counting-ca", &coalesced_res)
        .await
        .unwrap();
    drop(domain_lock);
    coalesced_task.await.unwrap().unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 0);

    // 3. First actual CA obtain consumes the single available token immediately.
    manager.obtain("issued-1.example").await.unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 1);
    assert!(
        !obtain_limiter.try_allow_sync(),
        "actual CA issuance must consume the obtain limiter token"
    );

    // 4. Second actual CA obtain is throttled until the 30s window elapses.
    let second_manager = manager.clone();
    let second_obtain =
        tokio::spawn(async move { second_manager.obtain("issued-2.example").await });
    tokio::time::advance(Duration::from_secs(29)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        !second_obtain.is_finished(),
        "second obtain must wait for obtain_rate_limiter window"
    );
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(2)).await;
    second_obtain.await.unwrap().unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 2);

    // 5. Post-lock storage-reloaded `renew` must consume 0 renew tokens!
    let due_res = build_resource("renew-coalesced.example", 10, 90);
    manager
        .certificates()
        .save("counting-ca", &due_res)
        .await
        .unwrap();
    manager
        .cache_certificate("renew-coalesced.example")
        .await
        .unwrap();

    let renew_lock = acquire(storage.clone(), "issue_cert_renew-coalesced.example")
        .await
        .unwrap();
    let renew_manager = manager.clone();
    let coalesced_renew =
        tokio::spawn(async move { renew_manager.renew("renew-coalesced.example", false).await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let fresh_res = build_resource("renew-coalesced.example", 85, 90);
    manager
        .certificates()
        .save("counting-ca", &fresh_res)
        .await
        .unwrap();
    drop(renew_lock);
    coalesced_renew.await.unwrap().unwrap();
    assert_eq!(
        issuer.calls.load(Ordering::SeqCst),
        2,
        "reloaded renewal must not invoke CA"
    );

    // 6. First actual CA renewal succeeds immediately and consumes the 1 renew token.
    manager
        .renew("renew-coalesced.example", true)
        .await
        .unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 3);
    assert!(
        !renew_limiter.try_allow_sync(),
        "actual CA renewal must consume the renew limiter token"
    );

    // 7. Second actual CA renewal blocks until the 30s renew window elapses.
    let second_renew_manager = manager.clone();
    let second_renew =
        tokio::spawn(async move { second_renew_manager.renew("issued-1.example", true).await });
    tokio::time::advance(Duration::from_secs(29)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        !second_renew.is_finished(),
        "second renewal must wait for renew_rate_limiter window"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    second_renew.await.unwrap().unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn acme_issuer_builder_rate_limiter_throttles_issuance_before_ca_requests() {
    certon::install_default_crypto_provider();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca_url = format!("http://{}/directory", listener.local_addr().unwrap());
    let directory_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = directory_hits.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let body = r#"{"error":"stop"}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let window = Duration::from_millis(250);
    let custom_limiter = Arc::new(RateLimiter::new(1, window));
    // Exhaust the single permit right before issuing.
    assert!(custom_limiter.try_allow_sync());

    let acme = AcmeIssuer::builder()
        .storage(storage)
        .ca(&ca_url)
        .test_ca(&ca_url)
        .agreed(true)
        .cert_obtain_timeout(Duration::from_secs(2))
        .rate_limiter(custom_limiter.clone())
        .build();
    assert!(Arc::ptr_eq(acme.rate_limiter().unwrap(), &custom_limiter));

    let key = certon::crypto::generate_private_key(certon::KeyType::EcdsaP256).unwrap();
    let domains = vec!["acme-rl.example".to_owned()];
    let csr = certon::crypto::generate_csr(&key, &domains, false).unwrap();

    let start = tokio::time::Instant::now();
    let _ = acme.issue(&csr, &domains).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(180),
        "expected AcmeIssuer::issue to wait on configured rate_limiter, elapsed={elapsed:?}"
    );
    assert!(directory_hits.load(Ordering::SeqCst) >= 1);
    server.abort();
}
