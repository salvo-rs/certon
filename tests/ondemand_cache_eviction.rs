use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use certon::cache::CacheEvent;
use certon::{
    CacheOptions, CertCache, CertIssuer, CertManager, FileStorage, IssuedCertificate, OcspConfig,
    OnDemandConfig, Result, Storage, TlsListenerLimits,
};
use jiff::Timestamp;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PublicKeyData};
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

struct TestCaIssuer {
    ca: rcgen::Issuer<'static, KeyPair>,
    root: rustls::pki_types::CertificateDer<'static>,
    issued_domains: Mutex<Vec<String>>,
    calls: AtomicUsize,
}

impl TestCaIssuer {
    fn new() -> Self {
        let mut params = CertificateParams::new(vec!["ondemand-eviction-root".into()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let root = params.self_signed(&key).unwrap().der().clone();
        Self {
            ca: rcgen::Issuer::new(params, key),
            root,
            issued_domains: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl CertIssuer for TestCaIssuer {
    async fn issue(&self, csr_der: &[u8], domains: &[String]) -> Result<IssuedCertificate> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.issued_domains
            .lock()
            .unwrap()
            .extend(domains.iter().cloned());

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
        let cert = params.signed_by(&public, &self.ca).unwrap();

        Ok(IssuedCertificate {
            certificate_pem: cert.pem().into_bytes(),
            private_key_pem: Vec::new(),
            metadata: serde_json::Value::Null,
        })
    }

    fn issuer_key(&self) -> String {
        "ondemand-eviction-ca".into()
    }
}

async fn tls_handshake(
    addr: std::net::SocketAddr,
    root: rustls::pki_types::CertificateDer<'static>,
    sni: &str,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let client_cfg = certon::crypto::tls_client_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_owned()).unwrap();
    let _tls = connector.connect(server_name, tcp).await.unwrap();
}

#[tokio::test]
async fn static_managed_domain_survives_ondemand_burst_and_explicit_manage_promotes_ondemand() {
    certon::install_default_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let issuer = Arc::new(TestCaIssuer::new());

    let manager = Arc::new(
        CertManager::builder()
            .storage(storage)
            .issuers(vec![issuer.clone()])
            .cache_capacity(3)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .on_demand(Arc::new(OnDemandConfig {
                decision_func: Some(Arc::new(|name| name.ends_with(".tenant.example"))),
                host_allowlist: None,
                rate_limit: None,
                obtain_func: None,
            }))
            .build(),
    );

    // Admit 1 static `manage()` domain.
    manager
        .manage(&["static.example.com".to_owned()])
        .await
        .unwrap();
    let static_cert = manager
        .cache
        .get_by_name("static.example.com")
        .await
        .unwrap();
    assert_eq!(manager.cache.count().await, 1);

    let listener = Arc::new(
        manager
            .bind_tls("127.0.0.1:0", TlsListenerLimits::default())
            .await
            .unwrap(),
    );
    let addr = listener.listener.local_addr().unwrap();
    let accept_loop = {
        let listener = listener.clone();
        tokio::spawn(async move { while let Ok((_stream, _peer)) = listener.accept().await {} })
    };

    // Burst of 10 On-Demand TLS domain admissions (never touching `static.example.com`
    // in between, so even without `referenced` bit, `static.example.com` must be
    // protected over all On-Demand domains!).
    for idx in 0..10 {
        let domain = format!("od-{idx}.tenant.example");
        tls_handshake(addr, issuer.root.clone(), &domain).await;
        assert!(
            manager.cache.count().await <= 3,
            "cache_capacity(3) must bound total cached entries"
        );
        assert!(
            manager.cache.get_by_hash(&static_cert.hash).await.is_some(),
            "static.example.com must survive On-Demand eviction at iteration {idx}"
        );
    }

    assert_eq!(manager.cache.count().await, 3);
    assert!(
        manager
            .cache
            .get_by_name("static.example.com")
            .await
            .is_some()
    );
    // Latest On-Demand domain is present; promote it via explicit `manage()`.
    assert!(
        manager
            .cache
            .get_by_name("od-9.tenant.example")
            .await
            .is_some()
    );
    manager
        .manage(&["od-9.tenant.example".to_owned()])
        .await
        .unwrap();

    // Admit 5 more On-Demand domains; now BOTH `static.example.com` and promoted
    // `od-9.tenant.example` must survive while the 3rd slot rotates On-Demand certs!
    for idx in 10..15 {
        let domain = format!("od-{idx}.tenant.example");
        tls_handshake(addr, issuer.root.clone(), &domain).await;
        assert_eq!(manager.cache.count().await, 3);
        assert!(
            manager
                .cache
                .get_by_name("static.example.com")
                .await
                .is_some()
        );
        assert!(
            manager
                .cache
                .get_by_name("od-9.tenant.example")
                .await
                .is_some(),
            "promoted domain od-9.tenant.example must survive subsequent On-Demand churn"
        );
    }

    // Verify `static.example.com` was never re-issued.
    let static_issuances = issuer
        .issued_domains
        .lock()
        .unwrap()
        .iter()
        .filter(|d| d.as_str() == "static.example.com")
        .count();
    assert_eq!(static_issuances, 1);

    accept_loop.abort();
}

#[tokio::test]
async fn builder_cache_capacity_updates_custom_cache_preserving_callbacks() {
    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let events = Arc::new(Mutex::new(Vec::new()));
    let custom_cache = CertCache::new(CacheOptions {
        on_event: Some(Arc::new({
            let events = events.clone();
            move |ev| events.lock().unwrap().push(ev)
        })),
        ..Default::default()
    });
    let issuer = Arc::new(TestCaIssuer::new());
    let manager = CertManager::builder()
        .storage(storage)
        .issuers(vec![issuer])
        .cache(custom_cache)
        .cache_capacity(2)
        .disable_ari(true)
        .ocsp(OcspConfig {
            disable_stapling: true,
            ..Default::default()
        })
        .build();

    for idx in 0..4 {
        manager
            .manage(&[format!("static-{idx}.example.com")])
            .await
            .unwrap();
    }
    assert_eq!(manager.cache.count().await, 2);
    let recorded = events.lock().unwrap();
    assert!(
        recorded
            .iter()
            .any(|ev| matches!(ev, CacheEvent::Removed { .. })),
        "custom cache on_event callback must remain active when cache_capacity is applied"
    );
}
