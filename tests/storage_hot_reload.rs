use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use certon::{
    CacheOptions, CertCache, CertIssuer, CertManager, CertStore, CertificateResource, FileStorage,
    IssuedCertificate, KeyValueCertStore, OcspConfig, RenewalInfo, RenewalWindow, Result, Storage,
    start_maintenance_managed,
};
use jiff::{SignedDuration, Timestamp};
use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair, SigningKey};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x509_parser::prelude::{FromDer, X509Certificate};

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else {
        let size = value.len().to_be_bytes();
        let first = size.iter().position(|byte| *byte != 0).unwrap();
        out.push(0x80 | (size.len() - first) as u8);
        out.extend_from_slice(&size[first..]);
    }
    out.extend_from_slice(value);
    out
}

fn generalized_time(value: Timestamp) -> Vec<u8> {
    let dt = jiff::tz::Offset::UTC.to_datetime(value);
    let formatted = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    );
    der(0x18, formatted.as_bytes())
}

struct CaWithOcsp {
    key: KeyPair,
    ca_params: CertificateParams,
    root_der: rustls::pki_types::CertificateDer<'static>,
    root_pem: String,
}

impl CaWithOcsp {
    fn new(cn: &str) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(vec![cn.to_owned()]).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let root = ca_params.self_signed(&key).unwrap();
        let root_der = root.der().clone();
        let root_pem = root.pem();
        Self {
            key,
            ca_params,
            root_der,
            root_pem,
        }
    }

    fn issue_resource(
        &self,
        domain: &str,
        issuer_key: &str,
        serial: u64,
        ocsp_url: Option<&str>,
        must_staple: bool,
        (days_ago, days_remaining): (i64, i64),
    ) -> (CertificateResource, Vec<u8>) {
        let issuer = rcgen::Issuer::new(self.ca_params.clone(), &self.key);
        let mut leaf_params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, domain);
        leaf_params.serial_number = Some(serial.into());
        leaf_params.use_authority_key_identifier_extension = true;
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        let now = Timestamp::now().as_second();
        leaf_params.not_before = epoch + Duration::from_secs((now - days_ago * 86400) as u64);
        leaf_params.not_after = epoch + Duration::from_secs((now + days_remaining * 86400) as u64);

        if let Some(url) = ocsp_url {
            let aia = der(
                0x30,
                &der(
                    0x30,
                    &[
                        der(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
                        der(0x86, url.as_bytes()),
                    ]
                    .concat(),
                ),
            );
            leaf_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                    aia,
                ));
        }
        if must_staple {
            leaf_params
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 24],
                    vec![0x30, 3, 2, 1, 5],
                ));
        }

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = leaf.der().to_vec();
        let chain_pem = format!("{}{}", leaf.pem(), self.root_pem).into_bytes();
        let resource = CertificateResource {
            sans: vec![domain.to_owned()],
            certificate_pem: chain_pem,
            private_key_pem: leaf_key.serialize_pem().into_bytes(),
            issuer_key: issuer_key.to_owned(),
            issuer_data: None,
        };
        (resource, leaf_der)
    }

    fn sign_good_ocsp(&self, leaf_der: &[u8]) -> Vec<u8> {
        self.sign_ocsp_with_status(leaf_der, false)
    }

    fn sign_revoked_ocsp(&self, leaf_der: &[u8]) -> Vec<u8> {
        self.sign_ocsp_with_status(leaf_der, true)
    }

    fn sign_ocsp_with_status(&self, leaf_der: &[u8], revoked: bool) -> Vec<u8> {
        let now = Timestamp::now();
        let this_update = now - SignedDuration::from_mins(2);
        let next_update = now + SignedDuration::from_hours(4);
        let (_, leaf) = X509Certificate::from_der(leaf_der).unwrap();
        let (_, issuer) = X509Certificate::from_der(self.root_der.as_ref()).unwrap();
        let name_hash = Sha1::digest(issuer.subject().as_raw()).to_vec();
        let key_hash = Sha1::digest(&issuer.public_key().subject_public_key.data).to_vec();
        let hash_oid = [0x2b, 0x0e, 0x03, 0x02, 0x1a];
        let cert_id = der(
            0x30,
            &[
                der(0x30, &[der(0x06, &hash_oid), der(0x05, &[])].concat()),
                der(0x04, &name_hash),
                der(0x04, &key_hash),
                der(0x02, leaf.raw_serial()),
            ]
            .concat(),
        );
        let cert_status = if revoked {
            der(0xa1, &generalized_time(this_update)) // revoked [1] IMPLICIT RevokedInfo
        } else {
            der(0x80, &[]) // good [0] IMPLICIT NULL
        };
        let single = der(
            0x30,
            &[
                cert_id,
                cert_status,
                generalized_time(this_update),
                der(0xa0, &generalized_time(next_update)),
            ]
            .concat(),
        );
        let tbs = der(
            0x30,
            &[
                der(0xa1, issuer.subject().as_raw()),
                generalized_time(now),
                der(0x30, &single),
            ]
            .concat(),
        );
        let sig = self.key.sign(&tbs).unwrap();
        let alg = der(
            0x30,
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        );
        let basic = der(
            0x30,
            &[tbs, alg, der(0x03, &[vec![0], sig].concat())].concat(),
        );
        let resp_bytes = der(
            0x30,
            &[
                der(0x06, &[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1]),
                der(0x04, &basic),
            ]
            .concat(),
        );
        der(0x30, &[vec![0x0a, 1, 0], der(0xa0, &resp_bytes)].concat())
    }
}

struct OcspHttpServer {
    url: String,
    active_response: Arc<Mutex<Vec<u8>>>,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for OcspHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl OcspHttpServer {
    async fn start(initial_response: Vec<u8>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
        let active_response = Arc::new(Mutex::new(initial_response));
        let requests = Arc::new(AtomicUsize::new(0));
        let resp_clone = active_response.clone();
        let req_clone = requests.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                req_clone.fetch_add(1, Ordering::SeqCst);
                let body = resp_clone.lock().unwrap().clone();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });
        Self {
            url,
            active_response,
            requests,
            task,
        }
    }
}

struct RejectingIssuer {
    key: String,
    issue_calls: AtomicUsize,
    ari_calls: AtomicUsize,
    ari_info: Option<RenewalInfo>,
}

impl RejectingIssuer {
    fn new(key: &str, ari_info: Option<RenewalInfo>) -> Self {
        Self {
            key: key.to_owned(),
            issue_calls: AtomicUsize::new(0),
            ari_calls: AtomicUsize::new(0),
            ari_info,
        }
    }
}

#[async_trait::async_trait]
impl CertIssuer for RejectingIssuer {
    async fn issue(&self, _csr_der: &[u8], _domains: &[String]) -> Result<IssuedCertificate> {
        self.issue_calls.fetch_add(1, Ordering::SeqCst);
        Err(certon::Error::Other(format!(
            "issuer {} should not be called when hot-reloading from shared storage",
            self.key
        )))
    }

    fn issuer_key(&self) -> String {
        self.key.clone()
    }

    async fn renewal_info(&self, _leaf_der: &[u8]) -> Result<Option<RenewalInfo>> {
        self.ari_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.ari_info.clone())
    }
}

#[derive(Debug)]
struct OcspRecordingVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    recorded_ocsp: Mutex<Option<Vec<u8>>>,
}

impl rustls::client::danger::ServerCertVerifier for OcspRecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !ocsp_response.is_empty() {
            *self.recorded_ocsp.lock().unwrap() = Some(ocsp_response.to_vec());
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

async fn handshake_leaf_and_ocsp(
    manager: &CertManager,
    roots_list: &[rustls::pki_types::CertificateDer<'static>],
    domain: &str,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut roots = rustls::RootCertStore::empty();
    for root in roots_list {
        roots.add(root.clone()).unwrap();
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .expect("default crypto provider installed")
        .clone();
    let webpki =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
    let verifier = Arc::new(OcspRecordingVerifier {
        inner: webpki,
        recorded_ocsp: Mutex::new(None),
    });
    let client = certon::crypto::tls_client_builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let (server_io, client_io) = tokio::io::duplex(32768);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(manager.server_config()));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let (server, client) = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(domain.to_owned().try_into().unwrap(), client_io)
    );
    server.unwrap();
    let (_, conn) = client.unwrap().into_inner();
    let leaf = conn.peer_certificates().unwrap()[0].to_vec();
    let ocsp = verifier.recorded_ocsp.lock().unwrap().clone();
    (leaf, ocsp)
}

#[derive(Debug)]
struct CountingCertStore {
    inner: KeyValueCertStore,
    loads: AtomicUsize,
}

impl CountingCertStore {
    fn new(storage: Arc<dyn Storage>) -> Self {
        Self {
            inner: KeyValueCertStore::new(storage),
            loads: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl CertStore for CountingCertStore {
    async fn load(&self, issuer: &str, domain: &str) -> Result<Option<CertificateResource>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.inner.load(issuer, domain).await
    }

    async fn save(&self, issuer: &str, resource: &CertificateResource) -> Result<()> {
        self.inner.save(issuer, resource).await
    }

    async fn has(&self, issuer: &str, domain: &str) -> Result<bool> {
        self.inner.has(issuer, domain).await
    }

    async fn remove(&self, issuer: &str, domain: &str) -> Result<()> {
        self.inner.remove(issuer, domain).await
    }
}

#[tokio::test]
async fn maintenance_hot_reloads_must_staple_certificate_with_ocsp_staple_and_zero_reissuance() {
    certon::install_default_crypto_provider();
    let ca = CaWithOcsp::new("Must-Staple Hot-Reload CA");
    let ocsp_server = OcspHttpServer::start(Vec::new()).await;

    let (old_res, old_leaf) = ca.issue_resource(
        "must-staple.example",
        "primary-ca",
        1001,
        Some(&ocsp_server.url),
        true,
        (75, 15), // due for renewal under 1/3 ratio
    );
    let old_ocsp = ca.sign_good_ocsp(&old_leaf);
    *ocsp_server.active_response.lock().unwrap() = old_ocsp.clone();

    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
    store.save("primary-ca", &old_res).await.unwrap();

    let cache = CertCache::new(CacheOptions {
        renew_check_interval: Duration::from_millis(20),
        ocsp_check_interval: Duration::from_secs(3600),
        ..Default::default()
    });
    let issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
    let manager = CertManager::builder()
        .storage(storage)
        .certificates(store.clone())
        .issuers(vec![issuer.clone()])
        .cache(cache)
        .must_staple(true)
        .disable_ari(true)
        .ocsp(OcspConfig::default())
        .build();

    let initial = manager
        .cache_certificate("must-staple.example")
        .await
        .unwrap();
    assert!(initial.needs_renewal(1.0 / 3.0));
    let (served_leaf, served_ocsp) = handshake_leaf_and_ocsp(
        &manager,
        std::slice::from_ref(&ca.root_der),
        "must-staple.example",
    )
    .await;
    assert_eq!(served_leaf, old_leaf);
    assert_eq!(served_ocsp.as_deref(), Some(old_ocsp.as_slice()));

    // Simulate another node renewing the Must-Staple certificate in shared storage.
    let (new_res, new_leaf) = ca.issue_resource(
        "must-staple.example",
        "primary-ca",
        1002,
        Some(&ocsp_server.url),
        true,
        (1, 89),
    );
    let new_ocsp = ca.sign_good_ocsp(&new_leaf);
    *ocsp_server.active_response.lock().unwrap() = new_ocsp.clone();
    store.save("primary-ca", &new_res).await.unwrap();
    let new_cert =
        certon::Certificate::from_pem(&new_res.certificate_pem, &new_res.private_key_pem).unwrap();

    let handle = start_maintenance_managed(&manager);
    tokio::time::timeout(Duration::from_secs(5), async {
        while manager.cache.get_by_hash(&new_cert.hash).await.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("maintenance should hot-reload Must-Staple replacement from shared storage");
    handle.shutdown().await;

    assert_eq!(
        issuer.issue_calls.load(Ordering::SeqCst),
        0,
        "Must-Staple hot-reload must not fall back to local CA re-issuance"
    );
    assert!(
        ocsp_server.requests.load(Ordering::SeqCst) >= 2,
        "hot-reload must fetch OCSP staple for replacement certificate"
    );
    let (served_leaf, served_ocsp) = handshake_leaf_and_ocsp(
        &manager,
        std::slice::from_ref(&ca.root_der),
        "must-staple.example",
    )
    .await;
    assert_eq!(served_leaf, new_leaf);
    assert_eq!(
        served_ocsp.as_deref(),
        Some(new_ocsp.as_slice()),
        "hot-reloaded Must-Staple certificate must immediately serve its fresh OCSP staple"
    );

    // Also verify a standard (non-Must-Staple) certificate hot-reloaded by
    // maintenance immediately serves its OCSP staple rather than waiting 1 hour.
    let (std_old_res, std_old_leaf) = ca.issue_resource(
        "standard-ocsp.example",
        "primary-ca",
        1003,
        Some(&ocsp_server.url),
        false,
        (75, 15),
    );
    *ocsp_server.active_response.lock().unwrap() = ca.sign_good_ocsp(&std_old_leaf);
    store.save("primary-ca", &std_old_res).await.unwrap();
    manager
        .cache_certificate("standard-ocsp.example")
        .await
        .unwrap();

    let (std_new_res, std_new_leaf) = ca.issue_resource(
        "standard-ocsp.example",
        "primary-ca",
        1004,
        Some(&ocsp_server.url),
        false,
        (1, 89),
    );
    let std_new_ocsp = ca.sign_good_ocsp(&std_new_leaf);
    *ocsp_server.active_response.lock().unwrap() = std_new_ocsp.clone();
    store.save("primary-ca", &std_new_res).await.unwrap();
    let std_new_cert =
        certon::Certificate::from_pem(&std_new_res.certificate_pem, &std_new_res.private_key_pem)
            .unwrap();

    let handle = start_maintenance_managed(&manager);
    tokio::time::timeout(Duration::from_secs(5), async {
        while manager
            .cache
            .get_by_hash(&std_new_cert.hash)
            .await
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("maintenance should hot-reload standard replacement from shared storage");
    handle.shutdown().await;

    let (std_served_leaf, std_served_ocsp) =
        handshake_leaf_and_ocsp(&manager, &[ca.root_der], "standard-ocsp.example").await;
    assert_eq!(std_served_leaf, std_new_leaf);
    assert_eq!(
        std_served_ocsp.as_deref(),
        Some(std_new_ocsp.as_slice()),
        "hot-reloaded standard certificate must immediately attach its OCSP staple"
    );
}

#[tokio::test]
async fn maintenance_hot_reloads_certificate_renewed_via_fallback_issuer() {
    certon::install_default_crypto_provider();
    let primary_ca = CaWithOcsp::new("Primary CA");
    let fallback_ca = CaWithOcsp::new("Fallback CA");

    let (old_primary_res, old_leaf) = primary_ca.issue_resource(
        "fallback-reload.example",
        "primary-ca",
        2001,
        None,
        false,
        (75, 15), // due for renewal
    );
    let (new_fallback_res, new_leaf) = fallback_ca.issue_resource(
        "fallback-reload.example",
        "fallback-ca",
        2002,
        None,
        false,
        (1, 89), // fresh renewal on fallback CA
    );
    let new_cert = certon::Certificate::from_pem(
        &new_fallback_res.certificate_pem,
        &new_fallback_res.private_key_pem,
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
    // Save ONLY the old due cert under `primary-ca` initially so `cache_certificate` loads it.
    store.save("primary-ca", &old_primary_res).await.unwrap();

    let cache = CertCache::new(CacheOptions {
        renew_check_interval: Duration::from_millis(20),
        ocsp_check_interval: Duration::from_secs(3600),
        ..Default::default()
    });
    let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
    let fallback_issuer = Arc::new(RejectingIssuer::new("fallback-ca", None));
    let manager = CertManager::builder()
        .storage(storage)
        .certificates(store.clone())
        .issuers(vec![primary_issuer.clone(), fallback_issuer.clone()])
        .cache(cache)
        .disable_ari(true)
        .ocsp(OcspConfig {
            disable_stapling: true,
            ..Default::default()
        })
        .build();

    let cached_old = manager
        .cache_certificate("fallback-reload.example")
        .await
        .unwrap();
    assert_eq!(cached_old.issuer_key, "primary-ca");
    assert_eq!(cached_old.cert_chain[0].as_ref(), old_leaf.as_slice());

    // Another node fails over to `fallback-ca` and writes the renewed resource there
    // while `primary-ca` still holds the old due certificate!
    store.save("fallback-ca", &new_fallback_res).await.unwrap();

    let handle = start_maintenance_managed(&manager);
    tokio::time::timeout(Duration::from_secs(5), async {
        while manager.cache.get_by_hash(&new_cert.hash).await.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("maintenance should hot-reload replacement from fallback issuer in shared storage");
    handle.shutdown().await;

    assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fallback_issuer.issue_calls.load(Ordering::SeqCst), 0);

    let reloaded = manager
        .cache
        .get_by_name("fallback-reload.example")
        .await
        .unwrap();
    assert_eq!(reloaded.issuer_key, "fallback-ca");
    let (served_leaf, _) = handshake_leaf_and_ocsp(
        &manager,
        &[primary_ca.root_der, fallback_ca.root_der],
        "fallback-reload.example",
    )
    .await;
    assert_eq!(served_leaf, new_leaf);
}

#[tokio::test]
async fn ari_refresh_hot_reloads_early_rotated_storage_certificate_with_zero_extra_loads() {
    certon::install_default_crypto_provider();
    let ca = CaWithOcsp::new("ARI Early Rotation CA");
    let ocsp_server = OcspHttpServer::start(Vec::new()).await;

    // Initial certificate is NOT due for renewal (85 days remaining of 90).
    let (initial_res, initial_leaf) = ca.issue_resource(
        "early-rotate.example",
        "ari-ca",
        3001,
        Some(&ocsp_server.url),
        false,
        (5, 85),
    );
    let initial_ocsp = ca.sign_good_ocsp(&initial_leaf);
    *ocsp_server.active_response.lock().unwrap() = initial_ocsp;

    let dir = tempfile::tempdir().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
    let store = Arc::new(CountingCertStore::new(storage.clone()));
    store.save("ari-ca", &initial_res).await.unwrap();

    let future_window = RenewalInfo {
        suggested_window: Some(RenewalWindow {
            start: (Timestamp::now() + SignedDuration::from_hours(48)).to_string(),
            end: (Timestamp::now() + SignedDuration::from_hours(72)).to_string(),
        }),
        retry_after: Some(3600),
        ..Default::default()
    };
    let issuer = Arc::new(RejectingIssuer::new("ari-ca", Some(future_window)));
    let cache = CertCache::new(CacheOptions {
        // Long renewal interval so ONLY the immediate ARI scan runs!
        renew_check_interval: Duration::from_secs(3600),
        ocsp_check_interval: Duration::from_secs(3600),
        ..Default::default()
    });
    let manager = CertManager::builder()
        .storage(storage)
        .certificates(store.clone())
        .issuers(vec![issuer.clone()])
        .cache(cache)
        .ocsp(OcspConfig::default())
        .build();

    let old_cached = manager
        .cache_certificate("early-rotate.example")
        .await
        .unwrap();
    assert!(!old_cached.needs_renewal(1.0 / 3.0));

    // Another node rotates `early-rotate.example` early in shared storage BEFORE our
    // local renewal window (e.g. operator forced rotation or earlier ARI shard).
    let (rotated_res, rotated_leaf) = ca.issue_resource(
        "early-rotate.example",
        "ari-ca",
        3002,
        Some(&ocsp_server.url),
        false,
        (0, 90),
    );
    let rotated_ocsp = ca.sign_good_ocsp(&rotated_leaf);
    *ocsp_server.active_response.lock().unwrap() = rotated_ocsp.clone();
    store.save("ari-ca", &rotated_res).await.unwrap();
    let rotated_cert =
        certon::Certificate::from_pem(&rotated_res.certificate_pem, &rotated_res.private_key_pem)
            .unwrap();

    // Reset load counter right before starting maintenance so we measure exact
    // CertStore::load calls for the hot-reload + new leaf ARI check.
    store.loads.store(0, Ordering::SeqCst);

    let handle = start_maintenance_managed(&manager);
    tokio::time::timeout(Duration::from_secs(5), async {
        while manager
            .cache
            .get_by_hash(&rotated_cert.hash)
            .await
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ARI refresh should hot-reload early-rotated certificate from shared storage");

    // Wait briefly for the newly hot-reloaded leaf's ARI check to also settle, then stop.
    tokio::time::timeout(Duration::from_secs(5), async {
        while issuer.ari_calls.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    handle.shutdown().await;

    assert_eq!(issuer.issue_calls.load(Ordering::SeqCst), 0);
    // Exactly 2 loads total: 1 load during `old_cached`'s ARI `current_leaf` check
    // (which detected the rotation and hot-reloaded with 0 extra loads!), and 1 load
    // during `rotated_cert`'s subsequent ARI `current_leaf` check.
    assert_eq!(
        store.loads.load(Ordering::SeqCst),
        2,
        "ARI early-rotation hot-reload must reuse the already-loaded CertificateResource with 0 extra CertStore::load calls"
    );

    let (served_leaf, served_ocsp) =
        handshake_leaf_and_ocsp(&manager, &[ca.root_der], "early-rotate.example").await;
    assert_eq!(served_leaf, rotated_leaf);
    assert_eq!(
        served_ocsp.as_deref(),
        Some(rotated_ocsp.as_slice()),
        "ARI hot-reloaded certificate must also have its OCSP staple attached immediately"
    );
}

struct CsrPublicKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

struct IssuingCaIssuer {
    key: String,
    ca: Arc<CaWithOcsp>,
    fail: std::sync::atomic::AtomicBool,
    issue_calls: AtomicUsize,
    next_serial: std::sync::atomic::AtomicU64,
    issued_leaves: Mutex<Vec<Vec<u8>>>,
}

impl IssuingCaIssuer {
    fn new(key: &str, ca: Arc<CaWithOcsp>, fail: bool, start_serial: u64) -> Self {
        Self {
            key: key.to_owned(),
            ca,
            fail: std::sync::atomic::AtomicBool::new(fail),
            issue_calls: AtomicUsize::new(0),
            next_serial: std::sync::atomic::AtomicU64::new(start_serial),
            issued_leaves: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl CertIssuer for IssuingCaIssuer {
    async fn issue(&self, csr_der: &[u8], domains: &[String]) -> Result<IssuedCertificate> {
        self.issue_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(certon::Error::Other(format!(
                "issuer {} simulated transient failure",
                self.key
            )));
        }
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
        let issuer = rcgen::Issuer::new(self.ca.ca_params.clone(), &self.ca.key);
        let mut leaf_params = CertificateParams::new(domains.to_vec()).unwrap();
        if let Some(first) = domains.first() {
            leaf_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, first);
        }
        leaf_params.serial_number = Some(self.next_serial.fetch_add(1, Ordering::SeqCst).into());
        leaf_params.use_authority_key_identifier_extension = true;
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        let now = Timestamp::now().as_second();
        leaf_params.not_before = epoch + Duration::from_secs((now - 60) as u64);
        leaf_params.not_after = epoch + Duration::from_secs((now + 90 * 86400) as u64);
        let leaf = leaf_params.signed_by(&public, &issuer).unwrap();
        self.issued_leaves.lock().unwrap().push(leaf.der().to_vec());
        let chain_pem = format!("{}{}", leaf.pem(), self.ca.root_pem).into_bytes();
        Ok(IssuedCertificate {
            certificate_pem: chain_pem,
            private_key_pem: Vec::new(),
            metadata: serde_json::Value::Null,
        })
    }

    fn issuer_key(&self) -> String {
        self.key.clone()
    }
}

struct RevocationCountingStorage {
    inner: FileStorage,
    revocation_loads: AtomicUsize,
}

impl RevocationCountingStorage {
    fn new(path: &std::path::Path) -> Self {
        Self {
            inner: FileStorage::new(path),
            revocation_loads: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Storage for RevocationCountingStorage {
    async fn store(&self, key: &str, value: &[u8]) -> Result<()> {
        self.inner.store(key, value).await
    }

    async fn load(&self, key: &str) -> Result<Vec<u8>> {
        if key.starts_with("revocations/") {
            self.revocation_loads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.load(key).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key).await
    }

    async fn list(&self, path: &str, recursive: bool) -> Result<Vec<String>> {
        self.inner.list(path, recursive).await
    }

    async fn stat(&self, key: &str) -> Result<certon::KeyInfo> {
        self.inner.stat(key).await
    }

    async fn lock(&self, name: &str) -> Result<certon::LockToken> {
        self.inner.lock(name).await
    }

    async fn unlock(&self, name: &str, token: &certon::LockToken) -> Result<()> {
        self.inner.unlock(name, token).await
    }
}

#[tokio::test]
async fn maintenance_does_not_rollback_due_primary_to_older_fallback_and_proceeds_to_renewal() {
    certon::install_default_crypto_provider();
    let primary_ca = Arc::new(CaWithOcsp::new("Primary Short-Lived CA"));
    let fallback_ca = Arc::new(CaWithOcsp::new("Fallback Older CA"));
    let domain = "no-rollback-fallback.example";

    // Case 1: Primary CA succeeds on renewal — maintenance must reject the older
    // fallback in storage and call primary-ca to renew rather than rolling back.
    {
        let (due_primary_res, due_primary_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 4001, None, false, (5, 1));
        let (older_fallback_res, older_fallback_leaf) =
            fallback_ca.issue_resource(domain, "fallback-ca", 4002, None, false, (10, 80));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &due_primary_res).await.unwrap();
        store
            .save("fallback-ca", &older_fallback_res)
            .await
            .unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let primary_issuer = Arc::new(IssuingCaIssuer::new(
            "primary-ca",
            primary_ca.clone(),
            false,
            4100,
        ));
        let fallback_issuer = Arc::new(RejectingIssuer::new("fallback-ca", None));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store)
            .issuers(vec![primary_issuer.clone(), fallback_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let initial = manager.cache_certificate(domain).await.unwrap();
        assert_eq!(initial.issuer_key, "primary-ca");
        assert!(initial.needs_renewal(1.0 / 3.0));
        let (initial_served, _) = handshake_leaf_and_ocsp(
            &manager,
            &[primary_ca.root_der.clone(), fallback_ca.root_der.clone()],
            domain,
        )
        .await;
        assert_eq!(initial_served, due_primary_leaf);

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if primary_issuer.issue_calls.load(Ordering::SeqCst) >= 1
                    && let Some(current) = manager.cache.get_by_name(domain).await
                    && current.hash != initial.hash
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance must ignore older fallback and renew due primary via primary-ca");
        handle.shutdown().await;

        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_issuer.issue_calls.load(Ordering::SeqCst), 0);

        let issued_leaf = primary_issuer.issued_leaves.lock().unwrap()[0].clone();
        let (served_leaf, _) = handshake_leaf_and_ocsp(
            &manager,
            &[primary_ca.root_der.clone(), fallback_ca.root_der.clone()],
            domain,
        )
        .await;
        assert_ne!(
            served_leaf, older_fallback_leaf,
            "TLS must never roll back to the older fallback leaf"
        );
        assert_eq!(served_leaf, issued_leaf);
    }

    // Case 2: Both issuers fail renewal transiently — maintenance must still have
    // attempted renewal across both configured issuers and kept serving the newer
    // (5, 1) primary leaf rather than rolling back to the (10, 80) fallback.
    {
        let (due_primary_res, due_primary_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 4003, None, false, (5, 1));
        let (older_fallback_res, older_fallback_leaf) =
            fallback_ca.issue_resource(domain, "fallback-ca", 4004, None, false, (10, 80));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &due_primary_res).await.unwrap();
        store
            .save("fallback-ca", &older_fallback_res)
            .await
            .unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let primary_issuer = Arc::new(IssuingCaIssuer::new(
            "primary-ca",
            primary_ca.clone(),
            true,
            4200,
        ));
        let fallback_issuer = Arc::new(RejectingIssuer::new("fallback-ca", None));
        let failed_events = Arc::new(AtomicUsize::new(0));
        let failed_events_cb = failed_events.clone();
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store)
            .issuers(vec![primary_issuer.clone(), fallback_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .on_event(Arc::new(move |event, _| {
                if event == certon::manager::EVENT_CERT_FAILED {
                    failed_events_cb.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }))
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let initial = manager.cache_certificate(domain).await.unwrap();
        assert_eq!(initial.issuer_key, "primary-ca");

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            while failed_events.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance must proceed to renewal when stored fallback is older than primary");
        handle.shutdown().await;

        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_issuer.issue_calls.load(Ordering::SeqCst), 1);

        let (served_leaf, _) = handshake_leaf_and_ocsp(
            &manager,
            &[primary_ca.root_der.clone(), fallback_ca.root_der.clone()],
            domain,
        )
        .await;
        assert_ne!(served_leaf, older_fallback_leaf);
        assert_eq!(
            served_leaf, due_primary_leaf,
            "failed renewal must retain the newer due primary leaf rather than rolling back to older fallback"
        );
    }
}

#[tokio::test]
async fn ari_refresh_ignores_stale_storage_read_and_keeps_healthy_serving_leaf() {
    certon::install_default_crypto_provider();
    let ca = CaWithOcsp::new("ARI Stale Read CA");
    let ocsp_server = OcspHttpServer::start(Vec::new()).await;
    let domain = "ari-stale-read.example";

    let (fresh_res, fresh_leaf) = ca.issue_resource(
        domain,
        "ari-ca",
        5002,
        Some(&ocsp_server.url),
        false,
        (1, 89),
    );
    let fresh_ocsp = ca.sign_good_ocsp(&fresh_leaf);
    *ocsp_server.active_response.lock().unwrap() = fresh_ocsp.clone();

    let (preceding_res, preceding_leaf) = ca.issue_resource(
        domain,
        "ari-ca",
        5001,
        Some(&ocsp_server.url),
        false,
        (20, 70),
    );
    let preceding_cert = certon::Certificate::from_pem(
        &preceding_res.certificate_pem,
        &preceding_res.private_key_pem,
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let tracking_storage = Arc::new(RevocationCountingStorage::new(dir.path()));
    let storage: Arc<dyn Storage> = tracking_storage.clone();
    let store = Arc::new(CountingCertStore::new(storage.clone()));
    store.save("ari-ca", &fresh_res).await.unwrap();

    let future_window = RenewalInfo {
        suggested_window: Some(RenewalWindow {
            start: (Timestamp::now() + SignedDuration::from_hours(48)).to_string(),
            end: (Timestamp::now() + SignedDuration::from_hours(72)).to_string(),
        }),
        retry_after: Some(3600),
        ..Default::default()
    };
    let issuer = Arc::new(RejectingIssuer::new("ari-ca", Some(future_window)));
    let cache = CertCache::new(CacheOptions {
        renew_check_interval: Duration::from_secs(3600),
        ocsp_check_interval: Duration::from_secs(3600),
        ..Default::default()
    });
    let manager = CertManager::builder()
        .storage(storage)
        .certificates(store.clone())
        .issuers(vec![issuer.clone()])
        .cache(cache)
        .ocsp(OcspConfig::default())
        .build();

    let cached_fresh = manager.cache_certificate(domain).await.unwrap();
    assert!(!cached_fresh.needs_renewal(1.0 / 3.0));
    let (initial_served, initial_ocsp) =
        handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&ca.root_der), domain).await;
    assert_eq!(initial_served, fresh_leaf);
    assert_eq!(initial_ocsp.as_deref(), Some(fresh_ocsp.as_slice()));

    // Simulate an eventually-consistent / stale CertStore replica returning the
    // preceding (20, 70) certificate when ARI checks `current_leaf`.
    *ocsp_server.active_response.lock().unwrap() = ca.sign_good_ocsp(&preceding_leaf);
    store.save("ari-ca", &preceding_res).await.unwrap();
    store.loads.store(0, Ordering::SeqCst);
    tracking_storage.revocation_loads.store(0, Ordering::SeqCst);

    let handle = start_maintenance_managed(&manager);
    // Wait until ARI's `current_leaf` loads the stale resource AND completes both
    // revocation marker checks (stored_leaf + current_leaf) inside the shared
    // freshness evaluator.
    tokio::time::timeout(Duration::from_secs(5), async {
        while store.loads.load(Ordering::SeqCst) < 1
            || tracking_storage.revocation_loads.load(Ordering::SeqCst) < 2
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ARI refresh must inspect the stale stored resource and evaluate freshness");
    // Give `try_hot_reload_rotated_resource` one scheduling turn to finish after
    // the second marker load before shutting down maintenance.
    tokio::task::yield_now().await;
    handle.shutdown().await;

    assert_eq!(issuer.issue_calls.load(Ordering::SeqCst), 0);
    assert!(
        manager
            .cache
            .get_by_hash(&preceding_cert.hash)
            .await
            .is_none(),
        "stale preceding leaf must not be hot-reloaded into cache"
    );
    let current = manager.cache.get_by_name(domain).await.unwrap();
    assert_eq!(current.hash, cached_fresh.hash);

    let (served_leaf, served_ocsp) =
        handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&ca.root_der), domain).await;
    assert_ne!(served_leaf, preceding_leaf);
    assert_eq!(
        served_leaf, fresh_leaf,
        "TLS must keep serving the healthy 1-day-old leaf after a stale ARI storage read"
    );
    assert_eq!(served_ocsp.as_deref(), Some(fresh_ocsp.as_slice()));
}

#[tokio::test]
async fn hot_reload_preserves_recovery_for_expired_and_revoked_serving_leaves() {
    certon::install_default_crypto_provider();
    let primary_ca = CaWithOcsp::new("Recovery Primary CA");
    let fallback_ca = CaWithOcsp::new("Recovery Fallback CA");

    // 1. Expired serving leaf recovers to an older valid fallback without CA issuance.
    {
        let domain = "expired-recovery.example";
        let (expired_primary_res, _) =
            primary_ca.issue_resource(domain, "primary-ca", 6001, None, false, (5, -1));
        let (valid_fallback_res, valid_fallback_leaf) =
            fallback_ca.issue_resource(domain, "fallback-ca", 6002, None, false, (10, 80));
        let fallback_cert = certon::Certificate::from_pem(
            &valid_fallback_res.certificate_pem,
            &valid_fallback_res.private_key_pem,
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store
            .save("primary-ca", &expired_primary_res)
            .await
            .unwrap();
        store
            .save("fallback-ca", &valid_fallback_res)
            .await
            .unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        // Seed an in-memory managed leaf that has already expired while cached.
        let mut expired_cached = certon::Certificate::from_pem(
            &expired_primary_res.certificate_pem,
            &expired_primary_res.private_key_pem,
        )
        .unwrap();
        expired_cached.managed = true;
        expired_cached.issuer_key = "primary-ca".to_owned();
        expired_cached.names = vec![domain.to_owned()];
        cache.add(expired_cached).await;

        let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
        let fallback_issuer = Arc::new(RejectingIssuer::new("fallback-ca", None));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store)
            .issuers(vec![primary_issuer.clone(), fallback_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager
                .cache
                .get_by_hash(&fallback_cert.hash)
                .await
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance must recover expired serving leaf using older valid fallback");
        handle.shutdown().await;

        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fallback_issuer.issue_calls.load(Ordering::SeqCst), 0);
        let (served_leaf, _) = handshake_leaf_and_ocsp(
            &manager,
            &[primary_ca.root_der.clone(), fallback_ca.root_der.clone()],
            domain,
        )
        .await;
        assert_eq!(served_leaf, valid_fallback_leaf);
    }

    // 2. OCSP-revoked due primary recovers to an older valid fallback without CA issuance.
    {
        let domain = "ocsp-revoked-recovery.example";
        let ocsp_server = OcspHttpServer::start(Vec::new()).await;
        let (revoked_primary_res, revoked_primary_leaf) = primary_ca.issue_resource(
            domain,
            "primary-ca",
            6003,
            Some(&ocsp_server.url),
            false,
            (5, 1),
        );
        let (valid_fallback_res, valid_fallback_leaf) =
            fallback_ca.issue_resource(domain, "fallback-ca", 6004, None, false, (10, 80));
        let fallback_cert = certon::Certificate::from_pem(
            &valid_fallback_res.certificate_pem,
            &valid_fallback_res.private_key_pem,
        )
        .unwrap();

        *ocsp_server.active_response.lock().unwrap() =
            primary_ca.sign_good_ocsp(&revoked_primary_leaf);

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store
            .save("primary-ca", &revoked_primary_res)
            .await
            .unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
        let fallback_issuer = Arc::new(RejectingIssuer::new("fallback-ca", None));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone(), fallback_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .ocsp(OcspConfig::default())
            .build();

        let mut cached_primary = manager.cache_certificate(domain).await.unwrap();
        assert_eq!(cached_primary.issuer_key, "primary-ca");

        // Mark the serving primary leaf OCSP-revoked in cache while a valid older
        // fallback is available in storage.
        store
            .save("fallback-ca", &valid_fallback_res)
            .await
            .unwrap();
        *ocsp_server.active_response.lock().unwrap() =
            primary_ca.sign_revoked_ocsp(&revoked_primary_leaf);
        cached_primary.ocsp_status = Some(certon::ocsp::OcspStatus::Revoked);
        cached_primary.ocsp_response = None;
        manager
            .cache
            .replace(&cached_primary.hash, cached_primary.clone())
            .await;

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager
                .cache
                .get_by_hash(&fallback_cert.hash)
                .await
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance must recover OCSP-revoked serving leaf using older valid fallback");
        handle.shutdown().await;

        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fallback_issuer.issue_calls.load(Ordering::SeqCst), 0);
        let (served_leaf, _) = handshake_leaf_and_ocsp(
            &manager,
            &[primary_ca.root_der.clone(), fallback_ca.root_der.clone()],
            domain,
        )
        .await;
        assert_eq!(served_leaf, valid_fallback_leaf);
    }

    // 3. Cached leaf with persisted revocation intent recovers during ARI refresh
    // to an older valid stored backup leaf.
    {
        let domain = "ari-revoked-recovery.example";
        let (revoked_res, _) =
            primary_ca.issue_resource(domain, "ari-ca", 6005, None, false, (1, 89));
        let (backup_res, backup_leaf) =
            primary_ca.issue_resource(domain, "ari-ca", 6006, None, false, (10, 80));
        let backup_cert =
            certon::Certificate::from_pem(&backup_res.certificate_pem, &backup_res.private_key_pem)
                .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("ari-ca", &revoked_res).await.unwrap();

        let issuer = Arc::new(RejectingIssuer::new("ari-ca", None));
        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_secs(3600),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let manager = CertManager::builder()
            .storage(storage.clone())
            .certificates(store.clone())
            .issuers(vec![issuer.clone()])
            .cache(cache)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let cached_revoked = manager.cache_certificate(domain).await.unwrap();
        let revoked_leaf_hash =
            certon::certificates::hash_certificate_chain(&cached_revoked.cert_chain[..1]);
        storage
            .store(
                &format!("revocations/{revoked_leaf_hash}.json"),
                br#"{"version":1,"confirmed":true}"#,
            )
            .await
            .unwrap();
        store.save("ari-ca", &backup_res).await.unwrap();

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.cache.get_by_hash(&backup_cert.hash).await.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("ARI refresh must recover revoked serving leaf using valid stored backup");
        handle.shutdown().await;

        assert_eq!(issuer.issue_calls.load(Ordering::SeqCst), 0);
        assert!(
            manager
                .cache
                .get_by_hash(&cached_revoked.hash)
                .await
                .is_none()
        );
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_eq!(served_leaf, backup_leaf);
    }

    // 4. Direct post-lock `renew(domain, false)` shortcut recovers an expired or
    // OCSP-revoked serving leaf from an older valid same-issuer backup in storage
    // with zero CA calls.
    {
        let domain = "post-lock-expired-recovery.example";
        let (expired_res, _) =
            primary_ca.issue_resource(domain, "primary-ca", 6007, None, false, (5, -1));
        let (backup_res, backup_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 6008, None, false, (10, 80));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &backup_res).await.unwrap();

        let cache = CertCache::new(CacheOptions::default());
        let mut expired_cached = certon::Certificate::from_pem(
            &expired_res.certificate_pem,
            &expired_res.private_key_pem,
        )
        .unwrap();
        expired_cached.managed = true;
        expired_cached.issuer_key = "primary-ca".to_owned();
        expired_cached.names = vec![domain.to_owned()];
        cache.add(expired_cached).await;

        let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store)
            .issuers(vec![primary_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        manager.renew(domain, false).await.unwrap();
        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_eq!(served_leaf, backup_leaf);
    }

    {
        let domain = "post-lock-revoked-recovery.example";
        let (revoked_res, _) =
            primary_ca.issue_resource(domain, "primary-ca", 6009, None, false, (5, 1));
        let (backup_res, backup_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 6010, None, false, (10, 80));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &revoked_res).await.unwrap();

        let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone()])
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let mut cached_primary = manager.cache_certificate(domain).await.unwrap();
        cached_primary.ocsp_status = Some(certon::ocsp::OcspStatus::Revoked);
        cached_primary.ocsp_response = None;
        let cached_hash = cached_primary.hash.clone();
        manager.cache.replace(&cached_hash, cached_primary).await;
        store.save("primary-ca", &backup_res).await.unwrap();

        manager.renew(domain, false).await.unwrap();
        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_eq!(served_leaf, backup_leaf);
    }
}

#[tokio::test]
async fn maintenance_and_post_lock_renew_do_not_rollback_due_primary_to_same_issuer_stale_storage()
{
    certon::install_default_crypto_provider();
    let primary_ca = Arc::new(CaWithOcsp::new("Same-Issuer Stale Read CA"));
    let domain = "no-rollback-same-issuer.example";

    // 1. Rejecting issuer reproduction: cache due (5, 1) leaf, replace stored
    // resource under the SAME primary issuer with older (10, 80) leaf, leave
    // fallback empty, and start managed maintenance. Both maintenance preflight
    // and `do_renew`'s post-lock shortcut must reject the older leaf, proceed to
    // call the CA, and keep serving the newer (5, 1) leaf in TLS handshakes.
    {
        let (due_primary_res, due_primary_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 7001, None, false, (5, 1));
        let (older_primary_res, older_primary_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 7000, None, false, (10, 80));
        let older_primary_cert = certon::Certificate::from_pem(
            &older_primary_res.certificate_pem,
            &older_primary_res.private_key_pem,
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &due_primary_res).await.unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
        let failed_events = Arc::new(AtomicUsize::new(0));
        let failed_events_cb = failed_events.clone();
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .on_event(Arc::new(move |event, _| {
                if event == certon::manager::EVENT_CERT_FAILED {
                    failed_events_cb.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }))
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let initial = manager.cache_certificate(domain).await.unwrap();
        assert!(initial.needs_renewal(1.0 / 3.0));
        let (initial_served, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_eq!(initial_served, due_primary_leaf);

        // Replace the stored resource under the same primary issuer with the
        // older (10, 80) leaf before starting managed maintenance.
        store.save("primary-ca", &older_primary_res).await.unwrap();

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let hash_changed = manager
                    .cache
                    .get_by_name(domain)
                    .await
                    .is_some_and(|current| current.hash != initial.hash);
                if hash_changed
                    || (primary_issuer.issue_calls.load(Ordering::SeqCst) >= 1
                        && failed_events.load(Ordering::SeqCst) >= 1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance must proceed past post-lock shortcut and attempt CA renewal");
        handle.shutdown().await;

        assert!(
            primary_issuer.issue_calls.load(Ordering::SeqCst) >= 1,
            "post-lock shortcut must not skip renewal when storage only has an older leaf"
        );
        assert!(
            manager
                .cache
                .get_by_hash(&older_primary_cert.hash)
                .await
                .is_none(),
            "stale older leaf must never be published into cache"
        );
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_ne!(
            served_leaf, older_primary_leaf,
            "TLS must never roll back to the older same-issuer leaf"
        );
        assert_eq!(
            served_leaf, due_primary_leaf,
            "TLS must keep serving the valid, newer due leaf when CA issuance fails"
        );
    }

    // 2. Succeeding issuer (default fresh-key rotation): same-issuer stale
    // (10, 80) leaf in storage is ignored by both preflight and `do_renew`, CA
    // issues a fresh replacement with a newly generated key, and TLS serves the
    // newly issued leaf.
    {
        let (due_primary_res, due_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 7003, None, false, (5, 1));
        let (older_primary_res, older_primary_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 7002, None, false, (10, 80));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &due_primary_res).await.unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let primary_issuer = Arc::new(IssuingCaIssuer::new(
            "primary-ca",
            primary_ca.clone(),
            false,
            7100,
        ));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone()])
            .cache(cache)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let initial = manager.cache_certificate(domain).await.unwrap();
        assert!(initial.needs_renewal(1.0 / 3.0));
        store.save("primary-ca", &older_primary_res).await.unwrap();

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if primary_issuer.issue_calls.load(Ordering::SeqCst) >= 1
                    && let Some(current) = manager.cache.get_by_name(domain).await
                    && current.hash != initial.hash
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance must renew due primary leaf even when same-issuer storage is stale");
        handle.shutdown().await;

        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 1);
        let issued_leaf = primary_issuer.issued_leaves.lock().unwrap()[0].clone();
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_ne!(served_leaf, older_primary_leaf);
        assert_eq!(served_leaf, issued_leaf);
        let spki = |der: &[u8]| {
            X509Certificate::from_der(der)
                .unwrap()
                .1
                .public_key()
                .raw
                .to_vec()
        };
        assert_ne!(spki(&served_leaf), spki(&due_leaf));
        assert_ne!(spki(&served_leaf), spki(&older_primary_leaf));
    }

    // 3. Preserve existing no-op for an identical healthy leaf and retain a newer
    // healthy leaf without calling the CA when `renew(domain, false)` runs.
    {
        let (fresh_res, fresh_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 7005, None, false, (1, 89));
        let (stale_res, stale_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 7004, None, false, (20, 70));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &fresh_res).await.unwrap();

        let primary_issuer = Arc::new(RejectingIssuer::new("primary-ca", None));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone()])
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let cached_fresh = manager.cache_certificate(domain).await.unwrap();
        assert!(!cached_fresh.needs_renewal(1.0 / 3.0));

        // Identical healthy leaf in cache & storage: no-op with 0 CA calls.
        manager.renew(domain, false).await.unwrap();
        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        let (served_same, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_eq!(served_same, fresh_leaf);

        // Stale older leaf in storage while cache already has a healthy non-due
        // newer leaf: must retain the newer cached leaf with 0 CA calls.
        store.save("primary-ca", &stale_res).await.unwrap();
        manager.renew(domain, false).await.unwrap();
        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        let (served_after_stale, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_ne!(served_after_stale, stale_leaf);
        assert_eq!(served_after_stale, fresh_leaf);
    }
}

#[tokio::test]
async fn reuse_private_keys_preserves_active_serving_key_across_stale_storage_and_rejects_unavailable_key()
 {
    certon::install_default_crypto_provider();
    let primary_ca = Arc::new(CaWithOcsp::new("Key Reuse Stale Storage CA"));
    let spki = |der: &[u8]| {
        X509Certificate::from_der(der)
            .unwrap()
            .1
            .public_key()
            .raw
            .to_vec()
    };

    // 1. Managed maintenance with `reuse_private_keys(true)` and stale non-due
    // (10, 80) storage resource must reuse the active due (5, 1) serving leaf's
    // private key rather than reverting to the stale predecessor's key.
    {
        let domain = "key-reuse-stale-maintenance.example";
        let (due_primary_res, due_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 8003, None, false, (5, 1));
        let (older_primary_res, older_primary_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 8002, None, false, (10, 80));
        assert_ne!(spki(&due_leaf), spki(&older_primary_leaf));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &due_primary_res).await.unwrap();

        let cache = CertCache::new(CacheOptions {
            renew_check_interval: Duration::from_millis(20),
            ocsp_check_interval: Duration::from_secs(3600),
            ..Default::default()
        });
        let primary_issuer = Arc::new(IssuingCaIssuer::new(
            "primary-ca",
            primary_ca.clone(),
            false,
            8100,
        ));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone()])
            .cache(cache)
            .reuse_private_keys(true)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let initial = manager.cache_certificate(domain).await.unwrap();
        assert!(initial.needs_renewal(1.0 / 3.0));
        store.save("primary-ca", &older_primary_res).await.unwrap();

        let handle = start_maintenance_managed(&manager);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if primary_issuer.issue_calls.load(Ordering::SeqCst) >= 1
                    && let Some(current) = manager.cache.get_by_name(domain).await
                    && current.hash != initial.hash
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("maintenance with reuse_private_keys(true) must renew active due leaf");
        handle.shutdown().await;

        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 1);
        let issued_leaf = primary_issuer.issued_leaves.lock().unwrap()[0].clone();
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_ne!(served_leaf, older_primary_leaf);
        assert_eq!(served_leaf, issued_leaf);
        assert_eq!(
            spki(&served_leaf),
            spki(&due_leaf),
            "renewal with reuse_private_keys(true) must preserve the active serving public key"
        );
        assert_ne!(
            spki(&served_leaf),
            spki(&older_primary_leaf),
            "renewal must not revert to the stale stored certificate's public key"
        );

        // Verify persisted storage was also healed with the active key + new cert.
        let healed = store.load("primary-ca", domain).await.unwrap().unwrap();
        let healed_cert =
            certon::Certificate::from_pem(&healed.certificate_pem, &healed.private_key_pem)
                .unwrap();
        assert_eq!(spki(healed_cert.cert_chain[0].as_ref()), spki(&due_leaf));
    }

    // 2. Forced renewal (`renew(domain, true)`) and stale-due storage (`(85, 5)`
    // in storage vs `(5, 1)` active serving leaf in cache) must also reuse the
    // active serving certificate's key rather than the stale stored resource's key.
    {
        let domain = "key-reuse-forced-and-stale-due.example";
        let (active_res, active_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 8005, None, false, (1, 89));
        let (stale_due_res, stale_due_leaf) =
            primary_ca.issue_resource(domain, "primary-ca", 8004, None, false, (85, 5));
        assert_ne!(spki(&active_leaf), spki(&stale_due_leaf));

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &active_res).await.unwrap();

        let primary_issuer = Arc::new(IssuingCaIssuer::new(
            "primary-ca",
            primary_ca.clone(),
            false,
            8200,
        ));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store.clone())
            .issuers(vec![primary_issuer.clone()])
            .reuse_private_keys(true)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        manager.cache_certificate(domain).await.unwrap();
        store.save("primary-ca", &stale_due_res).await.unwrap();

        manager.renew(domain, true).await.unwrap();
        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 1);
        let (served_leaf, _) =
            handshake_leaf_and_ocsp(&manager, std::slice::from_ref(&primary_ca.root_der), domain)
                .await;
        assert_eq!(spki(&served_leaf), spki(&active_leaf));
        assert_ne!(spki(&served_leaf), spki(&stale_due_leaf));
    }

    // 3. When storage is stale, `reuse_private_keys(true)` is requested, and the
    // active cached predecessor has no usable private key material, renewal must
    // fail with a clear error (0 CA calls) and retain the active cached entry
    // rather than silently reusing the stale stored key or generating a random key.
    {
        let domain = "key-reuse-unavailable-active-key.example";
        let (due_primary_res, _) =
            primary_ca.issue_resource(domain, "primary-ca", 8007, None, false, (5, 1));
        let (older_primary_res, _) =
            primary_ca.issue_resource(domain, "primary-ca", 8006, None, false, (10, 80));
        let older_cert = certon::Certificate::from_pem(
            &older_primary_res.certificate_pem,
            &older_primary_res.private_key_pem,
        )
        .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let store: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        store.save("primary-ca", &older_primary_res).await.unwrap();

        let cache = CertCache::new(CacheOptions::default());
        let mut keyless_active = certon::Certificate::from_pem(
            &due_primary_res.certificate_pem,
            &due_primary_res.private_key_pem,
        )
        .unwrap();
        keyless_active.managed = true;
        keyless_active.issuer_key = "primary-ca".to_owned();
        keyless_active.names = vec![domain.to_owned()];
        keyless_active.clear_private_key();
        let active_hash = keyless_active.hash.clone();
        cache.add(keyless_active).await;

        let primary_issuer = Arc::new(IssuingCaIssuer::new(
            "primary-ca",
            primary_ca.clone(),
            false,
            8300,
        ));
        let manager = CertManager::builder()
            .storage(storage)
            .certificates(store)
            .issuers(vec![primary_issuer.clone()])
            .cache(cache)
            .reuse_private_keys(true)
            .disable_ari(true)
            .ocsp(OcspConfig {
                disable_stapling: true,
                ..Default::default()
            })
            .build();

        let err = manager
            .renew(domain, false)
            .await
            .expect_err("missing active key with reuse_private_keys(true) must return an error");
        assert!(
            err.to_string().contains("cannot reuse private key"),
            "unexpected error: {err}"
        );
        assert_eq!(primary_issuer.issue_calls.load(Ordering::SeqCst), 0);
        assert!(manager.cache.get_by_hash(&active_hash).await.is_some());
        assert!(manager.cache.get_by_hash(&older_cert.hash).await.is_none());
    }
}
