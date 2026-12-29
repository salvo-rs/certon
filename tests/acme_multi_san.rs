use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use certon::{AcmeIssuer, CertIssuer, CertManager, Error, FileStorage, OcspConfig, Result, Solver};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Notify};

struct MultiSanAcmeServer {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

struct ServerState {
    nonce_seq: AtomicUsize,
    order_domains: Mutex<Vec<String>>,
    fail_domain: Mutex<Option<String>>,
    expected_dns_records: Arc<Mutex<HashMap<String, String>>>,
    enforce_dns_records: bool,
}

impl Drop for MultiSanAcmeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MultiSanAcmeServer {
    async fn start(
        expected_dns_records: Arc<Mutex<HashMap<String, String>>>,
        enforce_dns_records: bool,
        fail_domain: Option<String>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let state = Arc::new(ServerState {
            nonce_seq: AtomicUsize::new(1),
            order_domains: Mutex::new(Vec::new()),
            fail_domain: Mutex::new(fail_domain),
            expected_dns_records,
            enforce_dns_records,
        });
        let server_url = url.clone();
        let server_state = Arc::clone(&state);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let url = server_url.clone();
                let state = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    loop {
                        let mut chunk = [0u8; 4096];
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos);
                            let headers = String::from_utf8_lossy(&buf[..pos]);
                            for line in headers.lines() {
                                if let Some(rest) =
                                    line.to_ascii_lowercase().strip_prefix("content-length:")
                                {
                                    content_len = rest.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(pos) = header_end
                            && buf.len() >= pos + 4 + content_len
                        {
                            break;
                        }
                    }
                    let pos = header_end.unwrap();
                    let header_str = String::from_utf8_lossy(&buf[..pos]);
                    let first_line = header_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let body_bytes = &buf[pos + 4..pos + 4 + content_len];

                    let next_nonce =
                        format!("nonce-{}", state.nonce_seq.fetch_add(1, Ordering::SeqCst));

                    let decode_jws_payload = |raw: &[u8]| -> Value {
                        use base64::Engine;
                        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
                        let Ok(envelope) = serde_json::from_slice::<Value>(raw) else {
                            return Value::Null;
                        };
                        let payload_b64 = envelope["payload"].as_str().unwrap_or("");
                        if payload_b64.is_empty() {
                            return Value::Null;
                        }
                        let decoded = URL_SAFE_NO_PAD.decode(payload_b64).unwrap_or_default();
                        serde_json::from_slice(&decoded).unwrap_or(Value::Null)
                    };

                    let (status, content_type, extra_headers, resp_body) = match (method, path) {
                        ("GET", "/directory") => (
                            "200 OK",
                            "application/json",
                            String::new(),
                            json!({
                                "newNonce": format!("{url}/new-nonce"),
                                "newAccount": format!("{url}/new-account"),
                                "newOrder": format!("{url}/new-order"),
                                "revokeCert": format!("{url}/revoke"),
                                "keyChange": format!("{url}/key-change"),
                            })
                            .to_string(),
                        ),
                        ("HEAD", "/new-nonce") => (
                            "200 OK",
                            "text/plain",
                            format!("Replay-Nonce: {next_nonce}\r\n"),
                            String::new(),
                        ),
                        ("POST", "/new-account") => (
                            "201 Created",
                            "application/json",
                            format!("Replay-Nonce: {next_nonce}\r\nLocation: {url}/account/1\r\n"),
                            json!({ "status": "valid" }).to_string(),
                        ),
                        ("POST", "/new-order") => {
                            let payload = decode_jws_payload(body_bytes);
                            let domains: Vec<String> = payload["identifiers"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|id| id["value"].as_str().unwrap().to_owned())
                                .collect();
                            let authz_urls: Vec<String> = (0..domains.len())
                                .map(|i| format!("{url}/authz/{i}"))
                                .collect();
                            *state.order_domains.lock().unwrap() = domains;
                            (
                                "201 Created",
                                "application/json",
                                format!(
                                    "Replay-Nonce: {next_nonce}\r\nLocation: {url}/order/1\r\n"
                                ),
                                json!({
                                    "status": "pending",
                                    "authorizations": authz_urls,
                                    "finalize": format!("{url}/finalize/1"),
                                })
                                .to_string(),
                            )
                        }
                        ("POST", p) if p.starts_with("/authz/") => {
                            let idx: usize = p.strip_prefix("/authz/").unwrap().parse().unwrap();
                            let domain = state.order_domains.lock().unwrap()[idx].clone();
                            let wildcard = domain.starts_with("*.");
                            let ident_val = domain.strip_prefix("*.").unwrap_or(&domain);
                            let fail = state
                                .fail_domain
                                .lock()
                                .unwrap()
                                .as_deref()
                                .is_some_and(|f| f == domain);
                            // Check if challenge was already accepted; for this test we track
                            // challenge validation at `/challenge/{idx}` and return valid on poll.
                            if fail && p.ends_with("?poll") {
                                (
                                    "200 OK",
                                    "application/json",
                                    format!("Replay-Nonce: {next_nonce}\r\n"),
                                    json!({
                                        "status": "invalid",
                                        "identifier": { "type": "dns", "value": ident_val },
                                    })
                                    .to_string(),
                                )
                            } else {
                                // Check if `/challenge/{idx}` already marked it valid or invalid.
                                let status_key = format!("__status_{idx}");
                                let status = state
                                    .expected_dns_records
                                    .lock()
                                    .unwrap()
                                    .get(&status_key)
                                    .cloned()
                                    .unwrap_or_else(|| "pending".into());
                                let error_obj = if status == "invalid" {
                                    Some(json!({
                                        "type": "urn:ietf:params:acme:error:incorrectResponse",
                                        "detail": "DNS TXT record clobbered or mismatched",
                                    }))
                                } else {
                                    None
                                };
                                (
                                    "200 OK",
                                    "application/json",
                                    format!("Replay-Nonce: {next_nonce}\r\n"),
                                    json!({
                                        "status": status,
                                        "identifier": { "type": "dns", "value": ident_val },
                                        "wildcard": wildcard.then_some(true),
                                        "challenges": [{
                                            "type": "dns-01",
                                            "url": format!("{url}/challenge/{idx}"),
                                            "token": format!("token-{idx}"),
                                            "status": status,
                                            "error": error_obj,
                                        }]
                                    })
                                    .to_string(),
                                )
                            }
                        }
                        ("POST", p) if p.starts_with("/challenge/") => {
                            let idx: usize =
                                p.strip_prefix("/challenge/").unwrap().parse().unwrap();
                            let domain = state.order_domains.lock().unwrap()[idx].clone();
                            let base = domain
                                .trim_end_matches('.')
                                .strip_prefix("*.")
                                .unwrap_or(domain.trim_end_matches('.'))
                                .to_ascii_lowercase();
                            let record_name = format!("_acme-challenge.{base}");
                            let expected_token = format!("token-{idx}");

                            let mut map = state.expected_dns_records.lock().unwrap();
                            let valid = if state.enforce_dns_records {
                                map.get(&record_name).is_some_and(|val| {
                                    val.starts_with(&format!("{expected_token}."))
                                })
                            } else {
                                true
                            };
                            let new_status = if valid { "valid" } else { "invalid" };
                            map.insert(format!("__status_{idx}"), new_status.into());
                            (
                                "200 OK",
                                "application/json",
                                format!("Replay-Nonce: {next_nonce}\r\n"),
                                json!({
                                    "type": "dns-01",
                                    "url": format!("{url}/challenge/{idx}"),
                                    "token": expected_token,
                                    "status": new_status,
                                })
                                .to_string(),
                            )
                        }
                        ("POST", "/finalize/1") | ("POST", "/order/1") => (
                            "200 OK",
                            "application/json",
                            format!("Replay-Nonce: {next_nonce}\r\nLocation: {url}/order/1\r\n"),
                            json!({
                                "status": "valid",
                                "authorizations": [],
                                "finalize": format!("{url}/finalize/1"),
                                "certificate": format!("{url}/cert/1"),
                            })
                            .to_string(),
                        ),
                        ("POST", "/cert/1") => {
                            let domains = state.order_domains.lock().unwrap().clone();
                            let key = rcgen::KeyPair::generate().unwrap();
                            let cert = rcgen::CertificateParams::new(domains)
                                .unwrap()
                                .self_signed(&key)
                                .unwrap();
                            (
                                "200 OK",
                                "application/pem-certificate-chain",
                                format!("Replay-Nonce: {next_nonce}\r\n"),
                                cert.pem(),
                            )
                        }
                        _ => ("404 Not Found", "text/plain", String::new(), String::new()),
                    };

                    let response = if method == "HEAD" {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: 0\r\n{extra_headers}Connection: close\r\n\r\n"
                        )
                    } else {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        Self { url, task }
    }
}

struct BoundedConcurrencySolver {
    active: AtomicUsize,
    peak: AtomicUsize,
    barrier: Barrier,
    barrier_passed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Solver for BoundedConcurrencySolver {
    async fn present(&self, _domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(cur, Ordering::SeqCst);
        Ok(())
    }

    async fn wait(&self, _domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        // The first 8 domains must reach `wait` concurrently; if execution were
        // sequential or concurrency < 8, this barrier would deadlock/time out.
        if !self.barrier_passed.load(Ordering::SeqCst) {
            let res = self.barrier.wait().await;
            if res.is_leader() {
                self.barrier_passed.store(true, Ordering::SeqCst);
            }
        }
        // Yield briefly so any 9th unthrottled task would increment `peak` > 8.
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok(())
    }

    async fn cleanup(&self, _domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn distinct_multi_san_authorizations_execute_with_bounded_concurrency() {
    let records = Arc::new(Mutex::new(HashMap::new()));
    let server = MultiSanAcmeServer::start(records, false, None).await;
    let dir = tempfile::tempdir().unwrap();
    let solver = Arc::new(BoundedConcurrencySolver {
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        barrier: Barrier::new(8),
        barrier_passed: false.into(),
    });

    let ca = format!("{}/directory", server.url);
    let issuer = AcmeIssuer::builder()
        .ca(&ca)
        .test_ca(&ca)
        .agreed(true)
        .disable_distributed_solvers(true)
        .storage(Arc::new(FileStorage::new(dir.path())))
        .dns01_solver(solver.clone())
        .build();

    let domains: Vec<String> = (0..12).map(|i| format!("d{i}.example.com")).collect();
    let issued = tokio::time::timeout(Duration::from_secs(10), issuer.issue(b"csr", &domains))
        .await
        .expect("distinct multi-SAN authorizations should run concurrently without deadlocking")
        .unwrap();

    assert!(!issued.certificate_pem.is_empty());
    assert_eq!(solver.active.load(Ordering::SeqCst), 0);
    assert_eq!(
        solver.peak.load(Ordering::SeqCst),
        8,
        "concurrency across distinct SAN groups must reach and be bounded by MAX_CONCURRENT_AUTHZ (8)"
    );
}

/// Simulates an overwrite-only DNS provider where `_acme-challenge.<base>` holds
/// at most one TXT value at a time (as many DNS APIs do). If `example.com` and
/// `*.example.com` ran concurrently, the second `present()` would clobber the
/// first TXT value before validation completed.
struct OverwritingDnsTxtSolver {
    records: Arc<Mutex<HashMap<String, String>>>,
    distinct_group_barrier: Barrier,
    clobber_detected: std::sync::atomic::AtomicBool,
    active_per_record: Mutex<HashSet<String>>,
}

impl OverwritingDnsTxtSolver {
    fn record_name(domain: &str) -> String {
        let base = domain
            .trim_end_matches('.')
            .strip_prefix("*.")
            .unwrap_or(domain.trim_end_matches('.'))
            .to_ascii_lowercase();
        format!("_acme-challenge.{base}")
    }
}

#[async_trait]
impl Solver for OverwritingDnsTxtSolver {
    async fn present(&self, domain: &str, _token: &str, key_auth: &str) -> Result<()> {
        let name = Self::record_name(domain);
        if !self.active_per_record.lock().unwrap().insert(name.clone()) {
            self.clobber_detected.store(true, Ordering::SeqCst);
        }
        // Overwrite any existing TXT value at `name`!
        self.records
            .lock()
            .unwrap()
            .insert(name, key_auth.to_owned());
        Ok(())
    }

    async fn wait(&self, _domain: &str, token: &str, _key_auth: &str) -> Result<()> {
        // First challenge of group 1 (`token-0` for `example.com`) and first
        // challenge of group 2 (`token-2` for `other.org`) synchronize here to
        // prove distinct groups run concurrently while same-group wildcards wait.
        if token == "token-0" || token == "token-2" {
            self.distinct_group_barrier.wait().await;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        Ok(())
    }

    async fn cleanup(&self, domain: &str, _token: &str, key_auth: &str) -> Result<()> {
        let name = Self::record_name(domain);
        self.active_per_record.lock().unwrap().remove(&name);
        let mut map = self.records.lock().unwrap();
        if map.get(&name).is_some_and(|v| v == key_auth) {
            map.remove(&name);
        }
        Ok(())
    }
}

#[tokio::test]
async fn apex_and_wildcard_serialize_without_clobbering_while_distinct_domains_parallelize() {
    let records = Arc::new(Mutex::new(HashMap::new()));
    let server = MultiSanAcmeServer::start(Arc::clone(&records), true, None).await;
    let dir = tempfile::tempdir().unwrap();
    let solver = Arc::new(OverwritingDnsTxtSolver {
        records: Arc::clone(&records),
        distinct_group_barrier: Barrier::new(2),
        clobber_detected: false.into(),
        active_per_record: Mutex::new(HashSet::new()),
    });

    let ca = format!("{}/directory", server.url);
    let issuer = AcmeIssuer::builder()
        .ca(&ca)
        .test_ca(&ca)
        .agreed(true)
        .disable_distributed_solvers(true)
        .storage(Arc::new(FileStorage::new(dir.path())))
        .dns01_solver(solver.clone())
        .build();

    let domains = vec![
        "example.com".to_owned(),
        "*.example.com".to_owned(),
        "other.org".to_owned(),
        "*.other.org".to_owned(),
    ];

    tokio::time::timeout(Duration::from_secs(10), issuer.issue(b"csr", &domains))
        .await
        .expect("distinct groups should meet at barrier without deadlocking")
        .unwrap();

    assert!(
        !solver.clobber_detected.load(Ordering::SeqCst),
        "example.com and *.example.com must never overlap on _acme-challenge.example.com"
    );
    assert!(solver.active_per_record.lock().unwrap().is_empty());
}

struct SiblingFailureCleanupSolver {
    presented_count: AtomicUsize,
    all_presented: Barrier,
    active: AtomicUsize,
    cleaned: Mutex<Vec<String>>,
}

#[async_trait]
impl Solver for SiblingFailureCleanupSolver {
    async fn present(&self, _domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        self.active.fetch_add(1, Ordering::SeqCst);
        self.presented_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn wait(&self, _domain: &str, token: &str, _key_auth: &str) -> Result<()> {
        self.all_presented.wait().await;
        if token == "token-2" {
            return Err(Error::Other("simulated DNS propagation failure".into()));
        }
        std::future::pending::<()>().await;
        Ok(())
    }

    async fn cleanup(&self, _domain: &str, token: &str, _key_auth: &str) -> Result<()> {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.cleaned.lock().unwrap().push(token.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn sibling_authorization_failure_synchronously_cleans_up_in_flight_challenges() {
    let records = Arc::new(Mutex::new(HashMap::new()));
    let server = MultiSanAcmeServer::start(records, false, None).await;
    let dir = tempfile::tempdir().unwrap();
    let solver = Arc::new(SiblingFailureCleanupSolver {
        presented_count: AtomicUsize::new(0),
        all_presented: Barrier::new(3),
        active: AtomicUsize::new(0),
        cleaned: Mutex::new(Vec::new()),
    });

    let ca = format!("{}/directory", server.url);
    let issuer = AcmeIssuer::builder()
        .ca(&ca)
        .test_ca(&ca)
        .agreed(true)
        .disable_distributed_solvers(true)
        .storage(Arc::new(FileStorage::new(dir.path())))
        .dns01_solver(solver.clone())
        .build();

    let domains = vec![
        "a.example.com".to_owned(),
        "b.example.com".to_owned(),
        "fail.example.com".to_owned(),
    ];
    let err = issuer.issue(b"csr", &domains).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("simulated DNS propagation failure"),
        "unexpected error: {err}"
    );
    // All 3 presented challenges must already be cleaned up before `issue()` returns!
    assert_eq!(solver.active.load(Ordering::SeqCst), 0);
    assert_eq!(solver.cleaned.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn lifecycle_workflows_record_structured_tracing_spans_without_secrets() {
    use tracing::Subscriber;
    use tracing::field::{Field, Visit};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt};

    type RecordedSpan = (String, Vec<(String, String)>);

    #[derive(Default)]
    struct SpanCapture {
        spans: Mutex<Vec<RecordedSpan>>,
    }

    struct FieldVisitor(Vec<(String, String)>);
    impl Visit for FieldVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }
        fn record_bool(&mut self, field: &Field, value: bool) {
            self.0.push((field.name().to_owned(), value.to_string()));
        }
    }

    struct CaptureLayer(Arc<SpanCapture>);
    impl<S: Subscriber> Layer<S> for CaptureLayer {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: Context<'_, S>,
        ) {
            let meta = attrs.metadata();
            if meta.target().starts_with("certon::") {
                let mut visitor = FieldVisitor(Vec::new());
                attrs.record(&mut visitor);
                self.0
                    .spans
                    .lock()
                    .unwrap()
                    .push((meta.name().to_owned(), visitor.0));
            }
        }
    }

    struct CsrSigningIssuer;
    struct CsrPub(Vec<u8>);
    impl rcgen::PublicKeyData for CsrPub {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }
    #[async_trait]
    impl CertIssuer for CsrSigningIssuer {
        fn issuer_key(&self) -> String {
            "span-test-ca".into()
        }
        async fn issue(
            &self,
            csr_der: &[u8],
            domains: &[String],
        ) -> Result<certon::IssuedCertificate> {
            use x509_parser::prelude::FromDer;
            let (_, csr) =
                x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
                    .unwrap();
            let pub_key = CsrPub(
                csr.certification_request_info
                    .subject_pki
                    .subject_public_key
                    .data
                    .to_vec(),
            );
            let params = rcgen::CertificateParams::new(domains.to_vec()).unwrap();
            let mut ca_params = rcgen::CertificateParams::new(vec!["ca.test".into()]).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca = rcgen::Issuer::new(ca_params, rcgen::KeyPair::generate().unwrap());
            let signed = params.signed_by(&pub_key, &ca).unwrap();
            Ok(certon::IssuedCertificate {
                certificate_pem: signed.pem().into_bytes(),
                private_key_pem: Vec::new(),
                metadata: serde_json::Value::Null,
            })
        }
    }

    let capture = Arc::new(SpanCapture::default());
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&capture)));
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(FileStorage::new(dir.path()));
    let manager = CertManager::builder()
        .storage(storage)
        .issuers(vec![Arc::new(CsrSigningIssuer)])
        .ocsp(OcspConfig {
            disable_stapling: true,
            ..Default::default()
        })
        .build();

    let notified = Arc::new(Notify::new());
    let resolver = Arc::new(certon::CertResolver::with_on_demand(
        manager.cache.clone(),
        Arc::new(certon::OnDemandConfig {
            decision_func: Some(Arc::new(|_| true)),
            host_allowlist: None,
            rate_limit: None,
            obtain_func: Some({
                let notified = Arc::clone(&notified);
                Arc::new(move |_sni| {
                    let notified = Arc::clone(&notified);
                    Box::pin(async move {
                        notified.notify_one();
                        Ok(())
                    })
                })
            }),
        }),
    ));

    manager.manage(&["span.example.com".into()]).await.unwrap();
    manager.renew("span.example.com", true).await.unwrap();

    certon::install_default_crypto_provider();
    let server_cfg = certon::crypto::tls_server_builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let mut roots = rustls::RootCertStore::empty();
    let root_key = rcgen::KeyPair::generate().unwrap();
    let root_cert = rcgen::CertificateParams::new(vec!["dummy-root".into()])
        .unwrap()
        .self_signed(&root_key)
        .unwrap();
    roots.add(root_cert.der().clone()).unwrap();
    let client_cfg = certon::crypto::tls_client_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let sni = rustls::pki_types::ServerName::try_from("ondemand.example.com").unwrap();
    let _ = tokio::join!(
        acceptor.accept(server_io),
        connector.connect(sni, client_io)
    );
    notified.notified().await;

    let spans = capture.spans.lock().unwrap().clone();
    assert!(
        spans.iter().any(|(name, fields)| {
            name == "obtain_once"
                && fields
                    .iter()
                    .any(|(k, v)| k == "domain" && v.contains("span.example.com"))
        }),
        "missing obtain_once span in {spans:?}"
    );
    assert!(
        spans.iter().any(|(name, fields)| {
            name == "renew_once"
                && fields
                    .iter()
                    .any(|(k, v)| k == "domain" && v.contains("span.example.com"))
        }),
        "missing renew_once span in {spans:?}"
    );
    assert!(
        spans.iter().any(|(name, fields)| {
            name == "on_demand_obtain"
                && fields
                    .iter()
                    .any(|(k, v)| k == "sni" && v.contains("ondemand.example.com"))
        }),
        "missing on_demand_obtain span in {spans:?}"
    );
    for (_, fields) in &spans {
        for (k, v) in fields {
            assert!(!k.contains("key") && !k.contains("token"));
            assert!(!v.contains("PRIVATE KEY") && !v.contains("token-"));
        }
    }
}
