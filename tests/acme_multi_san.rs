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

type ChallengeValidator = Box<dyn Fn(usize, &str, &str) -> bool + Send + Sync>;

struct ServerState {
    nonce_seq: AtomicUsize,
    order_domains: Mutex<Vec<String>>,
    fail_domain: Mutex<Option<String>>,
    expected_dns_records: Arc<Mutex<HashMap<String, String>>>,
    enforce_dns_records: bool,
    custom_validator: Option<ChallengeValidator>,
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
        Self::start_with_validator(expected_dns_records, enforce_dns_records, fail_domain, None)
            .await
    }

    async fn start_with_validator(
        expected_dns_records: Arc<Mutex<HashMap<String, String>>>,
        enforce_dns_records: bool,
        fail_domain: Option<String>,
        custom_validator: Option<ChallengeValidator>,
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
            custom_validator,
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
                            let order_id = state.nonce_seq.fetch_add(1, Ordering::SeqCst);
                            let base_idx = {
                                let mut all = state.order_domains.lock().unwrap();
                                let start = all.len();
                                all.extend(domains.iter().cloned());
                                start
                            };
                            let authz_urls: Vec<String> = (0..domains.len())
                                .map(|i| format!("{url}/authz/{}", base_idx + i))
                                .collect();
                            state.expected_dns_records.lock().unwrap().insert(
                                format!("__order_domains_{order_id}"),
                                serde_json::to_string(&domains).unwrap(),
                            );
                            (
                                "201 Created",
                                "application/json",
                                format!(
                                    "Replay-Nonce: {next_nonce}\r\nLocation: {url}/order/{order_id}\r\n"
                                ),
                                json!({
                                    "status": "pending",
                                    "authorizations": authz_urls,
                                    "finalize": format!("{url}/finalize/{order_id}"),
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

                            let valid = if let Some(ref validator) = state.custom_validator {
                                validator(idx, &domain, &expected_token)
                            } else if state.enforce_dns_records {
                                state
                                    .expected_dns_records
                                    .lock()
                                    .unwrap()
                                    .get(&record_name)
                                    .is_some_and(|val| {
                                        val.starts_with(&format!("{expected_token}."))
                                    })
                            } else {
                                true
                            };
                            let mut map = state.expected_dns_records.lock().unwrap();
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
                        ("POST", p) if p.starts_with("/finalize/") || p.starts_with("/order/") => {
                            let order_id = p
                                .strip_prefix("/finalize/")
                                .or_else(|| p.strip_prefix("/order/"))
                                .unwrap();
                            (
                                "200 OK",
                                "application/json",
                                format!(
                                    "Replay-Nonce: {next_nonce}\r\nLocation: {url}/order/{order_id}\r\n"
                                ),
                                json!({
                                    "status": "valid",
                                    "authorizations": [],
                                    "finalize": format!("{url}/finalize/{order_id}"),
                                    "certificate": format!("{url}/cert/{order_id}"),
                                })
                                .to_string(),
                            )
                        }
                        ("POST", p) if p.starts_with("/cert/") => {
                            let order_id = p.strip_prefix("/cert/").unwrap();
                            let domains: Vec<String> = state
                                .expected_dns_records
                                .lock()
                                .unwrap()
                                .get(&format!("__order_domains_{order_id}"))
                                .and_then(|raw| serde_json::from_str(raw).ok())
                                .unwrap_or_else(|| state.order_domains.lock().unwrap().clone());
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

struct StalledPresentCancellationSolver {
    stalled_entered_present: Notify,
    cleaned: Mutex<Vec<String>>,
}

#[async_trait]
impl Solver for StalledPresentCancellationSolver {
    async fn present(&self, domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        if domain == "stalled.example.com" {
            self.stalled_entered_present.notify_one();
            std::future::pending::<()>().await;
        } else {
            self.stalled_entered_present.notified().await;
        }
        Ok(())
    }

    async fn wait(&self, domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        if domain == "fail.example.com" {
            return Err(Error::Other(
                "group A immediate authorization failure".into(),
            ));
        }
        Ok(())
    }

    async fn cleanup(&self, domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        self.cleaned.lock().unwrap().push(domain.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn sibling_failure_cancels_stalled_present_promptly_and_cleans_up() {
    let records = Arc::new(Mutex::new(HashMap::new()));
    let server = MultiSanAcmeServer::start(records, false, None).await;
    let dir = tempfile::tempdir().unwrap();
    let solver = Arc::new(StalledPresentCancellationSolver {
        stalled_entered_present: Notify::new(),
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
        "fail.example.com".to_owned(),
        "stalled.example.com".to_owned(),
    ];
    let started = tokio::time::Instant::now();
    let err = tokio::time::timeout(Duration::from_millis(500), issuer.issue(b"csr", &domains))
        .await
        .expect("stalled sibling present must be cancelled immediately when group A fails")
        .unwrap_err();

    assert!(
        started.elapsed() < Duration::from_millis(500),
        "expected prompt cancellation of stalled present, took {:?}",
        started.elapsed()
    );
    assert!(
        err.to_string()
            .contains("group A immediate authorization failure"),
        "expected group A's exact error, got: {err}"
    );
    let mut cleaned = solver.cleaned.lock().unwrap().clone();
    cleaned.sort();
    assert_eq!(
        cleaned,
        vec![
            "fail.example.com".to_owned(),
            "stalled.example.com".to_owned()
        ],
        "Solver::cleanup must run for both the failed group and the cancelled in-flight present"
    );
}

#[cfg(feature = "dns-01")]
#[tokio::test]
async fn distinct_domains_sharing_cname_target_serialize_without_clobbering_txt() {
    use certon::{Dns01Solver, DnsProvider, KeyType};
    use hickory_resolver::proto::op::{Message, OpCode};
    use hickory_resolver::proto::rr::rdata::{CNAME, SOA, TXT};
    use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

    struct OverwriteOnlyDnsState {
        zone: String,
        single_txt: Mutex<HashMap<String, String>>,
        active_fqdns: Mutex<HashSet<String>>,
        clobber_detected: std::sync::atomic::AtomicBool,
        writes: AtomicUsize,
        deletes: AtomicUsize,
    }

    struct OverwriteOnlyProvider(Arc<OverwriteOnlyDnsState>);

    #[async_trait]
    impl DnsProvider for OverwriteOnlyProvider {
        async fn set_record(&self, zone: &str, name: &str, value: &str, _ttl: u32) -> Result<()> {
            assert_eq!(zone, self.0.zone);
            let fqdn = if name.is_empty() {
                zone.to_owned()
            } else {
                format!("{name}.{zone}")
            };
            if !self.0.active_fqdns.lock().unwrap().insert(fqdn.clone()) {
                self.0.clobber_detected.store(true, Ordering::SeqCst);
            }
            // Overwrite any previous TXT value at `fqdn` (single-record API semantics).
            self.0
                .single_txt
                .lock()
                .unwrap()
                .insert(fqdn, value.to_owned());
            self.0.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn delete_record(&self, zone: &str, name: &str, value: &str) -> Result<()> {
            assert_eq!(zone, self.0.zone);
            let fqdn = if name.is_empty() {
                zone.to_owned()
            } else {
                format!("{name}.{zone}")
            };
            self.0.active_fqdns.lock().unwrap().remove(&fqdn);
            let mut txt = self.0.single_txt.lock().unwrap();
            if txt.get(&fqdn).is_some_and(|cur| cur == value) {
                txt.remove(&fqdn);
            }
            self.0.deletes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let dns_state = Arc::new(OverwriteOnlyDnsState {
        zone: "auth.example.".into(),
        single_txt: Mutex::new(HashMap::new()),
        active_fqdns: Mutex::new(HashSet::new()),
        clobber_detected: false.into(),
        writes: AtomicUsize::new(0),
        deletes: AtomicUsize::new(0),
    });

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = socket.local_addr().unwrap().to_string();
    let server_dns_state = Arc::clone(&dns_state);
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let req = Message::from_vec(&buf[..len]).unwrap();
            let q = &req.queries[0];
            let qname = q.name.to_ascii().to_lowercase();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.authoritative = true;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.queries = req.queries.clone();
            resp.edns = req.edns.clone();

            if q.query_type == RecordType::SOA || q.query_type == RecordType::CNAME {
                match qname.as_str() {
                    "_acme-challenge.alpha.example." | "_acme-challenge.beta.example." => {
                        resp.answers.push(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::CNAME(CNAME(
                                Name::from_ascii("shared-target.auth.example.").unwrap(),
                            )),
                        ));
                    }
                    "auth.example." => {
                        resp.answers.push(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::SOA(SOA::new(
                                Name::from_ascii("ns.auth.example.").unwrap(),
                                Name::from_ascii("hostmaster.auth.example.").unwrap(),
                                1,
                                3600,
                                60,
                                86400,
                                60,
                            )),
                        ));
                    }
                    _ => {}
                }
            } else if q.query_type == RecordType::TXT
                && qname == "shared-target.auth.example."
                && let Some(val) = server_dns_state.single_txt.lock().unwrap().get(&qname)
            {
                resp.answers.push(Record::from_rdata(
                    q.name.clone(),
                    60,
                    RData::TXT(TXT::try_new(std::iter::once(val.as_bytes())).unwrap()),
                ));
            }
            let _ = socket.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });

    let acct_key = certon::crypto::generate_private_key(KeyType::EcdsaP256).unwrap();
    let acct_key_pem = certon::crypto::encode_private_key_pem(&acct_key).unwrap();
    let validator_dns_state = Arc::clone(&dns_state);
    let server = MultiSanAcmeServer::start_with_validator(
        Arc::new(Mutex::new(HashMap::new())),
        true,
        None,
        Some(Box::new(move |_idx, _domain, expected_token| {
            let expected_key_auth =
                certon::acme_client::key_authorization(expected_token, &acct_key).unwrap();
            let expected_txt = certon::dns_util::challenge_record_value(&expected_key_auth);
            validator_dns_state
                .single_txt
                .lock()
                .unwrap()
                .get("shared-target.auth.example.")
                .is_some_and(|actual| actual == &expected_txt)
        })),
    )
    .await;

    let mut dns_solver = Dns01Solver::with_timeouts(
        Box::new(OverwriteOnlyProvider(Arc::clone(&dns_state))),
        Duration::from_secs(2),
        Duration::from_millis(5),
    );
    dns_solver.resolvers = Some(vec![dns_addr]);
    dns_solver.propagation_delay = Some(Duration::from_millis(20));
    let dns_solver = Arc::new(dns_solver);

    let dir = tempfile::tempdir().unwrap();
    let ca = format!("{}/directory", server.url);
    let issuer = Arc::new(
        AcmeIssuer::builder()
            .ca(&ca)
            .test_ca(&ca)
            .agreed(true)
            .account_key_pem(acct_key_pem)
            .storage(Arc::new(FileStorage::new(dir.path())))
            .dns01_solver(dns_solver)
            .build(),
    );

    // 1) Multi-SAN order with two distinct domains whose `_acme-challenge` records both CNAME to
    //    `shared-target.auth.example.`.
    let domains = vec!["alpha.example".to_owned(), "beta.example".to_owned()];
    let issued = tokio::time::timeout(Duration::from_secs(10), issuer.issue(b"csr", &domains))
        .await
        .expect("shared-CNAME multi-SAN issuance should complete without deadlocking")
        .unwrap();
    assert!(!issued.certificate_pem.is_empty());
    assert!(
        !dns_state.clobber_detected.load(Ordering::SeqCst),
        "alpha.example and beta.example must serialize on shared-target.auth.example."
    );
    assert_eq!(dns_state.writes.load(Ordering::SeqCst), 2);
    assert_eq!(dns_state.deletes.load(Ordering::SeqCst), 2);
    assert!(dns_state.single_txt.lock().unwrap().is_empty());

    // 2) Two independent concurrent orders sharing the same `Dns01Solver` whose `_acme-challenge`
    //    records also CNAME to `shared-target.auth.example.`.
    let order_a = ["alpha.example".to_owned()];
    let order_b = ["beta.example".to_owned()];
    let (res_a, res_b) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            issuer.issue(b"csr", &order_a),
            issuer.issue(b"csr", &order_b),
        )
    })
    .await
    .expect("concurrent orders sharing CNAME target should serialize without deadlocking");
    res_a.unwrap();
    res_b.unwrap();
    assert!(
        !dns_state.clobber_detected.load(Ordering::SeqCst),
        "independent concurrent orders sharing CNAME target must not clobber TXT records"
    );
    assert_eq!(dns_state.writes.load(Ordering::SeqCst), 4);
    assert_eq!(dns_state.deletes.load(Ordering::SeqCst), 4);
    assert!(dns_state.single_txt.lock().unwrap().is_empty());

    dns_task.abort();
}

#[cfg(feature = "dns-01")]
#[tokio::test]
async fn acme_issuer_dns01_present_error_cleans_up_created_txt_record() {
    use certon::{Dns01Solver, DnsProvider, Error, KeyType};
    use hickory_resolver::proto::op::{Message, OpCode};
    use hickory_resolver::proto::rr::rdata::{CNAME, SOA, TXT};
    use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};

    struct LostResponseDnsState {
        zone: String,
        single_txt: Mutex<HashMap<String, String>>,
        fail_next_set: std::sync::atomic::AtomicBool,
        writes: AtomicUsize,
        delete_calls: Mutex<Vec<(String, String, String)>>,
    }

    struct LostResponseProvider(Arc<LostResponseDnsState>);

    #[async_trait]
    impl DnsProvider for LostResponseProvider {
        async fn set_record(&self, zone: &str, name: &str, value: &str, _ttl: u32) -> Result<()> {
            assert_eq!(zone, self.0.zone);
            let fqdn = if name.is_empty() {
                zone.to_owned()
            } else {
                format!("{name}.{zone}")
            };
            self.0
                .single_txt
                .lock()
                .unwrap()
                .insert(fqdn, value.to_owned());
            self.0.writes.fetch_add(1, Ordering::SeqCst);
            if self.0.fail_next_set.swap(false, Ordering::SeqCst) {
                return Err(Error::Other(
                    "lost HTTP response after remote TXT creation".into(),
                ));
            }
            Ok(())
        }

        async fn delete_record(&self, zone: &str, name: &str, value: &str) -> Result<()> {
            assert_eq!(zone, self.0.zone);
            let fqdn = if name.is_empty() {
                zone.to_owned()
            } else {
                format!("{name}.{zone}")
            };
            self.0.delete_calls.lock().unwrap().push((
                zone.to_owned(),
                name.to_owned(),
                value.to_owned(),
            ));
            let mut txt = self.0.single_txt.lock().unwrap();
            if txt.get(&fqdn).is_some_and(|cur| cur == value) {
                txt.remove(&fqdn);
            }
            Ok(())
        }
    }

    let dns_state = Arc::new(LostResponseDnsState {
        zone: "auth.example.".into(),
        single_txt: Mutex::new(HashMap::new()),
        fail_next_set: true.into(),
        writes: AtomicUsize::new(0),
        delete_calls: Mutex::new(Vec::new()),
    });

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = socket.local_addr().unwrap().to_string();
    let server_dns_state = Arc::clone(&dns_state);
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let req = Message::from_vec(&buf[..len]).unwrap();
            let q = &req.queries[0];
            let qname = q.name.to_ascii().to_lowercase();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.authoritative = true;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.queries = req.queries.clone();
            resp.edns = req.edns.clone();

            if q.query_type == RecordType::SOA || q.query_type == RecordType::CNAME {
                match qname.as_str() {
                    "_acme-challenge.alpha.example." => {
                        resp.answers.push(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::CNAME(CNAME(
                                Name::from_ascii("shared-target.auth.example.").unwrap(),
                            )),
                        ));
                    }
                    "auth.example." => {
                        resp.answers.push(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::SOA(SOA::new(
                                Name::from_ascii("ns.auth.example.").unwrap(),
                                Name::from_ascii("hostmaster.auth.example.").unwrap(),
                                1,
                                3600,
                                60,
                                86400,
                                60,
                            )),
                        ));
                    }
                    _ => {}
                }
            } else if q.query_type == RecordType::TXT
                && qname == "shared-target.auth.example."
                && let Some(val) = server_dns_state.single_txt.lock().unwrap().get(&qname)
            {
                resp.answers.push(Record::from_rdata(
                    q.name.clone(),
                    60,
                    RData::TXT(TXT::try_new(std::iter::once(val.as_bytes())).unwrap()),
                ));
            }
            let _ = socket.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });

    let acct_key = certon::crypto::generate_private_key(KeyType::EcdsaP256).unwrap();
    let acct_key_pem = certon::crypto::encode_private_key_pem(&acct_key).unwrap();
    let validator_dns_state = Arc::clone(&dns_state);
    let server = MultiSanAcmeServer::start_with_validator(
        Arc::new(Mutex::new(HashMap::new())),
        true,
        None,
        Some(Box::new(move |_idx, _domain, expected_token| {
            let expected_key_auth =
                certon::acme_client::key_authorization(expected_token, &acct_key).unwrap();
            let expected_txt = certon::dns_util::challenge_record_value(&expected_key_auth);
            validator_dns_state
                .single_txt
                .lock()
                .unwrap()
                .get("shared-target.auth.example.")
                .is_some_and(|actual| actual == &expected_txt)
        })),
    )
    .await;

    let mut dns_solver = Dns01Solver::with_timeouts(
        Box::new(LostResponseProvider(Arc::clone(&dns_state))),
        Duration::from_secs(2),
        Duration::from_millis(5),
    );
    dns_solver.resolvers = Some(vec![dns_addr]);
    let dns_solver = Arc::new(dns_solver);

    let dir = tempfile::tempdir().unwrap();
    let ca = format!("{}/directory", server.url);
    let issuer = AcmeIssuer::builder()
        .ca(&ca)
        .test_ca(&ca)
        .agreed(true)
        .account_key_pem(acct_key_pem)
        .storage(Arc::new(FileStorage::new(dir.path())))
        .dns01_solver(dns_solver)
        .build();

    // First issuance: `set_record` creates the TXT record at CNAME target
    // `shared-target.auth.example.` and returns an error. `AcmeIssuer` must
    // invoke `PresentedChallenge::cleanup()`, deleting that TXT record.
    let domains = vec!["alpha.example".to_owned()];
    let err = issuer
        .issue(b"csr", &domains)
        .await
        .expect_err("present error must fail the order");
    assert!(
        err.to_string().contains("failed to present challenge"),
        "unexpected error: {err}"
    );
    assert_eq!(dns_state.writes.load(Ordering::SeqCst), 1);
    {
        let deletes = dns_state.delete_calls.lock().unwrap();
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].0, "auth.example.");
        assert_eq!(deletes[0].1, "shared-target");
        assert!(!deletes[0].2.is_empty());
    }
    assert!(
        dns_state.single_txt.lock().unwrap().is_empty(),
        "remote TXT record created before set_record error must be deleted on cleanup"
    );

    // Second issuance on the same target must succeed without wedging.
    let issued = tokio::time::timeout(Duration::from_secs(10), issuer.issue(b"csr", &domains))
        .await
        .expect("retry after present error should not deadlock")
        .unwrap();
    assert!(!issued.certificate_pem.is_empty());
    assert_eq!(dns_state.writes.load(Ordering::SeqCst), 2);
    assert_eq!(dns_state.delete_calls.lock().unwrap().len(), 2);
    assert!(dns_state.single_txt.lock().unwrap().is_empty());

    dns_task.abort();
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
