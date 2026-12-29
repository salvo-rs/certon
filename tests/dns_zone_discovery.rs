#![cfg(feature = "dns-01")]

#[path = "common/dns_server.rs"]
mod dns_server;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use certon::{Dns01Solver, DnsProvider, Solver};
use dns_server::{Server, State};
use hickory_resolver::proto::rr::RecordType;

struct Provider {
    state: Arc<State>,
    writes: AtomicUsize,
    deletes: AtomicUsize,
}

struct Handle(Arc<Provider>);

#[async_trait::async_trait]
impl DnsProvider for Handle {
    async fn set_record(&self, zone: &str, name: &str, value: &str, _: u32) -> certon::Result<()> {
        if zone != self.0.state.zone {
            return Err(certon::Error::Config(format!(
                "provider owns {}, received {zone}",
                self.0.state.zone
            )));
        }
        self.0.writes.fetch_add(1, Ordering::SeqCst);
        let fqdn = if name.is_empty() {
            zone.to_owned()
        } else {
            format!("{name}.{zone}")
        };
        self.0
            .state
            .records
            .lock()
            .unwrap()
            .entry(fqdn)
            .or_default()
            .push(value.into());
        Ok(())
    }

    async fn delete_record(&self, zone: &str, name: &str, value: &str) -> certon::Result<()> {
        assert_eq!(zone, self.0.state.zone);
        let fqdn = if name.is_empty() {
            zone.to_owned()
        } else {
            format!("{name}.{zone}")
        };
        self.0
            .state
            .records
            .lock()
            .unwrap()
            .get_mut(&fqdn)
            .unwrap()
            .retain(|item| item != value);
        self.0.deletes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn configured(server: &Server) -> (Dns01Solver, Arc<Provider>) {
    let provider = Arc::new(Provider {
        state: server.state.clone(),
        writes: AtomicUsize::new(0),
        deletes: AtomicUsize::new(0),
    });
    let mut solver = Dns01Solver::with_timeouts(
        Box::new(Handle(provider.clone())),
        Duration::from_secs(2),
        Duration::from_millis(5),
    );
    solver.resolvers = Some(vec![server.address.clone()]);
    (solver, provider)
}

async fn lifecycle(domain: &str, zone: &str, relative: &str, override_name: Option<&str>) {
    let server = Server::new(zone).await;
    let (mut solver, provider) = configured(&server);
    solver.override_domain = override_name.map(str::to_owned);
    let name = override_name
        .map(str::to_owned)
        .unwrap_or_else(|| certon::dns_util::challenge_record_name(domain));
    // A synchronous best-effort call must not substitute its guess for SOA.
    let _guess = certon::dns_util::find_zone_by_fqdn(&name);
    solver
        .present(domain, "token", "token.thumbprint")
        .await
        .unwrap();
    let expected = format!("{relative}{zone}");
    assert!(server.state.records.lock().unwrap().contains_key(&expected));
    assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
    solver
        .wait(domain, "token", "token.thumbprint")
        .await
        .unwrap();
    assert!(
        server
            .state
            .queries
            .lock()
            .unwrap()
            .iter()
            .any(|(name, kind)| *kind == RecordType::SOA && name == zone)
    );
    let before = server.state.queries.lock().unwrap().len();
    // Cleanup uses the remembered discovery result even if DNS goes away.
    server.state.mode.store(3, Ordering::SeqCst);
    solver
        .cleanup(domain, "token", "token.thumbprint")
        .await
        .unwrap();
    assert_eq!(provider.deletes.load(Ordering::SeqCst), 1);
    assert!(
        server
            .state
            .records
            .lock()
            .unwrap()
            .values()
            .all(Vec::is_empty)
    );
    assert_eq!(before, server.state.queries.lock().unwrap().len());
}

#[tokio::test]
async fn propagation_check_can_be_skipped_without_skipping_record_management() {
    let server = Server::new("example.com.").await;
    let (solver, provider) = configured(&server);
    let mut solver = solver.without_propagation_check();
    solver
        .present("example.com", "token", "token.auth")
        .await
        .unwrap();
    assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
    let lookups = server.state.queries.lock().unwrap().len();

    // An invalid resolver would fail if wait tried to build a DNS client.
    solver.resolvers = Some(Vec::new());
    solver.propagation_delay = Some(Duration::from_secs(10));
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    solver
        .wait("example.com", "token", "token.auth")
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(10));

    solver
        .cleanup("example.com", "token", "token.auth")
        .await
        .unwrap();
    assert_eq!(provider.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(server.state.queries.lock().unwrap().len(), lookups);
}

#[tokio::test]
async fn co_uk_and_delegated_subzones_use_soa_after_a_heuristic_guess() {
    lifecycle("example.co.uk", "example.co.uk.", "_acme-challenge.", None).await;
    lifecycle(
        "app.delegated.example.com",
        "delegated.example.com.",
        "_acme-challenge.app.",
        None,
    )
    .await;
}

#[tokio::test]
async fn override_and_case_normalization_use_the_target_zone() {
    lifecycle(
        "CUSTOMER.example.net",
        "auth.example.org.",
        "_acme-challenge.acme.",
        Some("_Acme-Challenge.Acme.Auth.Example.Org"),
    )
    .await;
}

#[tokio::test]
async fn ordinary_two_label_zone_remains_a_positive_control() {
    let server = Server::new("example.com.").await;
    let (solver, provider) = configured(&server);
    solver
        .present("example.com", "token", "token.auth")
        .await
        .unwrap();
    solver
        .wait("example.com", "token", "token.auth")
        .await
        .unwrap();
    solver
        .cleanup("example.com", "token", "token.auth")
        .await
        .unwrap();
    assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
    assert_eq!(provider.deletes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn distinct_custom_resolvers_cannot_reuse_each_others_zone() {
    let first = Server::new("example.test.").await;
    let second = Server::new("delegated.example.test.").await;
    let domain = "app.delegated.example.test";
    for server in [&first, &second, &first] {
        let (solver, provider) = configured(server);
        solver.present(domain, "token", "auth").await.unwrap();
        assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
        assert!(!server.state.queries.lock().unwrap().is_empty());
        solver.cleanup(domain, "token", "auth").await.unwrap();
    }
}

#[tokio::test]
async fn no_soa_or_an_unrelated_alias_must_not_write_a_guessed_zone() {
    for mode in [1, 2] {
        let server = Server::new("example.test.").await;
        server.state.mode.store(mode, Ordering::SeqCst);
        let (solver, provider) = configured(&server);
        assert!(
            solver
                .present("app.example.test", "token", "auth")
                .await
                .is_err()
        );
        assert_eq!(provider.writes.load(Ordering::SeqCst), 0);
        assert!(server.state.records.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn cancelling_discovery_cannot_create_provider_state() {
    let server = Server::new("example.test.").await;
    server.state.mode.store(3, Ordering::SeqCst);
    let (solver, provider) = configured(&server);
    let operation =
        tokio::spawn(async move { solver.present("app.example.test", "token", "auth").await });
    tokio::time::timeout(Duration::from_secs(2), server.state.received.notified())
        .await
        .unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    assert_eq!(provider.writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn invalid_resolver_configuration_never_calls_the_provider() {
    let server = Server::new("example.test.").await;
    for resolvers in [Vec::new(), vec!["not-an-address".into()]] {
        let (mut solver, provider) = configured(&server);
        solver.resolvers = Some(resolvers);
        assert!(matches!(
            solver.present("app.example.test", "token", "auth").await,
            Err(certon::Error::Config(_))
        ));
        assert_eq!(provider.writes.load(Ordering::SeqCst), 0);
    }
    assert!(server.state.queries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_whole_zone_walk_has_a_ten_second_deadline() {
    let server = Server::new("example.test.").await;
    server.state.mode.store(3, Ordering::SeqCst);
    let (solver, provider) = configured(&server);
    let operation =
        tokio::spawn(async move { solver.present("a.b.c.example.test", "token", "auth").await });
    tokio::time::timeout(Duration::from_secs(2), server.state.received.notified())
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    let result = operation.await.unwrap();
    tokio::time::resume();
    assert!(matches!(result, Err(certon::Error::Timeout(_))));
    assert_eq!(provider.writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cname_delegation_writes_and_deletes_at_resolved_target_in_delegated_zone() {
    use hickory_resolver::proto::op::{Message, OpCode};
    use hickory_resolver::proto::rr::rdata::{CNAME, SOA, TXT};
    use hickory_resolver::proto::rr::{Name, RData, Record};

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let state = Arc::new(State {
        zone: "delegated.test.".into(),
        mode: std::sync::atomic::AtomicU8::new(0),
        records: std::sync::Mutex::new(std::collections::HashMap::new()),
        queries: std::sync::Mutex::new(Vec::new()),
        received: tokio::sync::Notify::new(),
    });
    let server_state = Arc::clone(&state);
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..len]).unwrap();
            let q = &req.queries[0];
            let qname = q.name.to_ascii().to_lowercase();
            server_state
                .queries
                .lock()
                .unwrap()
                .push((qname.clone(), q.query_type));
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.authoritative = true;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.queries = req.queries.clone();
            resp.edns = req.edns.clone();
            if q.query_type == RecordType::SOA || q.query_type == RecordType::CNAME {
                match qname.as_str() {
                    "_acme-challenge.app.example.test." => {
                        resp.answers.push(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::CNAME(CNAME(
                                Name::from_ascii("_acme-challenge.cust1.delegated.test.").unwrap(),
                            )),
                        ));
                    }
                    "delegated.test." => {
                        resp.answers.push(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::SOA(SOA::new(
                                Name::from_ascii("ns.delegated.test.").unwrap(),
                                Name::from_ascii("hostmaster.delegated.test.").unwrap(),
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
                && qname == "_acme-challenge.cust1.delegated.test."
                && let Some(values) = server_state.records.lock().unwrap().get(&qname)
            {
                for value in values {
                    resp.answers.push(Record::from_rdata(
                        q.name.clone(),
                        60,
                        RData::TXT(TXT::try_new(std::iter::once(value.as_bytes())).unwrap()),
                    ));
                }
            }
            let _ = socket.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });

    let provider = Arc::new(Provider {
        state: Arc::clone(&state),
        writes: AtomicUsize::new(0),
        deletes: AtomicUsize::new(0),
    });
    let mut solver = Dns01Solver::with_timeouts(
        Box::new(Handle(Arc::clone(&provider))),
        Duration::from_secs(2),
        Duration::from_millis(5),
    );
    solver.resolvers = Some(vec![address.clone()]);

    solver
        .present("app.example.test", "token", "token.thumbprint")
        .await
        .unwrap();
    assert_eq!(provider.writes.load(Ordering::SeqCst), 1);
    assert!(
        state
            .records
            .lock()
            .unwrap()
            .contains_key("_acme-challenge.cust1.delegated.test."),
        "expected TXT record under delegated CNAME target name"
    );

    // `wait` must check propagation at the effective CNAME target FQDN where
    // `present` wrote the TXT record (and also work on an independent solver
    // instance via fallback CNAME/SOA resolution).
    solver
        .wait("app.example.test", "token", "token.thumbprint")
        .await
        .unwrap();
    let mut independent_waiter = Dns01Solver::with_timeouts(
        Box::new(Handle(Arc::clone(&provider))),
        Duration::from_secs(2),
        Duration::from_millis(5),
    );
    independent_waiter.resolvers = Some(vec![address]);
    independent_waiter
        .wait("app.example.test", "token", "token.thumbprint")
        .await
        .unwrap();
    assert!(
        state.queries.lock().unwrap().iter().any(|(name, kind)| {
            *kind == RecordType::TXT && name == "_acme-challenge.cust1.delegated.test."
        }),
        "expected propagation check to query TXT at delegated CNAME target"
    );

    solver
        .cleanup("app.example.test", "token", "token.thumbprint")
        .await
        .unwrap();
    assert_eq!(provider.deletes.load(Ordering::SeqCst), 1);
    assert!(
        state.records.lock().unwrap().values().all(Vec::is_empty),
        "expected delegated TXT record to be deleted during cleanup"
    );

    server.abort();
}
