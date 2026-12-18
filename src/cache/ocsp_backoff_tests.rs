use super::*;

#[test]
fn unchanged_refresh_delays_are_bounded_and_enter_the_urgent_window_on_time() {
    let now = Timestamp::from_second(1_800_000_000).unwrap();
    let validity = |remaining| {
        Some(OcspValidity {
            expires_at: now + SignedDuration::from_secs(remaining),
            refresh_at: now - SignedDuration::from_hours(1),
        })
    };
    for (streak, expected) in [(1, 60), (2, 120), (3, 240), (4, 300), (255, 300)] {
        assert_eq!(
            ocsp_retry_delay(now, validity(47 * 3600), streak, 0, 100),
            SignedDuration::from_secs(expected)
        );
        assert_eq!(
            ocsp_retry_delay(now, validity(47 * 3600), streak, 0, 80),
            SignedDuration::from_secs(expected * 80 / 100)
        );
    }
    // Freshness remaining alone must not authorize the longer retry.
    assert_eq!(
        ocsp_retry_delay(now, validity(47 * 3600), 0, 0, 100),
        SignedDuration::from_secs(30)
    );
    assert_eq!(
        ocsp_retry_delay(now, None, 4, 0, 100),
        SignedDuration::from_secs(30)
    );
    assert_eq!(
        ocsp_retry_delay(now, validity(3601), 4, 0, 100),
        SignedDuration::from_secs(1)
    );
    assert_eq!(
        ocsp_retry_delay(now, validity(3600), 4, 0, 100),
        SignedDuration::from_secs(30)
    );
    assert_eq!(
        ocsp_retry_delay(now, validity(10), 4, 0, 100),
        SignedDuration::from_secs(5)
    );
    assert_eq!(
        ocsp_retry_delay(now, validity(1), 4, 0, 100),
        SignedDuration::from_secs(1)
    );
    assert_eq!(
        ocsp_retry_delay(now, validity(-1), 4, 0, 100),
        SignedDuration::from_secs(1)
    );
}

#[test]
fn ocsp_failure_delays_back_off_exponentially_up_to_one_hour() {
    let now = Timestamp::from_second(1_800_000_000).unwrap();
    for (failures, expected) in [
        (0, 30),
        (1, 30),
        (2, 60),
        (3, 120),
        (4, 300),
        (5, 900),
        (6, 3600),
        (10, 3600),
    ] {
        assert_eq!(
            ocsp_retry_delay(now, None, 0, failures, 100),
            SignedDuration::from_secs(expected)
        );
    }
}

#[tokio::test]
async fn renewal_snapshot_orders_expired_and_earliest_due_first() {
    let cache = CertCache::new(CacheOptions::default());
    let now = Timestamp::now();

    let make_cert = |domain: &str, not_after: Timestamp| Certificate {
        names: vec![domain.into()],
        cert_chain: vec![vec![domain.as_bytes()[0]].into()],
        private_key_der: None,
        private_key_kind: crate::certificates::PrivateKeyKind::Pkcs8,
        tags: vec![],
        not_before: now - SignedDuration::from_hours(60 * 24),
        not_after,
        hash: format!("hash-{domain}"),
        ocsp_response: None,
        ocsp_status: None,
        ari: None,
        issuer_key: "ca".into(),
        managed: true,
    };

    let cert_29d = make_cert("29d.example.com", now + SignedDuration::from_hours(29 * 24));
    let cert_5d = make_cert("5d.example.com", now + SignedDuration::from_hours(5 * 24));
    let cert_expired = make_cert("expired.example.com", now - SignedDuration::from_hours(2));

    cache.add(cert_29d).await;
    cache.add(cert_5d).await;
    cache.add(cert_expired).await;

    let snapshot = cache.renewal_snapshot();
    let names: Vec<&str> = snapshot
        .iter()
        .map(|(cert, ..)| cert.names[0].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["expired.example.com", "5d.example.com", "29d.example.com"]
    );
}
