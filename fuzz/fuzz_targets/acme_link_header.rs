#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| check_link_headers(data));

fn check_link_headers(data: &[u8]) {
    const BASE: &str = "https://acme.example.com/acme/cert/abc123";
    let header_lines: Vec<&[u8]> = data.split(|&byte| byte == b'\n').take(16).collect();
    let links = certon::acme_client::fuzz_alternate_certificate_links(&header_lines, BASE);
    assert!(links.len() <= certon::acme_client::MAX_ALTERNATE_CHAINS);
    for link in &links {
        let parsed = url::Url::parse(link).expect("returned alternate link must be a valid URL");
        assert!(matches!(parsed.scheme(), "http" | "https"));
        assert!(parsed.username().is_empty());
        assert!(parsed.password().is_none());
        assert!(parsed.fragment().is_none());
    }
}

#[test]
fn replay_acme_link_header_corpus() {
    const BASE: &str = "https://acme.example.com/acme/cert/abc123";

    for seed in [
        b"".as_slice(),
        b"<https://acme.example.com/acme/cert/alt1>; rel=\"alternate\"",
        b"</acme/cert/alt1>;rel=alternate, <https://acme.example.com/acme/cert/alt2>; title=\"a,b;c\"; rel=\"up alternate\"",
        b"<https://acme.example.com/acme/cert/alt1>; rel=\"up\"; rel=\"alternate\"",
        b"<https://acme.example.com/acme/cert/alt1>; rel=\"alternate\"; rel=\"up\"",
        b"<https://acme.example.com/acme/cert/alt1>; rel=alternate\"bad",
        b"<https://acme.example.com/acme/cert/alt1; rel=\"alternate\"",
        b"<https://acme.example.com/acme/cert/alt1>; rel=\"alternate",
        b"<https://acme.example.com/acme/cert/alt1>; rel=\"alternate\"; anchor=\"/other\"",
        b"<ftp://acme.example.com/acme/cert/alt1>; rel=\"alternate\"",
        b"<https://user:pass@acme.example.com/acme/cert/alt1>; rel=\"alternate\"",
    ] {
        check_link_headers(seed);
    }

    // RFC 8288 Section 3.3: first `rel` wins; subsequent `rel` parameters are ignored.
    assert!(
        certon::acme_client::fuzz_alternate_certificate_links(
            &[b"<https://acme.example.com/alt>; rel=\"up\"; rel=\"alternate\""],
            BASE,
        )
        .is_empty()
    );
    assert_eq!(
        certon::acme_client::fuzz_alternate_certificate_links(
            &[b"<https://acme.example.com/alt>; rel=\"alternate\"; rel=\"up\""],
            BASE,
        ),
        vec!["https://acme.example.com/alt".to_string()]
    );

    // Embedded quotes, invalid unquoted tokens, unterminated targets, and unclosed quotes.
    for malformed in [
        b"<https://acme.example.com/alt>; rel=alternate\"bad".as_slice(),
        b"<https://acme.example.com/alt>; rel=alternate/bad",
        b"<https://acme.example.com/alt>; rel=",
        b"<https://acme.example.com/alt; rel=\"alternate\"",
        b"<https://acme.example.com/alt>; rel=\"alternate",
        b"<> ; rel=\"alternate\"",
        b"<https://acme.example.com/a b>; rel=\"alternate\"",
    ] {
        assert!(
            certon::acme_client::fuzz_alternate_certificate_links(&[malformed], BASE).is_empty(),
            "expected malformed Link header to produce no links: {:?}",
            String::from_utf8_lossy(malformed),
        );
    }
}
