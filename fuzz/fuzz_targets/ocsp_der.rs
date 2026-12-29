#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| check_ocsp_der(data));

fn check_ocsp_der(data: &[u8]) {
    let parsed = certon::ocsp::fuzz_parse_ocsp_response_der(data);
    if data.len() > 60 * 1024 {
        assert!(parsed.is_err(), "oversized OCSP response must be rejected");
    }
    if let Some(&first) = data.first()
        && (first & 0x1f) == 0x1f
    {
        assert!(
            parsed.is_err(),
            "high-tag-number DER header must be rejected"
        );
    }
    if let Some(&len_byte) = data.get(1)
        && len_byte == 0x80
    {
        assert!(parsed.is_err(), "indefinite DER length must be rejected");
    }
    let _ = certon::ocsp::extract_ocsp_urls(data);
}

#[cfg(test)]
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
fn build_minimal_basic_ocsp_der(
    version_field: Option<Vec<u8>>,
    cert_status: Vec<u8>,
    single_trailing: Vec<u8>,
    tbs_trailing: Vec<u8>,
) -> Vec<u8> {
    let sha1_oid = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a];
    let algo = der_wrap(0x30, &[&sha1_oid[..], &[0x05, 0x00]].concat());
    let cert_id = der_wrap(
        0x30,
        &[
            algo,
            der_wrap(0x04, &[0x11; 20]),
            der_wrap(0x04, &[0x22; 20]),
            der_wrap(0x02, &[0x01]),
        ]
        .concat(),
    );
    let generalized_time = der_wrap(0x18, b"20260101000000Z");
    let mut single_content = [cert_id, cert_status, generalized_time.clone()].concat();
    single_content.extend_from_slice(&single_trailing);
    let single = der_wrap(0x30, &single_content);

    let mut tbs_content = Vec::new();
    if let Some(v) = version_field {
        tbs_content.extend_from_slice(&v);
    }
    // responderID byKey [2]
    tbs_content.extend_from_slice(&der_wrap(0xa2, &der_wrap(0x04, &[0x33; 20])));
    tbs_content.extend_from_slice(&generalized_time);
    tbs_content.extend_from_slice(&der_wrap(0x30, &single));
    tbs_content.extend_from_slice(&tbs_trailing);
    let tbs = der_wrap(0x30, &tbs_content);

    // ecdsa-with-SHA256 OID + dummy signature BIT STRING
    let sig_alg = der_wrap(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let sig = der_wrap(
        0x03,
        &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    );
    let basic = der_wrap(0x30, &[tbs, sig_alg, sig].concat());
    let ocsp_basic_oid = [
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    ];
    let resp_bytes = der_wrap(
        0x30,
        &[&ocsp_basic_oid[..], &der_wrap(0x04, &basic)].concat(),
    );
    der_wrap(
        0x30,
        &[vec![0x0a, 0x01, 0x00], der_wrap(0xa0, &resp_bytes)].concat(),
    )
}

#[test]
fn replay_ocsp_der_corpus() {
    // Valid baseline corpus entries
    let valid_good = build_minimal_basic_ocsp_der(None, vec![0x80, 0x00], vec![], vec![]);
    assert!(certon::ocsp::fuzz_parse_ocsp_response_der(&valid_good).is_ok());

    let valid_v1 = build_minimal_basic_ocsp_der(
        Some(der_wrap(0xa0, &[0x02, 0x01, 0x00])),
        vec![0x80, 0x00],
        vec![],
        vec![],
    );
    assert!(certon::ocsp::fuzz_parse_ocsp_response_der(&valid_v1).is_ok());

    // Non-critical OCSP Nonce extension (1.3.6.1.5.5.7.48.1.2)
    let nonce_oid = [
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02,
    ];
    let non_critical_ext = der_wrap(
        0xa1,
        &der_wrap(
            0x30,
            &der_wrap(
                0x30,
                &[&nonce_oid[..], &der_wrap(0x04, &[0xaa; 16])].concat(),
            ),
        ),
    );
    let valid_non_critical = build_minimal_basic_ocsp_der(
        None,
        vec![0x82, 0x00],
        non_critical_ext.clone(),
        non_critical_ext,
    );
    assert!(certon::ocsp::fuzz_parse_ocsp_response_der(&valid_non_critical).is_ok());

    // Critical unrecognized extension must be rejected
    let unknown_critical_ext = der_wrap(
        0xa1,
        &der_wrap(
            0x30,
            &der_wrap(
                0x30,
                &[
                    &[0x06, 0x03, 0x55, 0x1d, 0x25][..],
                    &[0x01, 0x01, 0xff][..],
                    &der_wrap(0x04, &[0x05, 0x00]),
                ]
                .concat(),
            ),
        ),
    );
    let bad_critical_resp =
        build_minimal_basic_ocsp_der(None, vec![0x80, 0x00], vec![], unknown_critical_ext.clone());
    let bad_critical_single =
        build_minimal_basic_ocsp_der(None, vec![0x80, 0x00], unknown_critical_ext, vec![]);
    let bad_v2 = build_minimal_basic_ocsp_der(
        Some(der_wrap(0xa0, &[0x02, 0x01, 0x01])),
        vec![0x80, 0x00],
        vec![],
        vec![],
    );
    let bad_universal_status =
        build_minimal_basic_ocsp_der(None, vec![0x02, 0x01, 0x00], vec![], vec![]);
    let bad_nonempty_good =
        build_minimal_basic_ocsp_der(None, vec![0x80, 0x01, 0x00], vec![], vec![]);
    let bad_unknown_tag3 = build_minimal_basic_ocsp_der(None, vec![0x83, 0x00], vec![], vec![]);
    let bad_trailing_single =
        build_minimal_basic_ocsp_der(None, vec![0x80, 0x00], vec![0x05, 0x00], vec![]);
    let bad_trailing_tbs =
        build_minimal_basic_ocsp_der(None, vec![0x80, 0x00], vec![], vec![0x05, 0x00]);

    for adversarial in [
        b"".as_slice(),
        &[0x30],
        &[0x3f, 0x01, 0x00],
        &[0x30, 0x80, 0x00, 0x00],
        &[0x30, 0x81, 0x03, 0x0a, 0x01, 0x01],
        &[0x30, 0x82, 0x00, 0x03, 0x0a, 0x01, 0x01],
        &bad_critical_resp,
        &bad_critical_single,
        &bad_v2,
        &bad_universal_status,
        &bad_nonempty_good,
        &bad_unknown_tag3,
        &bad_trailing_single,
        &bad_trailing_tbs,
    ] {
        check_ocsp_der(adversarial);
        assert!(
            certon::ocsp::fuzz_parse_ocsp_response_der(adversarial).is_err(),
            "expected adversarial DER input to fail: {adversarial:02x?}"
        );
    }

    check_ocsp_der(&valid_good);
    check_ocsp_der(&valid_v1);
    check_ocsp_der(&valid_non_critical);
}
