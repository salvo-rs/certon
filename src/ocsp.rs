//! OCSP (Online Certificate Status Protocol) stapling support.
//!
//! This module handles fetching, caching, and stapling OCSP responses for
//! TLS certificates.
//!
//! # Overview
//!
//! OCSP stapling allows a TLS server to include a signed assertion from
//! the CA about whether its certificate is still valid. This saves clients
//! from having to contact the CA's OCSP responder themselves.
//!
//! The workflow is:
//! 1. Extract the OCSP responder URL from the certificate's Authority Information Access (AIA)
//!    extension.
//! 2. Build an OCSP request containing the certificate's serial number and issuer information.
//! 3. Send the request to the OCSP responder via HTTP POST.
//! 4. Parse the response and cache it in storage.
//! 5. Attach the raw response bytes to the certificate for TLS stapling.

use std::collections::HashMap;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs as crypto_provider;
use crypto_provider::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use jiff::{SignedDuration, Timestamp};
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use ring as crypto_provider;
use tracing::{debug, warn};
use x509_parser::asn1_rs::FromDer;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::{
    OID_HASH_SHA1, OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS, OID_PKIX_ACCESS_DESCRIPTOR_OCSP,
};
use x509_parser::prelude::*;
use x509_parser::verify::verify_signature;

use crate::certificates::Certificate;
use crate::error::{CertError, CryptoError, Error, Result, StorageError};
use crate::storage::{self, Storage};

// ---------------------------------------------------------------------------
// OCSPConfig
// ---------------------------------------------------------------------------

/// Configuration for OCSP stapling behavior.
///
/// By default, OCSP responses are fetched for every certificate that has
/// an OCSP responder URL, and cached on disk. Changing these defaults is
/// **strongly discouraged** unless you have a compelling reason to put
/// clients at greater risk and reduce their privacy.
#[derive(Debug, Clone, PartialEq)]
pub struct OcspConfig {
    /// Whether to disable OCSP stapling entirely.
    ///
    /// When `true`, no OCSP requests will be made and no staples will be
    /// attached to certificates.
    pub disable_stapling: bool,

    /// Whether to replace certificates that have been revoked according
    /// to their OCSP response.
    ///
    /// When `true`, a revoked certificate triggers an immediate re-issuance
    /// attempt.
    pub replace_revoked: bool,

    /// Per-domain OCSP responder URL overrides.
    ///
    /// Maps domain names (SANs) to custom OCSP responder URLs. When
    /// fetching an OCSP response, if any SAN on the certificate matches
    /// a key in this map, the corresponding URL is used instead of the
    /// one extracted from the certificate's AIA extension.
    pub responder_overrides: HashMap<String, String>,
}

impl Default for OcspConfig {
    fn default() -> Self {
        Self {
            disable_stapling: false,
            replace_revoked: true,
            responder_overrides: HashMap::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// OCSPStatus
// ---------------------------------------------------------------------------

/// The certificate status reported by an OCSP response.
///
/// These values map to the `CertStatus` choices defined in RFC 6960
/// Section 4.2.1. Only certificates with [`OcspStatus::Good`] should
/// be stapled during TLS handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspStatus {
    /// The certificate is valid (not revoked).
    Good,
    /// The certificate has been revoked by the CA.
    Revoked,
    /// The responder does not know about this certificate.
    Unknown,
    /// The OCSP responder returned an error (e.g. internal error,
    /// try later, unauthorized).
    ServerFailed,
}

impl std::fmt::Display for OcspStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Good => write!(f, "Good"),
            Self::Revoked => write!(f, "Revoked"),
            Self::Unknown => write!(f, "Unknown"),
            Self::ServerFailed => write!(f, "ServerFailed"),
        }
    }
}

// ---------------------------------------------------------------------------
// OCSPResponse
// ---------------------------------------------------------------------------

/// A parsed OCSP response with the information needed for stapling and
/// freshness checks.
///
/// The `raw` field contains the complete DER-encoded response suitable for
/// TLS stapling. The remaining fields are extracted for convenience during
/// freshness checks and status inspection. Verified fetches select the unique
/// SingleResponse matching the requested certificate; `raw` always retains
/// the complete signed response, including any unrelated entries.
#[derive(Debug, Clone)]
pub struct OcspResponse {
    /// The certificate status.
    pub status: OcspStatus,

    /// The raw DER-encoded OCSP response bytes (suitable for TLS stapling).
    pub raw: Vec<u8>,

    /// The `thisUpdate` field from the response -- the time at which the
    /// status was known to be correct.
    pub this_update: Timestamp,

    /// The `nextUpdate` field from the response -- the time after which
    /// the client should fetch a new response. `None` if the responder
    /// did not include this field.
    pub next_update: Option<Timestamp>,

    /// The `producedAt` field from the response envelope.
    pub produced_at: Timestamp,

    /// If the certificate is revoked, the time at which revocation occurred.
    pub revoked_at: Option<Timestamp>,
}

#[derive(Debug)]
struct ParsedOcspResponse<'a> {
    response: OcspResponse,
    basic: Option<ParsedBasicOcspResponse<'a>>,
}

#[derive(Debug)]
struct ParsedBasicOcspResponse<'a> {
    tbs_response_data: &'a [u8],
    signature_algorithm: x509_parser::x509::AlgorithmIdentifier<'a>,
    signature_value: x509_parser::asn1_rs::BitString<'a>,
    included_certs: Vec<&'a [u8]>,
    responder_id: OcspResponderId,
    cert_id: OcspCertId,
}

#[derive(Debug)]
struct ParsedResponseData {
    response: OcspResponse,
    responder_id: OcspResponderId,
    cert_id: OcspCertId,
}

#[derive(Debug)]
enum OcspResponderId {
    ByName(Vec<u8>),
    ByKey(Vec<u8>),
}

#[derive(Debug)]
struct OcspCertId {
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    serial_number: Vec<u8>,
    uses_sha1: bool,
}

#[derive(Debug)]
struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Leave space for status framing and other TLS certificate extensions.
const MAX_OCSP_RESPONSE_SIZE: usize = 60 * 1024;

/// Content-Type header value for OCSP requests.
const OCSP_REQUEST_CONTENT_TYPE: &str = "application/ocsp-request";

/// Content-Type header value for OCSP responses.
const OCSP_RESPONSE_CONTENT_TYPE: &str = "application/ocsp-response";

/// When `nextUpdate` is absent, consider an OCSP response fresh for this
/// long after `thisUpdate`.
pub(crate) const DEFAULT_OCSP_LIFETIME_HOURS: i64 = 24;

/// Tolerate a small amount of clock skew without accepting future-dated status.
const OCSP_CLOCK_SKEW_SECONDS: i64 = 300;
const MAX_ISSUER_CERT_SIZE: usize = 1024 * 1024;

/// SHA-1 algorithm OID for OCSP request hashing: 1.3.14.3.2.26
const OID_SHA1: &[u8] = &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];

/// id-pkix-ocsp-basic OID content bytes: 1.3.6.1.5.5.7.48.1.1
const OID_OCSP_BASIC_CONTENT: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

// ---------------------------------------------------------------------------
// OCSP response status codes (outer envelope)
// ---------------------------------------------------------------------------

/// OCSPResponseStatus ::= ENUMERATED (RFC 6960 Section 4.2.1)
const OCSP_RESPONSE_STATUS_SUCCESSFUL: u8 = 0;

// ---------------------------------------------------------------------------
// CertStatus tags in SingleResponse (context-specific)
// ---------------------------------------------------------------------------

/// CertStatus ::= CHOICE { good [0] IMPLICIT NULL, ... }
const CERT_STATUS_GOOD: u8 = 0;
/// CertStatus ::= CHOICE { ..., revoked [1] IMPLICIT RevokedInfo, ... }
const CERT_STATUS_REVOKED: u8 = 1;
/// CertStatus ::= CHOICE { ..., unknown [2] IMPLICIT NULL }
const CERT_STATUS_UNKNOWN: u8 = 2;

// ---------------------------------------------------------------------------
// Public API: high-level OCSP stapling
// ---------------------------------------------------------------------------

/// Skip optional OCSP for certificates with a lifetime shorter than seven days.
const SHORT_LIVED_CERT_DAYS: i64 = 7;

/// Inspect the actual leaf's TLS Feature extension, not a CSR preference.
/// Only status_request (5) requires an OCSP staple through this mechanism.
pub(crate) fn requires_ocsp_staple(cert: &Certificate) -> Result<bool> {
    let Some(leaf) = cert.cert_chain.first() else {
        return Ok(false);
    };
    let (_, leaf) = X509Certificate::from_der(leaf.as_ref()).map_err(|error| {
        CryptoError::InvalidCertificate(format!("invalid TLS Feature certificate: {error}"))
    })?;
    let mut extensions = leaf
        .extensions()
        .iter()
        .filter(|extension| extension.oid.to_id_string() == "1.3.6.1.5.5.7.1.24");
    let Some(extension) = extensions.next() else {
        return Ok(false);
    };
    if extensions.next().is_some() {
        return Err(CertError::OcspFailed("duplicate TLS Feature extensions".into()).into());
    }
    let sequence = read_der_tlv(extension.value)?;
    if sequence.tag != 0x30 || !sequence.rest.is_empty() {
        return Err(CertError::OcspFailed("invalid TLS Feature sequence".into()).into());
    }
    let mut remaining = sequence.value;
    let mut required = false;
    while !remaining.is_empty() {
        let feature = read_der_tlv(remaining)?;
        if feature.tag != 0x02 || feature.value.first().is_none_or(|byte| byte & 0x80 != 0) {
            return Err(CertError::OcspFailed("invalid TLS Feature identifier".into()).into());
        }
        required |= parse_der_u32(feature.value)? == 5;
        remaining = feature.rest;
    }
    Ok(required)
}

pub(crate) async fn ensure_required_staple(cert: &Certificate) -> Result<()> {
    if !requires_ocsp_staple(cert)? {
        return Ok(());
    }
    if let Some(raw) = &cert.ocsp_response {
        let response = parse_ocsp_response_for_cert_chain(raw, &cert.cert_chain).await?;
        if response.status == OcspStatus::Good {
            return Ok(());
        }
    }
    Err(CertError::OcspFailed(
        "Must-Staple certificate requires a current signed Good OCSP response".into(),
    )
    .into())
}

/// Attempt to staple an OCSP response to `cert`.
///
/// This is the main entry point for OCSP stapling. The function:
///
/// 1. Checks for a cached OCSP staple in `storage`. If it exists and is still fresh (per
///    [`is_ocsp_fresh`]), it is used directly.
/// 2. Otherwise, fetches a fresh OCSP response from the CA's responder.
/// 3. Caches the response in `storage` for future use.
/// 4. Staples the response to `cert` (sets [`Certificate::ocsp_response`]).
///
/// Returns `Ok(true)` only when a current, signed Good response was attached.
/// `Ok(false)` means no usable staple is available. A verified revocation is
/// recorded in [`Certificate::ocsp_status`], never inferred from this boolean.
///
/// A verified `Revoked` status is retained on this certificate until it is
/// replaced. Refresh errors, Unknown responses and older Good responses cannot
/// undo it. Revoked certificates never receive staple bytes.
pub async fn staple_ocsp(
    storage: &dyn Storage,
    cert: &mut Certificate,
    config: &OcspConfig,
) -> Result<bool> {
    staple_ocsp_with_outcome(storage, cert, config)
        .await
        .map(|outcome| outcome.usable)
}

/// Evidence of a successful responder refresh, separate from the public
/// boolean which also permits a fresh cached fallback after network failure.
/// Only this module can construct evidence; public Certificate fields cannot.
pub(crate) struct OcspRefreshOutcome {
    usable: bool,
    fetched_good: Option<[u8; 32]>,
}

impl OcspRefreshOutcome {
    fn cached(usable: bool) -> Self {
        Self {
            usable,
            fetched_good: None,
        }
    }

    pub(crate) fn usable(&self) -> bool {
        self.usable
    }

    pub(crate) fn confirms_good(&self, raw: &[u8]) -> bool {
        self.fetched_good
            .is_some_and(|digest| digest == crate::crypto::sha256(raw))
    }
}

pub(crate) async fn staple_ocsp_with_outcome(
    storage: &dyn Storage,
    cert: &mut Certificate,
    _config: &OcspConfig,
) -> Result<OcspRefreshOutcome> {
    // A failed refresh must never leave a stale response attached. A verified
    // revocation is sticky for this certificate: an outage, Unknown response or
    // replay of an older, still-fresh Good response cannot make it usable again.
    // Replacing the certificate creates a new Certificate with no OCSP status.
    let attached = cert.ocsp_response.take();
    if cert.ocsp_status == Some(OcspStatus::Revoked) {
        return Ok(OcspRefreshOutcome::cached(false));
    }
    cert.ocsp_status = None;
    if _config.disable_stapling {
        return Ok(OcspRefreshOutcome::cached(false));
    }
    // Skip OCSP stapling for short-lived certificates (< 7 days total
    // lifetime). These certificates expire before OCSP responses would
    // typically need refreshing, so stapling adds overhead with little
    // benefit.
    let lifetime = cert.lifetime();
    if lifetime < SignedDuration::from_hours(SHORT_LIVED_CERT_DAYS * 24)
        && !requires_ocsp_staple(cert)?
    {
        debug!(
            lifetime_hours = lifetime.as_hours(),
            "certificate lifetime is shorter than {SHORT_LIVED_CERT_DAYS} days; skipping OCSP stapling"
        );
        return Ok(OcspRefreshOutcome::cached(false));
    }

    if cert.cert_chain.is_empty() {
        debug!("certificate chain is empty; skipping OCSP stapling");
        return Ok(OcspRefreshOutcome::cached(false));
    }

    // Parse the leaf to extract its first SAN for storage key generation.
    let first_name = cert.names.first().cloned().unwrap_or_default();
    let ocsp_storage_key = storage::ocsp_key(&first_name, &cert.hash);
    let mut fresh_fallback = match attached {
        Some(raw) => parse_ocsp_response_for_cert_chain(&raw, &cert.cert_chain)
            .await
            .ok()
            .filter(|parsed| parsed.status == OcspStatus::Good)
            .map(|parsed| (raw, parsed)),
        None => None,
    };

    // Try loading a cached OCSP response from storage.
    match storage::load_ocsp_cache(storage, &first_name, &cert.hash).await {
        Ok((cached_key, cached_bytes)) => {
            match parse_ocsp_response_for_cert_chain(&cached_bytes, &cert.cert_chain).await {
                Ok(parsed) if is_ocsp_fresh(&parsed) => {
                    debug!(
                        name = %first_name,
                        status = %parsed.status,
                        "using cached OCSP staple"
                    );
                    if parsed.status != OcspStatus::Good || !ocsp_needs_update(&parsed) {
                        cert.ocsp_status = Some(parsed.status);
                        if parsed.status == OcspStatus::Good {
                            cert.ocsp_response = Some(cached_bytes);
                        }
                        return Ok(OcspRefreshOutcome::cached(
                            parsed.status == OcspStatus::Good,
                        ));
                    }
                    // Proactively request a replacement, retaining this response
                    // only while it is still fresh if the responder is unavailable.
                    fresh_fallback = Some((cached_bytes, parsed));
                }
                Ok(parsed) => {
                    debug!(
                        name = %first_name,
                        status = %parsed.status,
                        "cached OCSP staple is stale; fetching fresh one"
                    );
                }
                Err(e) => {
                    debug!(
                        name = %first_name,
                        error = %e,
                        "failed to parse cached OCSP response; deleting corrupt entry and fetching fresh one"
                    );
                    // Delete the corrupt cached staple from storage (best effort).
                    if let Err(del_err) = storage.delete(&cached_key).await {
                        warn!(
                            name = %first_name,
                            error = %del_err,
                            "failed to delete corrupt cached OCSP response"
                        );
                    }
                }
            }
        }
        Err(Error::Storage(StorageError::NotFound(_))) => {
            debug!(name = %first_name, "no cached OCSP staple found");
        }
        Err(e) => {
            warn!(name = %first_name, error = %e, "error loading cached OCSP staple");
        }
    }

    // Fetch a fresh OCSP response.
    let (raw_response, parsed) =
        match get_ocsp_for_cert_chain(&cert.cert_chain, &_config.responder_overrides).await {
            Ok(result) => result,
            Err(e) => {
                debug!(
                    name = %first_name,
                    error = %e,
                    "failed to get OCSP response; stapling skipped"
                );
                if let Some((raw, parsed)) = fresh_fallback
                    && is_ocsp_fresh(&parsed)
                {
                    cert.ocsp_status = Some(OcspStatus::Good);
                    cert.ocsp_response = Some(raw);
                    return Ok(OcspRefreshOutcome::cached(true));
                }
                return Ok(OcspRefreshOutcome::cached(false));
            }
        };

    // Cache the response to storage (best effort).
    if let Err(e) = storage.store(&ocsp_storage_key, &raw_response).await {
        warn!(
            name = %first_name,
            error = %e,
            "failed to cache OCSP response"
        );
    }

    debug!(
        name = %first_name,
        status = %parsed.status,
        "stapled fresh OCSP response"
    );

    cert.ocsp_status = Some(parsed.status);
    let fetched_good =
        (parsed.status == OcspStatus::Good).then(|| crate::crypto::sha256(&raw_response));
    if parsed.status == OcspStatus::Good {
        cert.ocsp_response = Some(raw_response);
    }
    Ok(OcspRefreshOutcome {
        usable: parsed.status == OcspStatus::Good,
        fetched_good,
    })
}

// ---------------------------------------------------------------------------
// Public API: freshness checks
// ---------------------------------------------------------------------------

/// Returns `true` if the OCSP response is still considered fresh (valid).
///
/// Freshness is determined by:
/// - If `next_update` is set: fresh while `now < next_update`.
/// - If `next_update` is absent: fresh for `DEFAULT_OCSP_LIFETIME_HOURS` (24) hours after
///   `this_update`.
pub fn is_ocsp_fresh(response: &OcspResponse) -> bool {
    let now = Timestamp::now();
    let latest = now + SignedDuration::from_secs(OCSP_CLOCK_SKEW_SECONDS);
    if response.this_update > latest || response.produced_at > latest {
        return false;
    }

    if let Some(next_update) = response.next_update {
        response.this_update < next_update && now < next_update
    } else {
        // No nextUpdate; consider fresh for DEFAULT_OCSP_LIFETIME_HOURS.
        let expires =
            response.this_update + SignedDuration::from_hours(DEFAULT_OCSP_LIFETIME_HOURS);
        now < expires
    }
}

/// Returns `true` if the OCSP response should be refreshed proactively.
///
/// Refreshing is recommended when:
/// - The response is past the midpoint of its validity window, OR
/// - `next_update` is within 1 hour from now, OR
/// - The response is no longer fresh.
pub fn ocsp_needs_update(response: &OcspResponse) -> bool {
    if !is_ocsp_fresh(response) {
        return true;
    }

    let now = Timestamp::now();

    if let Some(next_update) = response.next_update {
        // Refresh when within 1 hour of expiration.
        if next_update.duration_since(now) < SignedDuration::from_hours(1) {
            return true;
        }

        // Refresh when past the midpoint of the validity window.
        let total = next_update.duration_since(response.this_update);
        let elapsed = now.duration_since(response.this_update);
        if elapsed > total / 2 {
            return true;
        }
    } else {
        // No nextUpdate: refresh after half the default lifetime.
        let half_life =
            response.this_update + SignedDuration::from_hours(DEFAULT_OCSP_LIFETIME_HOURS / 2);
        if now > half_life {
            return true;
        }
    }

    false
}

// ---------------------------------------------------------------------------
// Public API: extract OCSP responder URLs
// ---------------------------------------------------------------------------

/// Extract OCSP responder URLs from a DER-encoded X.509 certificate.
///
/// Examines the Authority Information Access (AIA) extension and returns
/// all URLs whose access method is `id-ad-ocsp` (OID 1.3.6.1.5.5.7.48.1).
pub fn extract_ocsp_urls(cert_der: &[u8]) -> Result<Vec<String>> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        CryptoError::InvalidCertificate(format!(
            "failed to parse certificate for OCSP URL extraction: {e}"
        ))
    })?;

    extract_ocsp_urls_from_parsed(&cert)
}

/// Extract OCSP responder URLs from an already-parsed X.509 certificate.
fn extract_ocsp_urls_from_parsed(cert: &X509Certificate<'_>) -> Result<Vec<String>> {
    let mut urls = Vec::new();

    // Walk all extensions looking for AuthorityInfoAccess.
    for ext in cert.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() {
            for desc in aia.accessdescs.iter() {
                if desc.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                    && let GeneralName::URI(uri) = &desc.access_location
                {
                    urls.push(uri.to_string());
                }
            }
        }
    }

    Ok(urls)
}

/// Extract CA Issuer URLs from an already-parsed X.509 certificate's AIA
/// extension.
///
/// These URLs point to the issuer's certificate and can be used to
/// reconstruct the certificate chain when only the leaf is available.
fn extract_ca_issuer_urls_from_parsed(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut urls = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() {
            for desc in aia.accessdescs.iter() {
                if desc.access_method == OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS
                    && let GeneralName::URI(uri) = &desc.access_location
                {
                    urls.push(uri.to_string());
                }
            }
        }
    }
    urls
}

/// Fetch an issuer certificate from a URL (typically from the AIA
/// extension's `id-ad-caIssuers` access method).
///
/// The URL may return the certificate in either DER or PEM format.
/// This function auto-detects the encoding and returns the DER bytes.
async fn fetch_issuer_cert(url: &str) -> Result<Vec<u8>> {
    let parsed_url = validate_ocsp_or_aia_url(url).map_err(|reason| {
        CertError::OcspFailed(format!(
            "failed to fetch issuer certificate from {}: {reason}",
            diagnostic_endpoint(url),
        ))
    })?;
    let client = ocsp_http_client()?;

    let response = client.get(parsed_url).send().await.map_err(|e| {
        CertError::OcspFailed(format!(
            "failed to fetch issuer certificate from {}: {}",
            diagnostic_endpoint(url),
            e.without_url()
        ))
    })?;

    if !response.status().is_success() {
        return Err(CertError::OcspFailed(format!(
            "issuer certificate fetch from {} returned HTTP {}",
            diagnostic_endpoint(url),
            response.status()
        ))
        .into());
    }

    let body = read_limited_response(response, MAX_ISSUER_CERT_SIZE).await?;

    if body.is_empty() {
        return Err(
            CertError::OcspFailed("issuer certificate response body is empty".into()).into(),
        );
    }

    // Auto-detect PEM vs DER. If the body starts with "-----BEGIN", treat
    // it as PEM; otherwise assume raw DER.
    if body.starts_with(b"-----BEGIN") {
        let pem_str = std::str::from_utf8(&body).map_err(|e| {
            CertError::OcspFailed(format!("issuer certificate PEM is not valid UTF-8: {e}"))
        })?;
        let parsed = ::pem::parse(pem_str).map_err(|e| {
            CertError::OcspFailed(format!("failed to parse issuer certificate PEM: {e}"))
        })?;
        Ok(parsed.into_contents())
    } else {
        // Assume DER. Validate by attempting to parse.
        X509Certificate::from_der(&body).map_err(|e| {
            CertError::OcspFailed(format!(
                "downloaded issuer certificate is not valid DER: {e}"
            ))
        })?;
        Ok(body.to_vec())
    }
}

pub(crate) async fn parse_ocsp_response_for_cert_chain(
    data: &[u8],
    chain: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<OcspResponse> {
    if data.len() > MAX_OCSP_RESPONSE_SIZE {
        return Err(CertError::OcspFailed("OCSP response exceeds staple size limit".into()).into());
    }
    if chain.is_empty() {
        return Err(CertError::OcspFailed("certificate chain is empty".into()).into());
    }

    let leaf_der = chain[0].as_ref();
    let (_, leaf) = X509Certificate::from_der(leaf_der).map_err(|e| {
        CryptoError::InvalidCertificate(format!("failed to parse leaf certificate: {e}"))
    })?;

    let fetched_issuer_der: Option<Vec<u8>>;
    let issuer_der_ref: &[u8] = if chain.len() >= 2 {
        chain[1].as_ref()
    } else {
        let issuer_urls = extract_ca_issuer_urls_from_parsed(&leaf);
        let mut downloaded = None;
        for url in &issuer_urls {
            match fetch_issuer_cert(url).await {
                Ok(der_bytes) => {
                    debug!(endpoint = %diagnostic_endpoint(url), "fetched issuer certificate from AIA extension");
                    downloaded = Some(der_bytes);
                    break;
                }
                Err(e) => {
                    debug!(endpoint = %diagnostic_endpoint(url), error = %e, "failed to fetch issuer from AIA URL");
                }
            }
        }
        fetched_issuer_der = downloaded;
        match fetched_issuer_der.as_deref() {
            Some(d) => d,
            None => {
                return Err(CertError::OcspFailed(
                    "certificate chain has only 1 entry and issuer could not be fetched from AIA"
                        .into(),
                )
                .into());
            }
        }
    };

    let (_, issuer) = X509Certificate::from_der(issuer_der_ref).map_err(|e| {
        CryptoError::InvalidCertificate(format!("failed to parse issuer certificate: {e}"))
    })?;

    validate_certificate_issuer(&leaf, &issuer)?;

    parse_and_validate_ocsp_response_raw(data, &leaf, &issuer)
}

// ---------------------------------------------------------------------------
// Fetch OCSP response for a certificate chain
// ---------------------------------------------------------------------------

/// Fetch an OCSP response for the leaf certificate in a DER chain.
///
/// If the chain has at least two entries, `chain[0]` is the leaf and
/// `chain[1]` is the issuer. If only the leaf is present, the function
/// attempts to discover the issuer certificate from the leaf's Authority
/// Information Access (AIA) extension (`id-ad-caIssuers` URL) and
/// downloads it via HTTP. This allows OCSP stapling even when the full
/// chain is not available.
///
/// When `responder_overrides` is non-empty, the leaf certificate's SANs
/// are checked against the map. If a match is found, the override URL
/// is used instead of the URL from the certificate's AIA extension.
///
/// Returns the raw response bytes and a parsed [`OcspResponse`].
async fn get_ocsp_for_cert_chain(
    chain: &[rustls::pki_types::CertificateDer<'static>],
    responder_overrides: &HashMap<String, String>,
) -> Result<(Vec<u8>, OcspResponse)> {
    if chain.is_empty() {
        return Err(CertError::OcspFailed("certificate chain is empty".into()).into());
    }

    let leaf_der = chain[0].as_ref();

    // Parse leaf.
    let (_, leaf) = X509Certificate::from_der(leaf_der).map_err(|e| {
        CryptoError::InvalidCertificate(format!("failed to parse leaf certificate: {e}"))
    })?;

    // If the chain has an issuer, use it directly. Otherwise, try to
    // fetch the issuer from the AIA extension's Issuing Certificate URL.
    let fetched_issuer_der: Option<Vec<u8>>;
    let issuer_der_ref: &[u8] = if chain.len() >= 2 {
        chain[1].as_ref()
    } else {
        // Attempt to discover the issuer from the AIA extension.
        let issuer_urls = extract_ca_issuer_urls_from_parsed(&leaf);
        let mut downloaded = None;
        for url in &issuer_urls {
            match fetch_issuer_cert(url).await {
                Ok(der_bytes) => {
                    debug!(endpoint = %diagnostic_endpoint(url), "fetched issuer certificate from AIA extension");
                    downloaded = Some(der_bytes);
                    break;
                }
                Err(e) => {
                    debug!(endpoint = %diagnostic_endpoint(url), error = %e, "failed to fetch issuer from AIA URL");
                }
            }
        }
        fetched_issuer_der = downloaded;
        match fetched_issuer_der.as_deref() {
            Some(d) => d,
            None => {
                return Err(CertError::OcspFailed(
                    "certificate chain has only 1 entry and issuer could not be fetched from AIA"
                        .into(),
                )
                .into());
            }
        }
    };

    let (_, issuer) = X509Certificate::from_der(issuer_der_ref).map_err(|e| {
        CryptoError::InvalidCertificate(format!("failed to parse issuer certificate: {e}"))
    })?;

    validate_certificate_issuer(&leaf, &issuer)?;

    // Check for a responder override matching any SAN on the leaf.
    let override_url = if !responder_overrides.is_empty() {
        crate::certificates::extract_names_from_der(leaf_der)
            .ok()
            .and_then(|names| {
                names
                    .iter()
                    .find_map(|name| responder_overrides.get(name).cloned())
            })
    } else {
        None
    };

    // Extract OCSP responder URL from the leaf (used as fallback).
    let ocsp_url: String = if let Some(url) = override_url {
        debug!(endpoint = %diagnostic_endpoint(&url), "using responder override URL");
        url
    } else {
        let ocsp_urls = extract_ocsp_urls_from_parsed(&leaf)?;
        ocsp_urls.into_iter().next().ok_or_else(|| {
            CertError::OcspFailed("no OCSP responder URL found in certificate AIA extension".into())
        })?
    };

    // Build the OCSP request.
    let ocsp_request_der = build_ocsp_request(&leaf, &issuer)?;

    // Send HTTP POST request.
    let raw_response = send_ocsp_request(&ocsp_url, &ocsp_request_der).await?;

    // Parse and validate the signed response before caching or stapling it.
    let parsed = parse_and_validate_ocsp_response_raw(&raw_response, &leaf, &issuer)?;

    Ok((raw_response, parsed))
}

/// Fetch an OCSP response for PEM-encoded certificate data.
///
/// This is a convenience wrapper that parses the PEM bundle, extracts
/// the leaf and issuer, and calls the internal `get_ocsp_for_cert_chain`.
///
/// The PEM data must contain at least two `CERTIFICATE` blocks.
pub async fn get_ocsp_for_cert(cert_pem: &[u8]) -> Result<(Vec<u8>, OcspResponse)> {
    let pem_str = std::str::from_utf8(cert_pem).map_err(|e| {
        CryptoError::InvalidCertificate(format!("certificate PEM is not valid UTF-8: {e}"))
    })?;

    let pems: Vec<::pem::Pem> = ::pem::parse_many(pem_str)
        .map_err(|e| CryptoError::InvalidCertificate(format!("failed to parse PEM bundle: {e}")))?;

    let cert_ders: Vec<rustls::pki_types::CertificateDer<'static>> = pems
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| rustls::pki_types::CertificateDer::from(p.into_contents()))
        .collect();

    if cert_ders.len() < 2 {
        return Err(CertError::OcspFailed(
            "PEM bundle must contain at least 2 certificates (leaf + issuer)".into(),
        )
        .into());
    }

    get_ocsp_for_cert_chain(&cert_ders, &HashMap::new()).await
}

// ---------------------------------------------------------------------------
// OCSP request building
// ---------------------------------------------------------------------------

/// Build a DER-encoded OCSP request for the given leaf and issuer
/// certificates.
///
/// The OCSP request is constructed per RFC 6960 Section 4.1:
///
/// ```text
/// OCSPRequest ::= SEQUENCE {
///   tbsRequest TBSRequest
/// }
///
/// TBSRequest ::= SEQUENCE {
///   requestList SEQUENCE OF Request
/// }
///
/// Request ::= SEQUENCE {
///   reqCert CertID
/// }
///
/// CertID ::= SEQUENCE {
///   hashAlgorithm AlgorithmIdentifier,
///   issuerNameHash OCTET STRING,
///   issuerKeyHash  OCTET STRING,
///   serialNumber   CertificateSerialNumber
/// }
/// ```
///
/// We always use SHA-1 for hashing (as required by RFC 5019 and most
/// OCSP responders).
fn build_ocsp_request(leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Result<Vec<u8>> {
    // Hash the issuer's distinguished name (DER-encoded).
    let issuer_name_der = issuer.subject().as_raw();
    let issuer_name_hash = sha1_hash(issuer_name_der);

    // Hash the issuer's public key (the BIT STRING value, without the tag
    // and length, and without the leading unused-bits octet).
    let issuer_key_hash = hash_issuer_public_key(issuer)?;

    // Serial number of the leaf certificate (as big-endian bytes).
    let serial = leaf.raw_serial();

    // Build CertID.
    let cert_id = build_cert_id(&issuer_name_hash, &issuer_key_hash, serial);

    // Build Request (just wraps CertID in a SEQUENCE).
    let request = der_wrap(0x30, &cert_id);

    // Build requestList (SEQUENCE OF Request).
    let request_list = der_wrap(0x30, &request);

    // Build TBSRequest (SEQUENCE containing requestList).
    let tbs_request = der_wrap(0x30, &request_list);

    // Build OCSPRequest (SEQUENCE containing TBSRequest).
    let ocsp_request = der_wrap(0x30, &tbs_request);

    Ok(ocsp_request)
}

/// Build a DER-encoded CertID structure.
fn build_cert_id(issuer_name_hash: &[u8], issuer_key_hash: &[u8], serial_number: &[u8]) -> Vec<u8> {
    // AlgorithmIdentifier for SHA-1:
    // SEQUENCE { OID sha1, NULL }
    let sha1_null = der_wrap(0x05, &[]); // NULL
    let mut algo_content = Vec::new();
    algo_content.extend_from_slice(OID_SHA1);
    algo_content.extend_from_slice(&sha1_null);
    let algo_id = der_wrap(0x30, &algo_content);

    // issuerNameHash: OCTET STRING
    let name_hash = der_wrap(0x04, issuer_name_hash);

    // issuerKeyHash: OCTET STRING
    let key_hash = der_wrap(0x04, issuer_key_hash);

    // serialNumber: INTEGER
    // Ensure the serial number is positive by checking the high bit.
    let serial_int = if !serial_number.is_empty() && (serial_number[0] & 0x80) != 0 {
        // Prepend a 0x00 byte to keep it positive.
        let mut padded = vec![0x00];
        padded.extend_from_slice(serial_number);
        der_wrap(0x02, &padded)
    } else {
        der_wrap(0x02, serial_number)
    };

    let mut cert_id_content = Vec::new();
    cert_id_content.extend_from_slice(&algo_id);
    cert_id_content.extend_from_slice(&name_hash);
    cert_id_content.extend_from_slice(&key_hash);
    cert_id_content.extend_from_slice(&serial_int);

    cert_id_content
}

/// Extract and hash the issuer's raw public key bytes (BIT STRING content
/// without the unused-bits octet).
fn hash_issuer_public_key(issuer: &X509Certificate<'_>) -> Result<Vec<u8>> {
    let spki = issuer.public_key();
    // spki.subject_public_key contains the BIT STRING data, which is the
    // raw SubjectPublicKey. The `subject_public_key.as_ref()` gives us
    // the BIT STRING content. We need to use the `data` field which
    // contains the actual key bytes (without the unused-bits octet).
    Ok(sha1_hash(&spki.subject_public_key.data))
}

// ---------------------------------------------------------------------------
// OCSP HTTP transport
// ---------------------------------------------------------------------------

/// Diagnostics need an endpoint identity, never credentials or routing tokens.
/// Even the path may contain a secret. Invalid input is intentionally not echoed
/// through either its original value or a URL parser error.
fn diagnostic_endpoint(raw: &str) -> String {
    match reqwest::Url::parse(raw) {
        Ok(url) if matches!(url.scheme(), "http" | "https") && url.has_host() => {
            url.origin().ascii_serialization()
        }
        _ => "<invalid or non-HTTP endpoint>".into(),
    }
}

/// Dedicated HTTP client for OCSP and AIA fetches with redirects disabled to
/// prevent SSRF via redirect targets or HTTPS-to-HTTP downgrades.
fn ocsp_http_client() -> Result<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<std::result::Result<reqwest::Client, String>> =
        std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::http::client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|reason| {
            CertError::OcspFailed(format!("could not build OCSP HTTP client: {reason}")).into()
        })
}

/// Validate an AIA `caIssuers` or OCSP responder URL before making a request.
///
/// Requires an `http` or `https` scheme and a valid host, rejecting non-HTTP(S)
/// schemes (such as `file://`, `ftp://`, `javascript:`, `gopher://`) and
/// malformed or hostless URLs.
fn validate_ocsp_or_aia_url(raw: &str) -> std::result::Result<reqwest::Url, &'static str> {
    let url = reqwest::Url::parse(raw).map_err(|_| "invalid OCSP/AIA URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("OCSP/AIA URL must use http or https scheme");
    }
    if !url.has_host() {
        return Err("OCSP/AIA URL is missing a host");
    }
    Ok(url)
}

/// Send an OCSP request to the given responder URL via HTTP POST.
async fn send_ocsp_request(url: &str, request_der: &[u8]) -> Result<Vec<u8>> {
    let parsed_url = validate_ocsp_or_aia_url(url).map_err(|reason| {
        CertError::OcspFailed(format!(
            "OCSP HTTP request to {} failed: {reason}",
            diagnostic_endpoint(url),
        ))
    })?;
    let client = ocsp_http_client()?;

    let response = client
        .post(parsed_url)
        .header("Content-Type", OCSP_REQUEST_CONTENT_TYPE)
        .header("Accept", OCSP_RESPONSE_CONTENT_TYPE)
        .body(request_der.to_vec())
        .send()
        .await
        .map_err(|e| {
            CertError::OcspFailed(format!(
                "OCSP HTTP request to {} failed: {}",
                diagnostic_endpoint(url),
                e.without_url()
            ))
        })?;

    if !response.status().is_success() {
        return Err(CertError::OcspFailed(format!(
            "OCSP responder returned HTTP {}",
            response.status()
        ))
        .into());
    }

    read_limited_response(response, MAX_OCSP_RESPONSE_SIZE).await
}

async fn read_limited_response(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(CertError::OcspFailed(format!("response exceeds {limit} byte limit")).into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        CertError::OcspFailed(format!("failed to read response body: {}", e.without_url()))
    })? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(
                CertError::OcspFailed(format!("response exceeds {limit} byte limit")).into(),
            );
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn validate_certificate_issuer(
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    if leaf.issuer() != issuer.subject()
        || !issuer
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|bc| bc.value.ca)
        || issuer
            .key_usage()
            .ok()
            .flatten()
            .is_some_and(|ku| !ku.value.key_cert_sign())
        || leaf.verify_signature(Some(issuer.public_key())).is_err()
    {
        return Err(
            CertError::OcspFailed("OCSP issuer did not issue the leaf certificate".into()).into(),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OCSP response parsing
// ---------------------------------------------------------------------------

/// Parse a raw DER-encoded OCSP response.
///
/// The OCSP response structure (RFC 6960 Section 4.2):
///
/// ```text
/// OCSPResponse ::= SEQUENCE {
///   responseStatus   OCSPResponseStatus,
///   responseBytes    [0] EXPLICIT ResponseBytes OPTIONAL
/// }
///
/// ResponseBytes ::= SEQUENCE {
///   responseType OID,
///   response     OCTET STRING (containing BasicOCSPResponse DER)
/// }
///
/// BasicOCSPResponse ::= SEQUENCE {
///   tbsResponseData  ResponseData,
///   signatureAlgorithm AlgorithmIdentifier,
///   signature         BIT STRING,
///   certs             [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL
/// }
///
/// ResponseData ::= SEQUENCE {
///   version          [0] EXPLICIT INTEGER DEFAULT v1,
///   responderID      ResponderID,
///   producedAt       GeneralizedTime,
///   responses        SEQUENCE OF SingleResponse,
///   responseExtensions [1] EXPLICIT Extensions OPTIONAL
/// }
///
/// SingleResponse ::= SEQUENCE {
///   certID           CertID,
///   certStatus       CertStatus,
///   thisUpdate       GeneralizedTime,
///   nextUpdate       [0] EXPLICIT GeneralizedTime OPTIONAL,
///   singleExtensions [1] EXPLICIT Extensions OPTIONAL
/// }
/// ```
#[cfg(test)]
fn parse_ocsp_response_raw(data: &[u8]) -> Result<OcspResponse> {
    // Diagnostic test parser only: without a target, report the first entry.
    // Production validation always supplies the requested full CertID.
    parse_ocsp_response_der(data, None).map(|parsed| parsed.response)
}

/// Fuzzing entrypoint for raw DER OCSP response parsing.
#[doc(hidden)]
pub fn fuzz_parse_ocsp_response_der(data: &[u8]) -> Result<OcspResponse> {
    if data.len() > MAX_OCSP_RESPONSE_SIZE {
        return Err(CertError::OcspFailed("OCSP response exceeds staple size limit".into()).into());
    }
    parse_ocsp_response_der(data, None).map(|parsed| parsed.response)
}

fn parse_and_validate_ocsp_response_raw(
    data: &[u8],
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<OcspResponse> {
    let expected = OcspCertId {
        issuer_name_hash: sha1_hash(issuer.subject().as_raw()),
        issuer_key_hash: hash_issuer_public_key(issuer)?,
        serial_number: leaf.raw_serial().to_vec(),
        uses_sha1: true, // The existing OCSP request/validation algorithm.
    };
    let parsed = parse_ocsp_response_der(data, Some(&expected))?;
    if let Some(basic) = &parsed.basic {
        validate_basic_ocsp_response(basic, leaf, issuer)?;
    } else {
        return Err(CertError::OcspFailed(
            "OCSP responder did not return a successful BasicOCSPResponse".into(),
        )
        .into());
    }
    if !is_ocsp_fresh(&parsed.response) {
        return Err(CertError::OcspFailed(
            "OCSP response is stale or has invalid update times".into(),
        )
        .into());
    }
    Ok(parsed.response)
}

fn parse_ocsp_response_der<'a>(
    data: &'a [u8],
    target: Option<&OcspCertId>,
) -> Result<ParsedOcspResponse<'a>> {
    let outer_tlv = read_der_tlv(data)?;
    if outer_tlv.tag != 0x30 || !outer_tlv.rest.is_empty() {
        return Err(CertError::OcspFailed("OCSP response is not a single SEQUENCE".into()).into());
    }
    if outer_tlv.value.is_empty() {
        return Err(CertError::OcspFailed("OCSP response SEQUENCE is empty".into()).into());
    }

    // responseStatus: ENUMERATED
    let response_status_tlv = read_der_tlv(outer_tlv.value)?;
    if response_status_tlv.tag != 0x0a {
        return Err(CertError::OcspFailed("OCSP responseStatus is not ENUMERATED".into()).into());
    }
    let response_status = parse_der_u32(response_status_tlv.value)?;

    if response_status != OCSP_RESPONSE_STATUS_SUCCESSFUL as u32 {
        if !response_status_tlv.rest.is_empty() {
            return Err(CertError::OcspFailed(
                "unsuccessful OCSP response must not contain trailing data".into(),
            )
            .into());
        }
        return Ok(ParsedOcspResponse {
            response: OcspResponse {
                status: OcspStatus::ServerFailed,
                raw: data.to_vec(),
                this_update: Timestamp::now(),
                next_update: None,
                produced_at: Timestamp::now(),
                revoked_at: None,
            },
            basic: None,
        });
    }

    if response_status_tlv.rest.is_empty() {
        return Err(
            CertError::OcspFailed("successful OCSP response missing responseBytes".into()).into(),
        );
    }

    // responseBytes: [0] EXPLICIT ResponseBytes
    // The context-tagged [0] wraps a SEQUENCE { OID, OCTET STRING }.
    let response_bytes_wrapper = read_der_tlv(response_status_tlv.rest)?;
    if response_bytes_wrapper.tag != 0xa0 || !response_bytes_wrapper.rest.is_empty() {
        return Err(
            CertError::OcspFailed("failed to unwrap responseBytes context tag".into()).into(),
        );
    }

    let response_bytes = read_der_tlv(response_bytes_wrapper.value)?;
    if response_bytes.tag != 0x30 || !response_bytes.rest.is_empty() {
        return Err(CertError::OcspFailed("ResponseBytes is not a SEQUENCE".into()).into());
    }

    let response_type = read_der_tlv(response_bytes.value)?;
    if response_type.tag != 0x06 || response_type.value != OID_OCSP_BASIC_CONTENT {
        return Err(
            CertError::OcspFailed("OCSP responseType is not id-pkix-ocsp-basic".into()).into(),
        );
    }

    let response_octet = read_der_tlv(response_type.rest)?;
    if response_octet.tag != 0x04 || !response_octet.rest.is_empty() {
        return Err(CertError::OcspFailed(
            "ResponseBytes response is not a single OCTET STRING".into(),
        )
        .into());
    }

    parse_basic_ocsp_response(response_octet.value, data, target)
}

/// Parse a BasicOCSPResponse structure.
fn parse_basic_ocsp_response<'a>(
    data: &'a [u8],
    raw: &[u8],
    target: Option<&OcspCertId>,
) -> Result<ParsedOcspResponse<'a>> {
    use x509_parser::der_parser::parse_der;

    let basic_tlv = read_der_tlv(data)?;
    if basic_tlv.tag != 0x30 || !basic_tlv.rest.is_empty() {
        return Err(
            CertError::OcspFailed("BasicOCSPResponse is not a single SEQUENCE".into()).into(),
        );
    }

    let tbs_tlv = read_der_tlv(basic_tlv.value)?;
    if tbs_tlv.tag != 0x30 {
        return Err(CertError::OcspFailed("tbsResponseData is not a SEQUENCE".into()).into());
    }
    validate_tbs_response_data_der_tlvs(tbs_tlv.value)?;
    let signature_algorithm_tlv = read_der_tlv(tbs_tlv.rest)?;
    if signature_algorithm_tlv.tag != 0x30 {
        return Err(CertError::OcspFailed(
            "BasicOCSPResponse signatureAlgorithm is not a SEQUENCE".into(),
        )
        .into());
    }
    validate_der_sequence_elements(signature_algorithm_tlv.value)?;
    let signature_value_tlv = read_der_tlv(signature_algorithm_tlv.rest)?;
    let included_certs = parse_basic_ocsp_included_certs(signature_value_tlv.rest)?;

    let (sig_alg_rest, signature_algorithm) = x509_parser::x509::AlgorithmIdentifier::from_der(
        signature_algorithm_tlv.full,
    )
    .map_err(|e| {
        CertError::OcspFailed(format!(
            "failed to parse BasicOCSPResponse signatureAlgorithm: {e}"
        ))
    })?;
    if !sig_alg_rest.is_empty() {
        return Err(CertError::OcspFailed(
            "BasicOCSPResponse signatureAlgorithm has trailing data".into(),
        )
        .into());
    }

    let (sig_rest, signature_value) =
        x509_parser::asn1_rs::BitString::from_der(signature_value_tlv.full).map_err(|e| {
            CertError::OcspFailed(format!(
                "failed to parse BasicOCSPResponse signature BIT STRING: {e}"
            ))
        })?;
    if !sig_rest.is_empty() {
        return Err(
            CertError::OcspFailed("BasicOCSPResponse signature has trailing data".into()).into(),
        );
    }

    let (basic_rem, basic) = parse_der(data)
        .map_err(|e| CertError::OcspFailed(format!("failed to parse BasicOCSPResponse: {e}")))?;
    if !basic_rem.is_empty() {
        return Err(CertError::OcspFailed("BasicOCSPResponse has trailing data".into()).into());
    }

    let basic_seq = basic
        .as_sequence()
        .map_err(|e| CertError::OcspFailed(format!("BasicOCSPResponse is not a SEQUENCE: {e}")))?;

    if basic_seq.is_empty() {
        return Err(CertError::OcspFailed("BasicOCSPResponse SEQUENCE is empty".into()).into());
    }

    // tbsResponseData is the first element.
    let tbs = basic_seq[0]
        .as_sequence()
        .map_err(|e| CertError::OcspFailed(format!("tbsResponseData is not a SEQUENCE: {e}")))?;

    let parsed_response_data = parse_tbs_response_data(tbs, raw, target)?;
    Ok(ParsedOcspResponse {
        response: parsed_response_data.response,
        basic: Some(ParsedBasicOcspResponse {
            tbs_response_data: tbs_tlv.full,
            signature_algorithm,
            signature_value,
            included_certs,
            responder_id: parsed_response_data.responder_id,
            cert_id: parsed_response_data.cert_id,
        }),
    })
}

/// Parse the ResponseData (tbsResponseData) structure.
///
/// ResponseData ::= SEQUENCE {
///   version          [0] EXPLICIT INTEGER DEFAULT v1,
///   responderID      ResponderID,
///   producedAt       GeneralizedTime,
///   responses        SEQUENCE OF SingleResponse,
///   ...
/// }
fn parse_tbs_response_data(
    tbs: &[x509_parser::der_parser::ber::BerObject<'_>],
    raw: &[u8],
    target: Option<&OcspCertId>,
) -> Result<ParsedResponseData> {
    // The version field is optional (context tag [0]). We need to handle
    // both cases: with and without version.
    let mut idx = 0;

    // Check if the first element is a context-tagged version ([0] EXPLICIT INTEGER 0).
    if !tbs.is_empty() && is_context_tagged(&tbs[0], 0) {
        validate_ocsp_version(&tbs[0])?;
        idx += 1;
    }

    // responderID: can be byName [1] or byKey [2].
    if idx >= tbs.len() {
        return Err(CertError::OcspFailed("ResponseData too short".into()).into());
    }
    let responder_id = parse_responder_id(&tbs[idx])?;
    idx += 1;

    // producedAt: GeneralizedTime
    if idx >= tbs.len() {
        return Err(CertError::OcspFailed("ResponseData missing producedAt".into()).into());
    }
    let produced_at = parse_generalized_time_from_obj(&tbs[idx])
        .ok_or_else(|| CertError::OcspFailed("failed to parse producedAt".into()))?;
    idx += 1;

    // responses: SEQUENCE OF SingleResponse
    if idx >= tbs.len() {
        return Err(CertError::OcspFailed("ResponseData missing responses".into()).into());
    }

    let responses = tbs[idx]
        .as_sequence()
        .map_err(|e| CertError::OcspFailed(format!("responses is not a SEQUENCE: {e}")))?;
    idx += 1;

    if responses.is_empty() {
        return Err(CertError::OcspFailed(
            "OCSP response contains no SingleResponse entries".into(),
        )
        .into());
    }

    // responseExtensions: [1] EXPLICIT Extensions OPTIONAL
    if idx < tbs.len() && is_context_tagged(&tbs[idx], 1) {
        validate_ocsp_extensions(&tbs[idx])?;
        idx += 1;
    }

    if idx != tbs.len() {
        return Err(CertError::OcspFailed(
            "ResponseData contains unexpected trailing fields".into(),
        )
        .into());
    }

    let (mut response, cert_id) = match target {
        Some(target) => {
            let mut selected = None;
            for item in responses {
                // Only metadata is allocated here. In particular, an unrelated
                // entry never clones the complete response body.
                let (response, id) = parse_single_response(item, produced_at)?;
                if id.uses_sha1 == target.uses_sha1
                    && id.issuer_name_hash == target.issuer_name_hash
                    && id.issuer_key_hash == target.issuer_key_hash
                    && normalize_der_integer(&id.serial_number)
                        == normalize_der_integer(&target.serial_number)
                {
                    if selected.is_some() {
                        return Err(CertError::OcspFailed("OCSP response has duplicate SingleResponses for the target certificate".into()).into());
                    }
                    selected = Some((response, id));
                }
            }
            selected.ok_or_else(|| CertError::OcspFailed("OCSP response has no SingleResponse matching the target certificate issuer, algorithm and serial number".into()))?
        }
        None => {
            let first = parse_single_response(&responses[0], produced_at)?;
            for item in &responses[1..] {
                let _ = parse_single_response(item, produced_at)?;
            }
            first
        }
    };
    // Preserve the full original envelope for signature checking and stapling,
    // with exactly one body allocation regardless of the batch size.
    response.raw = raw.to_vec();
    Ok(ParsedResponseData {
        response,
        responder_id,
        cert_id,
    })
}

/// Parse a SingleResponse structure.
///
/// SingleResponse ::= SEQUENCE {
///   certID           CertID,
///   certStatus       CertStatus,
///   thisUpdate       GeneralizedTime,
///   nextUpdate       [0] EXPLICIT GeneralizedTime OPTIONAL,
///   singleExtensions [1] EXPLICIT Extensions OPTIONAL
/// }
fn parse_single_response(
    obj: &x509_parser::der_parser::ber::BerObject<'_>,
    produced_at: Timestamp,
) -> Result<(OcspResponse, OcspCertId)> {
    let seq = obj
        .as_sequence()
        .map_err(|e| CertError::OcspFailed(format!("SingleResponse is not a SEQUENCE: {e}")))?;

    if seq.len() < 3 {
        return Err(CertError::OcspFailed(
            "SingleResponse SEQUENCE too short (need certID, certStatus, thisUpdate)".into(),
        )
        .into());
    }

    let cert_id = parse_cert_id(&seq[0])?;

    // seq[1] = certStatus
    let (status, revoked_at) = parse_cert_status(&seq[1])?;

    // seq[2] = thisUpdate
    let this_update = parse_generalized_time_from_obj(&seq[2])
        .ok_or_else(|| CertError::OcspFailed("failed to parse thisUpdate".into()))?;

    let mut idx = 3;

    // Optional nextUpdate: [0] EXPLICIT GeneralizedTime
    let next_update = if idx < seq.len() && is_context_tagged(&seq[idx], 0) {
        if !seq[idx].header.is_constructed() {
            return Err(CertError::OcspFailed(
                "SingleResponse nextUpdate [0] must be constructed".into(),
            )
            .into());
        }
        let bytes = get_context_content(&seq[idx])
            .ok_or_else(|| CertError::OcspFailed("failed to parse nextUpdate".into()))?;
        let inner_tlv = read_der_tlv(bytes)?;
        if !inner_tlv.rest.is_empty() {
            return Err(CertError::OcspFailed(
                "SingleResponse nextUpdate has trailing data".into(),
            )
            .into());
        }
        idx += 1;
        Some(
            parse_generalized_time_from_bytes(bytes)
                .ok_or_else(|| CertError::OcspFailed("failed to parse nextUpdate".into()))?,
        )
    } else {
        None
    };

    // Optional singleExtensions: [1] EXPLICIT Extensions
    if idx < seq.len() && is_context_tagged(&seq[idx], 1) {
        validate_ocsp_extensions(&seq[idx])?;
        idx += 1;
    }

    if idx != seq.len() {
        return Err(CertError::OcspFailed(
            "SingleResponse contains unexpected trailing fields".into(),
        )
        .into());
    }

    Ok((
        OcspResponse {
            status,
            raw: Vec::new(),
            this_update,
            next_update,
            produced_at,
            revoked_at,
        },
        cert_id,
    ))
}

/// Parse the CertStatus field from a SingleResponse.
///
/// CertStatus ::= CHOICE {
///   good    [0] IMPLICIT NULL,
///   revoked [1] IMPLICIT RevokedInfo,
///   unknown [2] IMPLICIT NULL
/// }
///
/// RevokedInfo ::= SEQUENCE {
///   revocationTime    GeneralizedTime,
///   revocationReason  [0] EXPLICIT CRLReason OPTIONAL
/// }
fn parse_cert_status(
    obj: &x509_parser::der_parser::ber::BerObject<'_>,
) -> Result<(OcspStatus, Option<Timestamp>)> {
    if obj.header.class() != x509_parser::asn1_rs::Class::ContextSpecific {
        return Err(CertError::OcspFailed(
            "OCSP CertStatus must use context-specific tagging".into(),
        )
        .into());
    }

    match obj.header.tag().0 {
        tag if tag == CERT_STATUS_GOOD as u32 => {
            if obj.header.is_constructed()
                || !get_context_content(obj).is_some_and(<[u8]>::is_empty)
            {
                return Err(CertError::OcspFailed(
                    "OCSP CertStatus good must be primitive IMPLICIT NULL".into(),
                )
                .into());
            }
            Ok((OcspStatus::Good, None))
        }
        tag if tag == CERT_STATUS_REVOKED as u32 => {
            if !obj.header.is_constructed() {
                return Err(CertError::OcspFailed(
                    "OCSP CertStatus revoked must be constructed IMPLICIT RevokedInfo".into(),
                )
                .into());
            }
            // IMPLICIT replaces the SEQUENCE tag: its content begins directly
            // with GeneralizedTime, optionally followed by the explicit reason.
            // Keep Revoked even when this best-effort timestamp is malformed.
            let revoked_at = get_context_content(obj).and_then(|bytes| {
                let (_, time) = x509_parser::der_parser::parse_der(bytes).ok()?;
                parse_generalized_time_from_obj(&time)
            });
            Ok((OcspStatus::Revoked, revoked_at))
        }
        tag if tag == CERT_STATUS_UNKNOWN as u32 => {
            if obj.header.is_constructed()
                || !get_context_content(obj).is_some_and(<[u8]>::is_empty)
            {
                return Err(CertError::OcspFailed(
                    "OCSP CertStatus unknown must be primitive IMPLICIT NULL".into(),
                )
                .into());
            }
            Ok((OcspStatus::Unknown, None))
        }
        _ => Err(
            CertError::OcspFailed("unsupported CertStatus tag in OCSP SingleResponse".into())
                .into(),
        ),
    }
}

fn validate_ocsp_version(obj: &x509_parser::der_parser::ber::BerObject<'_>) -> Result<()> {
    if !obj.header.is_constructed() {
        return Err(CertError::OcspFailed(
            "OCSP ResponseData version [0] must be constructed".into(),
        )
        .into());
    }
    let bytes = get_context_content(obj)
        .ok_or_else(|| CertError::OcspFailed("OCSP ResponseData version is empty".into()))?;
    let version_tlv = read_der_tlv(bytes)?;
    // RFC 6960 Section 4.2.1: Version ::= INTEGER { v1(0) }
    if version_tlv.tag != 0x02 || !version_tlv.rest.is_empty() || version_tlv.value != [0x00] {
        return Err(CertError::OcspFailed(
            "unsupported or malformed OCSP ResponseData version".into(),
        )
        .into());
    }
    Ok(())
}

fn validate_ocsp_extensions(obj: &x509_parser::der_parser::ber::BerObject<'_>) -> Result<()> {
    if !obj.header.is_constructed() {
        return Err(CertError::OcspFailed(
            "OCSP extensions wrapper [1] must be constructed".into(),
        )
        .into());
    }
    let wrapper_bytes = get_context_content(obj)
        .ok_or_else(|| CertError::OcspFailed("OCSP extensions wrapper is empty".into()))?;
    let exts_seq = read_der_tlv(wrapper_bytes)?;
    if exts_seq.tag != 0x30 || !exts_seq.rest.is_empty() || exts_seq.value.is_empty() {
        return Err(CertError::OcspFailed(
            "OCSP Extensions must be a non-empty single SEQUENCE".into(),
        )
        .into());
    }

    let mut seen_oids: Vec<&[u8]> = Vec::new();
    let mut rem = exts_seq.value;
    while !rem.is_empty() {
        let ext_tlv = read_der_tlv(rem)?;
        if ext_tlv.tag != 0x30 {
            return Err(CertError::OcspFailed("OCSP Extension is not a SEQUENCE".into()).into());
        }

        let oid_tlv = read_der_tlv(ext_tlv.value)?;
        if oid_tlv.tag != 0x06 || oid_tlv.value.is_empty() {
            return Err(
                CertError::OcspFailed("OCSP Extension missing valid extnID OID".into()).into(),
            );
        }
        let (oid_rest, _) = x509_parser::asn1_rs::Oid::from_der(oid_tlv.full)
            .map_err(|e| CertError::OcspFailed(format!("invalid OCSP Extension OID: {e}")))?;
        if !oid_rest.is_empty() {
            return Err(
                CertError::OcspFailed("OCSP Extension OID has trailing data".into()).into(),
            );
        }
        if seen_oids.contains(&oid_tlv.value) {
            return Err(CertError::OcspFailed("duplicate OCSP Extension OID".into()).into());
        }
        seen_oids.push(oid_tlv.value);

        let next_tlv = read_der_tlv(oid_tlv.rest)?;
        let (critical, val_tlv) = if next_tlv.tag == 0x01 {
            if next_tlv.value.len() != 1 || !matches!(next_tlv.value[0], 0x00 | 0xff) {
                return Err(CertError::OcspFailed(
                    "OCSP Extension critical flag is not canonical DER BOOLEAN".into(),
                )
                .into());
            }
            (next_tlv.value[0] == 0xff, read_der_tlv(next_tlv.rest)?)
        } else {
            (false, next_tlv)
        };

        if val_tlv.tag != 0x04 || !val_tlv.rest.is_empty() {
            return Err(CertError::OcspFailed(
                "OCSP Extension extnValue must be a single OCTET STRING".into(),
            )
            .into());
        }

        // certon sends nonceless OCSP requests for caching/stapling and does not
        // implement semantics for any critical OCSP extension; per RFC 6960
        // Section 4.2.1 (and RFC 8954 Section 2.1 for Nonce), reject any response
        // carrying an unrecognized critical extension.
        if critical {
            return Err(CertError::OcspFailed(
                "OCSP response contains unrecognized critical extension".into(),
            )
            .into());
        }

        rem = ext_tlv.rest;
    }

    Ok(())
}

fn parse_responder_id(
    obj: &x509_parser::der_parser::ber::BerObject<'_>,
) -> Result<OcspResponderId> {
    if is_context_tagged(obj, 1) {
        let name = get_context_content(obj)
            .ok_or_else(|| CertError::OcspFailed("responderID byName is empty".into()))?;
        return Ok(OcspResponderId::ByName(name.to_vec()));
    }

    if is_context_tagged(obj, 2) {
        let key_hash = get_context_content(obj)
            .ok_or_else(|| CertError::OcspFailed("responderID byKey is empty".into()))?;
        let key_hash = x509_parser::der_parser::parse_der(key_hash)
            .ok()
            .and_then(|(_, inner)| inner.as_slice().ok().map(|bytes| bytes.to_vec()))
            .unwrap_or_else(|| key_hash.to_vec());
        return Ok(OcspResponderId::ByKey(key_hash));
    }

    Err(CertError::OcspFailed("unsupported responderID choice in OCSP response".into()).into())
}

fn parse_cert_id(obj: &x509_parser::der_parser::ber::BerObject<'_>) -> Result<OcspCertId> {
    let seq = obj
        .as_sequence()
        .map_err(|e| CertError::OcspFailed(format!("CertID is not a SEQUENCE: {e}")))?;
    if seq.len() != 4 {
        return Err(CertError::OcspFailed("CertID SEQUENCE must have 4 fields".into()).into());
    }

    let hash_algorithm = seq[0]
        .as_sequence()
        .map_err(|e| CertError::OcspFailed(format!("CertID hashAlgorithm is invalid: {e}")))?;
    let hash_oid = hash_algorithm
        .first()
        .ok_or_else(|| CertError::OcspFailed("CertID hashAlgorithm is empty".into()))?
        .as_oid()
        .map_err(|e| CertError::OcspFailed(format!("CertID hashAlgorithm OID invalid: {e}")))?;

    let issuer_name_hash = seq[1]
        .as_slice()
        .map_err(|e| CertError::OcspFailed(format!("issuerNameHash is invalid: {e}")))?
        .to_vec();
    let issuer_key_hash = seq[2]
        .as_slice()
        .map_err(|e| CertError::OcspFailed(format!("issuerKeyHash is invalid: {e}")))?
        .to_vec();
    let serial_number = seq[3]
        .as_slice()
        .map_err(|e| CertError::OcspFailed(format!("CertID serialNumber is invalid: {e}")))?
        .to_vec();

    Ok(OcspCertId {
        issuer_name_hash,
        issuer_key_hash,
        serial_number,
        uses_sha1: *hash_oid == OID_HASH_SHA1,
    })
}

fn validate_basic_ocsp_response(
    basic: &ParsedBasicOcspResponse<'_>,
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    validate_certificate_issuer(leaf, issuer)?;
    validate_ocsp_cert_id(&basic.cert_id, leaf, issuer)?;

    if responder_matches_cert(&basic.responder_id, issuer)
        && verify_basic_ocsp_signature(basic, issuer).is_ok()
    {
        return Ok(());
    }

    for cert_der in &basic.included_certs {
        let (_, responder_cert) = match X509Certificate::from_der(cert_der) {
            Ok(parsed) => parsed,
            Err(e) => {
                debug!(error = %e, "skipping unparsable OCSP responder certificate");
                continue;
            }
        };

        if !responder_matches_cert(&basic.responder_id, &responder_cert) {
            continue;
        }
        if !is_authorized_ocsp_responder(&responder_cert, issuer) {
            continue;
        }
        if verify_basic_ocsp_signature(basic, &responder_cert).is_ok() {
            return Ok(());
        }
    }

    Err(CertError::OcspFailed(
        "BasicOCSPResponse signature or responder authorization could not be verified".into(),
    )
    .into())
}

fn validate_ocsp_cert_id(
    cert_id: &OcspCertId,
    leaf: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    if !cert_id.uses_sha1 {
        return Err(
            CertError::OcspFailed("OCSP CertID uses an unsupported hash algorithm".into()).into(),
        );
    }

    let expected_issuer_name_hash = sha1_hash(issuer.subject().as_raw());
    let expected_issuer_key_hash = hash_issuer_public_key(issuer)?;
    if cert_id.issuer_name_hash != expected_issuer_name_hash
        || cert_id.issuer_key_hash != expected_issuer_key_hash
    {
        return Err(CertError::OcspFailed(
            "OCSP CertID issuer hashes do not match the certificate issuer".into(),
        )
        .into());
    }

    if normalize_der_integer(&cert_id.serial_number) != normalize_der_integer(leaf.raw_serial()) {
        return Err(CertError::OcspFailed(
            "OCSP CertID serial number does not match the leaf certificate".into(),
        )
        .into());
    }

    Ok(())
}

fn verify_basic_ocsp_signature(
    basic: &ParsedBasicOcspResponse<'_>,
    signer: &X509Certificate<'_>,
) -> Result<()> {
    verify_signature(
        signer.public_key(),
        &basic.signature_algorithm,
        &basic.signature_value,
        basic.tbs_response_data,
    )
    .map_err(|e| CertError::OcspFailed(format!("OCSP signature verification failed: {e}")).into())
}

fn responder_matches_cert(responder_id: &OcspResponderId, cert: &X509Certificate<'_>) -> bool {
    match responder_id {
        OcspResponderId::ByName(name) => name.as_slice() == cert.subject().as_raw(),
        OcspResponderId::ByKey(key_hash) => {
            key_hash.as_slice() == sha1_hash(&cert.public_key().subject_public_key.data)
        }
    }
}

fn is_authorized_ocsp_responder(
    responder_cert: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> bool {
    if responder_cert
        .verify_signature(Some(issuer.public_key()))
        .is_err()
    {
        return false;
    }

    // Reject expired or not-yet-valid delegated responder certificates so a
    // stale OCSP signing key cannot keep producing accepted responses after
    // the CA has rotated it.
    if !responder_cert.validity().is_valid() {
        debug!(
            not_before = %responder_cert.validity().not_before,
            not_after = %responder_cert.validity().not_after,
            "delegated OCSP responder certificate is outside its validity window"
        );
        return false;
    }

    let has_ocsp_signing_eku = responder_cert
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|eku| eku.value.ocsp_signing)
        .unwrap_or(false);
    if !has_ocsp_signing_eku {
        return false;
    }

    responder_cert
        .key_usage()
        .ok()
        .flatten()
        .map(|key_usage| key_usage.value.digital_signature())
        .unwrap_or(true)
}

fn normalize_der_integer(bytes: &[u8]) -> &[u8] {
    let mut normalized = bytes;
    while normalized.len() > 1 && normalized[0] == 0 {
        normalized = &normalized[1..];
    }
    normalized
}

// ---------------------------------------------------------------------------
// DER helpers
// ---------------------------------------------------------------------------

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>> {
    if input.len() < 2 {
        return Err(CertError::OcspFailed("truncated DER object".into()).into());
    }

    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err(
            CertError::OcspFailed("multi-byte DER tag numbers are not allowed".into()).into(),
        );
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let len_len = (len_byte & 0x7f) as usize;
        if len_len == 0 {
            return Err(
                CertError::OcspFailed("indefinite DER length is not allowed".into()).into(),
            );
        }
        if len_len > std::mem::size_of::<usize>() || input.len() < 2 + len_len {
            return Err(CertError::OcspFailed("invalid DER length".into()).into());
        }
        if input[2] == 0 {
            return Err(
                CertError::OcspFailed("non-canonical DER length with leading zero".into()).into(),
            );
        }
        let mut len = 0usize;
        for byte in &input[2..2 + len_len] {
            len = (len << 8) | (*byte as usize);
        }
        if len < 0x80 {
            return Err(CertError::OcspFailed("non-minimal long-form DER length".into()).into());
        }
        (len, 2 + len_len)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| CertError::OcspFailed("DER length overflow".into()))?;
    if input.len() < end {
        return Err(CertError::OcspFailed("truncated DER content".into()).into());
    }

    Ok(DerTlv {
        tag,
        full: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

fn validate_der_sequence_elements(mut input: &[u8]) -> Result<()> {
    while !input.is_empty() {
        let tlv = read_der_tlv(input)?;
        input = tlv.rest;
    }
    Ok(())
}

fn validate_tbs_response_data_der_tlvs(mut input: &[u8]) -> Result<()> {
    let mut fields = Vec::new();
    while !input.is_empty() {
        let tlv = read_der_tlv(input)?;
        input = tlv.rest;
        fields.push(tlv);
    }
    // Validate canonical DER TLV headers inside the responses SEQUENCE OF SingleResponse
    // and each SingleResponse / CertID as well.
    let responses_idx = if fields.first().is_some_and(|f| f.tag == 0xa0) {
        3
    } else {
        2
    };
    if let Some(responses_tlv) = fields.get(responses_idx)
        && responses_tlv.tag == 0x30
    {
        let mut responses_rem = responses_tlv.value;
        while !responses_rem.is_empty() {
            let single_tlv = read_der_tlv(responses_rem)?;
            if single_tlv.tag == 0x30 {
                let mut single_rem = single_tlv.value;
                let mut first = true;
                while !single_rem.is_empty() {
                    let elem = read_der_tlv(single_rem)?;
                    if first && elem.tag == 0x30 {
                        validate_der_sequence_elements(elem.value)?;
                    }
                    first = false;
                    single_rem = elem.rest;
                }
            }
            responses_rem = single_tlv.rest;
        }
    }
    Ok(())
}

fn parse_der_u32(input: &[u8]) -> Result<u32> {
    if input.is_empty() || (input[0] & 0x80) != 0 {
        return Err(CertError::OcspFailed("invalid or negative DER integer".into()).into());
    }
    if input.len() > 1 && input[0] == 0 && (input[1] & 0x80) == 0 {
        return Err(CertError::OcspFailed("non-minimal DER integer encoding".into()).into());
    }
    let input = normalize_der_integer(input);
    if input.is_empty() || input.len() > 4 {
        return Err(CertError::OcspFailed("invalid DER integer length".into()).into());
    }

    let mut value: u32 = 0;
    for byte in input {
        value = (value << 8) | (*byte as u32);
    }
    Ok(value)
}

fn parse_basic_ocsp_included_certs(mut input: &[u8]) -> Result<Vec<&[u8]>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let certs_wrapper = read_der_tlv(input)?;
    if certs_wrapper.tag != 0xa0 || !certs_wrapper.rest.is_empty() {
        return Err(CertError::OcspFailed(
            "BasicOCSPResponse certs field is not a single [0] EXPLICIT value".into(),
        )
        .into());
    }

    let certs_seq = read_der_tlv(certs_wrapper.value)?;
    if certs_seq.tag != 0x30 || !certs_seq.rest.is_empty() {
        return Err(CertError::OcspFailed(
            "BasicOCSPResponse certs field is not a SEQUENCE".into(),
        )
        .into());
    }

    input = certs_seq.value;
    let mut certs = Vec::new();
    while !input.is_empty() {
        let cert_tlv = read_der_tlv(input)?;
        if cert_tlv.tag != 0x30 {
            return Err(CertError::OcspFailed(
                "BasicOCSPResponse included cert is not a SEQUENCE".into(),
            )
            .into());
        }
        certs.push(cert_tlv.full);
        input = cert_tlv.rest;
    }

    Ok(certs)
}

/// Minimal DER TLV wrapper (same as in crypto.rs).
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x10000 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Compute SHA-1 hash of the input.
fn sha1_hash(data: &[u8]) -> Vec<u8> {
    digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

/// Check if a BER object has a specific context-specific tag number.
///
/// Context-specific class has the two high bits of the tag byte = 0b10,
/// meaning the raw first byte (before length) has bits 7-6 = 10.
fn is_context_tagged(obj: &x509_parser::der_parser::ber::BerObject<'_>, tag_num: u32) -> bool {
    let tag = obj.header.tag();
    let class = obj.header.class();
    class == x509_parser::asn1_rs::Class::ContextSpecific && tag.0 == tag_num
}

/// Extract the raw content bytes from a context-tagged BER object.
fn get_context_content<'a>(
    obj: &'a x509_parser::der_parser::ber::BerObject<'a>,
) -> Option<&'a [u8]> {
    obj.content.as_slice().ok()
}

/// Parse a GeneralizedTime from a BER object.
///
/// OCSP responses encode timestamps as GeneralizedTime (tag 0x18).
/// We parse the raw content bytes as an ASCII time string in the format
/// `YYYYMMDDHHMMSSZ`.
fn parse_generalized_time_from_obj(
    obj: &x509_parser::der_parser::ber::BerObject<'_>,
) -> Option<Timestamp> {
    use x509_parser::der_parser::ber::BerObjectContent;
    let BerObjectContent::GeneralizedTime(value) = &obj.content else {
        return None;
    };
    if value.tz != x509_parser::asn1_rs::ASN1TimeZone::Z {
        return None;
    }
    let date = jiff::civil::Date::new(
        value.year.try_into().ok()?,
        value.month.try_into().ok()?,
        value.day.try_into().ok()?,
    )
    .ok()?;
    let time = jiff::civil::Time::new(
        value.hour.try_into().ok()?,
        value.minute.try_into().ok()?,
        value.second.try_into().ok()?,
        i32::from(value.millisecond.unwrap_or(0)).checked_mul(1_000_000)?,
    )
    .ok()?;
    jiff::tz::Offset::UTC
        .to_timestamp(date.to_datetime(time))
        .ok()
}

/// Parse a GeneralizedTime from raw DER bytes (the content of an
/// explicitly tagged wrapper that contains a GeneralizedTime).
fn parse_generalized_time_from_bytes(bytes: &[u8]) -> Option<Timestamp> {
    use x509_parser::der_parser::parse_der;
    if let Ok(([], obj)) = parse_der(bytes) {
        return parse_generalized_time_from_obj(&obj);
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod revoked_time_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn short_lived_certificate(feature: Option<u8>) -> (Certificate, rcgen::KeyPair) {
        let issuer_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&issuer_key).unwrap();
        let issuer = rcgen::Issuer::new(params, &issuer_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["ocsp.example.com".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(1970, 1, 1)
            + std::time::Duration::from_secs(
                (Timestamp::now().as_second() - 3600).try_into().unwrap(),
            );
        params.not_after = params.not_before + std::time::Duration::from_secs(2 * 24 * 60 * 60);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        if let Some(feature) = feature {
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 24],
                    vec![0x30, 0x03, 0x02, 0x01, feature],
                ));
        }
        let leaf = params.signed_by(&key, &issuer).unwrap();
        let cert = Certificate::from_pem(
            format!("{}{}", leaf.pem(), ca.pem()).as_bytes(),
            key.serialize_pem().as_bytes(),
        )
        .unwrap();
        (cert, issuer_key)
    }

    #[tokio::test]
    async fn short_lived_status_request_uses_a_verified_staple_but_other_features_still_skip() {
        for feature in [None, Some(5), Some(17)] {
            let (mut cert, issuer) = short_lived_certificate(feature);
            let raw = signed_response(
                &cert.cert_chain,
                &issuer,
                0,
                Timestamp::now(),
                Timestamp::now() + SignedDuration::from_hours(4),
            );
            let directory = tempfile::tempdir().unwrap();
            let storage = crate::FileStorage::new(directory.path());
            storage
                .store(&storage::ocsp_key(&cert.names[0], &cert.hash), &raw)
                .await
                .unwrap();
            assert_eq!(requires_ocsp_staple(&cert).unwrap(), feature == Some(5));
            assert_eq!(
                staple_ocsp(&storage, &mut cert, &OcspConfig::default())
                    .await
                    .unwrap(),
                feature == Some(5)
            );
            assert_eq!(cert.ocsp_response, (feature == Some(5)).then_some(raw));
        }
    }

    #[tokio::test]
    async fn fresh_attached_must_staple_survives_storage_and_responder_failure_until_expiry() {
        struct Offline;
        #[async_trait::async_trait]
        impl Storage for Offline {
            async fn load(&self, _: &str) -> Result<Vec<u8>> {
                Err(Error::Other("storage backend is offline".into()))
            }
            async fn store(&self, _: &str, _: &[u8]) -> Result<()> {
                unreachable!()
            }
            async fn delete(&self, _: &str) -> Result<()> {
                unreachable!()
            }
            async fn exists(&self, _: &str) -> Result<bool> {
                unreachable!()
            }
            async fn list(&self, _: &str, _: bool) -> Result<Vec<String>> {
                unreachable!()
            }
            async fn stat(&self, _: &str) -> Result<storage::KeyInfo> {
                unreachable!()
            }
            async fn lock(&self, _: &str) -> Result<crate::LockToken> {
                unreachable!()
            }
            async fn unlock(&self, _: &str, _: &crate::LockToken) -> Result<()> {
                unreachable!()
            }
        }
        let (mut cert, issuer) = short_lived_certificate(Some(5));
        let raw = signed_response(
            &cert.cert_chain,
            &issuer,
            0,
            Timestamp::now(),
            Timestamp::now() + SignedDuration::from_secs(3),
        );
        cert.ocsp_status = Some(OcspStatus::Good);
        cert.ocsp_response = Some(raw.clone());
        let storage = Offline;
        // A backend I/O failure and no reachable responder must not discard
        // the still-current, authenticated in-memory fallback.
        assert!(
            staple_ocsp(&storage, &mut cert, &OcspConfig::default())
                .await
                .unwrap()
        );
        assert_eq!(cert.ocsp_response.as_ref(), Some(&raw));
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(
            !staple_ocsp(&storage, &mut cert, &OcspConfig::default())
                .await
                .unwrap()
        );
        assert!(cert.ocsp_response.is_none());
    }

    pub(crate) fn signed_chain() -> (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rcgen::KeyPair,
        String,
    ) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(params, &ca_key);
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["ocsp.example.com".into()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        (
            vec![leaf.der().clone(), ca.der().clone()],
            ca_key,
            leaf_key.serialize_pem(),
        )
    }

    pub(crate) fn signed_response(
        chain: &[rustls::pki_types::CertificateDer<'static>],
        key: &rcgen::KeyPair,
        status: u8,
        this_update: Timestamp,
        next_update: Timestamp,
    ) -> Vec<u8> {
        signed_response_with_next_update(chain, key, status, this_update, Some(next_update))
    }

    pub(crate) fn signed_response_with_next_update(
        chain: &[rustls::pki_types::CertificateDer<'static>],
        key: &rcgen::KeyPair,
        status: u8,
        this_update: Timestamp,
        next_update: Option<Timestamp>,
    ) -> Vec<u8> {
        use rcgen::SigningKey;
        let (_, leaf) = X509Certificate::from_der(chain[0].as_ref()).unwrap();
        let (_, issuer) = X509Certificate::from_der(chain[1].as_ref()).unwrap();
        let time = |value: Timestamp| {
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
            der_wrap(0x18, formatted.as_bytes())
        };
        let id = der_wrap(
            0x30,
            &build_cert_id(
                &sha1_hash(issuer.subject().as_raw()),
                &hash_issuer_public_key(&issuer).unwrap(),
                leaf.raw_serial(),
            ),
        );
        let status = match status {
            0 => der_wrap(0x80, &[]),
            1 => der_wrap(0xa1, &time(this_update)),
            _ => der_wrap(0x82, &[]),
        };
        let mut single = [id, status, time(this_update)].concat();
        if let Some(next_update) = next_update {
            single.extend(der_wrap(0xa0, &time(next_update)));
        }
        let single = der_wrap(0x30, &single);
        let tbs = der_wrap(
            0x30,
            &[
                der_wrap(0xa1, issuer.subject().as_raw()),
                time(Timestamp::now()),
                der_wrap(0x30, &single),
            ]
            .concat(),
        );
        let alg_oid: &[u8] = if key.algorithm() == &rcgen::PKCS_ECDSA_P256_SHA256 {
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
        } else if key.algorithm() == &rcgen::PKCS_ECDSA_P384_SHA384 {
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
        } else if key.algorithm() == &rcgen::PKCS_ED25519 {
            &[0x06, 0x03, 0x2b, 0x65, 0x70]
        } else {
            panic!(
                "unsupported test OCSP signing algorithm: {:?}",
                key.algorithm()
            );
        };
        let algorithm = der_wrap(0x30, alg_oid);
        let signature = key.sign(&tbs).unwrap();
        let signature = der_wrap(0x03, &[vec![0], signature].concat());
        let basic = der_wrap(0x30, &[tbs, algorithm, signature].concat());
        let bytes = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_OCSP_BASIC_CONTENT),
                der_wrap(0x04, &basic),
            ]
            .concat(),
        );
        der_wrap(
            0x30,
            &[vec![0x0a, 0x01, 0], der_wrap(0xa0, &bytes)].concat(),
        )
    }

    #[test]
    fn rejects_stale_and_future_signed_responses() {
        let (chain, key, _) = signed_chain();
        let (_, leaf) = X509Certificate::from_der(chain[0].as_ref()).unwrap();
        let (_, issuer) = X509Certificate::from_der(chain[1].as_ref()).unwrap();
        let now = Timestamp::now();
        for (start, end, accepted) in [
            (
                now - SignedDuration::from_hours(1),
                now + SignedDuration::from_hours(1),
                true,
            ),
            (
                now - SignedDuration::from_hours(2),
                now - SignedDuration::from_hours(1),
                false,
            ),
            (
                now + SignedDuration::from_hours(1),
                now + SignedDuration::from_hours(2),
                false,
            ),
            (now, now - SignedDuration::from_secs(1), false),
        ] {
            let raw = signed_response(&chain, &key, 0, start, end);
            let result = parse_and_validate_ocsp_response_raw(&raw, &leaf, &issuer);
            assert_eq!(result.is_ok(), accepted, "{result:?}");
        }
    }

    #[test]
    fn rejects_self_consistent_response_from_wrong_issuer() {
        let (chain, ..) = signed_chain();
        let (attacker_chain, attacker_key, _) = signed_chain();
        let forged = vec![chain[0].clone(), attacker_chain[1].clone()];
        let raw = signed_response(
            &forged,
            &attacker_key,
            0,
            Timestamp::now() - SignedDuration::from_hours(1),
            Timestamp::now() + SignedDuration::from_hours(1),
        );
        let (_, leaf) = X509Certificate::from_der(forged[0].as_ref()).unwrap();
        let (_, attacker) = X509Certificate::from_der(forged[1].as_ref()).unwrap();
        assert!(
            parse_and_validate_ocsp_response_raw(&raw, &leaf, &attacker)
                .unwrap_err()
                .to_string()
                .contains("did not issue")
        );
    }

    #[tokio::test]
    async fn staples_only_good_and_preserves_verified_revocation_status() {
        let (chain, key, leaf_key_pem) = signed_chain();
        let leaf_pem = ::pem::encode(&::pem::Pem::new("CERTIFICATE", chain[0].as_ref()));
        let mut cert = Certificate::from_pem(leaf_pem.as_bytes(), leaf_key_pem.as_bytes()).unwrap();
        cert.cert_chain = chain.clone();
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::FileStorage::new(directory.path());
        let cache_key = storage::ocsp_key(&cert.names[0], &cert.hash);
        for (wire_status, expected) in [
            (0, OcspStatus::Good),
            (1, OcspStatus::Revoked),
            (2, OcspStatus::Unknown),
        ] {
            // Each status is independently observed on a newly loaded certificate.
            cert.ocsp_status = None;
            let raw = signed_response(
                &chain,
                &key,
                wire_status,
                Timestamp::now() - SignedDuration::from_hours(1),
                Timestamp::now() + SignedDuration::from_hours(1),
            );
            storage.store(&cache_key, &raw).await.unwrap();
            assert_eq!(
                staple_ocsp(&storage, &mut cert, &OcspConfig::default())
                    .await
                    .unwrap(),
                expected == OcspStatus::Good
            );
            assert_eq!(cert.ocsp_status, Some(expected));
            assert_eq!(cert.ocsp_response.is_some(), expected == OcspStatus::Good);
        }
        storage.delete(&cache_key).await.unwrap();
        cert.ocsp_response = Some(vec![1, 2, 3]);
        cert.ocsp_status = Some(OcspStatus::Good);
        assert!(
            !staple_ocsp(&storage, &mut cert, &OcspConfig::default())
                .await
                .unwrap()
        );
        assert!(cert.ocsp_response.is_none());
        assert!(cert.ocsp_status.is_none());
    }

    async fn response_server(body: Vec<u8>, chunked: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            let message = if chunked {
                [
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        .to_vec(),
                    format!("{:x}\r\n", body.len()).into_bytes(),
                    body,
                    b"\r\n0\r\n\r\n".to_vec(),
                ]
                .concat()
            } else {
                [
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes(),
                    body,
                ]
                .concat()
            };
            let _ = socket.write_all(&message).await;
        });
        url
    }

    #[tokio::test]
    async fn rejects_oversized_chunked_and_content_length_bodies() {
        for chunked in [true, false] {
            let url = response_server(vec![0; 256], chunked).await;
            let response = crate::http::client()
                .unwrap()
                .get(url)
                .send()
                .await
                .unwrap();
            assert!(read_limited_response(response, 128).await.is_err());
        }
    }

    #[tokio::test]
    async fn rejects_expired_response_downloaded_from_responder() {
        let (chain, key, _) = signed_chain();
        let raw = signed_response(
            &chain,
            &key,
            0,
            Timestamp::now() - SignedDuration::from_hours(2),
            Timestamp::now() - SignedDuration::from_hours(1),
        );
        let url = response_server(raw, false).await;
        let overrides = HashMap::from([("ocsp.example.com".to_string(), url)]);
        assert!(
            get_ocsp_for_cert_chain(&chain, &overrides)
                .await
                .unwrap_err()
                .to_string()
                .contains("stale")
        );
    }

    #[test]
    fn test_ocsp_config_default() {
        let config = OcspConfig::default();
        assert!(!config.disable_stapling);
        assert!(config.replace_revoked);
    }

    #[test]
    fn test_ocsp_status_display() {
        assert_eq!(OcspStatus::Good.to_string(), "Good");
        assert_eq!(OcspStatus::Revoked.to_string(), "Revoked");
        assert_eq!(OcspStatus::Unknown.to_string(), "Unknown");
        assert_eq!(OcspStatus::ServerFailed.to_string(), "ServerFailed");
    }

    #[test]
    fn test_ocsp_status_eq() {
        assert_eq!(OcspStatus::Good, OcspStatus::Good);
        assert_ne!(OcspStatus::Good, OcspStatus::Revoked);
    }

    #[test]
    fn test_is_ocsp_fresh_with_next_update_in_future() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(1),
            next_update: Some(Timestamp::now() + SignedDuration::from_hours(23)),
            produced_at: Timestamp::now() - SignedDuration::from_hours(1),
            revoked_at: None,
        };
        assert!(is_ocsp_fresh(&response));
    }

    #[test]
    fn test_is_ocsp_fresh_with_next_update_in_past() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(48),
            next_update: Some(Timestamp::now() - SignedDuration::from_hours(1)),
            produced_at: Timestamp::now() - SignedDuration::from_hours(48),
            revoked_at: None,
        };
        assert!(!is_ocsp_fresh(&response));
    }

    #[test]
    fn test_is_ocsp_fresh_no_next_update_recent() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(1),
            next_update: None,
            produced_at: Timestamp::now() - SignedDuration::from_hours(1),
            revoked_at: None,
        };
        assert!(is_ocsp_fresh(&response));
    }

    #[test]
    fn test_is_ocsp_fresh_no_next_update_old() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(25),
            next_update: None,
            produced_at: Timestamp::now() - SignedDuration::from_hours(25),
            revoked_at: None,
        };
        assert!(!is_ocsp_fresh(&response));
    }

    #[test]
    fn test_ocsp_needs_update_stale() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(48),
            next_update: Some(Timestamp::now() - SignedDuration::from_hours(1)),
            produced_at: Timestamp::now() - SignedDuration::from_hours(48),
            revoked_at: None,
        };
        assert!(ocsp_needs_update(&response));
    }

    #[test]
    fn test_ocsp_needs_update_within_one_hour() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(23),
            next_update: Some(Timestamp::now() + SignedDuration::from_mins(30)),
            produced_at: Timestamp::now() - SignedDuration::from_hours(23),
            revoked_at: None,
        };
        assert!(ocsp_needs_update(&response));
    }

    #[test]
    fn test_ocsp_needs_update_past_midpoint() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(18),
            next_update: Some(Timestamp::now() + SignedDuration::from_hours(6)),
            produced_at: Timestamp::now() - SignedDuration::from_hours(18),
            revoked_at: None,
        };
        // Total window: 24h, elapsed: 18h -> past midpoint (12h).
        assert!(ocsp_needs_update(&response));
    }

    #[test]
    fn test_ocsp_needs_update_fresh_and_before_midpoint() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(2),
            next_update: Some(Timestamp::now() + SignedDuration::from_hours(22)),
            produced_at: Timestamp::now() - SignedDuration::from_hours(2),
            revoked_at: None,
        };
        // Total window: 24h, elapsed: 2h -> before midpoint (12h).
        assert!(!ocsp_needs_update(&response));
    }

    #[test]
    fn test_ocsp_needs_update_no_next_update_recent() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(2),
            next_update: None,
            produced_at: Timestamp::now() - SignedDuration::from_hours(2),
            revoked_at: None,
        };
        // Half of default 24h lifetime = 12h. Elapsed = 2h -> no update needed.
        assert!(!ocsp_needs_update(&response));
    }

    #[test]
    fn test_ocsp_needs_update_no_next_update_past_half() {
        let response = OcspResponse {
            status: OcspStatus::Good,
            raw: vec![],
            this_update: Timestamp::now() - SignedDuration::from_hours(13),
            next_update: None,
            produced_at: Timestamp::now() - SignedDuration::from_hours(13),
            revoked_at: None,
        };
        // Half of default 24h lifetime = 12h. Elapsed = 13h -> update needed.
        assert!(ocsp_needs_update(&response));
    }

    #[test]
    fn test_der_wrap_short() {
        let wrapped = der_wrap(0x04, &[0x01, 0x02, 0x03]);
        assert_eq!(wrapped, vec![0x04, 0x03, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn test_der_wrap_long() {
        let content = vec![0xAA; 200];
        let wrapped = der_wrap(0x04, &content);
        assert_eq!(wrapped[0], 0x04);
        assert_eq!(wrapped[1], 0x81); // length > 127
        assert_eq!(wrapped[2], 200);
        assert_eq!(wrapped.len(), 200 + 3);
    }

    #[test]
    fn test_sha1_hash() {
        // SHA-1 of empty string.
        let hash = sha1_hash(b"");
        assert_eq!(hash.len(), 20);
        // Known SHA-1 of empty: da39a3ee5e6b4b0d3255bfef95601890afd80709
        assert_eq!(hash[0], 0xda);
        assert_eq!(hash[1], 0x39);
    }

    #[test]
    fn test_build_cert_id() {
        let name_hash = vec![0u8; 20];
        let key_hash = vec![1u8; 20];
        let serial = vec![0x01, 0x02, 0x03];
        let cert_id = build_cert_id(&name_hash, &key_hash, &serial);
        // Should be a valid DER fragment (not wrapped in outer SEQUENCE).
        assert!(!cert_id.is_empty());
    }

    #[test]
    fn test_parse_ocsp_response_raw_invalid() {
        let result = parse_ocsp_response_raw(b"not valid der");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_raw_empty_sequence() {
        // An empty SEQUENCE: 0x30 0x00
        let result = parse_ocsp_response_raw(&[0x30, 0x00]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_unsuccessful_status() {
        // A minimal OCSP response with status = 1 (malformedRequest).
        // SEQUENCE { ENUMERATED 1 }
        let data = vec![
            0x30, 0x03, // SEQUENCE, length 3
            0x0A, 0x01, 0x01, // ENUMERATED, length 1, value 1
        ];
        let result = parse_ocsp_response_raw(&data).unwrap();
        assert_eq!(result.status, OcspStatus::ServerFailed);
    }

    #[test]
    fn validate_ocsp_or_aia_url_requires_http_or_https_and_a_host() {
        // Valid http/https URLs with a host are accepted.
        for valid_url in [
            "http://ocsp.example.com/",
            "https://ocsp.example.com/path",
            "http://93.184.216.34/ocsp",
            "http://127.0.0.1:8080/ocsp",
            "http://[::1]:8080/ocsp",
            "http://user:pass@127.0.0.1:8080/ocsp",
        ] {
            assert!(
                validate_ocsp_or_aia_url(valid_url).is_ok(),
                "expected acceptance for {valid_url}"
            );
        }

        // Non-HTTP(S) schemes are rejected.
        for bad_scheme in [
            "file:///etc/passwd",
            "ftp://ocsp.example.com/ca.der",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
            "data:text/plain,hello",
        ] {
            assert!(
                validate_ocsp_or_aia_url(bad_scheme).is_err(),
                "expected rejection for {bad_scheme}"
            );
        }

        // Malformed or hostless URLs are rejected.
        for invalid_url in ["", "not-a-url", "http://", "https://:8080/path"] {
            assert!(
                validate_ocsp_or_aia_url(invalid_url).is_err(),
                "expected rejection for {invalid_url}"
            );
        }
    }

    #[tokio::test]
    async fn ocsp_http_client_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let redirector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirector_url = format!("http://{}/ocsp", redirector.local_addr().unwrap());

        let server = tokio::spawn(async move {
            let (mut socket, _) = redirector.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = socket.read(&mut request).await.unwrap();
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });

        let err = send_ocsp_request(&redirector_url, b"req")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("HTTP 302"),
            "expected non-followed 302 error, got: {err}"
        );
        server.await.unwrap();
    }

    #[test]
    fn read_der_tlv_enforces_canonical_der_tags_and_lengths() {
        // Multi-byte high-tag-number header ((tag & 0x1f) == 0x1f) must be rejected.
        assert!(read_der_tlv(&[0x1f, 0x20, 0x01, 0x00]).is_err());
        assert!(read_der_tlv(&[0xbf, 0x00]).is_err());

        // Indefinite length (0x80) must be rejected.
        assert!(read_der_tlv(&[0x30, 0x80, 0x00, 0x00]).is_err());

        // Non-minimal long-form lengths for values < 128 must be rejected.
        assert!(read_der_tlv(&[0x04, 0x81, 0x00]).is_err());
        assert!(read_der_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());
        let payload_127 = vec![0xaa; 127];
        let mut non_minimal_127 = vec![0x04, 0x81, 127];
        non_minimal_127.extend_from_slice(&payload_127);
        assert!(read_der_tlv(&non_minimal_127).is_err());

        // Leading zero bytes in multi-byte lengths (e.g. 0x82 0x00 0x80) must be rejected.
        let payload_128 = vec![0xbb; 128];
        let mut leading_zero_128 = vec![0x04, 0x82, 0x00, 0x80];
        leading_zero_128.extend_from_slice(&payload_128);
        assert!(read_der_tlv(&leading_zero_128).is_err());

        // Canonical 128-byte long-form length (0x81 0x80) must succeed.
        let mut canonical_128 = vec![0x04, 0x81, 0x80];
        canonical_128.extend_from_slice(&payload_128);
        let parsed = read_der_tlv(&canonical_128).unwrap();
        assert_eq!(parsed.tag, 0x04);
        assert_eq!(parsed.value.len(), 128);
        assert!(parsed.rest.is_empty());
    }

    fn custom_signed_ocsp_response(
        chain: &[rustls::pki_types::CertificateDer<'static>],
        key: &rcgen::KeyPair,
        version: Option<Vec<u8>>,
        cert_status_der: Vec<u8>,
        single_extra: Vec<u8>,
        tbs_extra: Vec<u8>,
        tbs_tag: u8,
    ) -> Vec<u8> {
        use rcgen::SigningKey;
        let (_, leaf) = X509Certificate::from_der(chain[0].as_ref()).unwrap();
        let (_, issuer) = X509Certificate::from_der(chain[1].as_ref()).unwrap();
        let now = Timestamp::now();
        let time = |value: Timestamp| {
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
            der_wrap(0x18, formatted.as_bytes())
        };
        let id = der_wrap(
            0x30,
            &build_cert_id(
                &sha1_hash(issuer.subject().as_raw()),
                &hash_issuer_public_key(&issuer).unwrap(),
                leaf.raw_serial(),
            ),
        );
        let start = now - SignedDuration::from_mins(5);
        let end = now + SignedDuration::from_hours(1);
        let mut single = [id, cert_status_der, time(start), der_wrap(0xa0, &time(end))].concat();
        single.extend_from_slice(&single_extra);
        let single = der_wrap(0x30, &single);

        let mut tbs_body = Vec::new();
        if let Some(v) = version {
            tbs_body.extend_from_slice(&v);
        }
        tbs_body.extend_from_slice(&der_wrap(0xa1, issuer.subject().as_raw()));
        tbs_body.extend_from_slice(&time(now));
        tbs_body.extend_from_slice(&der_wrap(0x30, &single));
        tbs_body.extend_from_slice(&tbs_extra);
        let tbs = der_wrap(tbs_tag, &tbs_body);

        let algorithm = der_wrap(
            0x30,
            &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
        );
        let signature = key.sign(&tbs).unwrap();
        let signature = der_wrap(0x03, &[vec![0], signature].concat());
        let basic = der_wrap(0x30, &[tbs, algorithm, signature].concat());
        let bytes = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_OCSP_BASIC_CONTENT),
                der_wrap(0x04, &basic),
            ]
            .concat(),
        );
        der_wrap(
            0x30,
            &[vec![0x0a, 0x01, 0], der_wrap(0xa0, &bytes)].concat(),
        )
    }

    #[test]
    fn strict_rfc6960_ocsp_version_extensions_status_and_tbs_sequence_validation() {
        let (chain, key, _) = signed_chain();
        let (_, leaf) = X509Certificate::from_der(chain[0].as_ref()).unwrap();
        let (_, issuer) = X509Certificate::from_der(chain[1].as_ref()).unwrap();

        // Explicit v1 ([0] EXPLICIT INTEGER 0) is accepted.
        let explicit_v1 = custom_signed_ocsp_response(
            &chain,
            &key,
            Some(der_wrap(0xa0, &[0x02, 0x01, 0x00])),
            vec![0x80, 0x00],
            vec![],
            vec![],
            0x30,
        );
        assert_eq!(
            parse_and_validate_ocsp_response_raw(&explicit_v1, &leaf, &issuer)
                .unwrap()
                .status,
            OcspStatus::Good
        );

        // Unknown OCSP version (v2 = INTEGER 1), non-minimal INTEGER 0, and primitive [0] fail.
        for bad_version in [
            der_wrap(0xa0, &[0x02, 0x01, 0x01]),
            der_wrap(0xa0, &[0x02, 0x02, 0x00, 0x00]),
            der_wrap(0x80, &[0x00]),
        ] {
            let raw = custom_signed_ocsp_response(
                &chain,
                &key,
                Some(bad_version),
                vec![0x80, 0x00],
                vec![],
                vec![],
                0x30,
            );
            assert!(parse_and_validate_ocsp_response_raw(&raw, &leaf, &issuer).is_err());
        }

        // Non-SEQUENCE tbsResponseData (e.g. SET 0x31) fails.
        let bad_tbs_tag =
            custom_signed_ocsp_response(&chain, &key, None, vec![0x80, 0x00], vec![], vec![], 0x31);
        assert!(parse_and_validate_ocsp_response_raw(&bad_tbs_tag, &leaf, &issuer).is_err());

        // Non-critical extension (e.g. Nonce 1.3.6.1.5.5.7.48.1.2) is accepted on both
        // ResponseData and SingleResponse.
        let nonce_oid = [
            0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02,
        ];
        let non_critical_exts = der_wrap(
            0xa1,
            &der_wrap(
                0x30,
                &der_wrap(
                    0x30,
                    &[&nonce_oid[..], &der_wrap(0x04, &[0x42; 16])].concat(),
                ),
            ),
        );
        let ok_ext = custom_signed_ocsp_response(
            &chain,
            &key,
            None,
            vec![0x80, 0x00],
            non_critical_exts.clone(),
            non_critical_exts,
            0x30,
        );
        assert!(parse_and_validate_ocsp_response_raw(&ok_ext, &leaf, &issuer).is_ok());

        // Unrecognized critical extension on ResponseData or SingleResponse must fail.
        let critical_exts = der_wrap(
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
        for (single_ext, tbs_ext) in [
            (critical_exts.clone(), vec![]),
            (vec![], critical_exts),
            // Empty Extensions sequence
            (der_wrap(0xa1, &der_wrap(0x30, &[])), vec![]),
            // Non-DER BOOLEAN 0x01
            (
                der_wrap(
                    0xa1,
                    &der_wrap(
                        0x30,
                        &der_wrap(
                            0x30,
                            &[
                                &nonce_oid[..],
                                &[0x01, 0x01, 0x01][..],
                                &der_wrap(0x04, &[0x00]),
                            ]
                            .concat(),
                        ),
                    ),
                ),
                vec![],
            ),
            // Unexpected trailing fields
            (vec![0x05, 0x00], vec![]),
            (vec![], vec![0x05, 0x00]),
        ] {
            let raw = custom_signed_ocsp_response(
                &chain,
                &key,
                None,
                vec![0x80, 0x00],
                single_ext,
                tbs_ext,
                0x30,
            );
            assert!(parse_and_validate_ocsp_response_raw(&raw, &leaf, &issuer).is_err());
        }

        // CertStatus spoofing: Universal tags 0/1/2, non-empty IMPLICIT NULL, constructed
        // good/unknown, and unknown context tags > 2 must all fail.
        for bad_status in [
            vec![0x01, 0x01, 0x00], // Universal BOOLEAN (tag 1)
            vec![0x02, 0x01, 0x00], // Universal INTEGER (tag 2)
            vec![0x80, 0x01, 0x00], // Non-empty [0] good
            vec![0xa0, 0x00],       // Constructed [0] good
            vec![0x82, 0x01, 0x00], // Non-empty [2] unknown
            vec![0xa2, 0x00],       // Constructed [2] unknown
            vec![0x81, 0x00],       // Primitive [1] revoked
            vec![0x83, 0x00],       // Unknown context tag [3]
        ] {
            let raw =
                custom_signed_ocsp_response(&chain, &key, None, bad_status, vec![], vec![], 0x30);
            assert!(parse_and_validate_ocsp_response_raw(&raw, &leaf, &issuer).is_err());
        }
    }
}
