//! Certificate wrapping, renewal logic, and subject validation.
//!
//! This module provides the [`Certificate`] type that wraps a TLS certificate
//! chain (as DER-encoded bytes) together with its private key and metadata
//! extracted from the leaf certificate (SANs, validity period, hash).
//!
//!
//! # Key concepts
//!
//! - **Renewal window**: a certificate is considered due for renewal when the remaining fraction of
//!   its total lifetime drops below a configurable ratio (default [`DEFAULT_RENEWAL_WINDOW_RATIO`]
//!   = 1/3). The emergency window is the smaller of 24 hours and the default fraction of the
//!   certificate's total lifetime, so newly issued short-lived credentials are not immediately due.
//! - **Subject qualification**: helper functions such as [`subject_qualifies_for_cert`] and
//!   [`subject_qualifies_for_public_cert`] validate domain names before attempting certificate
//!   issuance, catching common typos and misconfigurations early.
//! - **Wildcard matching**: [`match_wildcard`] implements RFC 6125 / RFC 2818 wildcard rules for
//!   certificate lookups.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use x509_parser::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::acme_client::RenewalInfo;
use crate::error::{CertError, CryptoError, Result};
use crate::ocsp::OcspStatus;

// ---------------------------------------------------------------------------
// PrivateKeyKind & CertificatePrivateKey
// ---------------------------------------------------------------------------

/// Indicates which DER format a certificate private key uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateKeyKind {
    /// PKCS#8 format (PEM tag `PRIVATE KEY`).
    Pkcs8,
    /// PKCS#1 RSA format (PEM tag `RSA PRIVATE KEY`).
    Pkcs1,
    /// SEC 1 EC format (PEM tag `EC PRIVATE KEY`).
    Sec1,
}

enum PrivateKeyInner {
    Pkcs8(Zeroizing<Vec<u8>>),
    Pkcs1(Zeroizing<Vec<u8>>),
    Sec1(Zeroizing<Vec<u8>>),
}

impl PrivateKeyInner {
    fn kind(&self) -> PrivateKeyKind {
        match self {
            Self::Pkcs8(_) => PrivateKeyKind::Pkcs8,
            Self::Pkcs1(_) => PrivateKeyKind::Pkcs1,
            Self::Sec1(_) => PrivateKeyKind::Sec1,
        }
    }

    #[cfg(test)]
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Pkcs8(der) | Self::Pkcs1(der) | Self::Sec1(der) => der.as_slice(),
        }
    }

    fn as_der(&self) -> PrivateKeyDer<'_> {
        match self {
            Self::Pkcs8(der) => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_slice())),
            Self::Pkcs1(der) => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.as_slice())),
            Self::Sec1(der) => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.as_slice())),
        }
    }

    fn to_owned_der(&self) -> PrivateKeyDer<'static> {
        match self {
            Self::Pkcs8(der) => {
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_slice().to_vec()))
            }
            Self::Pkcs1(der) => {
                PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.as_slice().to_vec()))
            }
            Self::Sec1(der) => {
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.as_slice().to_vec()))
            }
        }
    }
}

impl Zeroize for PrivateKeyInner {
    fn zeroize(&mut self) {
        match self {
            Self::Pkcs8(der) | Self::Pkcs1(der) | Self::Sec1(der) => der.zeroize(),
        }
    }
}

struct PrivateKeyMaterial {
    inner: PrivateKeyInner,
    #[cfg(test)]
    on_zeroize: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl PrivateKeyMaterial {
    fn zeroize_in_place(&mut self) {
        #[cfg(test)]
        let had_secret = !self.inner.as_bytes().is_empty();
        self.inner.zeroize();
        #[cfg(test)]
        if had_secret && let Some(observer) = self.on_zeroize.take() {
            observer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl Zeroize for PrivateKeyMaterial {
    fn zeroize(&mut self) {
        self.zeroize_in_place();
    }
}

impl Drop for PrivateKeyMaterial {
    fn drop(&mut self) {
        self.zeroize_in_place();
    }
}

/// Non-empty, format-tagged, reference-counted, zeroize-on-drop private key
/// DER storage attached to a [`Certificate`].
///
/// Construction guarantees that the stored DER buffer is non-empty and paired
/// with a supported [`PrivateKeyKind`], zeroizing rejected buffers on error.
/// `CertificatePrivateKey` does not parse or cryptographically validate the
/// ASN.1 key bytes itself; parsing and key validation happen at explicit
/// lifecycle boundaries:
///
/// - PEM decoding and key format-tag detection in [`Certificate::from_pem`] and
///   [`Certificate::from_pem_files`];
/// - cryptographic signing-key parsing when building a TLS `CertifiedKey` in
///   [`crate::handshake::cert_to_certified_key`] (via [`crate::handshake::signing_key_from_der`]);
/// - leaf public-key correspondence verification during managed certificate admission in
///   `CertManager::validate_managed_certificate`.
///
/// Cloning a [`Certificate`] or [`CertificatePrivateKey`] shares the
/// underlying handle without copying key bytes on the heap, and dropping the
/// last holder automatically zeroizes the key buffer.
#[derive(Clone)]
pub struct CertificatePrivateKey(Arc<PrivateKeyMaterial>);

impl CertificatePrivateKey {
    /// Construct non-empty, format-tagged private key storage from a
    /// [`PrivateKeyKind`] and owned DER bytes.
    ///
    /// This constructor checks only that `der` is non-empty; ASN.1 and
    /// cryptographic key parsing occur later when building a TLS signing key
    /// (see [`crate::handshake::cert_to_certified_key`]).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if `der` is empty. Any rejected
    /// buffer is zeroized before returning.
    pub fn try_new(kind: PrivateKeyKind, der: Vec<u8>) -> Result<Self> {
        Self::try_from_zeroizing(
            kind,
            Zeroizing::new(der),
            #[cfg(test)]
            None,
        )
    }

    /// Construct non-empty, format-tagged private key storage from a
    /// [`PrivateKeyDer`].
    ///
    /// This constructor checks that `key` uses a supported [`PrivateKeyDer`]
    /// variant (`Pkcs8`, `Pkcs1`, or `Sec1`) and contains non-empty bytes;
    /// ASN.1 and cryptographic key parsing occur later when building a TLS
    /// signing key (see [`crate::handshake::cert_to_certified_key`]).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if the key bytes are empty or if
    /// `key` uses an unsupported [`PrivateKeyDer`] variant.
    pub fn from_der(key: PrivateKeyDer<'_>) -> Result<Self> {
        let (kind, bytes) = match &key {
            PrivateKeyDer::Pkcs8(der) => (PrivateKeyKind::Pkcs8, der.secret_pkcs8_der()),
            PrivateKeyDer::Pkcs1(der) => (PrivateKeyKind::Pkcs1, der.secret_pkcs1_der()),
            PrivateKeyDer::Sec1(der) => (PrivateKeyKind::Sec1, der.secret_sec1_der()),
            _ => {
                return Err(
                    CryptoError::InvalidKey("unsupported private key DER format".into()).into(),
                );
            }
        };
        if bytes.is_empty() {
            return Err(CryptoError::InvalidKey("private key bytes are empty".into()).into());
        }
        Self::try_new(kind, bytes.to_vec())
    }

    fn try_from_zeroizing(
        kind: PrivateKeyKind,
        mut der: Zeroizing<Vec<u8>>,
        #[cfg(test)] on_zeroize: Option<Arc<std::sync::atomic::AtomicUsize>>,
    ) -> Result<Self> {
        if der.is_empty() {
            der.zeroize();
            #[cfg(test)]
            if let Some(observer) = on_zeroize {
                observer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            return Err(CryptoError::InvalidKey("private key bytes are empty".into()).into());
        }
        let inner = match kind {
            PrivateKeyKind::Pkcs8 => PrivateKeyInner::Pkcs8(der),
            PrivateKeyKind::Pkcs1 => PrivateKeyInner::Pkcs1(der),
            PrivateKeyKind::Sec1 => PrivateKeyInner::Sec1(der),
        };
        Ok(Self(Arc::new(PrivateKeyMaterial {
            inner,
            #[cfg(test)]
            on_zeroize,
        })))
    }

    #[cfg(test)]
    pub(crate) fn try_new_observed(
        kind: PrivateKeyKind,
        der: Vec<u8>,
        observer: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<Self> {
        Self::try_from_zeroizing(kind, Zeroizing::new(der), Some(observer))
    }

    /// Returns the DER format of this private key.
    pub fn kind(&self) -> PrivateKeyKind {
        self.0.inner.kind()
    }

    /// Borrow this key as a [`PrivateKeyDer`] without allocating or copying
    /// secret bytes.
    pub fn as_der(&self) -> PrivateKeyDer<'_> {
        self.0.inner.as_der()
    }

    /// Create an owned `'static` [`PrivateKeyDer`] copy for APIs that require
    /// ownership (such as rustls client configuration builders).
    ///
    /// Note: [`rustls::pki_types::PrivateKeyDer`] zeroizes its owned secret
    /// buffer automatically when dropped.
    pub fn to_owned_der(&self) -> PrivateKeyDer<'static> {
        self.0.inner.to_owned_der()
    }
}

impl PartialEq for CertificatePrivateKey {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.as_der() == other.as_der()
    }
}

impl Eq for CertificatePrivateKey {}

impl std::fmt::Debug for CertificatePrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificatePrivateKey")
            .field("kind", &self.kind())
            .field("der", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// The default ratio of remaining lifetime to total lifetime at which a
/// certificate is considered due for renewal.
///
/// A value of `1.0 / 3.0` means "renew when only 1/3 of the lifetime
/// remains". For a typical 90-day certificate this triggers renewal at
/// day 60 (30 days before expiration).
pub const DEFAULT_RENEWAL_WINDOW_RATIO: f64 = 1.0 / 3.0;

/// Maximum emergency renewal window, capped further by the default lifetime
/// ratio for certificates whose total validity is shorter than three days.
const EMERGENCY_RENEWAL_HOURS: i64 = 24;

// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------

/// A TLS certificate chain together with its private key and parsed metadata.
///
/// This struct stores
/// everything needed to serve the certificate over TLS and to decide when it
/// should be renewed.
///
/// Even though much of this information could be re-derived by parsing the
/// certificate, pre-extracting it onto the struct avoids repeated parsing and
/// makes lookups more efficient -- at the cost of slightly higher memory use.
///
/// Construct via [`Certificate::from_pem`] (for PEM-encoded data) or
/// [`Certificate::from_der`] (for pre-parsed DER chains).
#[derive(Clone)]
pub struct Certificate {
    /// The certificate chain as DER-encoded certificates.
    /// The first entry is the leaf certificate.
    pub cert_chain: Vec<CertificateDer<'static>>,

    /// Non-empty, format-tagged, reference-counted, zeroize-on-drop private
    /// key DER storage, or `None` when the certificate is metadata-only.
    private_key: Option<CertificatePrivateKey>,

    /// Subject names extracted from the leaf certificate (CN + SANs),
    /// lower-cased.
    pub names: Vec<String>,

    /// User-provided tags for grouping or filtering certificates.
    pub tags: Vec<String>,

    /// Whether this certificate is managed (automatically renewed) by
    /// certon.
    pub managed: bool,

    /// The unique string identifying the issuer that issued this certificate.
    pub issuer_key: String,

    /// SHA-256 hash of the full certificate chain (all DER bytes),
    /// hex-encoded.
    pub hash: String,

    /// Raw OCSP response bytes that may be stapled during the TLS handshake.
    pub ocsp_response: Option<Vec<u8>>,

    /// Parsed OCSP certificate status, set when an OCSP response is stapled.
    ///
    /// This allows the maintenance loop to inspect the revocation status
    /// without re-parsing the raw OCSP response bytes.
    pub ocsp_status: Option<OcspStatus>,

    /// The `notAfter` timestamp of the leaf certificate.
    pub not_after: Timestamp,

    /// The `notBefore` timestamp of the leaf certificate.
    pub not_before: Timestamp,

    /// ACME Renewal Information (ARI), if available from the issuer.
    ///
    /// Managed lifecycle restores the stable local choice from an issuer/leaf
    /// sidecar. It takes precedence over the ordinary renewal ratio while the
    /// emergency expiration guards still apply. A manager with `disable_ari`
    /// ignores the suggestion without erasing a shared cache's metadata.
    pub ari: Option<RenewalInfo>,
}

impl Zeroize for Certificate {
    fn zeroize(&mut self) {
        self.clear_private_key();
    }
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("names", &self.names)
            .field("hash", &self.hash)
            .field("managed", &self.managed)
            .field("issuer_key", &self.issuer_key)
            .field("tags", &self.tags)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("private_key", &self.private_key)
            .field("ocsp_status", &self.ocsp_status)
            .finish_non_exhaustive()
    }
}

impl Certificate {
    /// Construct a metadata-only [`Certificate`] without private key material
    /// or X.509 DER parsing.
    ///
    /// Use [`Certificate::from_pem`] or [`Certificate::from_der`] when loading
    /// X.509 certificates for TLS serving.
    pub fn without_private_key(
        cert_chain: Vec<CertificateDer<'static>>,
        names: Vec<String>,
        hash: String,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Self {
        Self {
            cert_chain,
            private_key: None,
            names,
            tags: Vec::new(),
            managed: false,
            issuer_key: String::new(),
            hash,
            ocsp_response: None,
            ocsp_status: None,
            not_after,
            not_before,
            ari: None,
        }
    }

    /// Returns `true` if private key material is attached to this certificate.
    pub fn has_private_key(&self) -> bool {
        self.private_key.is_some()
    }

    /// Returns a reference to the stored [`CertificatePrivateKey`], if present.
    pub fn private_key(&self) -> Option<&CertificatePrivateKey> {
        self.private_key.as_ref()
    }

    /// Returns the DER format of the attached private key, or `None` if no
    /// private key is present.
    pub fn private_key_kind(&self) -> Option<PrivateKeyKind> {
        self.private_key.as_ref().map(CertificatePrivateKey::kind)
    }

    /// Borrow the private key as a [`PrivateKeyDer`] without allocating or
    /// copying secret bytes.
    pub fn private_key_der(&self) -> Option<PrivateKeyDer<'_>> {
        self.private_key.as_ref().map(CertificatePrivateKey::as_der)
    }

    /// Create an owned `'static` [`PrivateKeyDer`] copy for APIs that require
    /// ownership (such as rustls client configuration builders).
    ///
    /// Prefer [`Certificate::private_key_der`] whenever a borrowed key suffices.
    /// Note that [`rustls::pki_types::PrivateKeyDer`] zeroizes its owned buffer
    /// automatically when dropped.
    pub fn clone_private_key_der_owned(&self) -> Option<PrivateKeyDer<'static>> {
        self.private_key
            .as_ref()
            .map(CertificatePrivateKey::to_owned_der)
    }

    /// Replace (or clear) the private key stored on this certificate after
    /// checking that `key` uses a supported [`PrivateKeyDer`] format and
    /// contains non-empty bytes.
    ///
    /// Does not parse the ASN.1 key structure; cryptographic key parsing occurs
    /// when converting the certificate into a TLS signing key (see
    /// [`crate::handshake::cert_to_certified_key`]). If `key` is rejected (for
    /// example empty DER bytes or an unsupported variant), the existing private
    /// key on `self` is left unchanged and an error is returned. When replacing
    /// an existing uniquely owned key, the old key material is zeroized
    /// immediately.
    pub fn set_private_key(&mut self, key: Option<PrivateKeyDer<'_>>) -> Result<()> {
        let next = key.map(CertificatePrivateKey::from_der).transpose()?;
        self.clear_private_key();
        self.private_key = next;
        Ok(())
    }

    /// Replace the stored [`CertificatePrivateKey`] handle directly without
    /// copying key bytes, returning the previous handle if present.
    pub fn replace_private_key(
        &mut self,
        key: Option<CertificatePrivateKey>,
    ) -> Option<CertificatePrivateKey> {
        std::mem::replace(&mut self.private_key, key)
    }

    /// Remove and return the stored [`CertificatePrivateKey`] handle without
    /// copying key bytes.
    pub fn take_private_key(&mut self) -> Option<CertificatePrivateKey> {
        self.private_key.take()
    }

    /// Clear the private key from this certificate, zeroizing the underlying
    /// buffer immediately if this [`Certificate`] is the sole holder.
    pub fn clear_private_key(&mut self) {
        if let Some(mut key) = self.private_key.take() {
            if let Some(material) = Arc::get_mut(&mut key.0) {
                material.zeroize();
            }
            drop(key);
        }
    }
    /// Returns `true` if the certificate struct has no certificate data.
    pub fn is_empty(&self) -> bool {
        self.cert_chain.is_empty()
    }

    /// Returns the hex-encoded SHA-256 hash of the certificate chain.
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// Returns `true` if the certificate has expired (its `notAfter` time,
    /// adjusted for ASN.1 second-resolution, is in the past).
    pub fn expired(&self) -> bool {
        Timestamp::now() > expires_at(self.not_after)
    }

    /// Returns the total lifetime of the certificate (from `notBefore` to
    /// `notAfter`).
    pub fn lifetime(&self) -> SignedDuration {
        self.not_after.duration_since(self.not_before)
    }

    /// Returns `true` if the certificate needs to be renewed.
    ///
    /// A valid ARI window uses its stable local selected time, in place of the
    /// ordinary lifetime ratio. Without usable ARI, `renewal_window_ratio` is
    /// the fraction of lifetime that should remain when renewal starts (pass
    /// `0.0` for [`DEFAULT_RENEWAL_WINDOW_RATIO`]). Emergency renewal uses the
    /// smaller of 24 hours and the default lifetime fraction (1/3), independent
    /// of the configured ratio. Expiration and the final 1/50 of the lifetime
    /// remain safety fallbacks; invalid validity intervals also need repair.
    /// These guards override ARI. Managers with [`crate::Policy::disable_ari`]
    /// ignore ARI even when another manager shares their cache.
    pub fn needs_renewal(&self, renewal_window_ratio: f64) -> bool {
        self.needs_renewal_with_ari(renewal_window_ratio, true)
    }

    pub(crate) fn needs_renewal_with_ari(&self, renewal_window_ratio: f64, use_ari: bool) -> bool {
        self.needs_renewal_with_ari_info(self.ari.as_ref(), renewal_window_ratio, use_ari)
    }

    pub(crate) fn needs_renewal_with_ari_info(
        &self,
        ari: Option<&crate::RenewalInfo>,
        renewal_window_ratio: f64,
        use_ari: bool,
    ) -> bool {
        self.needs_renewal_at_with_ari(ari, renewal_window_ratio, use_ari, Timestamp::now())
    }

    #[cfg(test)]
    fn needs_renewal_at(&self, renewal_window_ratio: f64, use_ari: bool, now: Timestamp) -> bool {
        self.needs_renewal_at_with_ari(self.ari.as_ref(), renewal_window_ratio, use_ari, now)
    }

    fn needs_renewal_at_with_ari(
        &self,
        ari: Option<&crate::RenewalInfo>,
        renewal_window_ratio: f64,
        use_ari: bool,
        now: Timestamp,
    ) -> bool {
        let lifetime = self.lifetime();
        if lifetime <= SignedDuration::ZERO
            || self.not_before > now
            || now > expires_at(self.not_after)
        {
            return true;
        }

        // Keep the existing safety override, but never start it before the
        // default renewal window merely because the entire lifetime is short.
        let default_window = SignedDuration::from_secs(
            (lifetime.as_secs() as f64 * DEFAULT_RENEWAL_WINDOW_RATIO) as i64,
        );
        let emergency_window =
            SignedDuration::from_hours(EMERGENCY_RENEWAL_HOURS).min(default_window);
        let remaining = expires_at(self.not_after).duration_since(now);
        if remaining < emergency_window {
            return true;
        }

        // Also check an extremely tight ratio (1/50 of lifetime) as an
        // additional safety net for emergency renewal.
        if currently_in_renewal_window_at(self.not_before, self.not_after, 1.0 / 50.0, now) {
            return true;
        }

        if use_ari && let Some(time) = ari.and_then(|info| crate::ari::selected_time(self, info)) {
            return now >= time;
        }
        currently_in_renewal_window_at(self.not_before, self.not_after, renewal_window_ratio, now)
    }

    /// Returns `true` if `tag` is present in [`Certificate::tags`].
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    /// Construct a [`Certificate`] from PEM-encoded certificate and key data.
    ///
    /// The certificate PEM may contain multiple `CERTIFICATE` blocks (a
    /// chain). The key PEM must contain exactly one private key block.
    ///
    /// The leaf (first) certificate is parsed with `x509-parser` to extract
    /// subject names, validity period, and to compute the chain hash.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM data is malformed, contains no
    /// certificates, or the leaf certificate cannot be parsed.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let cert_pem_str = std::str::from_utf8(cert_pem).map_err(|e| {
            CryptoError::InvalidCertificate(format!("cert PEM is not valid UTF-8: {e}"))
        })?;
        let key_pem_str = std::str::from_utf8(key_pem)
            .map_err(|e| CryptoError::InvalidKey(format!("key PEM is not valid UTF-8: {e}")))?;

        // Parse certificate chain from PEM.
        let cert_ders = parse_cert_chain_from_pem(cert_pem_str)?;
        if cert_ders.is_empty() {
            return Err(CryptoError::InvalidCertificate(
                "no certificates found in PEM data".into(),
            )
            .into());
        }

        // Decode the private key PEM block into non-empty, format-tagged zeroizing storage.
        let private_key = parse_private_key_from_pem(key_pem_str)?;

        Self::from_der_with_stored_key(cert_ders, Some(private_key))
    }

    /// Create a [`Certificate`] from PEM file paths (cert file + key file).
    ///
    /// Reads both files from disk and parses them as PEM. This is a
    /// convenience wrapper around [`Certificate::from_pem`] for loading
    /// unmanaged (user-provided) certificates.
    ///
    /// # Errors
    ///
    /// Returns an error if either file cannot be read or contains invalid
    /// PEM data.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let cert_pem = std::fs::read(cert_path).map_err(|e| {
            CryptoError::InvalidCertificate(format!(
                "failed to read certificate file {}: {e}",
                cert_path.display()
            ))
        })?;
        let key_pem = Zeroizing::new(std::fs::read(key_path).map_err(|e| {
            CryptoError::InvalidKey(format!(
                "failed to read key file {}: {e}",
                key_path.display()
            ))
        })?);
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Attach an OCSP response to this certificate, returning the modified
    /// certificate.
    ///
    /// This is useful for attaching a pre-fetched OCSP staple to an
    /// unmanaged certificate before caching it.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let cert = Certificate::from_pem(cert_pem, key_pem)?
    ///     .with_ocsp(ocsp_response_bytes);
    /// ```
    pub fn with_ocsp(mut self, ocsp_response: Vec<u8>) -> Self {
        self.ocsp_response = Some(ocsp_response);
        self
    }

    /// Construct a [`Certificate`] from DER-encoded certificate chain bytes
    /// and an optional private key, without parsing PEM.
    ///
    /// This is useful when certificates are loaded from storage where the DER
    /// bytes and metadata are already available.
    pub fn from_der(
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: Option<PrivateKeyDer<'_>>,
    ) -> Result<Self> {
        let private_key = private_key
            .map(CertificatePrivateKey::from_der)
            .transpose()?;
        Self::from_der_with_stored_key(cert_chain, private_key)
    }

    fn from_der_with_stored_key(
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: Option<CertificatePrivateKey>,
    ) -> Result<Self> {
        if cert_chain.is_empty() {
            return Err(
                CryptoError::InvalidCertificate("certificate chain is empty".into()).into(),
            );
        }

        let leaf_der = cert_chain[0].as_ref();
        let (_, leaf) = X509Certificate::from_der(leaf_der).map_err(|e| {
            CryptoError::InvalidCertificate(format!("failed to parse leaf certificate: {e}"))
        })?;

        let names = extract_names(&leaf)?;
        let not_before = asn1_time_to_timestamp(leaf.validity().not_before)?;
        let not_after = asn1_time_to_timestamp(leaf.validity().not_after)?;
        let hash = hash_certificate_chain(&cert_chain);

        Ok(Certificate {
            cert_chain,
            private_key,
            names,
            tags: Vec::new(),
            managed: false,
            issuer_key: String::new(),
            hash,
            ocsp_response: None,
            ocsp_status: None,
            not_after,
            not_before,
            ari: None,
        })
    }
}

// ---------------------------------------------------------------------------
// reload_managed_certificate
// ---------------------------------------------------------------------------

/// Reload a managed certificate from storage, replacing the old version in
/// cache.
///
/// This function loads the certificate PEM and private key PEM from storage
/// using the standard key paths for the given `issuer_key` and `domain`,
/// parses them into a [`Certificate`], marks it as managed, and replaces
/// an existing certificate only when the replacement covers all its actual
/// DNS/IP SANs. Partial replacements keep the old entry for its other names.
///
/// This is useful after an external renewal (e.g. by another cluster node)
/// has written a new certificate to shared storage.
///
/// # Errors
///
/// Returns an error if the certificate or key cannot be loaded from storage,
/// if the PEM data is invalid, if the actual SANs do not cover `domain`, if
/// the private key does not match the leaf, if the certificate is outside its
/// validity period, or if a required Must-Staple response is unavailable. Invalid
/// replacements leave the existing cached certificate intact. Persisted
/// revocation intent still quarantines its matching cached leaf, including
/// when the replacement's private key or identity would otherwise be rejected.
pub async fn reload_managed_certificate(
    cache: &crate::cache::CertCache,
    storage: &dyn crate::storage::Storage,
    domain: &str,
    issuer_key: &str,
) -> Result<()> {
    let resource = crate::storage::load_certificate(storage, issuer_key, domain).await?;
    let cert = Certificate::from_pem(&resource.certificate_pem, &resource.private_key_pem)?;
    if let Some(leaf_hash) = crate::storage::certificate_leaf_hash(&cert)
        && crate::storage::load_revocation(storage, &leaf_hash)
            .await?
            .is_some()
    {
        cache.deny_revoked_certificate(&leaf_hash).await;
        return Err(crate::error::CertError::Revoked(format!(
            "{domain}: persisted revocation intent"
        ))
        .into());
    }
    if cert.not_before > Timestamp::now() {
        return Err(crate::error::CertError::NotYetValid(domain.to_owned()).into());
    }
    if cert.expired() {
        return Err(crate::error::CertError::Expired(domain.to_owned()).into());
    }
    // This helper historically addressed OCSP by the PEM's first name, which
    // can be its CN. Preserve that lookup without using it to authorize TLS.
    let ocsp_lookup_names = cert.names.clone();
    let mut cert =
        crate::manager::CertManager::validate_managed_certificate(cert, domain, issuer_key)?;
    crate::ari::attach_cached(storage, cache, &mut cert, false).await;
    if crate::ocsp::requires_ocsp_staple(&cert)? {
        let canonical_names = std::mem::replace(&mut cert.names, ocsp_lookup_names);
        let result =
            crate::ocsp::staple_ocsp(storage, &mut cert, &crate::ocsp::OcspConfig::default()).await;
        cert.names = canonical_names;
        result?;
    }

    // Find the existing certificate in the cache for replacement.
    let existing = cache.get_by_name(domain).await;
    match existing {
        Some(old_cert) if crate::manager::CertManager::covers_certificate(&cert, &old_cert) => {
            cache.replace_managed(&old_cert.hash, cert, domain).await?;
        }
        _ => {
            // Keep an overlapping old leaf if it still supplies other SANs.
            // Invalid input has already been rejected before either mutation.
            cache.add_managed(cert, domain).await?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Storage-based renewal check
// ---------------------------------------------------------------------------

/// Check whether a managed certificate stored in `storage` needs renewal.
///
/// Loads the complete resource through the storage format adapter for the
/// given `issuer_key` and `domain`, parses the leaf, and delegates to
/// [`Certificate::needs_renewal`].
///
/// Returns `Ok(true)` if the certificate needs renewal (or if it cannot be
/// loaded / parsed, in which case obtaining a fresh one is the right thing
/// to do). Returns `Ok(false)` if the certificate is still valid and does
/// not yet require renewal.
pub async fn managed_cert_in_storage_needs_renewal(
    storage: &dyn crate::storage::Storage,
    domain: &str,
    issuer_key: &str,
    renewal_window_ratio: f64,
) -> Result<bool> {
    let resource = match crate::storage::load_certificate(storage, issuer_key, domain).await {
        Ok(resource) => resource,
        Err(_) => return Ok(true), // preserve the helper's documented retry policy
    };
    let mut cert = match Certificate::from_pem(&resource.certificate_pem, &resource.private_key_pem)
    {
        Ok(cert) => cert,
        Err(_) => return Ok(true),
    };
    cert.issuer_key = issuer_key.to_owned();
    crate::ari::attach(storage, &mut cert, false).await;

    Ok(cert.needs_renewal(renewal_window_ratio))
}

// ---------------------------------------------------------------------------
// Renewal window logic
// ---------------------------------------------------------------------------

/// Returns `true` if the current time is within (or past) the renewal window.
///
/// The renewal window is computed as the last `renewal_window_ratio` fraction
/// of the certificate's total lifetime. For example, with a ratio of `1/3`,
/// a 90-day certificate would enter the renewal window at day 60.
///
/// If `renewal_window_ratio` is non-positive, non-finite, or greater than one, the
/// [`DEFAULT_RENEWAL_WINDOW_RATIO`] is used.
pub fn currently_in_renewal_window(
    not_before: Timestamp,
    not_after: Timestamp,
    renewal_window_ratio: f64,
) -> bool {
    currently_in_renewal_window_at(
        not_before,
        not_after,
        renewal_window_ratio,
        Timestamp::now(),
    )
}

fn currently_in_renewal_window_at(
    not_before: Timestamp,
    not_after: Timestamp,
    renewal_window_ratio: f64,
    now: Timestamp,
) -> bool {
    let lifetime = not_after.duration_since(not_before);
    if lifetime.as_secs() <= 0 {
        return false;
    }

    let ratio = if !renewal_window_ratio.is_finite()
        || renewal_window_ratio <= 0.0
        || renewal_window_ratio > 1.0
    {
        DEFAULT_RENEWAL_WINDOW_RATIO
    } else {
        renewal_window_ratio
    };

    let renewal_window_secs = (lifetime.as_secs() as f64 * ratio) as i64;
    let renewal_window = SignedDuration::from_secs(renewal_window_secs);
    let renewal_start = not_after - renewal_window;

    now > renewal_start
}

// ---------------------------------------------------------------------------
// Expiration helper
// ---------------------------------------------------------------------------

/// Returns the effective expiration time for a certificate, accounting for
/// the 1-second resolution of ASN.1 UTCTime / GeneralizedTime.
///
/// The extra fraction of a second of validity beyond
/// `not_after` is included by truncating to the second and adding one
/// second.
fn expires_at(not_after: Timestamp) -> Timestamp {
    // Truncate sub-second precision, then add 1 second (saturating at the
    // maximum representable timestamp, Timestamp::MAX).
    let truncated =
        Timestamp::from_second(not_after.as_nanosecond().div_euclid(1_000_000_000) as i64)
            .unwrap_or(not_after);
    truncated
        .checked_add(SignedDuration::from_secs(1))
        .unwrap_or(Timestamp::MAX)
}

// ---------------------------------------------------------------------------
// Subject qualification
// ---------------------------------------------------------------------------

/// Returns `true` if `subject` looks like it could be a valid certificate
/// subject name.
///
/// Requirements:
/// - Must not be empty.
/// - Must not start or end with a dot.
/// - If it contains a wildcard `*`, it must be a left-most label (`*.` prefix) or exactly `"*"`.
/// - Must not contain common special characters that indicate a typo or misconfiguration.
pub fn subject_qualifies_for_cert(subject: &str) -> bool {
    let trimmed = subject.trim();
    if trimmed.is_empty() {
        return false;
    }

    if subject.starts_with('.') || subject.ends_with('.') {
        return false;
    }

    // Wildcard must be left-most label or exactly "*".
    if subject.contains('*') && !subject.starts_with("*.") && subject != "*" {
        return false;
    }

    // Must not contain common accidental special characters.
    const BAD_CHARS: &str = "()[]{}<> \t\n\"\\!@#$%^&|;'+=";
    !subject.chars().any(|c| BAD_CHARS.contains(c))
}

/// Returns `true` if the subject name appears eligible for a certificate
/// from a public CA such as Let's Encrypt.
///
/// This adds extra checks on top of [`subject_qualifies_for_cert`]:
/// - The subject must not be an internal/loopback address or name.
/// - Wildcard domains must have exactly one wildcard label on the left, with at least 3 labels
///   total (e.g. `*.example.com`).
pub fn subject_qualifies_for_public_cert(subject: &str) -> bool {
    if !subject_qualifies_for_cert(subject) {
        return false;
    }

    if subject_is_internal(subject) {
        return false;
    }

    // Wildcard rules for public CAs (CABF).
    if subject.contains('*') {
        let star_count = subject.matches('*').count();
        let dot_count = subject.matches('.').count();
        if star_count != 1 || dot_count <= 1 || subject.len() <= 2 || !subject.starts_with("*.") {
            return false;
        }
    }

    true
}

/// Returns `true` if `subject` is an IP address (either IPv4 or IPv6).
///
/// This is useful for determining whether a SAN should be added as an IP
/// address SAN rather than a DNS name SAN in a CSR.
pub fn subject_is_ip(subject: &str) -> bool {
    subject.parse::<IpAddr>().is_ok()
}

/// Returns `true` if `subject` is an internal-facing hostname or address
/// that cannot receive a certificate from a public CA.
///
/// Specifically, this returns `true` for:
/// - `"localhost"` and subdomains of `.localhost`
/// - Names ending in `.local`, `.internal`, or `.home.arpa`
/// - Loopback addresses (`127.0.0.0/8`, `::1`)
/// - Private/link-local IP addresses (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fe80::/10`,
///   `fc00::/7`)
pub fn subject_is_internal(subject: &str) -> bool {
    let subj = host_only(subject).to_lowercase();
    let subj = subj.trim_end_matches('.');

    subj == "localhost"
        || subj.ends_with(".localhost")
        || subj.ends_with(".local")
        || subj.ends_with(".internal")
        || subj.ends_with(".home.arpa")
        || is_internal_ip(subj)
}

/// Returns `true` if `ip` belongs to a private, loopback, link-local, or
/// unspecified network, canonicalizing IPv4-mapped IPv6 addresses first.
pub(crate) fn is_internal_ip_addr(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()             // 127.0.0.0/8
                || v4.is_unspecified()    // 0.0.0.0
                || v4.is_private()        // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local() // 169.254/16
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()             // ::1
                || v6.is_unspecified()    // ::
                // Check for link-local (fe80::/10).
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                // Check for unique local (fc00::/7).
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Returns `true` if `addr` parses as an IP address that belongs to a
/// private or loopback network.
fn is_internal_ip(addr: &str) -> bool {
    let host = host_only(addr);
    let ip: IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(_) => return false,
    };

    is_internal_ip_addr(ip)
}

/// Extracts only the host part from a potential `host:port` string.
fn host_only(hostport: &str) -> &str {
    // Handle IPv6 bracket notation: [::1]:8080
    if hostport.starts_with('[')
        && let Some(end) = hostport.find(']')
    {
        return &hostport[1..end];
    }
    // If there are multiple colons, it is likely a bare IPv6 address (not
    // bracket-wrapped), so do not attempt host:port splitting.
    if hostport.matches(':').count() > 1 {
        return hostport;
    }
    // Handle host:port (exactly one colon).
    if let Some(colon_pos) = hostport.rfind(':') {
        let after = &hostport[colon_pos + 1..];
        if !after.is_empty() && after.chars().all(|c| c.is_ascii_digit()) {
            return &hostport[..colon_pos];
        }
    }
    hostport
}

// ---------------------------------------------------------------------------
// Wildcard matching
// ---------------------------------------------------------------------------

/// Returns `true` if `subject` (a candidate DNS name) matches `wildcard`
/// (a reference DNS name), using DNS wildcard matching logic.
///
/// Matching is case-insensitive and follows RFC 6125 / RFC 2818 rules:
/// a `*` in the wildcard replaces exactly one label in the subject.
pub fn match_wildcard(subject: &str, wildcard: &str) -> bool {
    let subject = subject.to_lowercase();
    let wildcard = wildcard.to_lowercase();

    if subject == wildcard {
        return true;
    }

    let Some(suffix) = wildcard.strip_prefix("*.") else {
        return false;
    };
    if suffix.contains('*') || suffix.split('.').any(str::is_empty) {
        return false;
    }
    subject
        .split_once('.')
        .is_some_and(|(label, rest)| !label.is_empty() && !label.contains('*') && rest == suffix)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Parse all `CERTIFICATE` PEM blocks from a PEM bundle and return them as
/// owned `CertificateDer` values.
fn parse_cert_chain_from_pem(pem_str: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pems: Vec<::pem::Pem> = ::pem::parse_many(pem_str)
        .map_err(|e| CryptoError::InvalidCertificate(format!("failed to parse PEM bundle: {e}")))?;

    let certs: Vec<CertificateDer<'static>> = pems
        .into_iter()
        .filter(|p: &::pem::Pem| p.tag() == "CERTIFICATE")
        .map(|p: ::pem::Pem| CertificateDer::from(p.into_contents()))
        .collect();

    if certs.is_empty() {
        return Err(
            CryptoError::InvalidCertificate("no certificates found in PEM data".into()).into(),
        );
    }

    Ok(certs)
}

/// Decode a private key PEM block into non-empty, format-tagged zeroizing key storage.
///
/// Recognises `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1), and
/// `EC PRIVATE KEY` (SEC 1) tags.
fn parse_private_key_from_pem(pem_str: &str) -> Result<CertificatePrivateKey> {
    parse_private_key_from_pem_inner(
        pem_str,
        #[cfg(test)]
        None,
    )
}

fn parse_private_key_from_pem_inner(
    pem_str: &str,
    #[cfg(test)] on_zeroize: Option<Arc<std::sync::atomic::AtomicUsize>>,
) -> Result<CertificatePrivateKey> {
    let parsed = ::pem::parse(pem_str)
        .map_err(|e| CryptoError::InvalidKey(format!("failed to parse key PEM: {e}")))?;

    let tag = parsed.tag().to_owned();
    let mut der = Zeroizing::new(parsed.into_contents());

    let kind = match tag.as_str() {
        "PRIVATE KEY" | "ED25519 PRIVATE KEY" => PrivateKeyKind::Pkcs8,
        "RSA PRIVATE KEY" => PrivateKeyKind::Pkcs1,
        "EC PRIVATE KEY" => PrivateKeyKind::Sec1,
        other if other.ends_with("PRIVATE KEY") => PrivateKeyKind::Pkcs8,
        _ => {
            der.zeroize();
            #[cfg(test)]
            if let Some(observer) = on_zeroize {
                observer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            return Err(CryptoError::InvalidKey(format!(
                "unsupported PEM tag for private key: {tag}"
            ))
            .into());
        }
    };

    CertificatePrivateKey::try_from_zeroizing(
        kind,
        der,
        #[cfg(test)]
        on_zeroize,
    )
}

/// Extract subject names from an X.509 certificate.
///
/// Names are collected from:
/// 1. The Subject CN (Common Name), if non-empty.
/// 2. The Subject Alternative Name (SAN) extension — DNS names, IP addresses, email addresses, and
///    URIs.
///
/// All names are lower-cased. Duplicates of the CN are skipped.
fn extract_names(cert: &X509Certificate<'_>) -> Result<Vec<String>> {
    let mut names = Vec::new();

    // Extract Common Name from the subject.
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(|s| s.to_lowercase());

    if let Some(ref cn) = cn
        && !cn.is_empty()
    {
        names.push(cn.clone());
    }

    // Extract SANs.
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            let san_str = match name {
                GeneralName::DNSName(dns) => Some(dns.to_lowercase()),
                GeneralName::IPAddress(ip_bytes) => {
                    // ip_bytes is a 4-byte (IPv4) or 16-byte (IPv6) slice.
                    parse_ip_from_bytes(ip_bytes).map(|ip| ip.to_string().to_lowercase())
                }
                GeneralName::RFC822Name(email) => Some(email.to_lowercase()),
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            };

            if let Some(san) = san_str {
                // Skip if it duplicates the CN.
                let dominated_by_cn = cn.as_ref() == Some(&san);
                if !dominated_by_cn && !san.is_empty() {
                    names.push(san);
                }
            }
        }
    }

    if names.is_empty() {
        return Err(
            CertError::InvalidDomain("certificate has no names (no CN or SANs)".into()).into(),
        );
    }

    Ok(names)
}

/// Extract subject names from a DER-encoded certificate without requiring
/// the full [`Certificate`] struct.
///
/// This is a lightweight convenience for callers that only need the SANs
/// (e.g. OCSP responder override matching).
pub fn extract_names_from_der(cert_der: &[u8]) -> Result<Vec<String>> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        CryptoError::InvalidCertificate(format!("failed to parse certificate: {e}"))
    })?;
    extract_names(&cert)
}

/// Parse an IP address from a SAN IP address byte slice.
fn parse_ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let octets: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::V4(std::net::Ipv4Addr::from(octets)))
        }
        16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Maximum RFC 5280 GeneralizedTime (`99991231235959Z`, used by Section 4.1.2.5
/// for certificates without a well-defined expiration date). `jiff::Timestamp::MAX`
/// stops ~26 hours earlier (`9999-12-30T22:00:00.999999999Z`) to leave room for
/// maximum positive UTC offsets, so clamp the final hours of year 9999.
pub(crate) const MAX_X509_EPOCH_SECS: i64 = 253_402_300_799;

/// Convert an `x509_parser::time::ASN1Time` into a `jiff::Timestamp`.
pub(crate) fn asn1_time_to_timestamp(t: x509_parser::time::ASN1Time) -> Result<Timestamp> {
    let epoch_secs = t.timestamp();
    let clamped = if epoch_secs <= MAX_X509_EPOCH_SECS {
        epoch_secs.min(Timestamp::MAX.as_second())
    } else {
        epoch_secs
    };
    Timestamp::from_second(clamped).map_err(|_| {
        CryptoError::InvalidCertificate(format!(
            "failed to convert ASN.1 time (epoch {epoch_secs}) to Timestamp"
        ))
        .into()
    })
}

/// Compute the SHA-256 hash of the entire certificate chain (all DER bytes
/// concatenated) and return it as a lowercase hex string.
///
/// This hash serves as a unique, stable identifier for the certificate chain
/// and is used as the primary key in the certificate cache.
pub fn hash_certificate_chain(chain: &[CertificateDer<'_>]) -> String {
    let digest = crate::crypto::sha256_chunks(chain.iter().map(|c| c.as_ref()));
    crate::crypto::hex_encode(&digest)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod short_lifetime_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // -- subject_qualifies_for_cert -----------------------------------------

    #[test]
    fn qualifies_normal_domain() {
        assert!(subject_qualifies_for_cert("example.com"));
    }

    #[test]
    fn qualifies_wildcard_domain() {
        assert!(subject_qualifies_for_cert("*.example.com"));
    }

    #[test]
    fn qualifies_bare_wildcard() {
        assert!(subject_qualifies_for_cert("*"));
    }

    #[test]
    fn does_not_qualify_empty() {
        assert!(!subject_qualifies_for_cert(""));
        assert!(!subject_qualifies_for_cert("   "));
    }

    #[test]
    fn does_not_qualify_leading_dot() {
        assert!(!subject_qualifies_for_cert(".example.com"));
    }

    #[test]
    fn does_not_qualify_trailing_dot() {
        assert!(!subject_qualifies_for_cert("example.com."));
    }

    #[test]
    fn does_not_qualify_middle_wildcard() {
        assert!(!subject_qualifies_for_cert("ex*ample.com"));
        assert!(!subject_qualifies_for_cert("example.*.com"));
    }

    #[test]
    fn does_not_qualify_special_chars() {
        assert!(!subject_qualifies_for_cert("exam ple.com"));
        assert!(!subject_qualifies_for_cert("exam[ple].com"));
    }

    // -- subject_qualifies_for_public_cert ----------------------------------

    #[test]
    fn public_cert_normal_domain() {
        assert!(subject_qualifies_for_public_cert("example.com"));
    }

    #[test]
    fn public_cert_wildcard_valid() {
        assert!(subject_qualifies_for_public_cert("*.example.com"));
    }

    #[test]
    fn public_cert_rejects_localhost() {
        assert!(!subject_qualifies_for_public_cert("localhost"));
    }

    #[test]
    fn public_cert_rejects_internal_domain() {
        assert!(!subject_qualifies_for_public_cert("myapp.local"));
    }

    #[test]
    fn public_cert_rejects_loopback() {
        assert!(!subject_qualifies_for_public_cert("127.0.0.1"));
    }

    #[test]
    fn public_cert_rejects_private_ip() {
        assert!(!subject_qualifies_for_public_cert("192.168.1.1"));
        assert!(!subject_qualifies_for_public_cert("10.0.0.1"));
    }

    #[test]
    fn public_cert_rejects_wildcard_too_few_labels() {
        // *.com has only 2 labels but dot_count == 1 which is <= 1
        assert!(!subject_qualifies_for_public_cert("*.com"));
    }

    // -- subject_is_ip ------------------------------------------------------

    #[test]
    fn is_ip_v4() {
        assert!(subject_is_ip("192.168.1.1"));
    }

    #[test]
    fn is_ip_v6() {
        assert!(subject_is_ip("::1"));
    }

    #[test]
    fn is_not_ip() {
        assert!(!subject_is_ip("example.com"));
    }

    // -- subject_is_internal ------------------------------------------------

    #[test]
    fn internal_localhost() {
        assert!(subject_is_internal("localhost"));
        assert!(subject_is_internal("LOCALHOST"));
    }

    #[test]
    fn internal_localhost_subdomain() {
        assert!(subject_is_internal("foo.localhost"));
    }

    #[test]
    fn internal_dot_local() {
        assert!(subject_is_internal("myhost.local"));
    }

    #[test]
    fn internal_dot_internal() {
        assert!(subject_is_internal("myhost.internal"));
    }

    #[test]
    fn internal_home_arpa() {
        assert!(subject_is_internal("myhost.home.arpa"));
    }

    #[test]
    fn internal_loopback_ip() {
        assert!(subject_is_internal("127.0.0.1"));
    }

    #[test]
    fn internal_private_ip() {
        assert!(subject_is_internal("10.0.0.1"));
        assert!(subject_is_internal("172.16.0.1"));
        assert!(subject_is_internal("192.168.0.1"));
    }

    #[test]
    fn not_internal_public_domain() {
        assert!(!subject_is_internal("example.com"));
    }

    #[test]
    fn internal_ipv4_mapped_ipv6() {
        assert!(is_internal_ip("::ffff:127.0.0.1"));
        assert!(is_internal_ip("::ffff:10.0.0.1"));
        assert!(is_internal_ip("::ffff:169.254.169.254"));
        assert!(is_internal_ip("::ffff:192.168.1.1"));
        assert!(is_internal_ip("[::ffff:127.0.0.1]:443"));
        assert!(subject_is_internal("::ffff:127.0.0.1"));
        assert!(!subject_qualifies_for_public_cert("::ffff:127.0.0.1"));
        assert!(!is_internal_ip("::ffff:8.8.8.8"));
    }

    #[test]
    fn not_internal_public_ip() {
        assert!(!subject_is_internal("8.8.8.8"));
    }

    // -- match_wildcard -----------------------------------------------------

    #[test]
    fn wildcard_match_basic() {
        assert!(match_wildcard("foo.example.com", "*.example.com"));
    }

    #[test]
    fn wildcard_exact_match() {
        assert!(match_wildcard("example.com", "example.com"));
    }

    #[test]
    fn wildcard_no_match_different_domain() {
        assert!(!match_wildcard("foo.other.com", "*.example.com"));
    }

    #[test]
    fn wildcard_no_match_sub_sub() {
        // *.example.com should not match sub.sub.example.com
        assert!(!match_wildcard("sub.sub.example.com", "*.example.com"));
    }

    #[test]
    fn wildcard_case_insensitive() {
        assert!(match_wildcard("FOO.Example.COM", "*.example.com"));
    }

    #[test]
    fn wildcard_no_star_no_match() {
        assert!(!match_wildcard("foo.example.com", "example.com"));
    }

    // -- currently_in_renewal_window ----------------------------------------

    #[test]
    fn renewal_window_expired_cert() {
        let not_before = Timestamp::now() - SignedDuration::from_hours(100 * 24);
        let not_after = Timestamp::now() - SignedDuration::from_hours(24);
        assert!(currently_in_renewal_window(
            not_before,
            not_after,
            DEFAULT_RENEWAL_WINDOW_RATIO
        ));
    }

    #[test]
    fn renewal_window_fresh_cert() {
        let not_before = Timestamp::now() - SignedDuration::from_hours(24);
        let not_after = Timestamp::now() + SignedDuration::from_hours(89 * 24);
        assert!(!currently_in_renewal_window(
            not_before,
            not_after,
            DEFAULT_RENEWAL_WINDOW_RATIO
        ));
    }

    #[test]
    fn renewal_window_due_cert() {
        // 90-day cert with 20 days remaining -> in the 1/3 window (30 days).
        let not_before = Timestamp::now() - SignedDuration::from_hours(70 * 24);
        let not_after = Timestamp::now() + SignedDuration::from_hours(20 * 24);
        assert!(currently_in_renewal_window(
            not_before,
            not_after,
            DEFAULT_RENEWAL_WINDOW_RATIO
        ));
    }

    #[test]
    fn renewal_window_zero_ratio_uses_default() {
        let not_before = Timestamp::now() - SignedDuration::from_hours(70 * 24);
        let not_after = Timestamp::now() + SignedDuration::from_hours(20 * 24);
        assert!(currently_in_renewal_window(not_before, not_after, 0.0));
    }

    // -- hash_certificate_chain ---------------------------------------------

    #[test]
    fn hash_chain_deterministic() {
        let certs = vec![
            CertificateDer::from(vec![1u8, 2, 3]),
            CertificateDer::from(vec![4u8, 5, 6]),
        ];
        let h1 = hash_certificate_chain(&certs);
        let h2 = hash_certificate_chain(&certs);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256 hex = 64 chars
    }

    #[test]
    fn hash_chain_different_data() {
        let c1 = vec![CertificateDer::from(vec![1u8, 2, 3])];
        let c2 = vec![CertificateDer::from(vec![4u8, 5, 6])];
        assert_ne!(hash_certificate_chain(&c1), hash_certificate_chain(&c2));
    }

    // -- host_only ----------------------------------------------------------

    #[test]
    fn host_only_with_port() {
        assert_eq!(host_only("example.com:443"), "example.com");
    }

    #[test]
    fn host_only_without_port() {
        assert_eq!(host_only("example.com"), "example.com");
    }

    #[test]
    fn host_only_ipv6_bracket() {
        assert_eq!(host_only("[::1]:8080"), "::1");
    }

    #[test]
    fn host_only_bare_ipv6() {
        assert_eq!(host_only("::1"), "::1");
    }

    // -- expires_at ---------------------------------------------------------

    #[test]
    fn expires_at_adds_one_second() {
        let t = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
        let exp = expires_at(t);
        assert_eq!(exp.duration_since(t), SignedDuration::from_secs(1));
    }

    #[test]
    fn expires_at_saturates_at_max_date_limit() {
        // RFC 5280 99991231235959Z (253_402_300_799) clamps to Timestamp::MAX's whole second.
        let rfc5280_no_expiry = asn1_time_to_timestamp(
            x509_parser::time::ASN1Time::from_timestamp(253_402_300_799).unwrap(),
        )
        .unwrap();
        let max_second = Timestamp::from_second(Timestamp::MAX.as_second()).unwrap();
        assert_eq!(rfc5280_no_expiry, max_second);
        let exp = expires_at(max_second);
        assert!(exp >= max_second);
        assert_eq!(expires_at(Timestamp::MAX), Timestamp::MAX);
    }

    #[test]
    fn wildcard_is_only_an_entire_leftmost_label() {
        assert!(!match_wildcard("a.b.com", "a.*.com"));
        assert!(!match_wildcard("a.b.com", "a.b.*"));
        assert!(!match_wildcard("a.b.com", "*.*.com"));
        assert!(!match_wildcard(".example.com", "*.example.com"));
        assert!(!match_wildcard("deep.a.example.com", "*.example.com"));
        assert!(match_wildcard("a.example.com", "*.example.com"));
    }

    #[test]
    fn certificate_debug_redacts_private_key_bytes() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let mut cert = Certificate::from_pem(
            generated.cert.pem().as_bytes(),
            generated.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        // Force a certificate hash containing both decimal ("222") and hex
        // ("deadbeef") substrings of the private-key marker bytes so redaction
        // assertions stay deterministic even when unrelated public fields
        // collide with individual byte digits.
        cert.hash = "0123456789abcdef452222ccdeadbeef".to_owned();
        let marker = [222u8, 173, 190, 239, 222, 173];
        cert.set_private_key(Some(PrivatePkcs8KeyDer::from(&marker[..]).into()))
            .unwrap();

        let key_debug = format!("{:?}", cert.private_key().unwrap());
        assert_eq!(
            key_debug,
            r#"CertificatePrivateKey { kind: Pkcs8, der: "[REDACTED]" }"#
        );
        for token in ["222", "173", "190", "239", "deadbeef"] {
            assert!(!key_debug.contains(token), "{key_debug}");
        }

        let cert_debug = format!("{cert:?}");
        assert!(
            cert_debug.contains(r#"hash: "0123456789abcdef452222ccdeadbeef""#),
            "{cert_debug}"
        );
        assert!(
            cert_debug.contains(
                r#"private_key: Some(CertificatePrivateKey { kind: Pkcs8, der: "[REDACTED]" })"#
            ),
            "{cert_debug}"
        );
        for leaked_marker in ["222, 173", "173, 190", "190, 239", "239, 222", "[222"] {
            assert!(!cert_debug.contains(leaked_marker), "{cert_debug}");
        }
    }

    #[tokio::test]
    async fn public_storage_helpers_read_the_published_resource_format() {
        use crate::storage::{CertificateResource, store_certificate};
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::FileStorage::new(directory.path());
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let resource = CertificateResource {
            sans: vec!["example.com".into()],
            certificate_pem: generated.cert.pem().into_bytes(),
            private_key_pem: generated.signing_key.serialize_pem().into_bytes(),
            issuer_key: "test-ca".into(),
            issuer_data: None,
        };
        store_certificate(&storage, "test-ca", &resource)
            .await
            .unwrap();
        let cache = crate::CertCache::new(crate::CacheOptions::default());
        reload_managed_certificate(&cache, &storage, "example.com", "test-ca")
            .await
            .unwrap();
        let cert = cache.get_by_name("example.com").await.unwrap();
        assert!(cert.managed);
        assert_eq!(cert.issuer_key, "test-ca");
        assert!(cache.resolve("example.com").is_some());
        assert!(
            !managed_cert_in_storage_needs_renewal(
                &storage,
                "example.com",
                "test-ca",
                DEFAULT_RENEWAL_WINDOW_RATIO
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn public_reload_keeps_legacy_cn_ocsp_cache_without_losing_the_storage_alias() {
        use crate::storage::{CertificateResource, Storage, ocsp_key, store_certificate};
        let domain = "ocsp.example.com";
        let (cert, issuer) = crate::ocsp::tests::short_lived_certificate(Some(5));
        assert_ne!(
            cert.names[0], domain,
            "fixture must exercise a distinct legacy CN"
        );
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::FileStorage::new(directory.path());
        let resource = CertificateResource {
            sans: vec![domain.into()],
            certificate_pem: cert
                .cert_chain
                .iter()
                .map(|der| ::pem::encode(&::pem::Pem::new("CERTIFICATE", der.as_ref())))
                .collect::<String>()
                .into_bytes(),
            private_key_pem: ::pem::encode(&::pem::Pem::new(
                "PRIVATE KEY",
                cert.private_key_der().unwrap().secret_der(),
            ))
            .into_bytes(),
            issuer_key: "test-ca".into(),
            issuer_data: None,
        };
        store_certificate(&storage, "test-ca", &resource)
            .await
            .unwrap();
        let raw = crate::cache::tests::signed_staple(&cert, &issuer, 4 * 3600);
        let legacy_key = ocsp_key(&cert.names[0], &cert.hash);
        let canonical_key = ocsp_key(domain, &cert.hash);
        storage.store(&legacy_key, &raw).await.unwrap();
        assert!(!storage.exists(&canonical_key).await.unwrap());
        // There is no responder AIA or canonical cache entry. Only the existing
        // signed legacy cache can satisfy this certificate's real Must-Staple.
        let cache = crate::CertCache::new(crate::CacheOptions::default());
        reload_managed_certificate(&cache, &storage, domain, "test-ca")
            .await
            .unwrap();
        let served = cache.resolve(domain).unwrap();
        assert_eq!(served.key.ocsp.as_ref(), Some(&raw));
        let managed = cache.get_by_hash(&cert.hash).await.unwrap();
        assert!(managed.managed);
        assert_eq!(managed.issuer_key, "test-ca");
        assert_eq!(managed.names[0], domain);
        assert!(managed.names.contains(&cert.names[0]));
        assert_eq!(storage.load(&legacy_key).await.unwrap(), raw);
        assert!(
            !storage.exists(&canonical_key).await.unwrap(),
            "reload must not migrate or duplicate the OCSP cache"
        );
    }

    #[tokio::test]
    async fn public_reload_requires_and_uses_the_actual_must_staple_response() {
        use crate::storage::{CertificateResource, Storage, store_certificate};
        for good in [false, true] {
            let (cert, issuer) = crate::ocsp::tests::short_lived_certificate(Some(5));
            let directory = tempfile::tempdir().unwrap();
            let storage = crate::FileStorage::new(directory.path());
            let resource = CertificateResource {
                sans: vec!["ocsp.example.com".into()],
                certificate_pem: cert
                    .cert_chain
                    .iter()
                    .map(|der| ::pem::encode(&::pem::Pem::new("CERTIFICATE", der.as_ref())))
                    .collect::<String>()
                    .into_bytes(),
                private_key_pem: ::pem::encode(&::pem::Pem::new(
                    "PRIVATE KEY",
                    cert.private_key_der().unwrap().secret_der(),
                ))
                .into_bytes(),
                issuer_key: "test-ca".into(),
                issuer_data: None,
            };
            store_certificate(&storage, "test-ca", &resource)
                .await
                .unwrap();
            let raw = crate::cache::tests::signed_staple(&cert, &issuer, 3600);
            if good {
                storage
                    .store(&crate::storage::ocsp_key(&cert.names[0], &cert.hash), &raw)
                    .await
                    .unwrap();
            }
            let cache = crate::CertCache::new(crate::CacheOptions::default());
            let (ordinary, _) = crate::ocsp::tests::short_lived_certificate(None);
            let old = ordinary.hash.clone();
            cache.add(ordinary).await;
            let result =
                reload_managed_certificate(&cache, &storage, "ocsp.example.com", "test-ca").await;
            assert_eq!(result.is_ok(), good, "good={good}: {result:?}");
            let served = cache.resolve("ocsp.example.com").unwrap();
            if good {
                assert_eq!(served.hash.as_ref(), cert.hash);
                assert_eq!(served.key.ocsp, Some(raw));
                let before = cache.get_by_hash(&cert.hash).await.unwrap();
                let mut changed = cache.subscribe_ocsp();
                changed.borrow_and_update();
                let revoked = crate::ocsp::tests::signed_response(
                    &cert.cert_chain,
                    &issuer,
                    1,
                    Timestamp::now(),
                    Timestamp::now() + SignedDuration::from_hours(1),
                );
                storage
                    .store(
                        &crate::storage::ocsp_key(&cert.names[0], &cert.hash),
                        &revoked,
                    )
                    .await
                    .unwrap();
                // staple_ocsp verifies Revoked and removes its raw response.
                // The later Must-Staple guard rejects this reload, but must
                // still quarantine the existing same-hash Good entry.
                let result =
                    reload_managed_certificate(&cache, &storage, "ocsp.example.com", "test-ca")
                        .await;
                assert!(matches!(
                    result,
                    Err(crate::Error::Cert(crate::error::CertError::OcspFailed(_)))
                ));
                let after = cache.get_by_hash(&cert.hash).await.unwrap();
                assert_eq!(after.ocsp_status, Some(crate::ocsp::OcspStatus::Revoked));
                assert!(after.ocsp_response.is_none());
                assert_eq!(after.managed, before.managed);
                assert_eq!(after.issuer_key, before.issuer_key);
                assert_eq!(after.names, before.names);
                assert_eq!(after.tags, before.tags);
                assert!(
                    cache
                        .get_managed_certificates()
                        .await
                        .iter()
                        .any(|c| c.hash == cert.hash)
                );
                assert!(cache.resolve("ocsp.example.com").is_none());
                assert!(
                    cache
                        .selection_candidates("ocsp.example.com", |_| true)
                        .1
                        .is_empty()
                );
                assert!(
                    changed.has_changed().unwrap(),
                    "failed admission must notify the updated revocation deadline"
                );
            } else {
                assert_eq!(served.hash.as_ref(), old);
                assert!(cache.get_by_hash(&cert.hash).await.is_none());
            }
        }
    }

    #[test]
    fn private_key_zero_copy_borrow_and_clone_share_single_buffer() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let cert = Certificate::from_pem(
            generated.cert.pem().as_bytes(),
            generated.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        assert!(cert.has_private_key());
        assert_eq!(cert.private_key_kind(), Some(PrivateKeyKind::Pkcs8));

        let ptr_first = cert.private_key_der().unwrap().secret_der().as_ptr();
        let ptr_second = cert.private_key_der().unwrap().secret_der().as_ptr();
        assert_eq!(
            ptr_first, ptr_second,
            "borrowing private_key_der must not reallocate"
        );

        let cloned = cert.clone();
        let ptr_cloned = cloned.private_key_der().unwrap().secret_der().as_ptr();
        assert_eq!(
            ptr_first, ptr_cloned,
            "Certificate::clone must share the key handle without copying key bytes"
        );

        let owned = cert.clone_private_key_der_owned().unwrap();
        assert_eq!(
            owned.secret_der(),
            cert.private_key_der().unwrap().secret_der()
        );
        assert_ne!(
            owned.secret_der().as_ptr(),
            ptr_first,
            "explicit owned conversion must allocate an independent owned buffer"
        );
    }

    #[test]
    fn private_key_observer_tracks_drop_clone_replace_take_zeroize_and_failed_construction() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Failed construction with empty DER bytes zeroizes immediately.
        let empty_obs = Arc::new(AtomicUsize::new(0));
        assert!(
            CertificatePrivateKey::try_new_observed(
                PrivateKeyKind::Pkcs8,
                Vec::new(),
                Arc::clone(&empty_obs),
            )
            .is_err()
        );
        assert_eq!(empty_obs.load(Ordering::SeqCst), 1);

        // 2. Failed PEM parse with unsupported tag zeroizes decoded secret bytes.
        let bad_pem_obs = Arc::new(AtomicUsize::new(0));
        let bad_pem = ::pem::encode(&::pem::Pem::new("PUBLIC KEY", vec![0xaa, 0xbb, 0xcc]));
        assert!(
            parse_private_key_from_pem_inner(&bad_pem, Some(Arc::clone(&bad_pem_obs))).is_err()
        );
        assert_eq!(bad_pem_obs.load(Ordering::SeqCst), 1);

        // 3. Failed Certificate::from_der_with_stored_key drops & zeroizes key immediately.
        for bad_chain in [Vec::new(), vec![CertificateDer::from(vec![0xff, 0x00])]] {
            let chain_obs = Arc::new(AtomicUsize::new(0));
            let key = CertificatePrivateKey::try_new_observed(
                PrivateKeyKind::Sec1,
                vec![1, 2, 3, 4],
                Arc::clone(&chain_obs),
            )
            .unwrap();
            assert_eq!(chain_obs.load(Ordering::SeqCst), 0);
            assert!(Certificate::from_der_with_stored_key(bad_chain, Some(key)).is_err());
            assert_eq!(chain_obs.load(Ordering::SeqCst), 1);
        }

        // 4. Clone shares key material and zeroizes only when the LAST holder drops.
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let base_cert = Certificate::from_pem(
            generated.cert.pem().as_bytes(),
            generated.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();

        let clone_obs = Arc::new(AtomicUsize::new(0));
        let observed_key = CertificatePrivateKey::try_new_observed(
            PrivateKeyKind::Pkcs8,
            vec![9, 8, 7, 6],
            Arc::clone(&clone_obs),
        )
        .unwrap();
        let mut c0 = base_cert.clone();
        c0.replace_private_key(Some(observed_key));
        let c1 = c0.clone();
        let c2 = c1.clone();
        drop(c0);
        assert_eq!(clone_obs.load(Ordering::SeqCst), 0);
        drop(c1);
        assert_eq!(clone_obs.load(Ordering::SeqCst), 0);
        assert_eq!(c2.private_key_der().unwrap().secret_der(), &[9, 8, 7, 6]);
        drop(c2);
        assert_eq!(clone_obs.load(Ordering::SeqCst), 1);

        // 5. Replacement zeroizes old key immediately; failed set_private_key preserves it.
        let replace_obs_a = Arc::new(AtomicUsize::new(0));
        let replace_obs_b = Arc::new(AtomicUsize::new(0));
        let mut cert = base_cert.clone();
        cert.replace_private_key(Some(
            CertificatePrivateKey::try_new_observed(
                PrivateKeyKind::Pkcs8,
                vec![10, 20, 30],
                Arc::clone(&replace_obs_a),
            )
            .unwrap(),
        ));
        assert!(
            cert.set_private_key(Some(PrivatePkcs8KeyDer::from(&[][..]).into()))
                .is_err()
        );
        assert_eq!(
            replace_obs_a.load(Ordering::SeqCst),
            0,
            "failed set_private_key must leave existing key intact"
        );
        assert_eq!(cert.private_key_der().unwrap().secret_der(), &[10, 20, 30]);

        cert.replace_private_key(Some(
            CertificatePrivateKey::try_new_observed(
                PrivateKeyKind::Pkcs1,
                vec![40, 50],
                Arc::clone(&replace_obs_b),
            )
            .unwrap(),
        ));
        assert_eq!(replace_obs_a.load(Ordering::SeqCst), 1);
        assert_eq!(replace_obs_b.load(Ordering::SeqCst), 0);
        drop(cert);
        assert_eq!(replace_obs_b.load(Ordering::SeqCst), 1);

        // 6. take_private_key moves without zeroizing until final holder drops.
        let take_obs = Arc::new(AtomicUsize::new(0));
        let mut source = base_cert.clone();
        source.replace_private_key(Some(
            CertificatePrivateKey::try_new_observed(
                PrivateKeyKind::Sec1,
                vec![77, 88],
                Arc::clone(&take_obs),
            )
            .unwrap(),
        ));
        let taken = source.take_private_key();
        assert!(!source.has_private_key());
        assert_eq!(take_obs.load(Ordering::SeqCst), 0);
        let mut target = Certificate::without_private_key(
            Vec::new(),
            vec!["example.com".into()],
            "h".into(),
            source.not_before,
            source.not_after,
        );
        target.replace_private_key(taken);
        drop(source);
        assert_eq!(take_obs.load(Ordering::SeqCst), 0);
        drop(target);
        assert_eq!(take_obs.load(Ordering::SeqCst), 1);

        // 7. Zeroize::zeroize / clear_private_key zeroizes immediately in-place once.
        let zeroize_obs = Arc::new(AtomicUsize::new(0));
        let mut zcert = base_cert;
        zcert.replace_private_key(Some(
            CertificatePrivateKey::try_new_observed(
                PrivateKeyKind::Pkcs8,
                vec![11, 22, 33],
                Arc::clone(&zeroize_obs),
            )
            .unwrap(),
        ));
        zcert.zeroize();
        assert!(!zcert.has_private_key());
        assert_eq!(zeroize_obs.load(Ordering::SeqCst), 1);
        drop(zcert);
        assert_eq!(zeroize_obs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cache_eviction_and_removal_zeroize_stored_private_keys() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn make_observed_managed_cert(domain: &str, observer: Arc<AtomicUsize>) -> Certificate {
            let generated = rcgen::generate_simple_self_signed(vec![domain.into()]).unwrap();
            let mut cert = Certificate::from_pem(
                generated.cert.pem().as_bytes(),
                generated.signing_key.serialize_pem().as_bytes(),
            )
            .unwrap();
            let real_der = cert.private_key_der().unwrap().secret_der().to_vec();
            let observed =
                CertificatePrivateKey::try_new_observed(PrivateKeyKind::Pkcs8, real_der, observer)
                    .unwrap();
            cert.replace_private_key(Some(observed));
            cert.managed = true;
            cert
        }

        let obs_a = Arc::new(AtomicUsize::new(0));
        let obs_b = Arc::new(AtomicUsize::new(0));
        let cache = crate::CertCache::new(crate::CacheOptions {
            capacity: 1,
            ..Default::default()
        });

        let cert_a = make_observed_managed_cert("a.example.com", Arc::clone(&obs_a));
        cache.add(cert_a).await;
        assert_eq!(obs_a.load(Ordering::SeqCst), 0);

        // Adding a second managed certificate at capacity=1 evicts cert_a and
        // drops its CachedCertificate, zeroizing cert_a's private key buffer.
        let cert_b = make_observed_managed_cert("b.example.com", Arc::clone(&obs_b));
        let hash_b = cert_b.hash.clone();
        cache.add(cert_b).await;
        assert_eq!(
            obs_a.load(Ordering::SeqCst),
            1,
            "evicted certificate key must be zeroized immediately"
        );
        assert_eq!(obs_b.load(Ordering::SeqCst), 0);

        // Explicit removal also zeroizes cert_b's private key buffer.
        cache.remove(&hash_b).await;
        assert_eq!(
            obs_b.load(Ordering::SeqCst),
            1,
            "removed certificate key must be zeroized immediately"
        );
    }
}
