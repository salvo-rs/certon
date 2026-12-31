//! Cryptographic utilities for ACME certificate management.
//!
//! This module provides key generation, PEM encoding/decoding, key hashing,
//! and CSR (Certificate Signing Request) generation.
//!
//! # Supported key types
//!
//! | Variant | Algorithm | Notes |
//! |---|---|---|
//! | [`KeyType::EcdsaP256`] | ECDSA P-256 | Default; smallest key, fastest |
//! | [`KeyType::EcdsaP384`] | ECDSA P-384 | Larger curve, stronger security margin |
//! | `KeyType::Rsa2048` (`rsa-keys`) | RSA 2048-bit | Broad compatibility |
//! | `KeyType::Rsa4096` (`rsa-keys`) | RSA 4096-bit | Strong RSA |
//! | `KeyType::Rsa8192` (`rsa-keys`) | RSA 8192-bit | Maximum RSA strength |
//! | [`KeyType::Ed25519`] | Ed25519 | Modern EdDSA; compact, fast |
//!
//! # Key lifecycle
//!
//! 1. **Generate** a key with [`generate_private_key`].
//! 2. **Encode** to PEM for storage via [`encode_private_key_pem`].
//! 3. **Decode** back with [`decode_private_key_pem`].
//! 4. **Hash** for identification with [`hash_key`].
//! 5. **Create a CSR** with [`generate_csr`] for ACME order finalization.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs as crypto_provider;
use crypto_provider::digest::{SHA256, digest};
use crypto_provider::rand::SystemRandom;
#[cfg(feature = "aws-lc-rs")]
use crypto_provider::signature::ECDSA_P521_SHA512_ASN1_SIGNING;
use crypto_provider::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
};
#[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
use rcgen::PKCS_RSA_SHA256;
use rcgen::{
    CertificateParams, CustomExtension, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
};
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use ring as crypto_provider;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// ---------------------------------------------------------------------------
// Crypto-provider compatibility wrappers
// ---------------------------------------------------------------------------
//
// `ring` and `aws-lc-rs` have slightly different APIs for ECDSA key loading.
// `ring::EcdsaKeyPair::from_pkcs8` requires an `&SystemRandom` argument,
// while `aws_lc_rs::EcdsaKeyPair::from_pkcs8` does not.

/// Load an ECDSA key pair from PKCS#8 DER bytes.
pub(crate) fn ecdsa_from_pkcs8(
    alg: &'static crypto_provider::signature::EcdsaSigningAlgorithm,
    pkcs8: &[u8],
) -> std::result::Result<EcdsaKeyPair, crypto_provider::error::KeyRejected> {
    #[cfg(feature = "aws-lc-rs")]
    {
        EcdsaKeyPair::from_pkcs8(alg, pkcs8)
    }
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    {
        let rng = SystemRandom::new();
        EcdsaKeyPair::from_pkcs8(alg, pkcs8, &rng)
    }
}

use crate::error::{CryptoError, Error, Result};

// ---------------------------------------------------------------------------
// Key types
// ---------------------------------------------------------------------------

/// Enumerates the supported asymmetric key algorithms.
///
/// The default is [`KeyType::EcdsaP256`] (P-256 ECDSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum KeyType {
    /// ECDSA using the NIST P-256 curve (a.k.a. `secp256r1` / `prime256v1`).
    #[default]
    EcdsaP256,
    /// ECDSA using the NIST P-384 curve (a.k.a. `secp384r1`).
    EcdsaP384,
    /// ECDSA using the NIST P-521 curve (a.k.a. `secp521r1`).
    EcdsaP521,
    /// RSA with a 2048-bit modulus.
    #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
    Rsa2048,
    /// RSA with a 4096-bit modulus.
    #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
    Rsa4096,
    /// RSA with an 8192-bit modulus.
    #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
    Rsa8192,
    /// Ed25519 (Edwards-curve Digital Signature Algorithm).
    Ed25519,
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EcdsaP256 => write!(f, "p256"),
            Self::EcdsaP384 => write!(f, "p384"),
            Self::EcdsaP521 => write!(f, "p521"),
            #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
            Self::Rsa2048 => write!(f, "rsa2048"),
            #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
            Self::Rsa4096 => write!(f, "rsa4096"),
            #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
            Self::Rsa8192 => write!(f, "rsa8192"),
            Self::Ed25519 => write!(f, "ed25519"),
        }
    }
}

// ---------------------------------------------------------------------------
// PrivateKey
// ---------------------------------------------------------------------------

/// A private key together with its algorithm metadata.
///
/// The key material is stored as a PKCS#8 DER-encoded byte vector so that
/// every key type has a single canonical representation.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey {
    /// The algorithm that generated this key.
    #[zeroize(skip)]
    key_type: KeyType,
    /// PKCS#8 v1/v2 DER-encoded private key bytes.
    #[serde(with = "base64_serde")]
    pkcs8_der: Vec<u8>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("key_type", &self.key_type)
            .field("pkcs8_der_len", &self.pkcs8_der.len())
            .finish()
    }
}

impl PrivateKey {
    /// Returns the algorithm that was used to generate this key.
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Returns the raw PKCS#8 DER bytes of the private key.
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// Constructs a [`PrivateKey`] from raw PKCS#8 DER bytes and a
    /// [`KeyType`].
    ///
    /// No validation is performed on the bytes; prefer
    /// [`generate_private_key`] or [`decode_private_key_pem`] for safe
    /// construction.
    pub fn from_pkcs8_der(key_type: KeyType, der: Vec<u8>) -> Self {
        Self {
            key_type,
            pkcs8_der: der,
        }
    }

    /// Converts this key into an [`rcgen::KeyPair`] suitable for CSR
    /// generation and certificate signing.
    fn to_rcgen_key_pair(&self) -> Result<RcgenKeyPair> {
        let pkcs8 = PrivatePkcs8KeyDer::from(self.pkcs8_der.as_slice());

        match self.key_type {
            KeyType::EcdsaP256 => {
                RcgenKeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ECDSA_P256_SHA256)
            }
            KeyType::EcdsaP384 => {
                RcgenKeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ECDSA_P384_SHA384)
            }
            KeyType::EcdsaP521 => {
                // rcgen's P-521 constants require the aws_lc_rs feature.
                // Use from_pkcs8_pem or from_pkcs8_der which auto-detects the algo.
                RcgenKeyPair::try_from(&pkcs8)
            }
            KeyType::Ed25519 => RcgenKeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ED25519),
            #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
            KeyType::Rsa2048 | KeyType::Rsa4096 | KeyType::Rsa8192 => {
                RcgenKeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_RSA_SHA256)
            }
        }
        .map_err(|e| CryptoError::InvalidKey(format!("failed to build rcgen key pair: {e}")).into())
    }
}

// ---------------------------------------------------------------------------
// Base64 serde helper (for serializing key bytes to JSON)
// ---------------------------------------------------------------------------

mod base64_serde {
    use base64::prelude::*;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &Vec<u8>,
        ser: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        ser.serialize_str(&BASE64_STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<Vec<u8>, D::Error> {
        let s = String::deserialize(de)?;
        BASE64_STANDARD.decode(&s).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

/// Generates a new random private key of the specified [`KeyType`].
///
/// The returned [`PrivateKey`] holds PKCS#8 DER-encoded key material. This
/// synchronous function performs CPU work on its caller's thread; Tokio async
/// callers should use [`generate_private_key_async`] instead.
///
/// # Errors
///
/// Returns [`CryptoError::KeyGeneration`] if the underlying RNG or key
/// derivation fails.
pub fn generate_private_key(key_type: KeyType) -> Result<PrivateKey> {
    let rng = SystemRandom::new();

    let pkcs8_der = match key_type {
        KeyType::EcdsaP256 => {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|e| CryptoError::KeyGeneration(format!("ECDSA P-256: {e}")))?;
            doc.as_ref().to_vec()
        }
        KeyType::EcdsaP384 => {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
                .map_err(|e| CryptoError::KeyGeneration(format!("ECDSA P-384: {e}")))?;
            doc.as_ref().to_vec()
        }
        KeyType::EcdsaP521 => generate_p521_pkcs8()?,
        KeyType::Ed25519 => {
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|e| CryptoError::KeyGeneration(format!("Ed25519: {e}")))?;
            doc.as_ref().to_vec()
        }
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        KeyType::Rsa2048 => generate_rsa_pkcs8(2048)?,
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        KeyType::Rsa4096 => generate_rsa_pkcs8(4096)?,
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        KeyType::Rsa8192 => generate_rsa_pkcs8(8192)?,
    };

    Ok(PrivateKey {
        key_type,
        pkcs8_der,
    })
}

/// Generate a key without blocking a Tokio async worker thread.
///
/// All algorithms share a process-wide budget of two blocking key-generation
/// jobs. Admission happens before submitting a job to Tokio's blocking pool.
/// Cancelling the caller does not stop a submitted computation: its permit
/// remains in the blocking closure until that computation finishes, even if
/// the closure is still waiting for a blocking thread. Requires a Tokio runtime.
/// The synchronous [`generate_private_key`] API does not use this budget.
pub async fn generate_private_key_async(key_type: KeyType) -> Result<PrivateKey> {
    run_key_generation(move || generate_private_key(key_type)).await
}

static ASYNC_KEY_GENERATION_BUDGET: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(crate) async fn run_key_generation<T, F>(job: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let budget = ASYNC_KEY_GENERATION_BUDGET
        .get_or_init(|| Arc::new(Semaphore::new(2)))
        .clone();
    bounded_key_generation(budget, job).await
}

async fn bounded_key_generation<T, F>(budget: Arc<Semaphore>, job: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
        CryptoError::KeyGeneration("async key generation requires a Tokio runtime".into())
    })?;
    let permit = budget
        .acquire_owned()
        .await
        .map_err(|_| CryptoError::KeyGeneration("key generation budget is unavailable".into()))?;
    runtime
        .spawn_blocking(move || {
            let result = job();
            // The worker owns admission through completion, not the caller's
            // cancellable await or just the blocking-pool submission.
            drop(permit);
            result
        })
        .await
        .map_err(|error| {
            CryptoError::KeyGeneration(format!("blocking key generation task failed: {error}"))
        })?
}

/// Helper: map RSA modulus bit length to [`KeyType`].
#[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
fn rsa_key_type_for_bits(bits: usize) -> KeyType {
    if bits <= 2048 {
        KeyType::Rsa2048
    } else if bits <= 4096 {
        KeyType::Rsa4096
    } else {
        KeyType::Rsa8192
    }
}

/// Helper: generate an RSA private key as PKCS#8 DER.
#[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
fn generate_rsa_pkcs8(bits: usize) -> Result<Vec<u8>> {
    #[cfg(feature = "aws-lc-rs")]
    {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::rsa::{KeyPair, KeySize};

        let key_size = match bits {
            2048 => KeySize::Rsa2048,
            4096 => KeySize::Rsa4096,
            8192 => KeySize::Rsa8192,
            _ => {
                return Err(CryptoError::KeyGeneration(format!(
                    "unsupported RSA key size: {bits}"
                ))
                .into());
            }
        };
        let kp = KeyPair::generate(key_size)
            .map_err(|e| CryptoError::KeyGeneration(format!("RSA-{bits}: {e}")))?;
        let doc: Pkcs8V1Der<'_> = kp
            .as_der()
            .map_err(|e| CryptoError::KeyGeneration(format!("RSA-{bits} PKCS#8 encode: {e}")))?;
        Ok(doc.as_ref().to_vec())
    }
    #[cfg(all(not(feature = "aws-lc-rs"), feature = "rsa-keys"))]
    {
        use rsa::PrivateKey;
        use rsa::pkcs8::EncodePrivateKey;

        let key = PrivateKey::new(&mut rand::rng(), bits)
            .map_err(|e| CryptoError::KeyGeneration(format!("RSA-{bits}: {e}")))?;
        let doc = key
            .to_pkcs8_der()
            .map_err(|e| CryptoError::KeyGeneration(format!("RSA-{bits} PKCS#8 encode: {e}")))?;
        Ok(doc.as_bytes().to_vec())
    }
}

/// Helper: generate an ECDSA P-521 private key as PKCS#8 DER.
fn generate_p521_pkcs8() -> Result<Vec<u8>> {
    #[cfg(feature = "aws-lc-rs")]
    {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::KeyGeneration(format!("ECDSA P-521: {e}")))?;
        Ok(doc.as_ref().to_vec())
    }
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    {
        use p521::elliptic_curve::Generate;
        use p521::elliptic_curve::pkcs8::EncodePrivateKey;

        let sk = p521::SecretKey::generate_from_rng(&mut rand::rng());
        let doc = sk
            .to_pkcs8_der()
            .map_err(|e| CryptoError::KeyGeneration(format!("ECDSA P-521 PKCS#8 encode: {e}")))?;
        Ok(doc.as_bytes().to_vec())
    }
}

// ---------------------------------------------------------------------------
// PEM encoding
// ---------------------------------------------------------------------------

/// PEM block tag used for each key type when encoding.
fn pem_tag_for(key_type: KeyType) -> &'static str {
    match key_type {
        KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521 => "EC PRIVATE KEY",
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        KeyType::Rsa2048 | KeyType::Rsa4096 | KeyType::Rsa8192 => "RSA PRIVATE KEY",
        KeyType::Ed25519 => "PRIVATE KEY",
    }
}

/// Encodes a [`PrivateKey`] into PEM format.
///
/// ECDSA keys use the `EC PRIVATE KEY` tag, RSA keys use
/// `RSA PRIVATE KEY`, and Ed25519 keys use the generic `PRIVATE KEY` tag
/// (PKCS#8).
///
/// # Errors
///
/// Returns [`CryptoError::PemEncode`] if encoding fails -- in practice this
/// should not happen for well-formed key material.
pub fn encode_private_key_pem(key: &PrivateKey) -> Result<String> {
    // For ECDSA keys we encode using the SEC 1 / EC-specific DER
    // format (tag "EC PRIVATE KEY"). For RSA, it uses PKCS#1 (tag "RSA
    // PRIVATE KEY"). For Ed25519 (and as a general fallback), PKCS#8
    // (tag "PRIVATE KEY") is used.
    //
    // We store everything internally as PKCS#8 DER, so for EC and RSA we
    // extract the inner type-specific DER where possible.

    let tag = pem_tag_for(key.key_type);
    let der_bytes = match key.key_type {
        KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521 => {
            // Attempt to extract the SEC 1 EC private key from PKCS#8.
            extract_ec_private_key_from_pkcs8(&key.pkcs8_der)
                .unwrap_or_else(|| key.pkcs8_der.clone())
        }
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        KeyType::Rsa2048 | KeyType::Rsa4096 | KeyType::Rsa8192 => {
            // Attempt to extract the PKCS#1 RSA key from PKCS#8.
            extract_rsa_private_key_from_pkcs8(&key.pkcs8_der)
                .unwrap_or_else(|| key.pkcs8_der.clone())
        }
        KeyType::Ed25519 => {
            // Ed25519 stays as PKCS#8.
            key.pkcs8_der.clone()
        }
    };

    let pem_obj = ::pem::Pem::new(tag, der_bytes);
    let encoded = ::pem::encode(&pem_obj);
    pem_obj.into_contents().zeroize();
    Ok(encoded)
}

/// Re-encode a [`CertificatePrivateKey`](crate::certificates::CertificatePrivateKey)
/// into PEM preserving its original DER format tag (`PRIVATE KEY`,
/// `EC PRIVATE KEY`, or `RSA PRIVATE KEY`).
pub(crate) fn encode_certificate_private_key_pem(
    key: &crate::certificates::CertificatePrivateKey,
) -> Result<Zeroizing<String>> {
    let borrowed = key.as_der();
    let (tag, bytes) = match &borrowed {
        rustls::pki_types::PrivateKeyDer::Pkcs8(der) => ("PRIVATE KEY", der.secret_pkcs8_der()),
        rustls::pki_types::PrivateKeyDer::Sec1(der) => ("EC PRIVATE KEY", der.secret_sec1_der()),
        rustls::pki_types::PrivateKeyDer::Pkcs1(der) => ("RSA PRIVATE KEY", der.secret_pkcs1_der()),
        _ => {
            return Err(
                CryptoError::InvalidKey("unsupported private key DER format".into()).into(),
            );
        }
    };
    let pem_obj = ::pem::Pem::new(tag, bytes.to_vec());
    let encoded = Zeroizing::new(::pem::encode(&pem_obj));
    pem_obj.into_contents().zeroize();
    Ok(encoded)
}

/// Extracts the inner SEC 1 `ECPrivateKey` from a PKCS#8 wrapper.
///
/// PKCS#8 structure (simplified):
/// ```text
/// SEQUENCE {
///   INTEGER 0                       -- version
///   SEQUENCE { OID, OID }           -- algorithm identifier
///   OCTET STRING { ECPrivateKey }   -- the actual SEC 1 key
/// }
/// ```
fn extract_ec_private_key_from_pkcs8(pkcs8: &[u8]) -> Option<Vec<u8>> {
    // A minimal ASN.1 DER parser: walk into the outer SEQUENCE, skip the
    // version INTEGER and the algorithm SEQUENCE, then unwrap the OCTET
    // STRING payload.
    let (_, parsed) = x509_parser::der_parser::parse_der(pkcs8).ok()?;
    let seq = parsed.as_sequence().ok()?;
    if seq.len() < 3 {
        return None;
    }
    // seq[2] is the OCTET STRING wrapping the SEC 1 key.
    let octet = seq[2].as_slice().ok()?;
    Some(octet.to_vec())
}

/// Extracts the inner PKCS#1 `RSAPrivateKey` from a PKCS#8 wrapper.
#[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
fn extract_rsa_private_key_from_pkcs8(pkcs8: &[u8]) -> Option<Vec<u8>> {
    let (_, parsed) = x509_parser::der_parser::parse_der(pkcs8).ok()?;
    let seq = parsed.as_sequence().ok()?;
    if seq.len() < 3 {
        return None;
    }
    let octet = seq[2].as_slice().ok()?;
    Some(octet.to_vec())
}

// ---------------------------------------------------------------------------
// PEM decoding
// ---------------------------------------------------------------------------

/// Decodes a PEM-encoded private key string into a [`PrivateKey`].
///
/// The function recognises the following PEM tags:
///
/// - `EC PRIVATE KEY` -- interpreted as SEC 1 ECDSA (P-256 or P-384, detected from the curve OID).
/// - `RSA PRIVATE KEY` -- PKCS#1 RSA key (size detected from modulus length).
/// - `PRIVATE KEY` -- PKCS#8 (algorithm auto-detected).
/// - Any tag ending with `PRIVATE KEY` is also accepted.
///
/// # Errors
///
/// Returns [`CryptoError::PemDecode`] if the PEM data is malformed or the
/// key type cannot be determined.
pub fn decode_private_key_pem(pem_data: &str) -> Result<PrivateKey> {
    let parsed = ::pem::parse(pem_data)
        .map_err(|e| CryptoError::PemDecode(format!("failed to parse PEM: {e}")))?;

    let tag = parsed.tag().to_owned();
    let der = Zeroizing::new(parsed.into_contents());

    if !tag.ends_with("PRIVATE KEY") {
        return Err(CryptoError::PemDecode(format!("unknown PEM header: {tag}")).into());
    }

    match tag.as_str() {
        "EC PRIVATE KEY" => decode_ec_private_key(&der),
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        "RSA PRIVATE KEY" => decode_rsa_private_key(&der),
        // Say which build refuses it, rather than "unknown key type": the key
        // is perfectly good, this build was asked not to carry RSA.
        #[cfg(not(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys")))]
        "RSA PRIVATE KEY" => Err(CryptoError::PemDecode(
            "this is an RSA key, and this build of certon was compiled without the `rsa-keys` or `aws-lc-rsa-keys` features"
                .into(),
        )
        .into()),
        "PRIVATE KEY" | "ED25519 PRIVATE KEY" => decode_pkcs8_private_key(&der),
        _ => {
            // Try PKCS#8 as a fallback for any "*PRIVATE KEY" tag.
            decode_pkcs8_private_key(&der)
        }
    }
}

/// Decode a SEC 1 encoded EC private key, wrap it into PKCS#8, and detect the
/// curve.
fn decode_ec_private_key(sec1_der: &[u8]) -> Result<PrivateKey> {
    // Detect curve from SEC 1 structure.
    // The SEC 1 ECPrivateKey may contain an optional `parameters` field
    // (context tag [0]) that holds the curve OID. If absent, we try both
    // P-256 and P-384 by attempting to load into the crypto provider.
    let key_type = detect_ec_curve_from_sec1(sec1_der);

    // Wrap SEC 1 DER into PKCS#8 for internal storage.
    let mut pkcs8_der = Zeroizing::new(wrap_ec_sec1_in_pkcs8(sec1_der, key_type)?);

    // Validate by attempting to parse with the crypto provider.
    validate_ec_key(&pkcs8_der, key_type)?;

    Ok(PrivateKey {
        key_type,
        pkcs8_der: std::mem::take(&mut *pkcs8_der),
    })
}

/// Detect the EC curve from SEC 1 DER bytes by checking optional `[0]`
/// parameters OID first, then falling back to private key scalar length.
fn detect_ec_curve_from_sec1(sec1_der: &[u8]) -> KeyType {
    // Try parsing the SEC 1 structure to look for the parameters OID.
    if let Ok((_, parsed)) = x509_parser::der_parser::parse_der(sec1_der)
        && let Ok(seq) = parsed.as_sequence()
    {
        // seq[0] = version, seq[1] = private key octet string,
        // seq[2..] = optional [0] parameters / [1] publicKey.
        for elem in seq.iter().skip(2) {
            if elem.header.class() == x509_parser::der_parser::asn1_rs::Class::ContextSpecific
                && elem.header.tag().0 == 0
                && let Ok(params_der) = elem.as_slice()
            {
                if params_der == OID_P256 {
                    return KeyType::EcdsaP256;
                }
                if params_der == OID_P384 {
                    return KeyType::EcdsaP384;
                }
                if params_der == OID_P521 {
                    return KeyType::EcdsaP521;
                }
            }
        }

        if seq.len() > 1
            && let Ok(privkey_bytes) = seq[1].as_slice()
        {
            // P-256 private keys are 32 bytes, P-384 are 48, P-521 are 66.
            return match privkey_bytes.len() {
                32 => KeyType::EcdsaP256,
                48 => KeyType::EcdsaP384,
                66 => KeyType::EcdsaP521,
                _ => KeyType::EcdsaP256, // default guess
            };
        }
    }
    KeyType::EcdsaP256
}

/// OID for EC public key: 1.2.840.10045.2.1
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// OID for P-256: 1.2.840.10045.3.1.7
const OID_P256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// OID for P-384: 1.3.132.0.34
const OID_P384: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

/// OID for P-521: 1.3.132.0.35
const OID_P521: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];

/// Wraps a SEC 1 EC private key in a PKCS#8 envelope.
fn wrap_ec_sec1_in_pkcs8(sec1_der: &[u8], key_type: KeyType) -> Result<Vec<u8>> {
    let curve_oid = match key_type {
        KeyType::EcdsaP256 => OID_P256,
        KeyType::EcdsaP384 => OID_P384,
        KeyType::EcdsaP521 => OID_P521,
        _ => {
            return Err(
                CryptoError::PemDecode("cannot wrap non-EC key as EC PKCS#8".into()).into(),
            );
        }
    };

    // Build the PKCS#8 structure manually:
    // SEQUENCE {
    //   INTEGER 0
    //   SEQUENCE { OID ecPublicKey, OID curve }
    //   OCTET STRING { sec1_der }
    // }
    let mut algo_seq_content = Vec::new();
    algo_seq_content.extend_from_slice(OID_EC_PUBLIC_KEY);
    algo_seq_content.extend_from_slice(curve_oid);
    let algo_seq = der_wrap(0x30, &algo_seq_content);

    let version = der_wrap(0x02, &[0x00]); // INTEGER 0
    let octet_string = Zeroizing::new(der_wrap(0x04, sec1_der));

    let mut outer_content = Zeroizing::new(Vec::new());
    outer_content.extend_from_slice(&version);
    outer_content.extend_from_slice(&algo_seq);
    outer_content.extend_from_slice(&octet_string);
    let pkcs8 = der_wrap(0x30, &outer_content);

    Ok(pkcs8)
}

/// Minimal DER TLV wrapper.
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

/// Validate that `pkcs8_der` can actually be loaded as an EC key of the
/// given curve.
fn validate_ec_key(pkcs8_der: &[u8], key_type: KeyType) -> Result<()> {
    match key_type {
        KeyType::EcdsaP256 => {
            ecdsa_from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der)
                .map_err(|e| CryptoError::InvalidKey(format!("P-256 validation failed: {e}")))?;
        }
        KeyType::EcdsaP384 => {
            ecdsa_from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_der)
                .map_err(|e| CryptoError::InvalidKey(format!("P-384 validation failed: {e}")))?;
        }
        KeyType::EcdsaP521 => {
            #[cfg(feature = "aws-lc-rs")]
            {
                ecdsa_from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, pkcs8_der).map_err(|e| {
                    CryptoError::InvalidKey(format!("P-521 validation failed: {e}"))
                })?;
            }
            #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
            {
                use p521::elliptic_curve::pkcs8::DecodePrivateKey;
                p521::SecretKey::from_pkcs8_der(pkcs8_der).map_err(|e| {
                    CryptoError::InvalidKey(format!("P-521 validation failed: {e}"))
                })?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Decode a PKCS#1 RSA private key and convert to PKCS#8 for internal storage.
#[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
fn decode_rsa_private_key(pkcs1_der: &[u8]) -> Result<PrivateKey> {
    #[cfg(feature = "aws-lc-rs")]
    {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::rsa::KeyPair;

        let rsa_key = KeyPair::from_der(pkcs1_der)
            .map_err(|e| CryptoError::PemDecode(format!("invalid PKCS#1 RSA key: {e}")))?;
        let key_type = rsa_key_type_for_bits(rsa_key.public_modulus_len() * 8);
        let pkcs8_doc: Pkcs8V1Der<'_> = rsa_key
            .as_der()
            .map_err(|e| CryptoError::PemDecode(format!("RSA to PKCS#8 conversion: {e}")))?;

        Ok(PrivateKey {
            key_type,
            pkcs8_der: pkcs8_doc.as_ref().to_vec(),
        })
    }
    #[cfg(all(not(feature = "aws-lc-rs"), feature = "rsa-keys"))]
    {
        use rsa::PrivateKey as RsaPrivateKey;
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::pkcs8::EncodePrivateKey;
        use rsa::traits::PublicKeyParts;

        let rsa_key = RsaPrivateKey::from_pkcs1_der(pkcs1_der)
            .map_err(|e| CryptoError::PemDecode(format!("invalid PKCS#1 RSA key: {e}")))?;
        let key_type = rsa_key_type_for_bits(rsa_key.n().bit_width() as usize);
        let pkcs8_doc = rsa_key
            .to_pkcs8_der()
            .map_err(|e| CryptoError::PemDecode(format!("RSA to PKCS#8 conversion: {e}")))?;

        Ok(PrivateKey {
            key_type,
            pkcs8_der: pkcs8_doc.as_bytes().to_vec(),
        })
    }
}

/// Decode a PKCS#8 private key, auto-detecting the algorithm.
fn decode_pkcs8_private_key(pkcs8_der: &[u8]) -> Result<PrivateKey> {
    // Try ECDSA P-256.
    if ecdsa_from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der).is_ok() {
        return Ok(PrivateKey {
            key_type: KeyType::EcdsaP256,
            pkcs8_der: pkcs8_der.to_vec(),
        });
    }

    // Try ECDSA P-384.
    if ecdsa_from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_der).is_ok() {
        return Ok(PrivateKey {
            key_type: KeyType::EcdsaP384,
            pkcs8_der: pkcs8_der.to_vec(),
        });
    }

    // Try ECDSA P-521.
    #[cfg(feature = "aws-lc-rs")]
    if ecdsa_from_pkcs8(&ECDSA_P521_SHA512_ASN1_SIGNING, pkcs8_der).is_ok() {
        return Ok(PrivateKey {
            key_type: KeyType::EcdsaP521,
            pkcs8_der: pkcs8_der.to_vec(),
        });
    }
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    {
        use p521::elliptic_curve::pkcs8::DecodePrivateKey;
        if p521::SecretKey::from_pkcs8_der(pkcs8_der).is_ok() {
            return Ok(PrivateKey {
                key_type: KeyType::EcdsaP521,
                pkcs8_der: pkcs8_der.to_vec(),
            });
        }
    }

    // Try Ed25519.
    if Ed25519KeyPair::from_pkcs8(pkcs8_der).is_ok() {
        return Ok(PrivateKey {
            key_type: KeyType::Ed25519,
            pkcs8_der: pkcs8_der.to_vec(),
        });
    }

    // Try RSA.
    #[cfg(all(
        any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"),
        feature = "aws-lc-rs"
    ))]
    if let Ok(rsa_key) = aws_lc_rs::rsa::KeyPair::from_pkcs8(pkcs8_der) {
        return Ok(PrivateKey {
            key_type: rsa_key_type_for_bits(rsa_key.public_modulus_len() * 8),
            pkcs8_der: pkcs8_der.to_vec(),
        });
    }
    #[cfg(all(feature = "rsa-keys", not(feature = "aws-lc-rs")))]
    {
        use rsa::PrivateKey as RsaPrivateKey;
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::traits::PublicKeyParts;

        if let Ok(rsa_key) = RsaPrivateKey::from_pkcs8_der(pkcs8_der) {
            return Ok(PrivateKey {
                key_type: rsa_key_type_for_bits(rsa_key.n().bit_width() as usize),
                pkcs8_der: pkcs8_der.to_vec(),
            });
        }
    }

    Err(CryptoError::PemDecode("unknown or unsupported private key type in PKCS#8".into()).into())
}

// ---------------------------------------------------------------------------
// Certificate PEM helpers
// ---------------------------------------------------------------------------

/// Encodes a single DER-encoded certificate into PEM format.
///
/// The output uses the standard `CERTIFICATE` PEM tag and can be
/// concatenated with other PEM blocks to form a certificate chain bundle.
pub fn encode_certificate_pem(der: &[u8]) -> String {
    let pem_obj = ::pem::Pem::new("CERTIFICATE", der.to_vec());
    ::pem::encode(&pem_obj)
}

/// Parses all certificates from a PEM bundle (which may contain multiple
/// `CERTIFICATE` blocks).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidCertificate`] if no certificates are found
/// or if any certificate fails to parse.
pub fn parse_certs_from_pem_bundle(pem_data: &str) -> Result<Vec<Vec<u8>>> {
    let pems: Vec<::pem::Pem> = ::pem::parse_many(pem_data)
        .map_err(|e| CryptoError::InvalidCertificate(format!("failed to parse PEM bundle: {e}")))?;

    let certs: Vec<Vec<u8>> = pems
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| p.into_contents())
        .collect();

    if certs.is_empty() {
        return Err(
            CryptoError::InvalidCertificate("no certificates found in bundle".into()).into(),
        );
    }

    Ok(certs)
}

// ---------------------------------------------------------------------------
// Key hashing
// ---------------------------------------------------------------------------

/// Computes a SHA-256 digest using the active crypto provider.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}

/// Computes a streaming SHA-256 digest over multiple byte slices.
pub(crate) fn sha256_chunks<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut ctx = crypto_provider::digest::Context::new(&SHA256);
    for chunk in chunks {
        ctx.update(chunk);
    }
    ctx.finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 digest is 32 bytes")
}

/// Computes a SHA-256 hash of the private key's PKCS#8 DER encoding and
/// returns it as a lowercase hexadecimal string.
///
/// This can be used as a stable, unique identifier for a key (e.g. for
/// storage or cache lookups).
pub fn hash_key(key: &PrivateKey) -> String {
    hex_encode(&sha256(&key.pkcs8_der))
}

/// Lowercase hex encoding of a byte slice using a static lookup table.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------------------
// Fast hashing (FNV-32a)
// ---------------------------------------------------------------------------

/// Computes a fast, non-cryptographic FNV-1a 32-bit hash of `data`.
///
/// This is useful for quick fingerprinting, hash-table distribution, or
/// cache-key generation where cryptographic security is not required.
/// The algorithm is the standard Fowler-Noll-Vo 1a variant.
pub fn fast_hash(data: &[u8]) -> u32 {
    let mut hash: u32 = 2166136261; // FNV offset basis
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16777619); // FNV prime
    }
    hash
}

// ---------------------------------------------------------------------------
// CSR generation
// ---------------------------------------------------------------------------

/// Generates a DER-encoded PKCS#10 Certificate Signing Request for the
/// given domains (SANs).
///
/// The first domain in the list is also set as the Common Name (CN) for
/// backwards compatibility with CAs that still require it.
///
/// IP addresses in the domain list are detected and added as IP SANs rather
/// than DNS SANs.
///
/// When `must_staple` is `true`, the OCSP Must-Staple TLS feature extension
/// (OID 1.3.6.1.5.5.7.1.24) is added to the CSR. This signals to the CA
/// that the certificate should include the Must-Staple indicator, requiring
/// servers to provide a valid OCSP staple in the TLS handshake.
///
/// # Errors
///
/// Returns [`CryptoError::Signing`] if CSR generation or signing fails.
pub fn generate_csr(key: &PrivateKey, domains: &[String], must_staple: bool) -> Result<Vec<u8>> {
    if domains.is_empty() {
        return Err(
            CryptoError::Signing("at least one domain is required for a CSR".into()).into(),
        );
    }

    let key_pair = key.to_rcgen_key_pair()?;

    let mut params = CertificateParams::default();
    // CertificateParams::default() populates CN="rcgen self signed cert";
    // clear it so non-DNS or >64-byte subjects do not emit a CommonName.
    params.distinguished_name = rcgen::DistinguishedName::new();

    // Set the Common Name to the first domain only when it is a DNS name
    // within the 64-character X.509 CN limit (RFC 8738 §3 & CA/B Forum BR §7.1.4.2.2).
    let first = &domains[0];
    if first.parse::<IpAddr>().is_err()
        && !first.starts_with("mailto:")
        && !first.starts_with("http:")
        && !first.starts_with("https:")
        && first.len() <= 64
    {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, first.clone());
    }

    // Partition domains into DNS names, IP addresses, email addresses, and URIs.
    for domain in domains {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            params.subject_alt_names.push(rcgen::SanType::IpAddress(ip));
        } else if let Some(email) = domain.strip_prefix("mailto:") {
            params.subject_alt_names.push(rcgen::SanType::Rfc822Name(
                email.to_string().try_into().map_err(|e: rcgen::Error| {
                    CryptoError::Signing(format!("invalid email SAN '{email}': {e}"))
                })?,
            ));
        } else if domain.starts_with("http:") || domain.starts_with("https:") {
            params
                .subject_alt_names
                .push(rcgen::SanType::URI(domain.clone().try_into().map_err(
                    |e: rcgen::Error| {
                        CryptoError::Signing(format!("invalid URI SAN '{domain}': {e}"))
                    },
                )?));
        } else {
            params.subject_alt_names.push(rcgen::SanType::DnsName(
                domain.clone().try_into().map_err(|e: rcgen::Error| {
                    CryptoError::Signing(format!("invalid DNS name '{domain}': {e}"))
                })?,
            ));
        }
    }

    // Add OCSP Must-Staple extension (OID 1.3.6.1.5.5.7.1.24) when requested.
    // The extension value is a DER-encoded SEQUENCE containing a single
    // INTEGER with value 5 (id-pe-tlsfeature status_request).
    if must_staple {
        let oid = vec![1, 3, 6, 1, 5, 5, 7, 1, 24];
        let value = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let ext = CustomExtension::from_oid_content(&oid, value);
        params.custom_extensions.push(ext);
    }

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| CryptoError::Signing(format!("CSR serialization failed: {e}")))?;

    Ok(csr.der().to_vec())
}

// ---------------------------------------------------------------------------
// StandardKeyGenerator
// ---------------------------------------------------------------------------

/// Supplies a new, exportable certificate private key to a certificate manager.
///
/// The requested key type is the manager policy's preference. The returned
/// key is used to sign the CSR and is persisted with the issued certificate.
#[async_trait::async_trait]
pub trait CertificateKeySource: Send + Sync {
    /// Generate a new key for the certificate's subjects.
    async fn generate_key(&self, subjects: &[String], key_type: KeyType) -> Result<PrivateKey>;
}

/// A standard, in-memory key generator.
///
/// By default it generates ECDSA P-256 keys.
#[derive(Debug, Clone)]
pub struct StandardKeyGenerator {
    /// The type of keys this generator will produce.
    pub key_type: KeyType,
}

impl Default for StandardKeyGenerator {
    fn default() -> Self {
        Self {
            key_type: KeyType::EcdsaP256,
        }
    }
}

impl StandardKeyGenerator {
    /// Creates a new generator for the given key type.
    pub fn new(key_type: KeyType) -> Self {
        Self { key_type }
    }

    /// Generates a new private key using the configured key type.
    pub fn generate_key(&self) -> Result<PrivateKey> {
        generate_private_key(self.key_type)
    }
}

// ---------------------------------------------------------------------------
// IDN / domain normalization
// ---------------------------------------------------------------------------

/// Normalize a domain name to ASCII punycode (IDNA encoding).
///
/// International Domain Names (IDNs) containing non-ASCII characters are
/// converted to their ASCII-compatible encoding (ACE) form using the IDNA
/// standard.
///
/// # Errors
///
/// Returns [`CryptoError::Signing`] if the domain cannot be converted
/// (e.g. it contains invalid characters for IDNA).
pub fn normalize_domain(domain: &str) -> Result<String> {
    idna::domain_to_ascii(domain)
        .map_err(|_| CryptoError::Signing(format!("IDNA conversion failed for '{domain}'")).into())
}

fn tls_provider() -> Result<Arc<rustls::crypto::CryptoProvider>> {
    use rustls::crypto::CryptoProvider;

    if CryptoProvider::get_default().is_none() {
        crate::install_default_crypto_provider();
    }
    CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| Error::Config("missing rustls crypto provider".into()))
}

/// Start a server configuration with the process provider and rustls defaults.
///
/// Installs certon's provider if none has been selected. Returns [`Error::Config`]
/// if rustls cannot use the provider with its default protocol versions.
pub fn try_tls_server_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>> {
    ServerConfig::builder_with_provider(tls_provider()?)
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Config(format!("failed to configure server TLS versions: {error}")))
}

/// Start a server configuration using the host's provider and rustls defaults.
///
/// Installs certon's provider if the process has not selected one.
///
/// # Panics
///
/// Panics if the provider cannot support the default TLS versions.
/// Use [`try_tls_server_builder`] to handle this error.
pub fn tls_server_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    try_tls_server_builder().expect("provider must support the default TLS versions")
}

/// Start a client configuration with the process provider and rustls defaults.
///
/// Installs certon's provider if none has been selected. Returns [`Error::Config`]
/// if rustls cannot use the provider with its default protocol versions.
pub fn try_tls_client_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>> {
    ClientConfig::builder_with_provider(tls_provider()?)
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::Config(format!("failed to configure client TLS versions: {error}")))
}

/// Start a client configuration using the host's provider and rustls defaults.
///
/// Installs certon's provider if the process has not selected one.
///
/// # Panics
///
/// Panics if the provider cannot support the default TLS versions.
/// Use [`try_tls_client_builder`] to handle this error.
pub fn tls_client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    try_tls_client_builder().expect("provider must support the default TLS versions")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_builders_keep_the_process_provider() {
        crate::install_default_crypto_provider();
        let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
        let client = tls_client_builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let resolver = rustls::server::ResolvesServerCertUsingSni::new();
        let server = tls_server_builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        assert!(Arc::ptr_eq(client.crypto_provider(), provider));
        assert!(Arc::ptr_eq(server.crypto_provider(), provider));
    }

    #[test]
    fn test_generate_and_roundtrip_ecdsa_p256() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        assert_eq!(key.key_type(), KeyType::EcdsaP256);

        let pem_str = encode_private_key_pem(&key).unwrap();
        assert!(pem_str.contains("EC PRIVATE KEY"));

        let decoded = decode_private_key_pem(&pem_str).unwrap();
        assert_eq!(decoded.key_type(), KeyType::EcdsaP256);
    }

    #[test]
    fn test_generate_and_roundtrip_ecdsa_p384() {
        let key = generate_private_key(KeyType::EcdsaP384).unwrap();
        assert_eq!(key.key_type(), KeyType::EcdsaP384);

        let pem_str = encode_private_key_pem(&key).unwrap();
        assert!(pem_str.contains("EC PRIVATE KEY"));

        let decoded = decode_private_key_pem(&pem_str).unwrap();
        assert_eq!(decoded.key_type(), KeyType::EcdsaP384);
    }

    #[test]
    fn test_generate_and_roundtrip_ecdsa_p521() {
        let key = generate_private_key(KeyType::EcdsaP521).unwrap();
        assert_eq!(key.key_type(), KeyType::EcdsaP521);

        let pem_str = encode_private_key_pem(&key).unwrap();
        assert!(pem_str.contains("EC PRIVATE KEY"));

        let decoded = decode_private_key_pem(&pem_str).unwrap();
        assert_eq!(decoded.key_type(), KeyType::EcdsaP521);
    }

    #[test]
    fn test_generate_and_roundtrip_ed25519() {
        let key = generate_private_key(KeyType::Ed25519).unwrap();
        assert_eq!(key.key_type(), KeyType::Ed25519);

        let pem_str = encode_private_key_pem(&key).unwrap();
        assert!(pem_str.contains("PRIVATE KEY"));

        let decoded = decode_private_key_pem(&pem_str).unwrap();
        assert_eq!(decoded.key_type(), KeyType::Ed25519);
    }

    #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
    #[test]
    fn test_generate_and_roundtrip_rsa2048() {
        let key = generate_private_key(KeyType::Rsa2048).unwrap();
        assert_eq!(key.key_type(), KeyType::Rsa2048);

        let pem_str = encode_private_key_pem(&key).unwrap();
        assert!(pem_str.contains("RSA PRIVATE KEY"));

        let decoded = decode_private_key_pem(&pem_str).unwrap();
        assert_eq!(decoded.key_type(), KeyType::Rsa2048);
    }

    #[test]
    fn test_hash_key_deterministic() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let h1 = hash_key(&key);
        let h2 = hash_key(&key);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256 hex = 64 chars
    }

    #[test]
    fn test_encode_certificate_pem() {
        let fake_der = b"not-a-real-cert";
        let pem_str = encode_certificate_pem(fake_der);
        assert!(pem_str.contains("CERTIFICATE"));
    }

    #[test]
    fn test_csr_generation_ecdsa_p256() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let domains = vec!["example.com".to_string(), "www.example.com".to_string()];
        let csr_der = generate_csr(&key, &domains, false).unwrap();
        assert!(!csr_der.is_empty());
    }

    #[test]
    fn test_csr_generation_with_ip() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let domains = vec!["example.com".to_string(), "192.168.1.1".to_string()];
        let csr_der = generate_csr(&key, &domains, false).unwrap();
        assert!(!csr_der.is_empty());
    }

    #[test]
    fn test_csr_empty_domains_fails() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let result = generate_csr(&key, &[], false);
        assert!(result.is_err());
    }

    #[test]
    fn test_csr_with_must_staple() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let domains = vec!["example.com".to_string()];
        let csr_der = generate_csr(&key, &domains, true).unwrap();
        assert!(!csr_der.is_empty());
    }

    fn csr_common_name(csr_der: &[u8]) -> Option<String> {
        use x509_parser::prelude::*;
        let (_, csr) = X509CertificationRequest::from_der(csr_der).unwrap();
        csr.certification_request_info
            .subject
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned)
    }

    #[test]
    fn test_csr_ip_omits_common_name() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let csr_der = generate_csr(&key, &[ip.to_string()], false).unwrap();
            assert_eq!(
                csr_common_name(&csr_der),
                None,
                "IP CSR for {ip} must not include a CommonName"
            );
        }
    }

    #[test]
    fn test_csr_long_domain_omits_common_name() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let long_domain = format!("{}.example.com", "a".repeat(60));
        assert!(long_domain.len() > 64);
        let csr_der = generate_csr(&key, &[long_domain], false).unwrap();
        assert_eq!(
            csr_common_name(&csr_der),
            None,
            ">64-byte domain CSR must not include a CommonName"
        );

        let exact_64 = format!("{}.example.com", "a".repeat(52));
        assert_eq!(exact_64.len(), 64);
        let csr_der_64 = generate_csr(&key, std::slice::from_ref(&exact_64), false).unwrap();
        assert_eq!(
            csr_common_name(&csr_der_64).as_deref(),
            Some(exact_64.as_str())
        );
    }

    #[test]
    fn test_csr_uri_and_email_omit_common_name() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        for subject in ["mailto:user@example.com", "https://example.com"] {
            let csr_der = generate_csr(&key, &[subject.to_string()], false).unwrap();
            assert_eq!(
                csr_common_name(&csr_der),
                None,
                "non-DNS SAN {subject} must not include a CommonName"
            );
        }
    }

    #[test]
    fn test_standard_key_generator_default() {
        let keygen = StandardKeyGenerator::default();
        assert_eq!(keygen.key_type, KeyType::EcdsaP256);
        let key = keygen.generate_key().unwrap();
        assert_eq!(key.key_type(), KeyType::EcdsaP256);
    }

    #[cfg(not(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys")))]
    #[test]
    fn an_rsa_key_says_which_build_refuses_it() {
        // "unknown key type" would send somebody looking at their key. The key
        // is fine; this build was asked not to carry RSA.
        let pem = "-----BEGIN RSA PRIVATE KEY-----
AAAA
-----END RSA PRIVATE KEY-----
";
        let error = decode_private_key_pem(pem).unwrap_err().to_string();
        assert!(error.contains("rsa-keys"), "{error}");
    }

    #[test]
    fn test_key_type_display() {
        assert_eq!(KeyType::EcdsaP256.to_string(), "p256");
        assert_eq!(KeyType::EcdsaP384.to_string(), "p384");
        assert_eq!(KeyType::EcdsaP521.to_string(), "p521");
        #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
        {
            assert_eq!(KeyType::Rsa2048.to_string(), "rsa2048");
            assert_eq!(KeyType::Rsa4096.to_string(), "rsa4096");
            assert_eq!(KeyType::Rsa8192.to_string(), "rsa8192");
        }
        assert_eq!(KeyType::Ed25519.to_string(), "ed25519");
    }

    #[test]
    fn test_key_type_default() {
        assert_eq!(KeyType::default(), KeyType::EcdsaP256);
    }

    #[test]
    fn test_private_key_serialization() {
        let key = generate_private_key(KeyType::EcdsaP256).unwrap();
        let json = serde_json::to_string(&key).unwrap();
        let deserialized: PrivateKey = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.key_type(), key.key_type());
        assert_eq!(deserialized.pkcs8_der(), key.pkcs8_der());
    }

    #[test]
    fn test_decode_invalid_pem() {
        let result = decode_private_key_pem("not valid pem data");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_certs_empty_bundle() {
        let result =
            parse_certs_from_pem_bundle("-----BEGIN SOMETHING-----\n-----END SOMETHING-----\n");
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod async_key_generation_tests {
    use std::future::{Future, poll_fn};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::task::Poll;
    use std::time::Duration;

    use super::*;

    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        changed: Condvar,
    }
    impl Gate {
        fn with_watchdog() -> Arc<Self> {
            let gate = Arc::new(Self::default());
            let rescue = gate.clone();
            // A scheduling regression must fail rather than leave a blocking
            // worker preventing the test runtime from shutting down forever.
            std::thread::spawn(move || {
                let open = rescue.open.lock().unwrap();
                let (mut open, _) = rescue
                    .changed
                    .wait_timeout_while(open, Duration::from_secs(30), |open| !*open)
                    .unwrap();
                if !*open {
                    *open = true;
                    rescue.changed.notify_all();
                }
            });
            gate
        }
        fn wait(&self) {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.changed.wait(open).unwrap();
            }
        }
        fn release(&self) {
            *self.open.lock().unwrap() = true;
            self.changed.notify_all();
        }
    }
    // Always release controlled workers during an assertion failure too.
    struct ReleaseOnDrop(Arc<Gate>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    #[tokio::test]
    async fn blocking_key_work_allows_a_single_thread_runtime_heartbeat() {
        let budget = Arc::new(Semaphore::new(1));
        let gate = Gate::with_watchdog();
        let _release = ReleaseOnDrop(gate.clone());
        let (entered, started) = tokio::sync::oneshot::channel();
        let (pulse, heartbeat) = std::sync::mpsc::channel();
        let observed = {
            let gate = gate.clone();
            std::thread::spawn(move || {
                let progressed = heartbeat.recv_timeout(Duration::from_secs(30)).is_ok();
                gate.release();
                progressed
            })
        };
        let worker_thread = std::thread::current().id();
        let work = tokio::spawn(bounded_key_generation(budget, move || {
            assert_ne!(std::thread::current().id(), worker_thread);
            entered.send(()).unwrap();
            gate.wait();
            Ok(())
        }));
        started.await.unwrap();
        // The controlled CPU job cannot finish until this async timer fires.
        tokio::time::sleep(Duration::from_millis(1)).await;
        pulse.send(()).unwrap();
        work.await.unwrap().unwrap();
        assert!(
            observed.join().unwrap(),
            "key work blocked the async heartbeat"
        );
    }

    #[tokio::test]
    async fn key_work_never_exceeds_the_admitted_concurrency() {
        let budget = Arc::new(Semaphore::new(2));
        let gate = Gate::with_watchdog();
        let _release = ReleaseOnDrop(gate.clone());
        let running = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..6 {
            let budget = budget.clone();
            let gate = gate.clone();
            let running = running.clone();
            let maximum = maximum.clone();
            let entered = entered.clone();
            tasks.spawn(bounded_key_generation(budget, move || {
                let count = running.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(count, Ordering::SeqCst);
                entered.send(()).unwrap();
                gate.wait();
                running.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            }));
        }
        for _ in 0..2 {
            started.recv().await.unwrap();
        }
        assert_eq!(budget.available_permits(), 0);
        assert!(started.try_recv().is_err());
        assert_eq!(running.load(Ordering::SeqCst), 2);
        gate.release();
        while let Some(result) = tasks.join_next().await {
            result.unwrap().unwrap();
        }
        assert_eq!(maximum.load(Ordering::SeqCst), 2);
        assert_eq!(budget.available_permits(), 2);
    }

    #[tokio::test]
    async fn cancelling_a_caller_keeps_its_running_worker_admitted() {
        let budget = Arc::new(Semaphore::new(1));
        let gate = Gate::with_watchdog();
        let _release = ReleaseOnDrop(gate.clone());
        let (entered, started) = tokio::sync::oneshot::channel();
        let worker_gate = gate.clone();
        let first = tokio::spawn(bounded_key_generation(budget.clone(), move || {
            entered.send(()).unwrap();
            worker_gate.wait();
            Ok(())
        }));
        started.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(budget.clone().try_acquire_owned().is_err());
        let second_started = Arc::new(AtomicBool::new(false));
        let observed = second_started.clone();
        let mut second = Box::pin(bounded_key_generation(budget.clone(), move || {
            observed.store(true, Ordering::SeqCst);
            Ok(())
        }));
        poll_fn(|context| {
            assert!(second.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!second_started.load(Ordering::SeqCst));
        gate.release();
        second.await.unwrap();
        assert!(second_started.load(Ordering::SeqCst));
        assert_eq!(budget.available_permits(), 1);
    }

    #[test]
    fn cancelling_a_queued_job_retains_its_budget_until_the_worker_runs() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let gate = Gate::with_watchdog();
            let _release = ReleaseOnDrop(gate.clone());
            let (entered, started) = tokio::sync::oneshot::channel();
            let worker_gate = gate.clone();
            let blocker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                worker_gate.wait();
            });
            started.await.unwrap();
            let budget = Arc::new(Semaphore::new(1));
            let completed = Arc::new(AtomicBool::new(false));
            let observed = completed.clone();
            let mut caller = Box::pin(bounded_key_generation(budget.clone(), move || {
                observed.store(true, Ordering::SeqCst);
                Ok(())
            }));
            poll_fn(|context| {
                assert!(caller.as_mut().poll(context).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(
                !completed.load(Ordering::SeqCst),
                "the only blocking thread must still be occupied"
            );
            drop(caller);
            assert_eq!(
                budget.available_permits(),
                0,
                "dropping the caller must not release its queued worker's admission"
            );
            gate.release();
            blocker.await.unwrap();
            let permit = budget.acquire().await.unwrap();
            assert!(completed.load(Ordering::SeqCst));
            drop(permit);
        });
    }

    #[tokio::test]
    async fn returned_errors_and_panics_release_the_worker_budget() {
        let budget = Arc::new(Semaphore::new(1));
        let error = bounded_key_generation::<(), _>(budget.clone(), || {
            Err(crate::Error::Other("controlled generation error".into()))
        })
        .await
        .unwrap_err();
        assert!(matches!(error, crate::Error::Other(_)));
        assert_eq!(budget.available_permits(), 1);
        let error = bounded_key_generation::<(), _>(budget.clone(), || {
            panic!("controlled generation panic")
        })
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            crate::Error::Crypto(CryptoError::KeyGeneration(_))
        ));
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(bounded_key_generation(budget, || Ok(42)).await.unwrap(), 42);
    }

    #[tokio::test]
    async fn different_job_result_types_share_the_process_budget() {
        let gate = Gate::with_watchdog();
        let _release = ReleaseOnDrop(gate.clone());
        let (entered, mut started) = tokio::sync::mpsc::unbounded_channel();
        let first_gate = gate.clone();
        let first_entered = entered.clone();
        let first = tokio::spawn(run_key_generation(move || {
            first_entered.send(()).unwrap();
            first_gate.wait();
            Ok(7usize)
        }));
        let second_gate = gate.clone();
        let second = tokio::spawn(run_key_generation(move || {
            entered.send(()).unwrap();
            second_gate.wait();
            Ok(String::from("generated"))
        }));
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(30), started.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            ASYNC_KEY_GENERATION_BUDGET
                .get()
                .unwrap()
                .available_permits(),
            0
        );
        let executed = Arc::new(AtomicBool::new(false));
        let observed = executed.clone();
        let mut third = Box::pin(run_key_generation(move || {
            observed.store(true, Ordering::SeqCst);
            Ok(false)
        }));
        poll_fn(|context| {
            assert!(third.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!executed.load(Ordering::SeqCst));
        gate.release();
        assert_eq!(first.await.unwrap().unwrap(), 7);
        assert_eq!(second.await.unwrap().unwrap(), "generated");
        assert!(!third.await.unwrap());
        assert!(executed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn async_keys_roundtrip_and_produce_valid_signed_csrs() {
        use x509_parser::prelude::FromDer;
        for key_type in [
            KeyType::EcdsaP256,
            KeyType::EcdsaP384,
            KeyType::EcdsaP521,
            KeyType::Ed25519,
            #[cfg(any(feature = "rsa-keys", feature = "aws-lc-rsa-keys"))]
            KeyType::Rsa2048,
        ] {
            let key = generate_private_key_async(key_type).await.unwrap();
            assert_eq!(key.key_type(), key_type);
            let pem = encode_private_key_pem(&key).unwrap();
            let decoded = decode_private_key_pem(&pem).unwrap();
            assert_eq!(decoded.pkcs8_der(), key.pkcs8_der());
            // ring's rcgen backend does not support P-521 signing; generation
            // and PEM decoding still exercise that algorithm above.
            if key_type == KeyType::EcdsaP521 && !cfg!(feature = "aws-lc-rs") {
                continue;
            }
            let csr = generate_csr(&decoded, &["example.com".into()], false).unwrap();
            let (_, parsed) =
                x509_parser::certification_request::X509CertificationRequest::from_der(&csr)
                    .unwrap();
            #[cfg(feature = "aws-lc-rs")]
            if key_type == KeyType::EcdsaP521 {
                // x509-parser's verification helper does not support P-521.
                let public = aws_lc_rs::signature::UnparsedPublicKey::new(
                    &aws_lc_rs::signature::ECDSA_P521_SHA512_ASN1,
                    &parsed
                        .certification_request_info
                        .subject_pki
                        .subject_public_key
                        .data,
                );
                public
                    .verify(
                        parsed.certification_request_info.raw,
                        &parsed.signature_value.data,
                    )
                    .unwrap();
            } else {
                parsed.verify_signature().unwrap();
            }
            #[cfg(not(feature = "aws-lc-rs"))]
            parsed.verify_signature().unwrap();
        }
    }

    #[test]
    fn test_hex_encode_lookup_table() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0f, 0x10, 0xa5, 0xff]), "000f10a5ff");
    }

    #[test]
    fn test_detect_ec_curve_from_sec1_prefers_parameters_oid() {
        // Construct a SEC 1 ECPrivateKey with an atypical 31-byte scalar
        // (e.g. stripped leading zero) and explicit [0] parameters OID.
        let version = der_wrap(0x02, &[0x01]);
        let short_scalar = der_wrap(0x04, &[0x42; 31]);

        for (oid, expected) in [
            (OID_P256, KeyType::EcdsaP256),
            (OID_P384, KeyType::EcdsaP384),
            (OID_P521, KeyType::EcdsaP521),
        ] {
            let params = der_wrap(0xA0, oid);
            let mut body = Vec::new();
            body.extend_from_slice(&version);
            body.extend_from_slice(&short_scalar);
            body.extend_from_slice(&params);
            let sec1 = der_wrap(0x30, &body);
            assert_eq!(detect_ec_curve_from_sec1(&sec1), expected);
        }

        // Without [0] parameters, fall back to scalar length.
        for (len, expected) in [
            (32, KeyType::EcdsaP256),
            (48, KeyType::EcdsaP384),
            (66, KeyType::EcdsaP521),
        ] {
            let scalar = der_wrap(0x04, &vec![0x11; len]);
            let mut body = Vec::new();
            body.extend_from_slice(&version);
            body.extend_from_slice(&scalar);
            let sec1 = der_wrap(0x30, &body);
            assert_eq!(detect_ec_curve_from_sec1(&sec1), expected);
        }
    }

    #[test]
    fn test_private_key_zeroize() {
        let mut key = generate_private_key(KeyType::EcdsaP256).unwrap();
        assert!(!key.pkcs8_der().is_empty());
        assert!(key.pkcs8_der().iter().any(|&b| b != 0));
        key.zeroize();
        assert!(key.pkcs8_der().is_empty());
    }
}
