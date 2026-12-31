# Changelog

## 0.9.0 — 2026-12-31

### Breaking changes

- Replace raw certificate private key fields with a zeroizing `CertificatePrivateKey` and preserve the source of `Error::NoRetry`. (#136)

### Added and fixed

- Add a maintenance handle, bound concurrent authorizations and apply issuance rate limits. (#133–135)
- Improve OCSP and Link parsing, storage reloads and static certificate retention. Document private key directory permissions. (#134, #135, #137)

## 0.8.0 — 2026-12-27

### Breaking changes

- `KeyType` is now non-exhaustive. Add a wildcard arm when matching it.
  Unsupported ACME account keys are rejected before generation. (#130)

### Added and fixed

- Add fallible issuer and TLS configuration builders and an optional timeout
  for the entire ZeroSSL REST issuance operation. (#125, #128, #132)
- Preserve forced renewal requests, respect issuer retry windows and ACME
  Retry-After hints, and report stalled OCSP work. (#122–#125, #129)
- Distinguish long SAN sets and verify certificate identities when reading
  legacy storage entries. (#126)
- Reclaim idle ACME account rate limiters in bounded batches. (#131)

## 0.7.0 — 2026-12-18

### Breaking changes

- Replace `time` with `jiff` v1 (`default-features = false, features = ["std", "serde"]`).
  Public timestamp and duration fields/signatures (`Certificate::{not_before, not_after, lifetime}`,
  `currently_in_renewal_window`, `OcspResponse::{this_update, next_update, produced_at, revoked_at}`,
  `RenewalInfo::selected_time`, and `KeyInfo::modified`) now use `jiff::Timestamp`
  and `jiff::SignedDuration`. (#121)

## 0.6.1 — 2026-12-14

### Security and hardening

- Disable automatic HTTP redirects on OCSP and AIA issuer-certificate requests (`reqwest::redirect::Policy::none()`) and validate `http`/`https` schemes with a non-empty host. (#120)
- Canonicalize IPv4-mapped IPv6 addresses (e.g., `::ffff:127.0.0.1`) in `is_internal_ip` / `subject_is_internal`. (#120)
- Keep raw upstream provider response bodies out of ZeroSSL diagnostic logs and error messages. (#120)

## 0.6.0 — 2026-12-12

### Breaking changes

- Make `CertManager` storage, certificate-store, and validated policy fields
  read-only outside the crate. Read them through `storage()`, `certificates()`,
  and `policy()`. Use `CertManager::builder()` to configure new backends or
  policy, including an explicit independent certificate store when needed. (#115)
- Remove the public unreasoned `maintain::start_maintenance` entry point and
  `maintain::RenewFn` alias. Use `certon::start_maintenance(&manager)` to follow
  live cache intervals, or `maintain::start_maintenance_with_policy` with an
  explicit certificate store, renewal ratio, and reasoned callback. (#117)
- Change `RenewalReason::Revoked` to `Revoked { leaf_hash }` so callbacks can
  recheck the observed leaf after asynchronous waits before forcing renewal.
  `RenewalReason` remains `Clone` but no longer implements `Copy`. (#117)

### Added and corrected

- Add an explicit offline importer and `import_certificate` example for legacy
  certificate triplets. Validate names, key ownership, and revocation state
  before writing a snapshot; preserve original files and existing snapshots.
  The runtime legacy-reading fallback remains available. (#119)
- Build rustls client, server, and verifier configurations with the selected
  cryptography provider. Preserve safe default protocols and certificate
  verification behavior. (#116)
- Move each lock acquisition token into a single owned unlock task. Preserve
  observable explicit-release errors and log backend failures even after the
  waiter is cancelled, without retrying an ambiguous unlock. (#118)
- Derive `Clone` for `CertManager` and share its existing queue, cache, and
  backend handles when creating detached background configuration. (#115)

### Performance and maintenance

- Borrow certificate metadata and PEM buffers when encoding certificate
  snapshots, avoiding temporary clones while preserving the storage format. (#113)
- Track active background jobs directly, reuse expired cooldown entries, and
  avoid full cooldown scans for duplicate requests. Existing admission limits,
  rate-limit ordering, and cooldown behavior remain in effect. (#114)
- Use runner defaults for Windows build storage.

The minimum supported Rust version remains 1.95. See the
[0.6 migration guide](MIGRATION.md#from-05-to-06).

Full changes: https://github.com/salvo-rs/certon/compare/v0.5.0...v0.6.0

## Earlier releases

See the [GitHub releases](https://github.com/salvo-rs/certon/releases).
