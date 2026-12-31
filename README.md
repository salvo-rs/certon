# Certon

**Automatic HTTPS/TLS certificate management for Rust, powered by the ACME protocol.**

<!-- badges -->
[![Crates.io](https://img.shields.io/crates/v/certon.svg)](https://crates.io/crates/certon)
[![Documentation](https://img.shields.io/docsrs/certon.svg)](https://docs.rs/certon)
[![License](https://img.shields.io/crates/l/certon.svg)](LICENSE)

**English** | [简体中文](README.zh.md)

Certon brings production-grade automatic certificate management to Rust programs: obtain, renew, and serve TLS certificates from any ACME-compatible Certificate Authority, with just a few lines of code.

```rust
use certon::CertManager;

#[tokio::main]
async fn main() -> certon::Result<()> {
    let domains = vec!["example.com".into()];
    let tls_config = certon::manage_with_agreement(&domains, true).await?;
    // Use tls_config with tokio-rustls, hyper, axum, salvo, etc.
    Ok(())
}
```

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage Examples](#usage-examples)
  - [Basic -- Manage Certificates with Defaults](#basic--manage-certificates-with-defaults)
  - [Custom CA and Email](#custom-ca-and-email)
  - [DNS-01 Challenge (Wildcard Certificates)](#dns-01-challenge-wildcard-certificates)
  - [ZeroSSL](#zerossl)
  - [Custom Storage Backend](#custom-storage-backend)
  - [On-Demand TLS](#on-demand-tls)
  - [External Certificate Sources and Maintenance](#external-certificate-sources-and-maintenance)
  - [Event Callbacks](#event-callbacks)
- [Architecture Overview](#architecture-overview)
- [The ACME Challenges](#the-acme-challenges)
  - [HTTP-01 Challenge](#http-01-challenge)
  - [TLS-ALPN-01 Challenge](#tls-alpn-01-challenge)
  - [DNS-01 Challenge](#dns-01-challenge)
- [Storage](#storage)
- [Certificate Maintenance](#certificate-maintenance)
- [On-Demand TLS (Detailed)](#on-demand-tls-detailed)
- [API Reference](#api-reference)
- [License](#license)

---

## Features

- **Fully automatic certificate management** -- obtain, renew, and cache TLS certificates without manual intervention
- **All three ACME challenge types** -- HTTP-01, TLS-ALPN-01, and DNS-01
- **Multiple CA support** -- Let's Encrypt (production and staging), ZeroSSL, Google Trust Services, or any ACME-compliant CA
- **OCSP stapling** -- automatic OCSP response fetching and stapling for improved privacy and performance; staples are persisted to storage across restarts
- **Wildcard certificates** -- via the DNS-01 challenge with a pluggable `DnsProvider` trait
- **On-demand TLS** -- obtain certificates at handshake time for previously unknown domains, with configurable allowlists, decision functions, and rate limiting
- **Certificate caching** -- in-memory `CertCache` with domain name indexing and wildcard matching for fast TLS handshake lookups
- **Configurable key types** -- ECDSA P-256 (default), ECDSA P-384, RSA 2048, RSA 4096, and Ed25519
- **Background maintenance** -- automatic renewal checks (every 10 minutes) and OCSP staple refresh (every hour)
- **Built-in rate limiting** -- prevents overwhelming CAs with too many requests
- **Retry with exponential backoff** -- failed certificate operations are retried with increasing delays (up to 30 days)
- **Distributed challenge solving** -- `DistributedSolver` coordinates challenges across multiple instances via shared `Storage`, enabling clustered deployments behind load balancers
- **File system storage with atomic writes** -- default `FileStorage` uses write-to-temp-then-rename for crash safety and permanent OS advisory lock files tied to open handles for process and cluster coordination
- **Custom storage backends** -- implement the `Storage` trait to use databases, KV stores, or any other persistence layer
- **Event callbacks** -- observe certificate lifecycle events (`cert_obtaining`, `cert_obtained`, `cert_renewed`, `cert_failed`, `cert_revoked`, etc.)
- **Builder pattern** -- ergonomic `CertManager::builder()`, `AcmeIssuer::builder()`, and `ZeroSslIssuer::builder()` for easy configuration
- **External Account Binding (EAB)** -- first-class support for CAs that require EAB (e.g., ZeroSSL)
- **Certificate chain preference** -- select preferred chains by root/issuer Common Name or chain size
- **Certificate revocation** -- revoke compromised certificates via the ACME protocol
- **Native rustls integration** -- `CertResolver` implements `rustls::server::ResolvesServerCert` and plugs directly into any rustls-based server
- **Pluggable crypto backend** -- defaults to `aws-lc-rs` (high performance, FIPS support); optionally switch to `ring` (pure Rust compilation, smaller binary)

## Requirements

1. **Rust 2024 edition** (Rust 1.95+) with a Tokio async runtime
2. **Public DNS name(s)** you control, pointed (A/AAAA records) at your server
3. **Port 80** accessible from the public internet (for HTTP-01 challenge), and/or **port 443** (for TLS-ALPN-01 challenge)
   - These can be forwarded to other ports you control
   - Or use the DNS-01 challenge to waive both requirements entirely
   - This is a requirement of the ACME protocol, not a library limitation
4. **Persistent storage** for certificates, keys, and metadata
   - Default: local file system (`~/.local/share/certon` on Linux, `~/Library/Application Support/certon` on macOS, `%APPDATA%/certon` on Windows)
   - Custom backends available via the `Storage` trait

> **Before using this library, your domain names MUST be pointed (A/AAAA records) at your server (unless you use the DNS-01 challenge).**

## Installation

Add `certon` to your `Cargo.toml`:

```toml
[dependencies]
certon = "0.8"
tokio = { version = "1", features = ["full"] }
```

### Crypto Backend

Certon supports two crypto backends, selected via feature flags:

| Feature | Description | Default |
|---|---|---|
| `aws-lc-rs` | AWS Libcrypto (aws-lc-rs), excellent performance, FIPS support | **enabled by default** |
| `ring` | ring crypto library, pure Rust compilation, smaller binary | optional |

The default `aws-lc-rs` backend requires no extra configuration. To use `ring` instead:

```toml
[dependencies]
certon = { version = "0.8", default-features = false, features = ["ring", "zerossl", "dns-01", "rsa-keys"] }
```

### Optional Features

Everything below is on by default, so nothing changes unless you ask. Turning
one off is how you stop paying for something you do not use -- in compile
time, in API surface, and in the dependency tree somebody has to audit.

| Feature | What it adds | Cost when on |
|---|---|---|
| `zerossl` | `ZeroSslIssuer` and `ZeroSslApiIssuer` | no extra crates |
| `dns-01` | `Dns01Solver` and `DnsProvider`, for wildcard certificates | 24 crates (a DNS resolver) |
| `aws-lc-rsa-keys` | Native RSA 2048/4096/8192 generation and decoding | Enabled by default |
| `rsa-keys` | RSA generation and decoding for existing feature selections, including `ring` | Optional RustCrypto RSA dependency |

To build without RSA key generation or decoding, disable default features and
select a crypto provider, for example `features = ["ring"]`.

### Custom rustls providers

Install your process-wide rustls provider before calling Certon's HTTP or TLS
APIs. Certon keeps an existing provider and installs its default if needed.
Use `CertManager::try_server_config()`, `crypto::try_tls_server_builder()`
or `crypto::try_tls_client_builder()` to handle incompatible provider settings
as `certon::Error::Config`. A provider restricted to TLS 1.3 can work with the
default protocol versions if it supplies compatible cipher suites and key
exchange groups.

The existing `server_config()`, `tls_server_builder()` and `tls_client_builder()`
retain their signatures and panic on incompatible settings. The fallible
listener, mTLS client and standalone TLS-ALPN-01 setup paths propagate the
configuration error to the caller.

## Quick Start

Review the CA terms before passing `true` to `manage_with_agreement`. The
original `manage()` and `obtain()` retain agreement disabled; new accounts
require explicit consent. For recurring renewal, keep a `CertManager` and call
`certon::start_maintenance(&manager)` as shown below.

The simplest way to get started -- one function call obtains or loads the certificates:

```rust
use certon::CertManager;

#[tokio::main]
async fn main() -> certon::Result<()> {
    let domains = vec!["example.com".into()];

    // Obtain (or load from storage) certificates and return a
    // rustls::ServerConfig ready for use with any TLS server.
    let tls_config = certon::manage_with_agreement(&domains, true).await?;

    // Use tls_config with tokio-rustls, hyper, axum, salvo, etc.
    Ok(())
}
```

This will:
1. Create a `FileStorage` in the default OS-specific directory.
2. Obtain certificates from Let's Encrypt (production) for the given domains.
3. Return a `rustls::ServerConfig` wired up with a `CertResolver` that serves the managed certificates.

## Usage Examples

### Basic -- Manage Certificates with Defaults

```rust
use std::sync::Arc;
use certon::{CertManager, FileStorage, Storage};

#[tokio::main]
async fn main() -> certon::Result<()> {
    let storage: Arc<dyn Storage> = Arc::new(FileStorage::default());
    // Review the CA terms before setting agreed(true).
    let issuer = certon::AcmeIssuer::builder()
        .storage(storage.clone())
        .agreed(true)
        .http01_solver(Arc::new(certon::Http01Solver::default()))
        .build();
    let manager = CertManager::builder()
        .storage(storage)
        .issuers(vec![Arc::new(issuer)])
        .build();

    let domains = vec!["example.com".into(), "www.example.com".into()];
    manager.manage(&domains).await?;

    // Start background maintenance (renewal + OCSP refresh).
    let _handle = certon::start_maintenance(&manager);
    tokio::signal::ctrl_c().await.ok();
    manager.cache.stop_and_wait().await;

    Ok(())
}
```

### Custom CA and Email

```rust
use std::sync::Arc;
use certon::{
    AcmeIssuer, CertManager, FileStorage, Storage,
    LETS_ENCRYPT_STAGING,
};

let storage: Arc<dyn Storage> = Arc::new(FileStorage::default());

let issuer = AcmeIssuer::builder()
    .ca(LETS_ENCRYPT_STAGING) // Use staging while developing!
    .email("admin@example.com")
    .agreed(true)
    .storage(storage.clone())
    .build();

let manager = CertManager::builder()
    .storage(storage)
    .issuers(vec![Arc::new(issuer)])
    .build();
```

### DNS-01 Challenge (Wildcard Certificates)

The DNS-01 challenge is required for wildcard certificates and works even when your server is not publicly accessible.

```rust
use std::sync::Arc;
use certon::{AcmeIssuer, Dns01Solver, DnsProvider};

// Implement DnsProvider for your DNS service (Cloudflare, Route53, etc.)
let dns_solver = Arc::new(Dns01Solver::new(
    Box::new(my_dns_provider),
));

let issuer = AcmeIssuer::builder()
    .dns01_solver(dns_solver)
    .email("admin@example.com")
    .agreed(true)
    .storage(storage.clone())
    .build();

// Now you can obtain wildcard certificates:
let domains = vec!["*.example.com".into()];
```

To implement a DNS provider, implement the `DnsProvider` trait:

```rust
use async_trait::async_trait;
use certon::{DnsProvider, Result};

struct MyDnsProvider { /* ... */ }

#[async_trait]
impl DnsProvider for MyDnsProvider {
    async fn set_record(
        &self, zone: &str, name: &str, value: &str, ttl: u32,
    ) -> Result<()> {
        // Create a TXT record via your DNS provider's API
        Ok(())
    }

    async fn delete_record(
        &self, zone: &str, name: &str, value: &str,
    ) -> Result<()> {
        // Delete the TXT record
        Ok(())
    }
}
```

### ZeroSSL

ZeroSSL provides free certificates via ACME with External Account Binding. Certon handles EAB provisioning automatically using your ZeroSSL API key.

```rust
use std::sync::Arc;
use certon::{CertManager, FileStorage, Storage, ZeroSslIssuer};

let storage: Arc<dyn Storage> = Arc::new(FileStorage::default());

let issuer = ZeroSslIssuer::builder()
    .api_key("your-zerossl-api-key")
    .email("admin@example.com")
    .storage(storage.clone())
    .build()
    .await?;

let manager = CertManager::builder()
    .storage(storage)
    .issuers(vec![Arc::new(issuer)])
    .build();
```

For email validation through the ZeroSSL REST API, configure a recipient for
each domain and choose an overall time limit that allows for manual approval.

```rust
use certon::{FileStorage, ZeroSslApiIssuer};
use std::{sync::Arc, time::Duration};

let issuer = ZeroSslApiIssuer::new("your-zerossl-api-key", Arc::new(FileStorage::default()))
    .with_validation_email("example.com", "admin@example.com")?
    .with_poll_interval(Duration::from_secs(10))
    .with_cert_obtain_timeout(Duration::from_secs(900));
```

The 15-minute limit in this example covers key and CSR generation, certificate
creation, email validation, polling and download together. By default there is
no overall deadline. Each HTTP request still has a 30-second timeout, and the
issuer polls at most 120 times with a default interval of 5 seconds. A local
timeout does not cancel a pending order at ZeroSSL.

### Custom Storage Backend

Implement the `Storage` trait to use databases, Redis, S3, or any other persistence layer. All instances sharing the same storage are considered part of the same cluster.

```rust
use async_trait::async_trait;
use certon::storage::{Storage, KeyInfo};
use certon::Result;

struct MyDatabaseStorage { /* ... */ }

#[async_trait]
impl Storage for MyDatabaseStorage {
    async fn store(&self, key: &str, value: &[u8]) -> Result<()> {
        // Write to your database
        Ok(())
    }

    async fn load(&self, key: &str) -> Result<Vec<u8>> {
        // Read from your database
        todo!()
    }

    async fn delete(&self, key: &str) -> Result<()> {
        // Delete from your database
        Ok(())
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        // Check key existence
        todo!()
    }

    async fn list(&self, path: &str, recursive: bool) -> Result<Vec<String>> {
        // List keys under a prefix
        todo!()
    }

    async fn stat(&self, key: &str) -> Result<KeyInfo> {
        // Return metadata for a key
        todo!()
    }

    async fn lock(&self, name: &str) -> Result<certon::LockToken> {
        todo!("acquire the lock and return its ownership token")
    }

    async fn unlock(&self, name: &str, token: &certon::LockToken) -> Result<()> {
        todo!("release only if the active lock still has this token")
    }
}
```

### On-Demand TLS

On-demand TLS obtains certificates at TLS handshake time for domains that have not been pre-configured. Always gate this with an allowlist or decision function to prevent abuse.

```rust
use std::collections::HashSet;
use std::sync::Arc;
use certon::{CertManager, OnDemandConfig};

let on_demand = Arc::new(OnDemandConfig {
    host_allowlist: Some(HashSet::from([
        "a.example.com".into(),
        "b.example.com".into(),
    ])),
    decision_func: None,
    rate_limit: None,
    obtain_func: None, // Wired up by CertManager internally
});

let manager = CertManager::builder()
    .storage(storage)
    .on_demand(on_demand)
    .build();

// Keep `maintenance` alive while serving connections with `listener.accept()`.
let maintenance = certon::start_maintenance(&manager);
let listener = manager.bind_tls("127.0.0.1:8443", Default::default()).await?;
```

### External Certificate Sources and Maintenance

Run `cargo run --example on_demand_tls` to complete two real TLS handshakes over loopback. The [example](examples/on_demand_tls.rs) uses local test credentials and needs no ACME account.

Implement `Manager` and pass the providers to `CertManagerBuilder::certificate_managers`. The async listener tries them in order after a cache miss and before authorized on-demand issuance. Providers retain ownership and maintenance of the certificates they return.

Use `CertManagerBuilder::maintenance_selector` to choose the manager that renews and maintains each cached certificate. The selected manager must share the same cache. Returning `None` uses the manager that started maintenance. Run `cargo run --example maintenance_config` to see a [per-certificate selection](examples/maintenance_config.rs) during a maintenance pass.

### Event Callbacks

Subscribe to certificate lifecycle events for logging, monitoring, or alerting:

```rust
use std::sync::Arc;

let manager = CertManager::builder()
    .storage(storage)
    .on_event(Arc::new(|event: &str, data: &serde_json::Value| {
        println!("Certificate event: {} {:?}", event, data);
    }))
    .build();
```

Events emitted include:
- `cert_obtaining` -- a certificate obtain operation is starting
- `cert_obtained` -- a certificate was successfully obtained
- `cert_renewed` -- a certificate was successfully renewed
- `cert_failed` -- a certificate obtain or renewal operation failed
- `cert_revoked` -- a certificate was revoked
- `cached_managed_cert` -- a managed certificate was loaded from storage into cache

## Architecture Overview

```
                    +-----------+
                    |  CertManager   |  Runs the lifecycle
                    +-----+-----+
                          |
          +---------------+---------------+
          |               |               |
    +-----v-----+   +----v----+   +------v------+
    |  Issuer   |   |  Cache  |   |   Storage   |
    +-----------+   +---------+   +-------------+
          |               |               |
    +-----v-----+   +----v--------+  +---v-----------+
    | AcmeIssuer|   | CertResolver|  | FileStorage   |
    | ZeroSSL   |   | (rustls)    |  | (or custom)   |
    +-----------+   +-------------+  +---------------+
          |
    +-----v-------+
    |  AcmeClient  |----> ACME CA (Let's Encrypt, ZeroSSL, etc.)
    +--------------+

    +------------------+
    | start_maintenance| ---> Renewal loop (every 10 min)
    |                  | ---> OCSP refresh loop (every 1 hr)
    +------------------+
```

**Key components:**

| Component | Role |
|---|---|
| `CertManager` | Runs the certificate lifecycle: obtain, renew, revoke, cache, serve |
| `Policy` | What it should do, as plain data |
| `AcmeIssuer` / `ZeroSslIssuer` | Implement the `Issuer` trait; drive the ACME protocol flow |
| `AcmeClient` | Low-level ACME HTTP client (directory, nonce, JWS signing, order management) |
| `CertCache` | In-memory certificate store indexed by domain name (with wildcard matching) |
| `CertResolver` | Implements `rustls::server::ResolvesServerCert`; resolves certificates during TLS handshakes |
| `Storage` / `FileStorage` | Persistent key-value storage with distributed locking |
| `start_maintenance` | Background tokio task for automatic renewal and OCSP refresh |

## The ACME Challenges

The ACME protocol verifies domain ownership through challenges. Certon supports all three standard challenge types.

### HTTP-01 Challenge

The HTTP-01 challenge proves control of a domain by serving a specific token at `http://<domain>/.well-known/acme-challenge/<token>` on **port 80**.

Certon's `Http01Solver` starts a lightweight HTTP server that automatically serves the challenge response. The server is started when a challenge is presented and stopped when the challenge completes.

```rust
use certon::Http01Solver;

let solver = Http01Solver::new(80); // or Http01Solver::default()
```

**Requirements:** Port 80 must be accessible from the public internet (directly or via port forwarding).

### TLS-ALPN-01 Challenge

The TLS-ALPN-01 challenge proves control of a domain by presenting a self-signed certificate with a special `acmeIdentifier` extension during a TLS handshake on **port 443**, negotiated via the `acme-tls/1` ALPN protocol.

Certon's `TlsAlpn01Solver` handles this by generating an ephemeral challenge certificate and serving it on a temporary TLS listener.

```rust
use certon::TlsAlpn01Solver;

let solver = TlsAlpn01Solver::new(443); // or TlsAlpn01Solver::default()
```

**Requirements:** Port 443 must be accessible from the public internet. This is often the most convenient challenge type because it uses the same port as your production TLS server.

### DNS-01 Challenge

The DNS-01 challenge proves control of a domain by creating a specific TXT record at `_acme-challenge.<domain>`. This is the **only** challenge type that supports wildcard certificates and does not require your server to be publicly accessible.

Certon's `Dns01Solver` accepts a `DnsProvider` implementation that creates and deletes TXT records via your DNS provider's API. It automatically waits for DNS propagation before notifying the CA.

```rust
use certon::Dns01Solver;

let solver = Dns01Solver::new(Box::new(my_cloudflare_provider));
// With custom propagation settings:
let solver = Dns01Solver::with_timeouts(
    Box::new(my_provider),
    std::time::Duration::from_secs(180),  // propagation timeout
    std::time::Duration::from_secs(5),    // check interval
);
```

**Requirements:** A DNS provider with an API, and an implementation of the `DnsProvider` trait.

## Storage

Certon requires persistent storage for certificates, private keys, metadata, OCSP staples, and lock files. Storage is abstracted behind the `Storage` trait, making it easy to swap backends.

**Default: `FileStorage`**

The built-in `FileStorage` stores everything on the local file system with these properties:

- **Atomic writes** -- data is written to a `.certon-write-<hex>.tmp` sibling file in the destination directory, synced, and atomically renamed into place, preventing partial reads
- **Process & cluster locking** -- permanent lock files under `<root>/locks/<name>.lock` use OS advisory locks tied to open file handles; crashed processes release ownership automatically without timestamp-eviction races
- **Platform-aware paths** -- defaults to `~/.local/share/certon` (Linux), `~/Library/Application Support/certon` (macOS), or `%APPDATA%/certon` (Windows)

**Clustering:** Any instances sharing the same storage backend are considered part of the same cluster. For `FileStorage`, a shared filesystem must correctly implement cross-host OS advisory locking. For custom backends, ensure that all instances point to the same database/service.

**Storage layout:**

```
<root>/
  certificates/<issuer>/<domain>/
    _certon/resource.v1.key -- atomic private snapshot (cert chain, key, metadata)
    <domain>.crt            -- PEM certificate chain
    <domain>.key            -- PEM private key
    <domain>.json           -- metadata (SANs, issuer info)
  revocations/
    <leaf-hash>.json        -- persistent revocation intent
  ocsp/
    <domain>-<hash>         -- cached OCSP responses
  acme/<issuer>/
    users/...               -- ACME account data and signing keys
  locks/
    <name>.lock             -- permanent OS advisory lock files
```

### Deployment Access Boundary Verification

`FileStorage` stores certificate private keys and ACME account signing keys under `<root>`. On Unix, `FileStorage` creates directories with mode `0700`, `.key` / `.lock` files with mode `0600`, and non-key metadata files (`.crt`, `.json`, OCSP staples) with mode `0644`, but does **not** alter ancestor directory ownership or configure Windows NTFS ACLs. Before production traffic, verify the storage boundary across all four lifecycle stages using both the **dedicated service account** and an **unrelated ordinary local account**:

1. **Service account preparation & read/write check**
   - **Unix (Linux / macOS):** Assign `<root>` to a dedicated service identity with mode `0700`, and ensure every ancestor directory is owned by `root` (or the service user) without group/world write access:
     ```sh
     sudo install -d -m 0700 -o certon -g certon /var/lib/certon
     # Verify the service account can write, read, overwrite, and remove files:
     sudo -u certon sh -c '
       printf test > /var/lib/certon/.probe &&
       cat /var/lib/certon/.probe >/dev/null &&
       rm -f /var/lib/certon/.probe
     '
     ```
   - **Windows (NTFS ACLs):** Atomically replace `<root>`'s DACL **first** — disabling inheritance and granting object-inherit + container-inherit full control (`(OI)(CI)F`) **only** to the dedicated service account, `NT AUTHORITY\SYSTEM` (`S-1-5-18`), and `BUILTIN\Administrators` (`S-1-5-32-544`), stripping all inherited and pre-existing explicit ACEs (`BUILTIN\Users`, `Authenticated Users`, `Everyone`, etc.) — and **then** reset any pre-existing descendants (`"$root\*"`) so they inherit directly from the already-hardened `<root>`:
     ```powershell
     & {
         $ErrorActionPreference = 'Stop'
         $root = "C:\ProgramData\certon"
         New-Item -ItemType Directory -Force -Path $root | Out-Null
         $acl = New-Object System.Security.AccessControl.DirectorySecurity
         $acl.SetAccessRuleProtection($true, $false)
         foreach ($id in @(
             [System.Security.Principal.NTAccount]"NT SERVICE\MyTlsApp",
             [System.Security.Principal.SecurityIdentifier]"S-1-5-18",
             [System.Security.Principal.SecurityIdentifier]"S-1-5-32-544"
         )) {
             $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                 $id, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
             )))
         }
         if ($PSVersionTable.PSEdition -eq "Core") {
             [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]$root, $acl)
         } else {
             ([System.IO.DirectoryInfo]$root).SetAccessControl($acl)
         }
         icacls "$root\*" /reset /t
         if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE)" }
     }
     ```
     *(Using well-known SIDs `S-1-5-18` for `SYSTEM` and `S-1-5-32-544` for `Administrators` works identically on English and localized Windows installations. Never run `icacls "$root" /reset /t` on an existing storage directory before locking `<root>`: resetting `<root>` itself temporarily restores inherited `C:\ProgramData` `BUILTIN\Users` permissions onto existing private keys, whereas locking `<root>` first and resetting only `"$root\*"` propagates the already-restricted `<root>` DACL without any exposure window.)*

2. **Directory inheritance verification**
   - After initial issuance creates nested directories (`certificates/<issuer>/<domain>/`, `certificates/<issuer>/<domain>/_certon/`, `acme/` or `accounts/`, and `locks/`), confirm every directory inherited restricted permissions:
     - **Unix:** `find /var/lib/certon -type d ! -perm 0700` must return no paths.
     - **Windows:** `Get-ChildItem -LiteralPath "C:\ProgramData\certon" -Directory -Recurse | ForEach-Object { icacls $_.FullName }` (`icacls` accepts one path or wildcard pattern per invocation) must list only `(I)(OI)(CI)(F)` entries for the service account, `NT AUTHORITY\SYSTEM`, and `BUILTIN\Administrators` — with **no** `BUILTIN\Users`, `Authenticated Users`, or `Everyone` ACEs.

3. **Temporary staging files (`.certon-write-*.tmp`)**
   - `FileStorage::store` stages every write in a newly created `.certon-write-<hex>.tmp` sibling file in the destination directory (opened with mode `0600` for `.key` targets and `0644` for non-key metadata on Unix) and atomically renames it into place.
   - **Why directory `(OI)(CI)` inheritance is critical on Windows:** Same-volume `MoveFileEx` carries the `.certon-write-*.tmp` file's inherited DACL onto the replaced `.key` file, and Windows grants `SeChangeNotifyPrivilege` (bypass traverse checking) to standard users by default. If an operator locks only an existing `.key` file without locking the parent directory's `(OI)(CI)` DACL, the next certificate renewal creates `.certon-write-*.tmp` with the parent directory's permissive ACL and renames it over `.key`, silently exposing the rotated private key.
   - Verify `.certon-write-*.tmp` staging files for `.key` writes receive mode `0600` on Unix (while non-key `.certon-write-*.tmp` files use `0644` inside `0700` directories) and inherit only service / `SYSTEM` / `Administrators` ACEs on Windows before rename.

4. **Post-rotation verification with service and ordinary accounts**
   - Trigger a certificate renewal (or overwrite an existing `.key` entry) so `.certon-write-*.tmp` replaces the previous key file, then test **both** identities:
     - **Service account** — confirm the service reloads and updates the rotated `.key` / `resource.v1.key` without permission errors.
     - **Unrelated ordinary account** — confirm directory listing and direct reads of `.certon-write-*.tmp`, the initial `.key`, and the **post-rotation `.key`** all fail with `Permission denied` / `Access is denied`:
       ```sh
       # Unix: test as an unrelated unprivileged user (must fail with Permission denied)
       sudo -u nobody ls /var/lib/certon
       sudo -u nobody cat /var/lib/certon/certificates/<issuer>/<domain>/<domain>.key
       ```
       ```powershell
       # Windows: confirm icacls shows only inherited service/SYSTEM/Administrators ACEs on rotated .key,
       # and test from an unrelated standard local account (runas / scheduled task / session):
       icacls "C:\ProgramData\certon\certificates\<issuer>\<domain>\<domain>.key"
       # Running as an unrelated ordinary user must fail with "Access is denied":
       # Get-Content "C:\ProgramData\certon\certificates\<issuer>\<domain>\<domain>.key"
       ```

## Certificate Maintenance

Certon runs background maintenance via `certon::start_maintenance()`, which spawns a tokio task performing two periodic loops:

1. **Renewal loop** (every 10 minutes by default) -- iterates all managed certificates in the cache and renews any that have entered the renewal window (by default, when less than 1/3 of the certificate lifetime remains)

2. **OCSP refresh loop** (every 1 hour by default) -- fetches fresh OCSP responses for all cached certificates and persists them to storage

Both loops respect the `CertCache::stop()` signal for graceful shutdown.

```rust
let manager = CertManager::builder().storage(storage).build();

// Start background maintenance.
let handle = certon::start_maintenance(&manager);

// ... later, to stop gracefully:
// manager.cache.stop();
// handle.await;
```

## On-Demand TLS (Detailed)

On-demand TLS can acquire a certificate during the first handshake for an allowed name. Use `CertManager::bind_tls` with `BoundTlsListener::accept` to wait within the configured handshake timeout. Concurrent handshakes for the same name share the acquisition.

This is powerful but must be gated carefully to prevent abuse:

| Gate | Description |
|---|---|
| `host_allowlist` | A `HashSet<String>` of permitted hostnames (case-insensitive) |
| `decision_func` | A closure `Fn(&str) -> bool` for dynamic allow/deny logic |
| `rate_limit` | An optional `RateLimiter` to throttle issuance |

If neither `decision_func` nor `host_allowlist` is configured, on-demand issuance is **denied** (fail-closed) to prevent unbounded certificate requests.

When integrating directly with the synchronous rustls resolver through `CertManager::server_config`, acquisition runs in the background. The current handshake can use the fallback certificate if configured. Subsequent handshakes can use the acquired certificate.

## API Reference

Full API documentation is available on [docs.rs](https://docs.rs/certon).

Key entry points:

- [`certon::manage()`](https://docs.rs/certon/latest/certon/fn.manage.html) -- highest-level function, returns a ready-to-use `rustls::ServerConfig`
- [`CertManager::builder()`](https://docs.rs/certon/latest/certon/struct.CertManagerBuilder.html) -- configure and build a `CertManager`
- [`AcmeIssuer::builder()`](https://docs.rs/certon/latest/certon/struct.AcmeIssuerBuilder.html) -- configure an ACME issuer
- [`Storage` trait](https://docs.rs/certon/latest/certon/trait.Storage.html) -- implement custom storage backends
- [`Solver` trait](https://docs.rs/certon/latest/certon/trait.Solver.html) -- implement custom challenge solvers
- [`DnsProvider` trait](https://docs.rs/certon/latest/certon/trait.DnsProvider.html) -- implement DNS providers for DNS-01 challenges

## Development and Testing

Let's Encrypt imposes [strict rate limits](https://letsencrypt.org/docs/rate-limits/) on its production endpoint. During development, always use the **staging** endpoint:

```rust
use certon::LETS_ENCRYPT_STAGING;

let issuer = AcmeIssuer::builder()
    .ca(LETS_ENCRYPT_STAGING)
    .email("dev@example.com")
    .agreed(true)
    .storage(storage.clone())
    .build();
```

Staging certificates are not publicly trusted, but the rate limits are much more generous.

## License

Certon is licensed under the [Apache License 2.0](LICENSE).
