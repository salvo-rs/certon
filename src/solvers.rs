//! ACME challenge solvers.
//!
//! This module provides trait-based abstractions and concrete implementations
//! for solving ACME challenges (HTTP-01, TLS-ALPN-01, DNS-01) as well as a
//! distributed solver wrapper for clustered deployments.
//!
//!
//! # Challenge types
//!
//! | Solver | Port | How it works |
//! |---|---|---|
//! | [`Http01Solver`] | 80 | Serves `key_auth` at `/.well-known/acme-challenge/{token}` |
//! | [`TlsAlpn01Solver`] | 443 | Presents a self-signed cert with the `acmeIdentifier` extension via `acme-tls/1` ALPN |
//! | `Dns01Solver` | n/a | Creates a `_acme-challenge` TXT record via a `DnsProvider` |
//!
//! # Distributed deployments
//!
//! In a cluster, wrap any solver with [`DistributedSolver`] so that challenge
//! data is persisted to shared [`Storage`]. This
//! allows any cluster member to respond to the CA's validation request, not
//! just the instance that initiated the certificate order.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock as SyncRwLock};
use std::time::Duration;

use async_trait::async_trait;
#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs as crypto_provider;
use crypto_provider::rand::SystemRandom;
use crypto_provider::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use rcgen::{CertificateParams, CustomExtension, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use ring as crypto_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tracing::{debug, warn};

#[cfg(feature = "dns-01")]
use crate::dns_util::{
    DEFAULT_PROPAGATION_INTERVAL, DEFAULT_PROPAGATION_TIMEOUT, challenge_record_name,
    challenge_record_value, check_dns_propagation_with_resolvers, find_zone_by_fqdn_with_resolvers,
    from_fqdn, to_fqdn,
};
use crate::error::{Error, Result};
use crate::storage::Storage;

/// Prebuilt challenge signing keys shared by every connection.
type ChallengeMap = Arc<SyncRwLock<HashMap<String, TlsChallenge>>>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChallengeOwner {
    token: String,
    key_auth: String,
}

impl ChallengeOwner {
    fn new(token: &str, key_auth: &str) -> Self {
        Self {
            token: token.to_owned(),
            key_auth: key_auth.to_owned(),
        }
    }
    fn matches(&self, token: &str, key_auth: &str) -> bool {
        self.token == token && self.key_auth == key_auth
    }
}

#[derive(Debug)]
struct TlsChallenge {
    owner: ChallengeOwner,
    key: Arc<rustls::sign::CertifiedKey>,
}

#[derive(Clone, Copy)]
struct ChallengeLimits {
    max_connections: usize,
    connection_timeout: Duration,
}

impl Default for ChallengeLimits {
    fn default() -> Self {
        Self {
            max_connections: 128,
            connection_timeout: Duration::from_secs(10),
        }
    }
}

impl ChallengeLimits {
    fn checked(max_connections: usize, connection_timeout: Duration) -> Result<Self> {
        if max_connections == 0
            || connection_timeout.is_zero()
            || Instant::now().checked_add(connection_timeout).is_none()
        {
            return Err(Error::Config("invalid challenge server limits".into()));
        }
        Ok(Self {
            max_connections,
            connection_timeout,
        })
    }
}

/// The listener owns every accepted connection. Stopping it aborts and joins
/// all workers before its completion is acknowledged. Drop requests the same
/// shutdown; synchronous destructors cannot wait for the runtime to drain it.
struct ChallengeServer {
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ChallengeServer {
    fn spawn_listeners<F, Fut>(
        mut listeners: Vec<TcpListener>,
        limits: ChallengeLimits,
        handler: F,
    ) -> Self
    where
        F: FnMut(TcpStream, SocketAddr) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if listeners.len() <= 1 {
            return Self::spawn(listeners.remove(0), limits, handler);
        }
        let listeners: Vec<Arc<TcpListener>> = listeners.into_iter().map(Arc::new).collect();
        Self::spawn_with_accept(
            move || {
                let listeners = listeners.clone();
                async move {
                    tokio::select! {
                        res = listeners[0].accept() => res,
                        res = listeners[1].accept() => res,
                    }
                }
            },
            limits,
            handler,
        )
    }

    fn spawn<F, Fut>(listener: TcpListener, limits: ChallengeLimits, handler: F) -> Self
    where
        F: FnMut(TcpStream, SocketAddr) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = Arc::new(listener);
        Self::spawn_with_accept(
            move || {
                let listener = Arc::clone(&listener);
                async move { listener.accept().await }
            },
            limits,
            handler,
        )
    }

    fn spawn_with_accept<A, Accepted, F, Fut>(
        mut accept: A,
        limits: ChallengeLimits,
        mut handler: F,
    ) -> Self
    where
        A: FnMut() -> Accepted + Send + 'static,
        Accepted: Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send,
        F: FnMut(TcpStream, SocketAddr) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            let mut retry_at = None;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = workers.join_next(), if !workers.is_empty() => {},
                    accepted = async {
                        if let Some(retry_at) = retry_at {
                            tokio::time::sleep_until(retry_at).await;
                        }
                        accept().await
                    }, if workers.len() < limits.max_connections => {
                        let (stream, peer) = match accepted {
                            Ok(connection) => connection,
                            Err(error) => {
                                warn!(%error, "challenge listener accept failed; retrying");
                                retry_at = Some(Instant::now() + Duration::from_millis(100));
                                continue;
                            }
                        };
                        retry_at = None;
                        let deadline = Instant::now() + limits.connection_timeout;
                        let connection = handler(stream, peer);
                        workers.spawn(async move {
                            let _ = tokio::time::timeout_at(deadline, connection).await;
                        });
                    }
                }
            }
            drop(accept);
            workers.shutdown().await;
        });
        Self {
            stop: Some(stop),
            task,
        }
    }

    fn request_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    #[cfg(test)]
    fn id(&self) -> tokio::task::Id {
        self.task.id()
    }
}

impl Drop for ChallengeServer {
    fn drop(&mut self) {
        self.request_stop();
    }
}

// Retain the handle in its slot while awaiting. If a cleanup future is
// cancelled, the next publication still observes the stopping generation and
// waits for its listener and all accepted sockets to be released before bind.
async fn stop_challenge_server(handle: &mut Option<ChallengeServer>) {
    if let Some(server) = handle.as_mut() {
        server.request_stop();
        let _ = (&mut server.task).await;
    }
    *handle = None;
}

async fn finish_stopped_challenge_server(handle: &mut Option<ChallengeServer>) {
    if handle
        .as_ref()
        .is_some_and(|server| server.stop.is_none() || server.is_finished())
    {
        stop_challenge_server(handle).await;
    }
}

// ---------------------------------------------------------------------------
// Active challenges global tracking
// ---------------------------------------------------------------------------

/// Global map of active challenge identifiers to their key authorizations.
///
/// When an [`Http01Solver`] or [`TlsAlpn01Solver`] presents a challenge, it
/// registers the identifier (token or domain) and key authorization here.
/// On cleanup, the entry is removed. This allows looking up active
/// challenges globally without direct access to a specific solver instance.
static ACTIVE_CHALLENGES: OnceLock<SyncRwLock<HashMap<String, ChallengeOwner>>> = OnceLock::new();

fn active_challenges() -> &'static SyncRwLock<HashMap<String, ChallengeOwner>> {
    ACTIVE_CHALLENGES.get_or_init(|| SyncRwLock::new(HashMap::new()))
}

/// Look up the key authorization for an active challenge by its identifier.
///
/// Returns `Some(key_auth)` if a challenge is currently active for the given
/// identifier (token for HTTP-01, domain for TLS-ALPN-01), or `None`
/// otherwise.
pub fn get_active_challenge(identifier: &str) -> Option<String> {
    active_challenges()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(identifier)
        .map(|owner| owner.key_auth.clone())
}

pub(crate) async fn wait_for_active_challenge(identifier: &str) -> Option<String> {
    get_active_challenge(identifier)
}

/// The caller holds the registry write guard while updating the local map,
/// so cancellation cannot split cleanup/publication between the two records.
fn unregister_active_challenge_if_matching(
    map: &mut HashMap<String, ChallengeOwner>,
    identifier: &str,
    token: &str,
    key_auth: &str,
) {
    if map
        .get(identifier)
        .is_some_and(|current| current.matches(token, key_auth))
    {
        map.remove(identifier);
    }
}

// ---------------------------------------------------------------------------
// Solver trait
// ---------------------------------------------------------------------------

/// An ACME challenge solver.
///
/// Implementations of this trait know how to present (make solvable),
/// optionally wait for readiness, and clean up after an ACME challenge.
///
/// The typical call sequence during certificate issuance is:
///
/// 1. [`Solver::present`] -- make the challenge solvable.
/// 2. [`Solver::wait`] -- optionally block until the challenge is ready (e.g. DNS propagation).
/// 3. *(ACME CA validates the challenge)*
/// 4. [`Solver::cleanup`] -- remove the challenge artifacts.
#[async_trait]
pub trait Solver: Send + Sync {
    /// Present the challenge — make it solvable by the ACME CA's validation
    /// server (e.g. start an HTTP server, create a DNS record, or install a
    /// TLS certificate).
    async fn present(&self, domain: &str, token: &str, key_auth: &str) -> Result<()>;

    /// Optionally wait until the challenge is ready to be verified by the CA.
    ///
    /// The default implementation is a no-op. DNS solvers typically override
    /// this to wait for TXT record propagation.
    async fn wait(&self, _domain: &str, _token: &str, _key_auth: &str) -> Result<()> {
        Ok(())
    }

    /// Clean up after the challenge (e.g. stop the server, delete the DNS
    /// record, remove the certificate from the cache).
    async fn cleanup(&self, domain: &str, token: &str, key_auth: &str) -> Result<()>;

    /// Optional challenge target key used to serialize authorizations that
    /// write to the same underlying validation record (for example, DNS-01
    /// `example.com` + `*.example.com`, an explicit `override_domain`, or
    /// distinct domains whose `_acme-challenge` records CNAME to the same
    /// validation FQDN).
    #[doc(hidden)]
    async fn coordination_key(&self, _domain: &str) -> Option<String> {
        None
    }
}

// ---------------------------------------------------------------------------
// Challenge token storage key helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
fn challenge_tokens_key(issuer_prefix: &str, domain: &str) -> String {
    crate::challenge::legacy_key(issuer_prefix, domain)
}

// ===========================================================================
// HTTP-01 Solver
// ===========================================================================

/// Solves ACME HTTP-01 challenges by serving the key authorization string
/// at `GET /.well-known/acme-challenge/{token}` on a simple HTTP server.
///
/// The solver lazily starts a TCP listener on the configured port (default: 80)
/// when the first challenge is presented, and stops it when all challenges have
/// been cleaned up. Multiple concurrent challenges share the same server.
/// It handles at most 128 accepted connections, each with a total 10-second
/// read/write deadline; [`Self::with_limits`] overrides both limits. At capacity
/// peers wait in the operating system's accept backlog. Final cleanup waits for
/// all accepted connections to be released. Dropping the solver requests the
/// same shutdown without blocking for the runtime to finish it.
///
/// Format a `host:port` socket address string, bracketing IPv6 literals.
fn format_listen_addr(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Bind challenge listener(s) for `listen_host` (or dual-stack `[::]` + `0.0.0.0`
/// fallback when `listen_host` is `None`).
async fn bind_challenge_listeners(
    listen_host: Option<&str>,
    port: u16,
) -> std::io::Result<(Vec<TcpListener>, String)> {
    if let Some(host) = listen_host {
        let addr = format_listen_addr(host, port);
        let listener = TcpListener::bind(&addr).await?;
        return Ok((vec![listener], addr));
    }

    let v4_addr = format!("0.0.0.0:{port}");
    match TcpListener::bind(&v4_addr).await {
        Ok(v4) => {
            let bound_port = v4.local_addr().map(|a| a.port()).unwrap_or(port);
            let v4_bound = format!("0.0.0.0:{bound_port}");
            let v6_addr = format!("[::]:{bound_port}");
            match bind_ipv6_only(bound_port) {
                Ok(v6) => Ok((vec![v4, v6], format!("{v6_addr} + {v4_bound}"))),
                Err(error) => {
                    debug!(%error, "could not bind IPv6 challenge listener; keeping IPv4");
                    Ok((vec![v4], v4_bound))
                }
            }
        }
        Err(v4_err) if v4_err.kind() == std::io::ErrorKind::AddrInUse => Err(v4_err),
        Err(v4_err) => {
            let v6_addr = format!("[::]:{port}");
            match TcpListener::bind(&v6_addr).await {
                Ok(v6) => Ok((vec![v6], v6_addr)),
                Err(_) => Err(v4_err),
            }
        }
    }
}

// Binding a separate IPv6-only socket avoids competing with the IPv4 socket
// on systems whose IPv6 wildcard listeners accept IPv4 by default.
fn bind_ipv6_only(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from(([0; 8], port)).into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

/// **Important**: Port 80 must be reachable from the internet for the ACME
/// CA's validation server to reach this solver.
pub struct Http01Solver {
    /// In-memory map of token -> key_auth for currently active challenges.
    challenges: Arc<RwLock<HashMap<String, String>>>,
    /// The port to listen on (default: 80).
    pub port: u16,
    /// Optional host/IP address to bind to (default: `None` for dual-stack).
    pub listen_host: Option<String>,
    /// Serializes HTTP challenge publication, cleanup and listener lifetime.
    /// Holds the background HTTP server task while it is running.
    server_handle: Mutex<Option<ChallengeServer>>,
    limits: ChallengeLimits,
}

impl Http01Solver {
    /// Create a new HTTP-01 solver that will listen on the given port.
    ///
    /// The server is not started until [`Solver::present`] is called for
    /// the first time.
    pub fn new(port: u16) -> Self {
        Self {
            challenges: Arc::new(RwLock::new(HashMap::new())),
            port,
            listen_host: None,
            server_handle: Mutex::new(None),
            limits: ChallengeLimits::default(),
        }
    }

    /// Bind the HTTP-01 listener to a specific host or IP address instead of
    /// dual-stack wildcard.
    pub fn with_listen_host(mut self, host: impl Into<String>) -> Self {
        self.listen_host = Some(host.into());
        self
    }

    /// Return a shared handle to the in-memory `token -> key_auth` map.
    ///
    /// Pass this to [`HttpChallengeHandler::new`](crate::http_handler::HttpChallengeHandler::new)
    /// to serve challenges from an existing HTTP server.
    pub fn challenges(&self) -> Arc<RwLock<HashMap<String, String>>> {
        Arc::clone(&self.challenges)
    }

    /// Create an [`HttpChallengeHandler`](crate::http_handler::HttpChallengeHandler)
    /// linked to this solver's challenge map.
    pub fn handler(
        &self,
        storage: Option<Arc<dyn crate::storage::Storage>>,
    ) -> crate::http_handler::HttpChallengeHandler {
        crate::http_handler::HttpChallengeHandler::new(Arc::clone(&self.challenges), storage)
    }

    /// Use a custom accepted-connection budget and total connection timeout.
    /// Defaults are 128 connections and 10 seconds. At capacity, new peers wait
    /// in the operating system's accept backlog. Zero values or a timeout that
    /// exceeds the monotonic clock range return a configuration error.
    pub fn with_limits(
        port: u16,
        max_connections: usize,
        connection_timeout: Duration,
    ) -> Result<Self> {
        let limits = ChallengeLimits::checked(max_connections, connection_timeout)?;
        Ok(Self {
            limits,
            ..Self::new(port)
        })
    }

    /// Start the challenge HTTP server if it is not already running.
    ///
    /// If binding the TCP listener fails with "address already in use", the
    /// method retries once after 100ms. Use [`EmbeddedHttp01Solver`] to serve
    /// challenges through an application listener.
    async fn ensure_server_running(&self, handle: &mut Option<ChallengeServer>) -> Result<()> {
        if handle.is_some() {
            return Ok(());
        }

        let (listeners, addr) = match bind_challenge_listeners(
            self.listen_host.as_deref(),
            self.port,
        )
        .await
        {
            Ok(bound) => bound,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                debug!(port = self.port, "address in use, retrying after 100ms");
                tokio::time::sleep(Duration::from_millis(100)).await;
                match bind_challenge_listeners(self.listen_host.as_deref(), self.port).await {
                    Ok(bound) => bound,
                    Err(e2) => {
                        return Err(Error::Other(format!(
                            "failed to bind HTTP-01 challenge server on port {} after retry: {e2}",
                            self.port
                        )));
                    }
                }
            }
            Err(e) => {
                return Err(Error::Other(format!(
                    "failed to bind HTTP-01 challenge server on port {}: {e}",
                    self.port
                )));
            }
        };

        debug!(addr = %addr, "HTTP-01 challenge server started");

        let challenges = Arc::clone(&self.challenges);
        *handle = Some(ChallengeServer::spawn_listeners(
            listeners,
            self.limits,
            move |stream, peer| serve_http_challenge(stream, peer, Arc::clone(&challenges)),
        ));
        Ok(())
    }
}

async fn serve_http_challenge<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    challenges: Arc<RwLock<HashMap<String, String>>>,
) {
    // Read until we find the end of headers (\r\n\r\n) or
    // hit a size limit.
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 1024];
    let mut search_from = 0usize;
    let headers_end;
    loop {
        let n = match stream.read(&mut tmp).await {
            Ok(0) => return,
            Ok(n) => n,
            Err(_) => return,
        };
        buf.extend_from_slice(&tmp[..n]);

        // Check for end-of-headers marker.
        if let Some(pos) = buf[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            headers_end = search_from + pos;
            break;
        }
        search_from = buf.len().saturating_sub(3);

        // Prevent unbounded reads (64 KB limit for headers).
        if buf.len() > 65536 {
            return;
        }
    }

    let request = String::from_utf8_lossy(&buf[..headers_end]);
    // Parse the request line: "METHOD PATH VERSION".
    let request_line = match request.lines().next() {
        Some(line) => line,
        None => return,
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    // Only respond to GET requests.
    if !method.eq_ignore_ascii_case("GET") {
        let response = "HTTP/1.1 405 Method Not Allowed\r\n\
                                            Content-Length: 0\r\n\
                                            Content-Type: text/plain\r\n\
                                            Connection: close\r\n\
                                            \r\n";
        let _ = stream.write_all(response.as_bytes()).await;
        return;
    }

    const CHALLENGE_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

    if let Some(token) = path.strip_prefix(CHALLENGE_PATH_PREFIX) {
        let key_auth = challenges.read().await.get(token).cloned();
        if let Some(key_auth) = key_auth {
            let body = key_auth.as_bytes();
            let response = format!(
                "HTTP/1.1 200 OK\r\n\
                                     Content-Type: text/plain\r\n\
                                     Content-Length: {}\r\n\
                                     Connection: close\r\n\
                                     \r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
            debug!(token = token, peer = %peer, "served HTTP-01 challenge");
        } else {
            let response = "HTTP/1.1 404 Not Found\r\n\
                                                Content-Length: 0\r\n\
                                                Content-Type: text/plain\r\n\
                                                Connection: close\r\n\
                                                \r\n";
            let _ = stream.write_all(response.as_bytes()).await;
        }
    } else {
        let response = "HTTP/1.1 404 Not Found\r\n\
                                            Content-Length: 0\r\n\
                                            Content-Type: text/plain\r\n\
                                            Connection: close\r\n\
                                            \r\n";
        let _ = stream.write_all(response.as_bytes()).await;
    }
}

impl Default for Http01Solver {
    fn default() -> Self {
        Self::new(80)
    }
}

impl std::fmt::Debug for Http01Solver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http01Solver")
            .field("port", &self.port)
            .finish()
    }
}

#[async_trait]
impl Solver for Http01Solver {
    async fn present(&self, _domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let mut handle = self.server_handle.lock().await;
        finish_stopped_challenge_server(&mut handle).await;
        // Bind before publishing: rollback cannot establish that a previous
        // registration still belongs to a live owner after another cleanup.
        self.ensure_server_running(&mut handle).await?;
        {
            let mut challenges = self.challenges.write().await;
            let mut registry = active_challenges()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            challenges.insert(token.to_owned(), key_auth.to_owned());
            registry.insert(token.to_owned(), ChallengeOwner::new(token, key_auth));
        }
        debug!(token, "HTTP-01 challenge presented");
        Ok(())
    }

    async fn cleanup(&self, _domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let mut handle = self.server_handle.lock().await;
        let should_stop = {
            let mut challenges = self.challenges.write().await;
            let mut registry = active_challenges()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if challenges
                .get(token)
                .is_some_and(|current| current == key_auth)
            {
                challenges.remove(token);
            }
            unregister_active_challenge_if_matching(&mut registry, token, token, key_auth);
            challenges.is_empty()
        };

        if should_stop {
            stop_challenge_server(&mut handle).await;
            debug!("HTTP-01 challenge server stopped (no more challenges)");
        }
        Ok(())
    }
}

/// An in-process HTTP-01 [`Solver`] that shares a challenge map with an
/// [`HttpChallengeHandler`](crate::http_handler::HttpChallengeHandler) without
/// binding its own TCP listener.
#[derive(Debug, Clone)]
pub struct EmbeddedHttp01Solver {
    challenges: Arc<RwLock<HashMap<String, String>>>,
}

impl EmbeddedHttp01Solver {
    /// Create a new embedded HTTP-01 solver with an empty challenge map.
    pub fn new() -> Self {
        Self {
            challenges: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Create an embedded HTTP-01 solver sharing an existing challenge map.
    pub fn with_challenges(challenges: Arc<RwLock<HashMap<String, String>>>) -> Self {
        Self { challenges }
    }

    /// Return a shared handle to the `token -> key_auth` challenge map.
    pub fn challenges(&self) -> Arc<RwLock<HashMap<String, String>>> {
        Arc::clone(&self.challenges)
    }

    /// Create an [`HttpChallengeHandler`](crate::http_handler::HttpChallengeHandler)
    /// linked to this solver's challenge map.
    pub fn handler(
        &self,
        storage: Option<Arc<dyn crate::storage::Storage>>,
    ) -> crate::http_handler::HttpChallengeHandler {
        crate::http_handler::HttpChallengeHandler::new(Arc::clone(&self.challenges), storage)
    }
}

impl Default for EmbeddedHttp01Solver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Solver for EmbeddedHttp01Solver {
    async fn present(&self, _domain: &str, token: &str, key_auth: &str) -> Result<()> {
        {
            let mut challenges = self.challenges.write().await;
            let mut registry = active_challenges()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            challenges.insert(token.to_owned(), key_auth.to_owned());
            registry.insert(token.to_owned(), ChallengeOwner::new(token, key_auth));
        }
        debug!(token, "embedded HTTP-01 challenge presented");
        Ok(())
    }

    async fn cleanup(&self, _domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let mut challenges = self.challenges.write().await;
        let mut registry = active_challenges()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if challenges
            .get(token)
            .is_some_and(|current| current == key_auth)
        {
            challenges.remove(token);
        }
        unregister_active_challenge_if_matching(&mut registry, token, token, key_auth);
        Ok(())
    }
}

// ===========================================================================
// TLS-ALPN-01 Solver
// ===========================================================================

/// OID for the `acmeIdentifier` extension: `1.3.6.1.5.5.7.1.31`.
///
/// This is the extension OID specified in RFC 8737 that carries the SHA-256
/// digest of the key authorization in the self-signed challenge certificate.
/// The extension must be marked as critical.
const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];

/// The ALPN protocol identifier for TLS-ALPN-01 challenges (`"acme-tls/1"`).
///
/// During the TLS handshake the client and server negotiate this protocol
/// via the ALPN extension, signaling that the connection is for ACME
/// challenge validation rather than normal application traffic.
const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// Solves ACME TLS-ALPN-01 challenges by presenting a self-signed certificate
/// with the `acmeIdentifier` extension during the TLS handshake, negotiated
/// via the `acme-tls/1` ALPN protocol (RFC 8737).
///
/// Like [`Http01Solver`], the TLS server is started lazily and shared across
/// concurrent challenges. The default port is 443.
/// The default budget is 128 accepted connections with a total 10-second
/// handshake deadline; [`Self::with_limits`] overrides both values. Final
/// cleanup awaits every accepted connection. Drop requests shutdown without
/// synchronously waiting for the runtime to release those connections.
/// Cleanup removes a challenge only when both its original token and key
/// authorization match, so an older cleanup cannot withdraw a replacement.
///
/// **Important**: Port 443 must be reachable from the internet, and the
/// client's SNI value must match the domain being validated. IP validation
/// uses the RFC 8738 reverse-map SNI and an IP SAN in the proof certificate.
/// The built-in listener binds IPv4; native IPv6 reachability requires an
/// IPv6-facing proxy or a custom solver/listener.
pub struct TlsAlpn01Solver {
    /// In-memory map of domain -> (cert chain DER, private key DER) for
    /// currently active challenges.
    challenges: ChallengeMap,
    /// The port to listen on (default: 443).
    pub port: u16,
    /// Optional host/IP address to bind to (default: `None` for dual-stack).
    pub listen_host: Option<String>,
    /// Handle to the background TLS server task, if running.
    server_handle: Mutex<Option<ChallengeServer>>,
    limits: ChallengeLimits,
}

impl TlsAlpn01Solver {
    /// Create a new TLS-ALPN-01 solver that will listen on the given port.
    ///
    /// The server is not started until [`Solver::present`] is called for
    /// the first time.
    pub fn new(port: u16) -> Self {
        Self {
            challenges: Arc::new(SyncRwLock::new(HashMap::new())),
            port,
            listen_host: None,
            server_handle: Mutex::new(None),
            limits: ChallengeLimits::default(),
        }
    }

    /// Bind the TLS-ALPN-01 listener to a specific host or IP address instead
    /// of dual-stack wildcard.
    pub fn with_listen_host(mut self, host: impl Into<String>) -> Self {
        self.listen_host = Some(host.into());
        self
    }

    /// Use a custom accepted-connection budget and total connection timeout.
    /// Defaults are 128 connections and 10 seconds. At capacity, new peers wait
    /// in the operating system's accept backlog. Zero values or a timeout that
    /// exceeds the monotonic clock range return a configuration error.
    pub fn with_limits(
        port: u16,
        max_connections: usize,
        connection_timeout: Duration,
    ) -> Result<Self> {
        let limits = ChallengeLimits::checked(max_connections, connection_timeout)?;
        Ok(Self {
            limits,
            ..Self::new(port)
        })
    }

    /// Generate a self-signed challenge certificate for the TLS-ALPN-01
    /// challenge.
    ///
    /// The certificate contains:
    /// - A single SAN matching `domain`
    /// - The `acmeIdentifier` extension (OID 1.3.6.1.5.5.7.1.31) containing the DER-encoded ASN.1
    ///   value: `OCTET STRING { SHA-256(key_auth) }`
    /// - Marked as critical per RFC 8737
    fn generate_challenge_cert(
        domain: &str,
        key_auth: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        // Generate an ephemeral ECDSA P-256 key for the challenge certificate.
        let rng = SystemRandom::new();
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| {
                Error::Other(format!(
                    "failed to generate ephemeral key for TLS-ALPN-01: {e}"
                ))
            })?;
        let pkcs8_bytes = pkcs8_doc.as_ref().to_vec();

        let key_pair = RcgenKeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(pkcs8_bytes.clone()),
            &PKCS_ECDSA_P256_SHA256,
        )
        .map_err(|e| Error::Other(format!("failed to create rcgen key pair: {e}")))?;

        let mut params = CertificateParams::new(vec![domain.to_string()])
            .map_err(|e| Error::Other(format!("failed to create certificate params: {e}")))?;

        // Compute SHA-256(key_auth) for the acmeIdentifier extension value.
        let digest = crate::crypto::sha256(key_auth.as_bytes());

        // The extension value is a DER-encoded ASN.1 OCTET STRING wrapping the
        // 32-byte SHA-256 digest:
        //   OCTET STRING (32 bytes) { <digest> }
        let mut ext_value = Vec::with_capacity(2 + 32);
        ext_value.push(0x04); // ASN.1 OCTET STRING tag
        ext_value.push(0x20); // length = 32
        ext_value.extend_from_slice(&digest);

        let oid_vec: Vec<u64> = ACME_IDENTIFIER_OID.to_vec();
        let mut ext = CustomExtension::from_oid_content(&oid_vec, ext_value);
        ext.set_criticality(true);
        params.custom_extensions.push(ext);

        // Self-sign the certificate.
        let cert = params.self_signed(&key_pair).map_err(|e| {
            Error::Other(format!(
                "failed to self-sign TLS-ALPN-01 challenge certificate: {e}"
            ))
        })?;

        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_bytes));

        Ok((vec![cert_der], key_der))
    }

    /// Start the TLS-ALPN challenge server if not already running.
    async fn ensure_server_running(&self, handle: &mut Option<ChallengeServer>) -> Result<()> {
        if handle.is_some() {
            return Ok(());
        }
        let builder = crate::crypto::try_tls_server_builder()?;
        let (listeners, addr) = bind_challenge_listeners(self.listen_host.as_deref(), self.port)
            .await
            .map_err(|e| {
                Error::Other(format!(
                    "failed to bind TLS-ALPN-01 challenge server on port {}: {e}",
                    self.port
                ))
            })?;
        let resolver = ChallengeCertResolver {
            challenges: Arc::clone(&self.challenges),
        };
        let mut config = builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        *handle = Some(ChallengeServer::spawn_listeners(
            listeners,
            self.limits,
            move |stream, peer| {
                let acceptor = acceptor.clone();
                async move {
                    match acceptor.accept(stream).await {
                        Ok(_) => debug!(%peer, "TLS-ALPN-01 handshake completed"),
                        Err(error) => debug!(%peer, %error, "TLS-ALPN-01 handshake failed"),
                    }
                }
            },
        ));
        debug!(%addr, "TLS-ALPN-01 challenge server started");
        Ok(())
    }
}

impl Default for TlsAlpn01Solver {
    fn default() -> Self {
        Self::new(443)
    }
}

impl std::fmt::Debug for TlsAlpn01Solver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsAlpn01Solver")
            .field("port", &self.port)
            .finish()
    }
}

#[async_trait]
impl Solver for TlsAlpn01Solver {
    async fn present(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let identifier = domain
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| domain.to_owned(), |address| address.to_string());
        let domain = identifier.as_str();
        let server_name = crate::challenge::tls_alpn_server_name(domain).to_lowercase();
        let (certs, key_der) = Self::generate_challenge_cert(domain, key_auth)?;
        let key = crate::handshake::signing_key_from_der(&key_der)
            .map_err(|e| Error::Other(format!("failed to load challenge signing key: {e}")))?;
        let prepared = TlsChallenge {
            key: Arc::new(rustls::sign::CertifiedKey::new(certs, key)),
            owner: ChallengeOwner {
                token: token.to_owned(),
                key_auth: key_auth.to_owned(),
            },
        };
        let mut handle = self.server_handle.lock().await;
        finish_stopped_challenge_server(&mut handle).await;
        // The resolver shares the map, so an empty listener can be prepared
        // before the proof is published. The CA is notified only after present.
        self.ensure_server_running(&mut handle).await?;
        {
            let mut registry = active_challenges()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            self.challenges
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(server_name, prepared);
            registry.insert(domain.to_owned(), ChallengeOwner::new(token, key_auth));
        }
        debug!(domain, "TLS-ALPN-01 challenge presented");
        Ok(())
    }

    async fn cleanup(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let identifier = domain
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| domain.to_owned(), |address| address.to_string());
        let domain = identifier.as_str();
        let server_name = crate::challenge::tls_alpn_server_name(domain).to_lowercase();
        let mut handle = self.server_handle.lock().await;
        let should_stop = {
            let mut registry = active_challenges()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut challenges = self.challenges.write().unwrap_or_else(|e| e.into_inner());
            if challenges
                .get(&server_name)
                .is_some_and(|current| current.owner.matches(token, key_auth))
            {
                challenges.remove(&server_name);
            }
            unregister_active_challenge_if_matching(&mut registry, domain, token, key_auth);
            challenges.is_empty()
        };

        if should_stop {
            stop_challenge_server(&mut handle).await;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ChallengeCertResolver — dynamic cert selection for TLS-ALPN-01
// ---------------------------------------------------------------------------

/// A [`rustls::server::ResolvesServerCert`] implementation that selects the
/// correct challenge certificate based on the client's SNI (Server Name
/// Indication) value.
///
/// Each active TLS-ALPN-01 challenge registers its domain and ephemeral
/// certificate here. When the ACME CA connects and sends an SNI matching
/// one of the registered domains, the corresponding challenge certificate
/// (containing the `acmeIdentifier` extension) is presented.
#[derive(Debug)]
struct ChallengeCertResolver {
    challenges: ChallengeMap,
}

impl rustls::server::ResolvesServerCert for ChallengeCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = client_hello.server_name()?.to_lowercase();

        let challenges = self.challenges.read().unwrap_or_else(|e| e.into_inner());
        let key = &challenges.get(&sni)?.key;
        key.key.choose_scheme(client_hello.signature_schemes())?;
        Some(Arc::clone(key))
    }
}

/// An in-process TLS-ALPN-01 [`Solver`] that registers challenge certificates
/// directly on a [`CertResolver`](crate::handshake::CertResolver) without
/// binding a separate TCP listener.
#[derive(Debug, Clone)]
pub struct EmbeddedTlsAlpn01Solver {
    resolver: Arc<crate::handshake::CertResolver>,
}

impl EmbeddedTlsAlpn01Solver {
    /// Create a new embedded TLS-ALPN-01 solver backed by `resolver`.
    pub fn new(resolver: Arc<crate::handshake::CertResolver>) -> Self {
        Self { resolver }
    }
}

#[async_trait]
impl Solver for EmbeddedTlsAlpn01Solver {
    async fn present(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let identifier = domain
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| domain.to_owned(), |address| address.to_string());
        let domain = identifier.as_str();
        let (certs, key_der) = TlsAlpn01Solver::generate_challenge_cert(domain, key_auth)?;
        let key = crate::handshake::signing_key_from_der(&key_der)
            .map_err(|e| Error::Other(format!("failed to load challenge signing key: {e}")))?;
        let cert = Arc::new(rustls::sign::CertifiedKey::new(certs, key));

        {
            let mut registry = active_challenges()
                .write()
                .unwrap_or_else(|e| e.into_inner());
            self.resolver
                .set_owned_challenge_cert(domain, cert, token, key_auth);
            registry.insert(domain.to_owned(), ChallengeOwner::new(token, key_auth));
        }
        debug!(domain, "embedded TLS-ALPN-01 challenge presented");
        Ok(())
    }

    async fn cleanup(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let identifier = domain
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| domain.to_owned(), |address| address.to_string());
        let domain = identifier.as_str();

        let mut registry = active_challenges()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        self.resolver
            .remove_owned_challenge_cert(domain, token, key_auth);
        unregister_active_challenge_if_matching(&mut registry, domain, token, key_auth);
        Ok(())
    }
}

// ===========================================================================
// DNS-01 Solver
// ===========================================================================
//
// Behind the `dns-01` feature: this is the only challenge type that needs a
// DNS resolver, and a resolver is the largest dependency certon has.

/// Abstraction over a DNS provider that can create and delete TXT records.
///
/// Implementations should be able to create and delete TXT records for
/// ACME DNS-01 challenges.
///
/// Implementations should be idempotent: calling [`DnsProvider::set_record`]
/// twice with the same arguments should not create duplicate records, and
/// calling [`DnsProvider::delete_record`] for a non-existent record should
/// not fail.
#[cfg(feature = "dns-01")]
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Create (or append) a TXT record in the given DNS zone.
    ///
    /// - `zone`: the DNS zone (e.g. `"example.com."`)
    /// - `name`: the relative record name within the zone (e.g. `"_acme-challenge"`)
    /// - `value`: the TXT record value
    /// - `ttl`: the record TTL in seconds
    async fn set_record(&self, zone: &str, name: &str, value: &str, ttl: u32) -> Result<()>;

    /// Delete a TXT record matching `name` and `value` from the given zone.
    async fn delete_record(&self, zone: &str, name: &str, value: &str) -> Result<()>;
}

/// Solves ACME DNS-01 challenges by creating a TXT record via a
/// `DnsProvider` implementation and optionally waiting for propagation.
///
/// The DNS-01 challenge is the only challenge type that supports wildcard
/// certificates. It works by placing a TXT record at
/// `_acme-challenge.<domain>` containing a base64url-encoded SHA-256 digest
/// of the key authorization.
///
/// After presenting the record, the solver's [`Solver::wait`] implementation
/// polls DNS resolvers until the record propagates or the timeout is reached.
/// Use [`Self::without_propagation_check`] when only the CA can see the record.
#[cfg(feature = "dns-01")]
pub struct Dns01Solver {
    /// The DNS provider that creates and deletes TXT records.
    pub provider: Box<dyn DnsProvider>,
    /// Maximum time to wait for DNS propagation (default: 2 minutes).
    pub propagation_timeout: Duration,
    /// Interval between propagation check attempts (default: 4 seconds).
    pub propagation_check_interval: Duration,
    /// Optional fixed delay before starting propagation checks.
    ///
    /// Some DNS providers need a grace period after record creation before
    /// the record becomes visible. Set this to add a sleep at the start of
    /// [`Solver::wait`].
    pub propagation_delay: Option<Duration>,
    /// TTL for the temporary challenge TXT record (in seconds).
    pub ttl: u32,
    /// Optional domain override for CNAME delegation.
    ///
    /// If set, the TXT record is created on this domain instead of
    /// `_acme-challenge.<domain>`. This is useful when the challenge domain
    /// has a CNAME pointing to a different zone that this provider controls.
    pub override_domain: Option<String>,
    /// Optional custom DNS resolvers to use for propagation checks.
    ///
    /// If set, these resolvers are passed to the propagation check function
    /// instead of the system defaults. Each entry should be in the form
    /// `"host:port"` (e.g. `"8.8.8.8:53"`).
    pub resolvers: Option<Vec<String>>,
    skip_propagation_check: bool,
    /// Remembered records for efficient cleanup, keyed by (dns_name, value).
    records: RwLock<HashMap<(String, String), DnsRecordMemory>>,
    /// Per-resolved-target serialization guards so concurrent orders whose
    /// challenge records resolve (directly or via CNAME) to the same target
    /// FQDN do not overwrite each other's TXT record between `present` and
    /// `cleanup`.
    target_locks: std::sync::Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>,
}

/// Information remembered about a presented DNS record, used for propagation
/// checks and cleanup.
#[cfg(feature = "dns-01")]
#[derive(Clone)]
struct DnsRecordMemory {
    zone: String,
    relative_name: String,
    value: String,
    resolved_fqdn: String,
    target_guard: Option<Arc<tokio::sync::OwnedMutexGuard<()>>>,
}

#[cfg(feature = "dns-01")]
impl Dns01Solver {
    /// Create a new DNS-01 solver with the given provider and default timeouts.
    ///
    /// Default propagation timeout is 2 minutes with a 4-second check interval.
    /// The default TXT record TTL is 120 seconds.
    pub fn new(provider: Box<dyn DnsProvider>) -> Self {
        Self {
            provider,
            propagation_timeout: DEFAULT_PROPAGATION_TIMEOUT,
            propagation_check_interval: DEFAULT_PROPAGATION_INTERVAL,
            propagation_delay: None,
            ttl: 120,
            override_domain: None,
            resolvers: None,
            skip_propagation_check: false,
            records: RwLock::new(HashMap::new()),
            target_locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Create a new DNS-01 solver with custom propagation settings.
    pub fn with_timeouts(
        provider: Box<dyn DnsProvider>,
        propagation_timeout: Duration,
        propagation_check_interval: Duration,
    ) -> Self {
        Self {
            provider,
            propagation_timeout,
            propagation_check_interval,
            propagation_delay: None,
            ttl: 120,
            override_domain: None,
            resolvers: None,
            skip_propagation_check: false,
            records: RwLock::new(HashMap::new()),
            target_locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Look up or create the serialization mutex for a resolved target FQDN.
    fn target_lock(&self, resolved_fqdn: &str) -> Arc<Mutex<()>> {
        let key = from_fqdn(resolved_fqdn).to_lowercase();
        let mut locks = self.target_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        let mutex = Arc::new(Mutex::new(()));
        locks.insert(key, Arc::downgrade(&mutex));
        mutex
    }

    /// Skip local TXT polling and let the CA check the challenge record.
    ///
    /// Useful when local resolvers cannot see the DNS view used by the CA.
    /// Zone discovery, record publication, any configured propagation delay,
    /// and record cleanup still run.
    pub fn without_propagation_check(mut self) -> Self {
        self.skip_propagation_check = true;
        self
    }

    /// Compute the FQDN for the challenge TXT record.
    fn dns_name(&self, domain: &str) -> String {
        if let Some(ref override_domain) = self.override_domain {
            to_fqdn(override_domain).to_lowercase()
        } else {
            challenge_record_name(domain).to_lowercase()
        }
    }
}

#[cfg(feature = "dns-01")]
impl std::fmt::Debug for Dns01Solver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dns01Solver")
            .field("propagation_timeout", &self.propagation_timeout)
            .field(
                "propagation_check_interval",
                &self.propagation_check_interval,
            )
            .field("propagation_delay", &self.propagation_delay)
            .field("skip_propagation_check", &self.skip_propagation_check)
            .field("ttl", &self.ttl)
            .field("override_domain", &self.override_domain)
            .field("resolvers", &self.resolvers)
            .finish()
    }
}

#[cfg(feature = "dns-01")]
#[async_trait]
impl Solver for Dns01Solver {
    async fn present(&self, domain: &str, _token: &str, key_auth: &str) -> Result<()> {
        let dns_name = self.dns_name(domain);
        let txt_value = challenge_record_value(key_auth);

        // Determine the zone and resolved target FQDN (following CNAME delegation).
        let resolved = find_zone_by_fqdn_with_resolvers(&dns_name, self.resolvers.as_deref())
            .await?
            .ok_or_else(|| Error::Other(format!("could not determine DNS zone for {dns_name}")))?;
        let zone = resolved.zone;

        // Compute the relative record name within the resolved zone from the
        // resolved challenge target FQDN.
        let relative_name = resolved
            .fqdn
            .strip_suffix(&zone)
            .unwrap_or(&resolved.fqdn)
            .trim_end_matches('.')
            .to_string();

        debug!(
            dns_name = %dns_name,
            resolved_fqdn = %resolved.fqdn,
            zone = %zone,
            relative_name = %relative_name,
            "creating DNS TXT record for ACME challenge"
        );

        // Serialize concurrent presentations that resolve (directly or via
        // CNAME delegation) to the same effective TXT record FQDN, holding the
        // guard across `set_record` through `cleanup`.
        let existing_guard = {
            let records = self.records.read().await;
            records
                .get(&(dns_name.clone(), txt_value.clone()))
                .filter(|mem| mem.resolved_fqdn.eq_ignore_ascii_case(&resolved.fqdn))
                .and_then(|mem| mem.target_guard.clone())
        };
        let target_guard = match existing_guard {
            Some(guard) => guard,
            None => Arc::new(self.target_lock(&resolved.fqdn).lock_owned().await),
        };

        // Remember the intended record before contacting the provider: a
        // cancelled or failed request may already have created the remote TXT
        // record before its response arrived.
        let record_key = (dns_name, txt_value.clone());
        let memory = DnsRecordMemory {
            zone: zone.clone(),
            relative_name: relative_name.clone(),
            value: txt_value.clone(),
            resolved_fqdn: resolved.fqdn.clone(),
            target_guard: Some(target_guard),
        };
        {
            let mut records = self.records.write().await;
            records.insert(record_key.clone(), memory);
        }

        if let Err(err) = self
            .provider
            .set_record(&zone, &relative_name, &txt_value, self.ttl)
            .await
        {
            // Release the per-target lock so callers that do not invoke
            // `cleanup` after a `present` error cannot wedge future challenges
            // on this FQDN, while retaining the record metadata so `cleanup`
            // can still delete any remote TXT record created before a lost or
            // timed-out response.
            if let Some(entry) = self.records.write().await.get_mut(&record_key) {
                entry.target_guard = None;
            }
            return Err(err);
        }

        Ok(())
    }

    async fn wait(&self, domain: &str, _token: &str, key_auth: &str) -> Result<()> {
        let dns_name = self.dns_name(domain);
        let txt_value = challenge_record_value(key_auth);

        // If a propagation delay is configured, sleep before checking.
        if let Some(delay) = self.propagation_delay {
            debug!(
                fqdn = %from_fqdn(&dns_name),
                delay = ?delay,
                "sleeping for configured propagation delay before checking DNS"
            );
            tokio::time::sleep(delay).await;
        }

        if self.skip_propagation_check {
            return Ok(());
        }

        // Check propagation at the effective CNAME delegation target FQDN
        // where `present` wrote the TXT record (falling back to live CNAME/SOA
        // discovery if `wait` was invoked independently).
        let target_fqdn = {
            let records = self.records.read().await;
            records
                .get(&(dns_name.clone(), txt_value.clone()))
                .map(|mem| mem.resolved_fqdn.clone())
        };
        let target_fqdn = match target_fqdn {
            Some(fqdn) => fqdn,
            None => {
                match find_zone_by_fqdn_with_resolvers(&dns_name, self.resolvers.as_deref()).await?
                {
                    Some(resolved) => resolved.fqdn,
                    None => dns_name,
                }
            }
        };
        let fqdn = from_fqdn(&target_fqdn);

        debug!(
            fqdn = %fqdn,
            "waiting for DNS propagation of challenge TXT record"
        );

        check_dns_propagation_with_resolvers(
            &fqdn,
            &txt_value,
            self.propagation_timeout,
            self.propagation_check_interval,
            self.resolvers.as_deref(),
        )
        .await?;

        Ok(())
    }

    async fn cleanup(&self, domain: &str, _token: &str, key_auth: &str) -> Result<()> {
        let dns_name = self.dns_name(domain);
        let txt_value = challenge_record_value(key_auth);
        let record_key = (dns_name.clone(), txt_value);

        let memory = {
            let records = self.records.read().await;
            records.get(&record_key).cloned()
        };

        if let Some(mem) = memory {
            // If `present` (or an earlier `cleanup` attempt) returned an error
            // and released `target_guard`, re-acquire the per-target lock so
            // this `delete_record` cannot interleave with a concurrent
            // challenge's active `present..cleanup` window on the same target.
            let (mem, _cleanup_guard) = match mem.target_guard.clone() {
                Some(guard) => (mem, guard),
                None => {
                    let guard = Arc::new(self.target_lock(&mem.resolved_fqdn).lock_owned().await);
                    let Some(current) = self.records.read().await.get(&record_key).cloned() else {
                        return Ok(());
                    };
                    (current, guard)
                }
            };
            debug!(
                zone = %mem.zone,
                name = %mem.relative_name,
                "deleting DNS TXT record for ACME challenge"
            );
            if let Err(err) = self
                .provider
                .delete_record(&mem.zone, &mem.relative_name, &mem.value)
                .await
            {
                // Release the per-target lock if deletion completed with an
                // error so callers that log-and-continue do not wedge future
                // challenges on this FQDN, while retaining the record metadata
                // for any explicit retry.
                if let Some(entry) = self.records.write().await.get_mut(&record_key) {
                    entry.target_guard = None;
                }
                return Err(err);
            }
            // Retain the intent while deletion is in flight so cancellation
            // cleanup can retry an interrupted provider request.
            self.records.write().await.remove(&record_key);
        } else {
            debug!(
                dns_name = %dns_name,
                "no remembered DNS record to delete during cleanup"
            );
        }

        Ok(())
    }

    async fn coordination_key(&self, domain: &str) -> Option<String> {
        let dns_name = self.dns_name(domain);
        let effective =
            match find_zone_by_fqdn_with_resolvers(&dns_name, self.resolvers.as_deref()).await {
                Ok(Some(resolved)) => resolved.fqdn,
                _ => dns_name,
            };
        Some(format!("dns-01:{}", from_fqdn(&effective).to_lowercase()))
    }
}
// ===========================================================================
// Distributed Solver
// ===========================================================================

/// Wraps any [`Solver`] for clustered / distributed deployments.
///
/// Before delegating to the inner solver, the distributed solver stores the
/// challenge data (domain, token, key_auth) in shared [`Storage`] so that
/// other cluster members can read it and respond to validation requests.
///
/// During cleanup, the challenge data is removed from storage and the inner
/// solver's cleanup method is also called.
pub struct DistributedSolver {
    /// The underlying solver that actually presents the challenge.
    inner: Box<dyn Solver>,
    /// Shared storage for cross-instance coordination.
    storage: Arc<dyn Storage>,
    /// Optional issuer-specific storage key prefix.
    storage_key_issuer_prefix: String,
}

impl DistributedSolver {
    /// Create a new distributed solver wrapping `inner`, using `storage` for
    /// cross-instance coordination.
    ///
    /// Challenge tokens are stored under the default prefix
    /// (`challenge_tokens/`). Use [`DistributedSolver::with_prefix`] to
    /// specify an issuer-specific prefix.
    pub fn new(inner: Box<dyn Solver>, storage: Arc<dyn Storage>) -> Self {
        Self {
            inner,
            storage,
            storage_key_issuer_prefix: String::new(),
        }
    }

    /// Create a new distributed solver with an issuer-specific storage key
    /// prefix.
    ///
    /// The prefix is prepended to the challenge tokens storage path, e.g.
    /// `"<prefix>/challenge_tokens/v2/<domain-hash>/<token-hash>.json"`.
    /// Each entry binds the exact token to its canonical domain.
    pub fn with_prefix(inner: Box<dyn Solver>, storage: Arc<dyn Storage>, prefix: String) -> Self {
        Self {
            inner,
            storage,
            storage_key_issuer_prefix: prefix,
        }
    }
}

impl std::fmt::Debug for DistributedSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DistributedSolver")
            .field("storage_key_issuer_prefix", &self.storage_key_issuer_prefix)
            .finish()
    }
}

#[async_trait]
impl Solver for DistributedSolver {
    async fn present(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let canonical = crate::challenge::domain(domain)?;
        let data = crate::challenge::encode(&canonical, token, key_auth)?;
        let key = crate::challenge::key(&self.storage_key_issuer_prefix, &canonical, token);
        let _guard =
            crate::storage::acquire(self.storage.clone(), &crate::challenge::lock_key(&key))
                .await?;
        self.storage.store(&key, &data).await?;
        self.inner.present(domain, token, key_auth).await
    }

    async fn wait(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        self.inner.wait(domain, token, key_auth).await
    }

    async fn cleanup(&self, domain: &str, token: &str, key_auth: &str) -> Result<()> {
        let canonical = crate::challenge::domain(domain)?;
        crate::challenge::validate_auth(token, key_auth)?;
        let storage_result: Result<()> = async {
            let key = crate::challenge::key(&self.storage_key_issuer_prefix, &canonical, token);
            let _guard =
                crate::storage::acquire(self.storage.clone(), &crate::challenge::lock_key(&key))
                    .await?;
            // Retire legacy entries under a separate shared domain lock. New writers
            // never update the old map, so different v2 tokens remain independent.
            let legacy = crate::challenge::legacy_key(&self.storage_key_issuer_prefix, &canonical);
            let legacy_compatible = crate::challenge::legacy_compatible(&canonical);
            let _legacy_guard = if legacy_compatible {
                Some(
                    crate::storage::acquire(
                        self.storage.clone(),
                        &crate::challenge::lock_key(&legacy),
                    )
                    .await?,
                )
            } else {
                None
            };
            let current = crate::challenge::load(
                self.storage.as_ref(),
                &self.storage_key_issuer_prefix,
                &canonical,
                token,
            )
            .await?;
            if legacy_compatible {
                match self.storage.load(&legacy).await {
                    Ok(data) => {
                        let mut map = crate::challenge::legacy_map(&data)?;
                        if current.as_deref() == Some(key_auth)
                            || map.get(token).is_some_and(|auth| auth == key_auth)
                        {
                            map.remove(token);
                            if map.is_empty() {
                                self.storage.delete(&legacy).await?;
                            } else {
                                self.storage
                                    .store(
                                        &legacy,
                                        &serde_json::to_vec(&map)
                                            .map_err(|e| Error::Other(e.to_string()))?,
                                    )
                                    .await?;
                            }
                        }
                    }
                    Err(Error::Storage(crate::error::StorageError::NotFound(_))) => {}
                    Err(e) => return Err(e),
                }
            }
            if current.as_deref() == Some(key_auth) {
                match self.storage.delete(&key).await {
                    Ok(()) | Err(Error::Storage(crate::error::StorageError::NotFound(_))) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
        .await;
        let inner_result = self.inner.cleanup(domain, token, key_auth).await;
        storage_result.and(inner_result)
    }

    async fn coordination_key(&self, domain: &str) -> Option<String> {
        self.inner.coordination_key(domain).await
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    #[cfg(feature = "dns-01")]
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    // -- challenge_tokens_key -----------------------------------------------

    #[test]
    fn challenge_tokens_key_no_prefix() {
        let key = challenge_tokens_key("", "example.com");
        assert_eq!(key, "challenge_tokens/example.com.json");
    }

    #[test]
    fn challenge_tokens_key_with_prefix() {
        let key = challenge_tokens_key("acme/ca", "example.com");
        assert_eq!(key, "acme/ca/challenge_tokens/example.com.json");
    }

    #[test]
    fn challenge_tokens_key_sanitizes() {
        let key = challenge_tokens_key("", "*.Example.COM");
        // safe_key lowercases, replaces * with wildcard_
        assert!(key.contains("wildcard_"));
    }

    #[tokio::test]
    async fn challenge_accept_error_backs_off_then_serves_a_real_peer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        tokio::time::pause();
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let mut server = Some(ChallengeServer::spawn_with_accept(
            {
                let calls = calls.clone();
                move || {
                    let listener = listener.clone();
                    let attempt = calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if attempt == 0 {
                            Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
                        } else {
                            listener.accept().await
                        }
                    }
                }
            },
            ChallengeLimits::default(),
            |mut stream, _| async move {
                let mut byte = [0];
                stream.read_exact(&mut byte).await.unwrap();
                stream.write_all(&byte).await.unwrap();
            },
        ));
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let mut peer = TcpStream::connect(address).await.unwrap();
        peer.write_all(b"x").await.unwrap();
        tokio::time::advance(Duration::from_millis(50)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "accept failures must not form a hot loop"
        );
        tokio::time::advance(Duration::from_millis(50)).await;
        tokio::time::resume();
        runnable.abort();
        let mut reply = [0];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"x");
        assert!(calls.load(Ordering::SeqCst) >= 2);
        stop_challenge_server(&mut server).await;
    }

    #[tokio::test]
    async fn challenge_deadline_includes_a_blocked_http_response_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let challenges = Arc::new(RwLock::new(HashMap::from([
            ("blocked".to_owned(), "blocked.thumb".to_owned()),
            ("fast".to_owned(), "ok".to_owned()),
        ])));
        tokio::time::pause();
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let (mut stalled, controlled_server) = tokio::io::duplex(16);
        let mut first = Some(controlled_server);
        let mut server = Some(ChallengeServer::spawn(
            listener,
            ChallengeLimits::checked(1, Duration::from_secs(10)).unwrap(),
            move |stream, peer| {
                let first = first.take();
                let challenges = challenges.clone();
                async move {
                    if let Some(controlled) = first {
                        // Retain the real accepted socket and its budget while
                        // the actual HTTP handler writes to a deterministic
                        // 16-byte transport instead of an OS-sized buffer.
                        serve_http_challenge(controlled, peer, challenges).await;
                        drop(stream);
                    } else {
                        serve_http_challenge(stream, peer, challenges).await;
                    }
                }
            },
        ));
        let _accepted = TcpStream::connect(address).await.unwrap();
        stalled
            .write_all(
                b"GET /.well-known/acme-challenge/blocked HTTP/1.1\r\nHost: example.com\r\n\r\n",
            )
            .await
            .unwrap();
        let mut byte = [0];
        stalled.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"H", "prove the response write has started");
        let fast = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream
                .write_all(
                    b"GET /.well-known/acme-challenge/fast HTTP/1.1\r\nHost: example.com\r\n\r\n",
                )
                .await
                .unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).await.unwrap();
            reply
        });
        tokio::time::advance(Duration::from_secs(9)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            !fast.is_finished(),
            "the unread response still owns the only connection slot"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        runnable.abort();
        let reply = tokio::time::timeout(Duration::from_secs(5), fast)
            .await
            .expect("a blocked writer starved the next challenge")
            .unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"));
        assert!(reply.ends_with("ok"));
        stop_challenge_server(&mut server).await;
    }

    #[tokio::test]
    async fn dropping_an_unpolled_challenge_server_releases_its_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = ChallengeServer::spawn(listener, ChallengeLimits::default(), |_, _| async {});
        drop(server);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpListener::bind(address).await {
                    Ok(_) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::task::yield_now().await
                    }
                    Err(error) => panic!("unexpected bind failure: {error}"),
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_cleanup_keeps_the_stopping_generation_until_a_new_present_can_bind() {
        struct Release(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
        impl Release {
            fn open(&self) {
                *self.0.0.lock().unwrap() = true;
                self.0.1.notify_all();
            }
        }
        impl Drop for Release {
            fn drop(&mut self) {
                self.open();
            }
        }
        struct BlockOnDrop {
            entered: Arc<tokio::sync::Notify>,
            release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        }
        impl Drop for BlockOnDrop {
            fn drop(&mut self) {
                self.entered.notify_one();
                let mut released = self.release.0.lock().unwrap();
                while !*released {
                    released = self.release.1.wait(released).unwrap();
                }
            }
        }
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let solver = Arc::new(Http01Solver::new(address.port()));
        solver
            .challenges
            .write()
            .await
            .insert("cancelled-old".into(), "old.thumb".into());
        active_challenges().write().unwrap().insert(
            "cancelled-old".into(),
            ChallengeOwner::new("cancelled-old", "old.thumb"),
        );
        let accepting_second = Arc::new(tokio::sync::Notify::new());
        let dropping_accept = Arc::new(tokio::sync::Notify::new());
        let release = Release(Arc::new((
            std::sync::Mutex::new(false),
            std::sync::Condvar::new(),
        )));
        let calls = Arc::new(AtomicUsize::new(0));
        *solver.server_handle.lock().await = Some(ChallengeServer::spawn_with_accept(
            {
                let accepting_second = accepting_second.clone();
                let dropping_accept = dropping_accept.clone();
                let release = release.0.clone();
                move || {
                    let listener = listener.clone();
                    let attempt = calls.fetch_add(1, Ordering::SeqCst);
                    let accepting_second = accepting_second.clone();
                    let entered = dropping_accept.clone();
                    let release = release.clone();
                    async move {
                        let _drop = if attempt == 1 {
                            accepting_second.notify_one();
                            Some(BlockOnDrop { entered, release })
                        } else {
                            None
                        };
                        listener.accept().await
                    }
                }
            },
            ChallengeLimits::default(),
            |mut stream, _| async move {
                let mut byte = [0];
                let _ = stream.read(&mut byte).await;
            },
        ));
        let mut peer = TcpStream::connect(address).await.unwrap();
        accepting_second.notified().await;
        let cleanup = tokio::spawn({
            let solver = solver.clone();
            async move {
                solver
                    .cleanup("example.com", "cancelled-old", "old.thumb")
                    .await
            }
        });
        dropping_accept.notified().await;
        cleanup.abort();
        let _ = cleanup.await;
        assert!(
            solver
                .server_handle
                .lock()
                .await
                .as_ref()
                .unwrap()
                .stop
                .is_none()
        );
        let mut present = Box::pin(solver.present("example.com", "cancelled-new", "new.thumb"));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(present.as_mut().poll(&mut context).is_pending());
        assert!(!solver.challenges.read().await.contains_key("cancelled-new"));
        release.open();
        tokio::time::timeout(Duration::from_secs(2), present)
            .await
            .unwrap()
            .unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let mut peer = TcpStream::connect(address).await.unwrap();
        peer.write_all(
            b"GET /.well-known/acme-challenge/cancelled-new HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await
        .unwrap();
        let mut response = String::new();
        peer.read_to_string(&mut response).await.unwrap();
        assert!(response.ends_with("new.thumb"));
        solver
            .cleanup("example.com", "cancelled-new", "new.thumb")
            .await
            .unwrap();
    }

    // -- Http01Solver -------------------------------------------------------

    #[test]
    fn http01_solver_default_port() {
        let solver = Http01Solver::default();
        assert_eq!(solver.port, 80);
    }

    #[test]
    fn http01_solver_custom_port() {
        let solver = Http01Solver::new(8080);
        assert_eq!(solver.port, 8080);
    }

    #[tokio::test]
    async fn http01_stale_cleanup_preserves_new_local_authorization_and_listener() {
        let solver = Http01Solver::new(0);
        let token = "http-local-stale-cleanup";
        solver
            .present("example.com", token, "old-auth")
            .await
            .unwrap();
        let original_task = solver.server_handle.lock().await.as_ref().unwrap().id();
        solver
            .present("example.com", token, "new-auth")
            .await
            .unwrap();
        solver
            .cleanup("example.com", token, "old-auth")
            .await
            .unwrap();
        assert_eq!(
            solver
                .challenges
                .read()
                .await
                .get(token)
                .map(String::as_str),
            Some("new-auth")
        );
        assert_eq!(
            active_challenges()
                .read()
                .unwrap()
                .get(token)
                .map(|owner| owner.key_auth.as_str()),
            Some("new-auth")
        );
        let handle = solver.server_handle.lock().await;
        let task = handle
            .as_ref()
            .expect("new challenge must keep its listener");
        assert_eq!(task.id(), original_task);
        assert!(!task.is_finished());
        drop(handle);
        solver
            .cleanup("example.com", token, "new-auth")
            .await
            .unwrap();
        assert!(solver.server_handle.lock().await.is_none());
        assert!(!active_challenges().read().unwrap().contains_key(token));
    }

    #[tokio::test]
    async fn http01_cleanup_of_another_solver_preserves_new_global_registration() {
        let old = Http01Solver::new(0);
        let new = Http01Solver::new(0);
        let token = "http-global-stale-cleanup";
        old.present("example.com", token, "old-auth").await.unwrap();
        new.present("example.com", token, "new-auth").await.unwrap();
        old.cleanup("example.com", token, "old-auth").await.unwrap();
        assert_eq!(
            active_challenges()
                .read()
                .unwrap()
                .get(token)
                .map(|owner| owner.key_auth.as_str()),
            Some("new-auth")
        );
        assert!(old.server_handle.lock().await.is_none());
        assert!(new.server_handle.lock().await.is_some());
        new.cleanup("example.com", token, "new-auth").await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http01_concurrent_last_cleanup_and_present_keep_new_listener() {
        let solver = Arc::new(Http01Solver::new(0));
        for iteration in 0..32 {
            let old = format!("http-lifetime-old-{iteration}");
            let new = format!("http-lifetime-new-{iteration}");
            solver
                .present("example.com", &old, "old-auth")
                .await
                .unwrap();
            let barrier = Arc::new(tokio::sync::Barrier::new(3));
            let cleanup = {
                let solver = solver.clone();
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    solver
                        .cleanup("example.com", &old, "old-auth")
                        .await
                        .unwrap();
                })
            };
            let present = {
                let solver = solver.clone();
                let barrier = barrier.clone();
                let new = new.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    solver
                        .present("example.com", &new, "new-auth")
                        .await
                        .unwrap();
                })
            };
            barrier.wait().await;
            cleanup.await.unwrap();
            present.await.unwrap();
            assert_eq!(
                solver.challenges.read().await.get(&new).map(String::as_str),
                Some("new-auth")
            );
            assert!(
                !solver
                    .server_handle
                    .lock()
                    .await
                    .as_ref()
                    .expect("new challenge requires a listener")
                    .is_finished()
            );
            solver
                .cleanup("example.com", &new, "new-auth")
                .await
                .unwrap();
        }
    }

    // -- TlsAlpn01Solver ---------------------------------------------------

    #[tokio::test]
    async fn tls_stale_cleanup_keeps_the_replacement_token_and_proof() {
        crate::install_default_crypto_provider();
        for same_auth in [false, true] {
            let solver = TlsAlpn01Solver::new(0);
            let domain = "tls-local-owner.example";
            let new_auth = if same_auth { "old.thumb" } else { "new.thumb" };
            solver.present(domain, "old", "old.thumb").await.unwrap();
            solver.present(domain, "new", new_auth).await.unwrap();
            let task = solver.server_handle.lock().await.as_ref().unwrap().id();
            let registered = active_challenges().read().unwrap().get(domain).cloned();
            let mut stale = vec![("old", "old.thumb"), ("old", new_auth)];
            if !same_auth {
                stale.push(("new", "old.thumb"));
            }
            for (token, auth) in stale {
                solver.cleanup(domain, token, auth).await.unwrap();
                assert!(
                    solver.challenges.read().unwrap().contains_key(domain),
                    "an old cleanup removed the replacement"
                );
                assert_eq!(
                    active_challenges().read().unwrap().get(domain).cloned(),
                    registered
                );
                assert_eq!(
                    solver.server_handle.lock().await.as_ref().unwrap().id(),
                    task
                );
            }
            solver.cleanup(domain, "new", new_auth).await.unwrap();
            assert!(solver.challenges.read().unwrap().is_empty());
            assert!(!active_challenges().read().unwrap().contains_key(domain));
            assert!(solver.server_handle.lock().await.is_none());
        }
    }

    #[tokio::test]
    async fn tls_cleanup_preserves_a_different_solver_global_owner() {
        crate::install_default_crypto_provider();
        let old = TlsAlpn01Solver::new(0);
        let new = TlsAlpn01Solver::new(0);
        let domain = "tls-global-owner.example";
        old.present(domain, "old", "old.thumb").await.unwrap();
        new.present(domain, "new", "new.thumb").await.unwrap();
        let registered = active_challenges().read().unwrap().get(domain).cloned();
        old.cleanup(domain, "old", "old.thumb").await.unwrap();
        assert_eq!(
            active_challenges().read().unwrap().get(domain).cloned(),
            registered
        );
        assert!(old.server_handle.lock().await.is_none());
        assert!(new.server_handle.lock().await.is_some());
        new.cleanup(domain, "new", "new.thumb").await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_last_cleanup_and_present_preserve_the_new_listener() {
        crate::install_default_crypto_provider();
        let solver = Arc::new(TlsAlpn01Solver::new(0));
        for iteration in 0..16 {
            let old = format!("tls-old-{iteration}.example");
            let new = format!("tls-new-{iteration}.example");
            solver.present(&old, "old", "old.thumb").await.unwrap();
            let gate = Arc::new(tokio::sync::Barrier::new(3));
            let cleanup = tokio::spawn({
                let solver = solver.clone();
                let gate = gate.clone();
                async move {
                    gate.wait().await;
                    solver.cleanup(&old, "old", "old.thumb").await.unwrap();
                }
            });
            let present = tokio::spawn({
                let solver = solver.clone();
                let gate = gate.clone();
                let new = new.clone();
                async move {
                    gate.wait().await;
                    solver.present(&new, "new", "new.thumb").await.unwrap();
                }
            });
            gate.wait().await;
            cleanup.await.unwrap();
            present.await.unwrap();
            assert!(solver.challenges.read().unwrap().contains_key(&new));
            assert!(
                !solver
                    .server_handle
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .is_finished()
            );
            solver.cleanup(&new, "new", "new.thumb").await.unwrap();
        }
    }

    #[tokio::test]
    async fn ipv6_port_conflict_keeps_ipv4_challenge_listener() {
        use socket2::{Domain, Protocol, Socket, Type};

        let Ok(occupied) = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) else {
            return;
        };
        occupied.set_only_v6(true).unwrap();
        if let Err(error) = occupied.bind(&SocketAddr::from(([0; 8], 0)).into()) {
            assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
            return;
        }
        occupied.listen(1).unwrap();
        let port = occupied.local_addr().unwrap().as_socket().unwrap().port();
        let (listeners, _) = bind_challenge_listeners(None, port).await.unwrap();
        assert_eq!(listeners.len(), 1);
        assert!(listeners[0].local_addr().unwrap().is_ipv4());
        TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn tls_bind_failure_does_not_wait_for_or_mutate_the_global_registry() {
        crate::install_default_crypto_provider();
        let occupied = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let solver = TlsAlpn01Solver::new(occupied.local_addr().unwrap().port());
        let domain = "tls-no-publication-on-failure.example";
        let original = ChallengeOwner {
            token: "foreign".into(),
            key_auth: "foreign.thumb".into(),
        };
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let writer_original = original.clone();
        let writer = std::thread::spawn(move || {
            let mut registry = active_challenges().write().unwrap();
            registry.insert(domain.into(), writer_original);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        // Another owner's registry transaction remains in progress. A bind
        // failure must return without staging a new registration or capturing
        // an old registration that could be restored after its owner cleans up.
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            solver.present(domain, "new", "new.thumb"),
        )
        .await;
        release_tx.send(()).unwrap();
        writer.join().unwrap();
        assert!(
            matches!(result, Ok(Err(_))),
            "a failed bind must precede registry publication"
        );
        assert!(solver.challenges.read().unwrap().is_empty());
        let mut registry = active_challenges().write().unwrap();
        assert_eq!(registry.get(domain), Some(&original));
        registry.remove(domain);
    }

    #[tokio::test]
    async fn get_active_challenge_waits_for_concurrent_writer_without_false_negative() {
        let token = "contended-http01-token";
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let mut registry = active_challenges().write().unwrap();
            registry.insert(token.into(), ChallengeOwner::new(token, "expected.thumb"));
            locked_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(30));
        });
        locked_rx.recv().unwrap();
        // Must block briefly on the brief write lock and return Some, never None.
        assert_eq!(
            get_active_challenge(token).as_deref(),
            Some("expected.thumb")
        );
        writer.join().unwrap();
        active_challenges().write().unwrap().remove(token);
        assert_eq!(get_active_challenge(token), None);
    }

    #[test]
    fn get_active_challenge_works_outside_tokio_runtime() {
        let token = "sync-outside-runtime-token";
        active_challenges()
            .write()
            .unwrap()
            .insert(token.into(), ChallengeOwner::new(token, "sync.thumb"));
        assert_eq!(get_active_challenge(token).as_deref(), Some("sync.thumb"));
        active_challenges().write().unwrap().remove(token);
        assert_eq!(get_active_challenge(token), None);
    }

    #[tokio::test]
    async fn tls_bind_failure_preserves_the_existing_challenge() {
        crate::install_default_crypto_provider();
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let original = TlsAlpn01Solver::new(port);
        let failed = TlsAlpn01Solver::new(port);
        let domain = "tls-bind-rollback.example";
        original.present(domain, "old", "old.thumb").await.unwrap();
        let original_key = original.challenges.read().unwrap()[domain].key.clone();
        assert!(failed.present(domain, "new", "new.thumb").await.is_err());
        assert!(failed.challenges.read().unwrap().is_empty());
        assert!(failed.server_handle.lock().await.is_none());
        assert!(Arc::ptr_eq(
            &original_key,
            &original.challenges.read().unwrap()[domain].key
        ));
        assert_eq!(
            active_challenges()
                .read()
                .unwrap()
                .get(domain)
                .map(|owner| owner.key_auth.as_str()),
            Some("old.thumb")
        );
        assert!(
            !original
                .server_handle
                .lock()
                .await
                .as_ref()
                .unwrap()
                .is_finished()
        );
        original.cleanup(domain, "old", "old.thumb").await.unwrap();
    }

    #[test]
    fn tls_alpn01_solver_default_port() {
        let solver = TlsAlpn01Solver::default();
        assert_eq!(solver.port, 443);
    }

    #[test]
    fn tls_alpn01_generate_challenge_cert() {
        // Verify that generating a challenge cert succeeds and produces valid
        // output.
        let (certs, key) =
            TlsAlpn01Solver::generate_challenge_cert("example.com", "token.thumbprint").unwrap();
        assert_eq!(certs.len(), 1);
        assert!(!certs[0].as_ref().is_empty());
        match &key {
            PrivateKeyDer::Pkcs8(der) => {
                assert!(!der.secret_pkcs8_der().is_empty());
            }
            _ => panic!("expected PKCS#8 key"),
        }
    }

    #[derive(Debug)]
    struct AcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::ED25519,
            ]
        }
    }

    #[tokio::test]
    async fn http01_must_bind_before_presenting_a_challenge() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let solver =
            Http01Solver::new(occupied.local_addr().unwrap().port()).with_listen_host("127.0.0.1");
        assert!(
            solver
                .present("example.org", "busy-http", "key")
                .await
                .is_err()
        );
        assert!(solver.challenges.read().await.is_empty());
    }

    #[tokio::test]
    async fn embedded_tls_alpn01_solver_acme_tls_handshake() {
        crate::install_default_crypto_provider();
        let cache = crate::CertCache::new(crate::CacheOptions::default());
        let resolver = Arc::new(crate::CertResolver::new(cache));
        let solver = resolver.tls_alpn01_solver();

        solver
            .present("embedded.example.com", "tok1", "tok1.thumb")
            .await
            .unwrap();

        let mut server_config = crate::crypto::tls_server_builder()
            .with_no_client_auth()
            .with_cert_resolver(
                Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>
            );
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"acme-tls/1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let mut client_config = crate::crypto::tls_client_builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_name = rustls::pki_types::ServerName::try_from("EMBEDDED.example.com").unwrap();
        let (server_res, client_res) = tokio::join!(
            acceptor.accept(server_io),
            connector.connect(server_name, client_io)
        );
        server_res.unwrap();
        let client_tls = client_res.unwrap();
        assert_eq!(
            client_tls.get_ref().1.alpn_protocol(),
            Some(b"acme-tls/1".as_slice())
        );
        assert!(client_tls.get_ref().1.peer_certificates().is_some());

        let mut mixed = crate::crypto::tls_client_builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        mixed.alpn_protocols = vec![b"h2".to_vec(), b"acme-tls/1".to_vec()];
        let mixed = tokio_rustls::TlsConnector::from(Arc::new(mixed));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let name = rustls::pki_types::ServerName::try_from("embedded.example.com").unwrap();
        let (server, _) = tokio::join!(acceptor.accept(server_io), mixed.connect(name, client_io));
        assert!(
            server.is_err(),
            "mixed offer matched the challenge certificate"
        );

        solver
            .cleanup("embedded.example.com", "tok1", "tok1.thumb")
            .await
            .unwrap();
        let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
        let server_name2 = rustls::pki_types::ServerName::try_from("embedded.example.com").unwrap();
        let (server_res2, _client_res2) = tokio::join!(
            acceptor.accept(server_io2),
            connector.connect(server_name2, client_io2)
        );
        assert!(server_res2.is_err());
    }

    #[tokio::test]
    async fn embedded_tls_alpn01_stale_cleanup_across_solvers_keeps_replacement_cert() {
        crate::install_default_crypto_provider();
        let cache = crate::CertCache::new(crate::CacheOptions::default());
        let resolver = Arc::new(crate::CertResolver::new(cache));
        let solver_a = EmbeddedTlsAlpn01Solver::new(Arc::clone(&resolver));
        let solver_b = EmbeddedTlsAlpn01Solver::new(Arc::clone(&resolver));

        solver_a
            .present("shared-embedded.example.com", "old-tok", "old-tok.thumb")
            .await
            .unwrap();
        solver_b
            .present("shared-embedded.example.com", "new-tok", "new-tok.thumb")
            .await
            .unwrap();

        // Solver A cleaning up its older authorization must not delete solver B's cert.
        solver_a
            .cleanup("shared-embedded.example.com", "old-tok", "old-tok.thumb")
            .await
            .unwrap();

        let mut server_config = crate::crypto::tls_server_builder()
            .with_no_client_auth()
            .with_cert_resolver(
                Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>
            );
        server_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let mut client_config = crate::crypto::tls_client_builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_name =
            rustls::pki_types::ServerName::try_from("shared-embedded.example.com").unwrap();
        let (server_res, client_res) = tokio::join!(
            acceptor.accept(server_io),
            connector.connect(server_name, client_io)
        );
        server_res.unwrap();
        client_res.unwrap();

        // Only solver B's matching cleanup removes the replacement certificate.
        solver_b
            .cleanup("shared-embedded.example.com", "new-tok", "new-tok.thumb")
            .await
            .unwrap();
        let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
        let server_name2 =
            rustls::pki_types::ServerName::try_from("shared-embedded.example.com").unwrap();
        let (server_res2, _client_res2) = tokio::join!(
            acceptor.accept(server_io2),
            connector.connect(server_name2, client_io2)
        );
        assert!(server_res2.is_err());
    }

    #[tokio::test]
    async fn challenge_cert_resolver_matches_mixed_case_sni() {
        crate::install_default_crypto_provider();
        let challenges: ChallengeMap = Arc::new(SyncRwLock::new(HashMap::new()));
        let (certs, key_der) =
            TlsAlpn01Solver::generate_challenge_cert("case.example.com", "tok.thumb").unwrap();
        let key = crate::handshake::signing_key_from_der(&key_der).unwrap();
        challenges.write().unwrap().insert(
            "case.example.com".to_owned(),
            TlsChallenge {
                key: Arc::new(rustls::sign::CertifiedKey::new(certs, key)),
                owner: ChallengeOwner::new("tok", "tok.thumb"),
            },
        );
        let resolver = ChallengeCertResolver { challenges };
        let mut server_config = crate::crypto::tls_server_builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        server_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let mut client_config = crate::crypto::tls_client_builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_name = rustls::pki_types::ServerName::try_from("CaSe.ExAmPlE.CoM").unwrap();
        let (server_res, client_res) = tokio::join!(
            acceptor.accept(server_io),
            connector.connect(server_name, client_io)
        );
        server_res.unwrap();
        client_res.unwrap();
    }

    #[tokio::test]
    async fn embedded_http01_solver_shares_challenge_map_with_handler() {
        let solver = EmbeddedHttp01Solver::new();
        let handler = solver.handler(None);
        solver
            .present("example.com", "embedded-tok", "embedded-tok.thumb")
            .await
            .unwrap();
        assert_eq!(
            handler
                .handle_request("/.well-known/acme-challenge/embedded-tok")
                .await,
            Some("embedded-tok.thumb".to_owned())
        );
        solver
            .cleanup("example.com", "embedded-tok", "embedded-tok.thumb")
            .await
            .unwrap();
        assert_eq!(
            handler
                .handle_request("/.well-known/acme-challenge/embedded-tok")
                .await,
            None
        );

        let standalone = Http01Solver::new(0);
        let shared = standalone.challenges();
        shared
            .write()
            .await
            .insert("linked-tok".to_owned(), "linked-tok.thumb".to_owned());
        let linked_handler = standalone.handler(None);
        assert_eq!(
            linked_handler
                .handle_request("/.well-known/acme-challenge/linked-tok")
                .await,
            Some("linked-tok.thumb".to_owned())
        );
    }

    // Behind the same feature as the solver they exercise.
    #[cfg(feature = "dns-01")]
    mod dns01 {
        use super::*;

        // -- Dns01Solver --------------------------------------------------------

        /// A mock DNS provider that counts calls.
        struct MockDnsProvider {
            set_count: AtomicUsize,
            delete_count: AtomicUsize,
        }

        impl MockDnsProvider {
            fn new() -> Self {
                Self {
                    set_count: AtomicUsize::new(0),
                    delete_count: AtomicUsize::new(0),
                }
            }
        }

        #[async_trait]
        impl DnsProvider for MockDnsProvider {
            async fn set_record(
                &self,
                _zone: &str,
                _name: &str,
                _value: &str,
                _ttl: u32,
            ) -> Result<()> {
                self.set_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            async fn delete_record(&self, _zone: &str, _name: &str, _value: &str) -> Result<()> {
                self.delete_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        #[test]
        fn dns01_solver_default_timeouts() {
            let provider = MockDnsProvider::new();
            let solver = Dns01Solver::new(Box::new(provider));
            assert_eq!(solver.propagation_timeout, DEFAULT_PROPAGATION_TIMEOUT);
            assert_eq!(
                solver.propagation_check_interval,
                DEFAULT_PROPAGATION_INTERVAL
            );
            assert_eq!(solver.ttl, 120);
        }

        #[test]
        fn dns01_solver_dns_name_default() {
            let provider = MockDnsProvider::new();
            let solver = Dns01Solver::new(Box::new(provider));
            let name = solver.dns_name("example.com");
            assert_eq!(name, "_acme-challenge.example.com.");
        }

        #[test]
        fn dns01_solver_dns_name_override() {
            let provider = MockDnsProvider::new();
            let mut solver = Dns01Solver::new(Box::new(provider));
            solver.override_domain = Some("delegated.example.net.".to_string());
            let name = solver.dns_name("example.com");
            assert_eq!(name, "delegated.example.net.");
        }

        #[tokio::test]
        async fn dns01_present_and_cleanup() {
            let server = crate::dns_util::test_dns::Server::new("example.com.").await;
            let provider = Arc::new(MockDnsProvider::new());
            let provider_ref = Arc::clone(&provider);

            let mut solver = Dns01Solver::new(Box::new(MockDnsProviderWrapper(provider_ref)));
            solver.resolvers = Some(vec![server.address.clone()]);

            solver
                .present("example.com", "token", "key_auth")
                .await
                .unwrap();

            // Verify the record was remembered.
            {
                let records = solver.records.read().await;
                assert_eq!(records.len(), 1);
            }

            solver
                .cleanup("example.com", "token", "key_auth")
                .await
                .unwrap();

            // Record should be cleaned up.
            {
                let records = solver.records.read().await;
                assert!(records.is_empty());
            }

            assert_eq!(provider.set_count.load(Ordering::SeqCst), 1);
            assert_eq!(provider.delete_count.load(Ordering::SeqCst), 1);
        }

        /// Mock DNS provider whose `set_record` persists the TXT record on the
        /// provider side before returning an error (simulating a lost HTTP
        /// response or client timeout after server-side creation).
        struct LostResponseDnsProvider {
            records: std::sync::Mutex<std::collections::HashSet<(String, String, String)>>,
            fail_first_n: usize,
            set_attempts: AtomicUsize,
            delete_calls: std::sync::Mutex<Vec<(String, String, String)>>,
        }

        impl LostResponseDnsProvider {
            fn new(fail_first_n: usize) -> Self {
                Self {
                    records: std::sync::Mutex::new(std::collections::HashSet::new()),
                    fail_first_n,
                    set_attempts: AtomicUsize::new(0),
                    delete_calls: std::sync::Mutex::new(Vec::new()),
                }
            }
        }

        struct LostResponseDnsProviderWrapper(Arc<LostResponseDnsProvider>);

        #[async_trait]
        impl DnsProvider for LostResponseDnsProviderWrapper {
            async fn set_record(
                &self,
                zone: &str,
                name: &str,
                value: &str,
                _ttl: u32,
            ) -> Result<()> {
                self.0.records.lock().unwrap().insert((
                    zone.to_owned(),
                    name.to_owned(),
                    value.to_owned(),
                ));
                if self.0.set_attempts.fetch_add(1, Ordering::SeqCst) < self.0.fail_first_n {
                    return Err(Error::Other(
                        "provider response timed out after creating TXT record".into(),
                    ));
                }
                Ok(())
            }

            async fn delete_record(&self, zone: &str, name: &str, value: &str) -> Result<()> {
                let triple = (zone.to_owned(), name.to_owned(), value.to_owned());
                self.0.delete_calls.lock().unwrap().push(triple.clone());
                self.0.records.lock().unwrap().remove(&triple);
                Ok(())
            }
        }

        #[tokio::test]
        async fn dns01_present_error_retains_metadata_for_cleanup() {
            let server = crate::dns_util::test_dns::Server::new("example.com.").await;
            let provider = Arc::new(LostResponseDnsProvider::new(1));
            let mut solver = Dns01Solver::new(Box::new(LostResponseDnsProviderWrapper(
                Arc::clone(&provider),
            )));
            solver.resolvers = Some(vec![server.address.clone()]);

            let expected_txt = challenge_record_value("key_auth_lost_resp");
            let err = solver
                .present("example.com", "token", "key_auth_lost_resp")
                .await
                .expect_err("present must surface the provider error");
            assert!(err.to_string().contains("timed out"));

            // Remote provider actually created the TXT record before the lost response,
            // and the solver retained metadata while releasing `target_guard`.
            assert!(provider.records.lock().unwrap().contains(&(
                "example.com.".to_owned(),
                "_acme-challenge".to_owned(),
                expected_txt.clone(),
            )));
            {
                let records = solver.records.read().await;
                let mem = records
                    .get(&(
                        "_acme-challenge.example.com.".to_owned(),
                        expected_txt.clone(),
                    ))
                    .expect("record metadata must be retained after set_record error");
                assert!(
                    mem.target_guard.is_none(),
                    "target_guard must be released when set_record returns Err"
                );
            }

            // Subsequent cleanup deletes the remote TXT record and clears the entry.
            solver
                .cleanup("example.com", "token", "key_auth_lost_resp")
                .await
                .unwrap();
            assert_eq!(
                provider.delete_calls.lock().unwrap().as_slice(),
                &[(
                    "example.com.".to_owned(),
                    "_acme-challenge".to_owned(),
                    expected_txt,
                )]
            );
            assert!(provider.records.lock().unwrap().is_empty());
            assert!(solver.records.read().await.is_empty());
        }

        #[tokio::test]
        async fn dns01_present_error_without_cleanup_does_not_deadlock_subsequent_present() {
            let server = crate::dns_util::test_dns::Server::new("example.com.").await;
            let provider = Arc::new(LostResponseDnsProvider::new(2));
            let mut solver = Dns01Solver::new(Box::new(LostResponseDnsProviderWrapper(
                Arc::clone(&provider),
            )));
            solver.resolvers = Some(vec![server.address.clone()]);

            // First two `present` calls fail and caller intentionally omits `cleanup()`.
            assert!(
                solver
                    .present("example.com", "tok1", "key_auth_1")
                    .await
                    .is_err()
            );
            assert!(
                solver
                    .present("*.example.com", "tok2", "key_auth_2")
                    .await
                    .is_err()
            );

            // Subsequent `present` calls on the same target FQDN (both with a new
            // key_auth and retrying an earlier key_auth) must not deadlock on `target_lock`.
            tokio::time::timeout(Duration::from_secs(2), async {
                solver
                    .present("example.com", "tok3", "key_auth_3")
                    .await
                    .unwrap();
                solver
                    .cleanup("example.com", "tok3", "key_auth_3")
                    .await
                    .unwrap();

                solver
                    .present("example.com", "tok1", "key_auth_1")
                    .await
                    .unwrap();
                solver
                    .cleanup("example.com", "tok1", "key_auth_1")
                    .await
                    .unwrap();
            })
            .await
            .expect("subsequent present on same target FQDN must not deadlock");

            // The omitted cleanup from `tok2` can still be run explicitly too.
            solver
                .cleanup("*.example.com", "tok2", "key_auth_2")
                .await
                .unwrap();
            assert!(provider.records.lock().unwrap().is_empty());
            assert!(solver.records.read().await.is_empty());
        }

        /// Wrapper to allow using Arc<MockDnsProvider> as Box<dyn DnsProvider>.
        struct MockDnsProviderWrapper(Arc<MockDnsProvider>);

        #[async_trait]
        impl DnsProvider for MockDnsProviderWrapper {
            async fn set_record(
                &self,
                zone: &str,
                name: &str,
                value: &str,
                ttl: u32,
            ) -> Result<()> {
                self.0.set_record(zone, name, value, ttl).await
            }
            async fn delete_record(&self, zone: &str, name: &str, value: &str) -> Result<()> {
                self.0.delete_record(zone, name, value).await
            }
        }
    }
}
