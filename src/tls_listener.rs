//! Bounded TLS acceptance for the convenience listener API.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};

use crate::CertResolver;

type Accepted = (TlsStream<TcpStream>, SocketAddr);

/// Admission and total handshake deadline for [`BoundTlsListener::accept`].
#[derive(Clone, Copy, Debug)]
pub struct TlsListenerLimits {
    /// Maximum admitted handshakes, including completed results awaiting delivery.
    pub max_handshakes: usize,
    /// Deadline starting when the TCP connection is accepted.
    pub handshake_timeout: Duration,
}

impl Default for TlsListenerLimits {
    fn default() -> Self {
        Self {
            max_handshakes: 256,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// A bound TCP listener and its TLS acceptor, with owned handshake workers.
///
/// [`Self::accept`] drives multiple handshakes concurrently, so a peer that
/// does not send a ClientHello cannot block all subsequent connections. Failed
/// or timed-out handshakes are skipped. The limits apply to this convenience
/// method; direct use of the public listener/acceptor requires caller limits.
/// Dropping the listener aborts its owned handshake workers.
pub struct BoundTlsListener {
    /// The bound socket, available for custom accept loops.
    pub listener: TcpListener,
    /// TLS configuration for custom accept loops.
    pub acceptor: TlsAcceptor,
    limits: TlsListenerLimits,
    waiting_resolver: Option<(Arc<rustls::ServerConfig>, Arc<CertResolver>)>,
    handshakes: Mutex<JoinSet<io::Result<Accepted>>>,
}

impl BoundTlsListener {
    /// Wrap an already-bound socket and acceptor with default limits.
    pub fn new(listener: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            listener,
            acceptor,
            limits: TlsListenerLimits::default(),
            waiting_resolver: None,
            handshakes: Mutex::new(JoinSet::new()),
        }
    }

    /// Wrap a socket with custom limits. Both values must be nonzero, and the
    /// timeout must fit the monotonic clock.
    pub fn with_limits(
        listener: TcpListener,
        acceptor: TlsAcceptor,
        limits: TlsListenerLimits,
    ) -> io::Result<Self> {
        if limits.max_handshakes == 0
            || limits.handshake_timeout.is_zero()
            || Instant::now()
                .checked_add(limits.handshake_timeout)
                .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TLS listener limits",
            ));
        }
        Ok(Self {
            listener,
            acceptor,
            limits,
            waiting_resolver: None,
            handshakes: Mutex::new(JoinSet::new()),
        })
    }

    pub(crate) fn with_waiting_resolver(mut self, resolver: Arc<CertResolver>) -> Self {
        self.waiting_resolver = Some((self.acceptor.config().clone(), resolver));
        self
    }

    /// Return the next connection with a completed TLS handshake.
    ///
    /// TCP accepts and handshake completions progress together. At capacity,
    /// new peers wait in the operating system's accept backlog. TLS failures
    /// and handshake timeouts are logged at debug level and skipped; socket
    /// accept errors are returned to the caller.
    ///
    /// Cancelling this future retains already-admitted handshakes and their
    /// original deadlines for the next call. Concurrent callers share the
    /// same budget. Dropping this object or calling [`Self::into_parts`] aborts
    /// those workers, including completed connections not yet delivered.
    pub async fn accept(&self) -> io::Result<Accepted> {
        let mut handshakes = self.handshakes.lock().await;
        loop {
            tokio::select! {
                completed = handshakes.join_next(), if !handshakes.is_empty() => {
                    match completed {
                        Some(Ok(Ok(connection))) => {
                            // The handshake itself completes a TLS-ALPN-01 challenge.
                            if connection.0.get_ref().1.alpn_protocol() == Some(b"acme-tls/1") {
                                continue;
                            }
                            return Ok(connection);
                        }
                        Some(Ok(Err(error))) => tracing::debug!(%error, "TLS handshake rejected"),
                        Some(Err(error)) => tracing::debug!(%error, "TLS handshake worker stopped"),
                        None => {}
                    }
                }
                incoming = self.listener.accept(), if handshakes.len() < self.limits.max_handshakes => {
                    let (stream, address) = match incoming {
                        Ok(accepted) => accepted,
                        Err(error) if is_transient_accept_error(&error) => {
                            tracing::debug!(%error, "transient TCP accept error; backing off");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    let acceptor = self.acceptor.clone();
                    let budget = self.limits.handshake_timeout;
                    let deadline = tokio::time::Instant::now() + budget;
                    let resolver = self.waiting_resolver.as_ref()
                        .filter(|(config, _)| Arc::ptr_eq(config, acceptor.config()))
                        .map(|(_, resolver)| Arc::clone(resolver));
                    handshakes.spawn(async move {
                        let stream = tokio::time::timeout_at(deadline, async move {
                            if let Some(resolver) = resolver {
                                let handshake = LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    stream,
                                ).await?;
                                let config = acceptor.config();
                                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                                let config = if let Some(key) = resolver
                                    .prepare_handshake(handshake.client_hello(), budget, remaining)
                                    .await
                                {
                                    let mut config = (**config).clone();
                                    config.cert_resolver = Arc::new(ExternalKey(key));
                                    Arc::new(config)
                                } else {
                                    Arc::clone(config)
                                };
                                handshake.into_stream(config).await
                            } else {
                                acceptor.accept(stream).await
                            }
                        })
                            .await
                            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake deadline exceeded"))??;
                        Ok((stream, address))
                    });
                }
            }
        }
    }

    /// Take over TCP acceptance and TLS handshaking. Pending convenience
    /// handshakes are aborted; the caller must supply its own bounds/deadlines.
    pub fn into_parts(self) -> (TcpListener, TlsAcceptor) {
        (self.listener, self.acceptor)
    }
}

fn is_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
    )
}

#[derive(Debug)]
struct ExternalKey(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for ExternalKey {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}
