//! Background certificate maintenance loops.
//!
//! This module runs periodic background tasks that keep managed certificates
//! renewed and OCSP staples fresh.
//!
//! # Overview
//!
//! The [`crate::start_maintenance`] function spawns a tokio task that runs two
//! interval-driven loops concurrently:
//!
//! 1. **Renewal loop** -- periodically checks all managed certificates in the cache and invokes a
//!    caller-supplied renewal callback for any that are due for renewal.
//! 2. **OCSP loop** -- periodically refreshes OCSP staples for all cached certificates whose
//!    staples are stale or missing.
//!
//! Both loops respect the [`CertCache`] stop signal: when the cache is
//! stopped (via [`CertCache::stop`]), the maintenance task exits gracefully.
//!
//! # Decoupling
//!
//! The renewal logic is decoupled from `config.rs` by accepting a callback
//! (`renew_func`) rather than depending on the `CertManager` type directly. This
//! avoids circular dependencies while still allowing the `CertManager` to wire up
//! its `renew_cert` method as the renewal implementation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::async_jobs::JobQueue;
use crate::cache::CertCache;
use crate::cert_store::CertStore;
#[cfg(test)]
use crate::cert_store::KeyValueCertStore;
use crate::certificates::Certificate;
#[cfg(test)]
use crate::certificates::DEFAULT_RENEWAL_WINDOW_RATIO;
use crate::error::Result;
use crate::ocsp::{self, OcspConfig};
use crate::storage::Storage;

#[cfg(test)]
mod interval_tests;
#[cfg(test)]
mod parallel_ocsp_tests;
#[cfg(test)]
mod renewal_backoff_tests;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Default interval for checking whether managed certificates need renewal
/// (10 minutes).
pub const DEFAULT_RENEW_CHECK_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Default interval for checking whether OCSP staples need updating
/// (1 hour).
pub const DEFAULT_OCSP_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

const REVOCATION_READ_CONCURRENCY: usize = 8;
const OCSP_REFRESH_CONCURRENCY: usize = 8;
const FORCED_RENEWAL_CONCURRENCY: usize = 4;
const FORCED_RENEWAL_BACKLOG: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MaintenanceIntervals {
    pub renew: Duration,
    pub ocsp: Duration,
}

impl MaintenanceIntervals {
    pub(crate) fn new(renew: Duration, ocsp: Duration) -> Self {
        Self {
            renew: normalize_interval(renew, DEFAULT_RENEW_CHECK_INTERVAL),
            ocsp: normalize_interval(ocsp, DEFAULT_OCSP_CHECK_INTERVAL),
        }
    }
}

#[derive(Clone)]
enum IntervalSource {
    Fixed(MaintenanceIntervals),
    Cache(tokio::sync::watch::Receiver<MaintenanceIntervals>),
}

impl IntervalSource {
    fn current(&self) -> MaintenanceIntervals {
        let intervals = match self {
            Self::Fixed(intervals) => *intervals,
            Self::Cache(receiver) => *receiver.borrow(),
        };
        // A different runtime (or an advanced controllable clock) may have a
        // different remaining range than the setter's clock.
        MaintenanceIntervals::new(intervals.renew, intervals.ocsp)
    }
}

struct MaintenanceTicker {
    ticker: tokio::time::Interval,
    period: Duration,
    renewal: bool,
    updates: Option<tokio::sync::watch::Receiver<MaintenanceIntervals>>,
}

impl MaintenanceTicker {
    fn new(source: &IntervalSource, renewal: bool) -> Self {
        let intervals = source.current();
        let configured = if renewal {
            intervals.renew
        } else {
            intervals.ocsp
        };
        let (period, first) = interval_deadline(
            tokio::time::Instant::now(),
            configured,
            Self::default_period(renewal),
        );
        Self {
            ticker: tokio::time::interval_at(first, period),
            period,
            renewal,
            updates: match source {
                IntervalSource::Cache(receiver) => Some(receiver.clone()),
                IntervalSource::Fixed(_) => None,
            },
        }
    }

    fn default_period(renewal: bool) -> Duration {
        if renewal {
            DEFAULT_RENEW_CHECK_INTERVAL
        } else {
            DEFAULT_OCSP_CHECK_INTERVAL
        }
    }

    fn poll_tick(
        ticker: &mut tokio::time::Interval,
        period: &mut Duration,
        renewal: bool,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<tokio::time::Instant> {
        let (safe_period, first) = interval_deadline(
            tokio::time::Instant::now(),
            *period,
            Self::default_period(renewal),
        );
        if safe_period != *period {
            *period = safe_period;
            *ticker = tokio::time::interval_at(first, safe_period);
        }
        ticker.poll_tick(cx)
    }

    /// Updates restart only the changed timer, without synthesizing a tick.
    /// `false` asks the caller to recompute independent retry/deadline timers.
    async fn next(&mut self) -> bool {
        loop {
            tokio::select! {
                biased;
                update = async {
                    match &mut self.updates {
                        Some(receiver) => receiver.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if update.is_err() {
                        self.updates = None;
                        continue;
                    }
                    let intervals = *self.updates.as_mut().unwrap().borrow_and_update();
                    let configured = if self.renewal { intervals.renew } else { intervals.ocsp };
                    let (period, first) = interval_deadline(tokio::time::Instant::now(), configured, Self::default_period(self.renewal));
                    if period != self.period {
                        self.period = period;
                        self.ticker = tokio::time::interval_at(first, period);
                        return false;
                    }
                    // An unrelated component may change continuously. Honor
                    // our ready tick without letting those updates starve it;
                    // a change to our own period above still wins over it.
                    return std::future::poll_fn(|cx| {
                        std::task::Poll::Ready(Self::poll_tick(&mut self.ticker, &mut self.period, self.renewal, cx).is_ready())
                    }).await;
                }
                _ = std::future::poll_fn(|cx| Self::poll_tick(&mut self.ticker, &mut self.period, self.renewal, cx)) => return true,
            }
        }
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct RenewalIdentity {
    issuer: String,
    leaf: String,
    metadata_only: bool,
}

impl RenewalIdentity {
    #[cfg(test)]
    fn new(cert: &Certificate) -> Self {
        Self::with_leaf(cert, crate::storage::certificate_leaf_hash(cert))
    }

    fn with_leaf(cert: &Certificate, leaf: Option<String>) -> Self {
        Self {
            issuer: cert.issuer_key.clone(),
            metadata_only: leaf.is_none(),
            leaf: leaf.unwrap_or_else(|| cert.hash.clone()),
        }
    }

    fn current(&self, cache: &CertCache) -> bool {
        if self.metadata_only {
            cache
                .managed_certificate(&self.leaf)
                .is_some_and(|cert| cert.issuer_key == self.issuer)
        } else {
            cache.has_managed_leaf(&self.issuer, &self.leaf)
        }
    }

    fn job_suffix(&self) -> String {
        crate::storage::storage_identity_hash(&format!(
            "{}\0{}\0{}",
            self.issuer, self.metadata_only, self.leaf,
        ))
    }
}

struct RenewalRetry {
    failures: u8,
    retry_at: Option<tokio::time::Instant>,
    running: bool,
    token: Arc<()>,
    minimum_delay: Duration,
    failed_at: Option<tokio::time::Instant>,
    retry_after: Duration,
}

struct RenewalBackoff {
    entries: Mutex<HashMap<RenewalIdentity, RenewalRetry>>,
    changed: tokio::sync::Notify,
    intervals: IntervalSource,
}

impl Default for RenewalBackoff {
    fn default() -> Self {
        Self::new(DEFAULT_RENEW_CHECK_INTERVAL)
    }
}

impl RenewalBackoff {
    fn new(renew_interval: Duration) -> Self {
        Self::with_intervals(IntervalSource::Fixed(MaintenanceIntervals::new(
            renew_interval,
            DEFAULT_OCSP_CHECK_INTERVAL,
        )))
    }

    fn with_intervals(intervals: IntervalSource) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            changed: tokio::sync::Notify::new(),
            intervals,
        }
    }

    fn renew_interval(&self) -> Duration {
        self.intervals.current().renew
    }

    fn extend_permanent(entry: &mut RenewalRetry, interval: Duration) {
        if !entry.minimum_delay.is_zero()
            && let Some(failed_at) = entry.failed_at
        {
            entry.minimum_delay =
                normalize_interval(entry.minimum_delay, DEFAULT_RENEW_CHECK_INTERVAL).max(interval);
            let (_, floor) = interval_deadline(failed_at, interval, DEFAULT_RENEW_CHECK_INTERVAL);
            entry.retry_at = match entry.retry_at {
                Some(retry_at) => Some(retry_at.max(floor)),
                // Eligibility skips suspend elapsed timers. Only a genuinely
                // later floor can rearm them; never revive a past timer.
                None => (floor > tokio::time::Instant::now()).then_some(floor),
            };
        }
    }
    fn prune(&self, live: &HashSet<RenewalIdentity>) {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|identity, _| live.contains(identity));
    }

    fn suspend_if_elapsed(&self, identity: &RenewalIdentity) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = entries.get_mut(identity)
            && entry
                .retry_at
                .is_some_and(|at| at <= tokio::time::Instant::now())
        {
            entry.retry_at = None;
        }
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let interval = self.renew_interval();
        let mut next: Option<tokio::time::Instant> = None;
        for entry in entries.values_mut() {
            Self::extend_permanent(entry, interval);
            if !entry.running
                && let Some(at) = entry.retry_at
            {
                next = Some(next.map_or(at, |next| next.min(at)));
            }
        }
        next
    }

    fn reserve(
        self: &Arc<Self>,
        cache: &Arc<CertCache>,
        identity: RenewalIdentity,
    ) -> Option<RenewalAttempt> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let interval = self.renew_interval();
        let entry = entries
            .entry(identity.clone())
            .or_insert_with(|| RenewalRetry {
                failures: 0,
                retry_at: None,
                running: false,
                token: Arc::new(()),
                minimum_delay: Duration::ZERO,
                failed_at: None,
                retry_after: Duration::ZERO,
            });
        Self::extend_permanent(entry, interval);
        if entry.running
            // A server delay can exceed the monotonic clock's range. In
            // that case there is no timer, but a scan must still respect it.
            || entry.failed_at.is_some_and(|at| at.elapsed() < entry.retry_after)
            || entry
                .retry_at
                .is_some_and(|at| at > tokio::time::Instant::now())
        {
            return None;
        }
        entry.running = true;
        entry.token = Arc::new(());
        Some(RenewalAttempt {
            backoff: self.clone(),
            cache: Arc::downgrade(cache),
            identity,
            token: entry.token.clone(),
            started: false,
            success: false,
            permanent: false,
            retry_after: Duration::ZERO,
            deferred: false,
        })
    }
}

struct RenewalAttempt {
    backoff: Arc<RenewalBackoff>,
    cache: std::sync::Weak<CertCache>,
    identity: RenewalIdentity,
    token: Arc<()>,
    started: bool,
    success: bool,
    permanent: bool,
    retry_after: Duration,
    deferred: bool,
}

impl RenewalAttempt {
    fn failed(&mut self, error: &crate::Error) {
        self.permanent = !crate::async_jobs::should_retry(error);
        self.retry_after = crate::async_jobs::retry_after_hint(error).unwrap_or_default();
    }

    fn begin(&mut self) -> bool {
        let mut entries = self
            .backoff
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let interval = self.backoff.renew_interval();
        let Some(entry) = entries
            .get_mut(&self.identity)
            .filter(|entry| Arc::ptr_eq(&entry.token, &self.token))
        else {
            return false;
        };
        RenewalBackoff::extend_permanent(entry, interval);
        if entry
            .retry_at
            .is_some_and(|at| at > tokio::time::Instant::now())
        {
            self.deferred = true;
            return false;
        }
        self.started = true;
        true
    }
}

impl Drop for RenewalAttempt {
    fn drop(&mut self) {
        let current = self
            .cache
            .upgrade()
            .is_some_and(|cache| self.identity.current(&cache));
        let mut entries = self
            .backoff
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let interval = self.backoff.renew_interval();
        if let Some(entry) = entries.get_mut(&self.identity)
            && Arc::ptr_eq(&entry.token, &self.token)
        {
            if self.deferred && current {
                entry.running = false;
            } else if self.success || !current || (!self.started && entry.failures == 0) {
                entries.remove(&self.identity);
            } else {
                entry.running = false;
                if self.started {
                    entry.failures = entry.failures.saturating_add(1);
                    entry.minimum_delay = if self.permanent {
                        interval
                    } else {
                        Duration::ZERO
                    };
                    entry.failed_at = Some(tokio::time::Instant::now());
                    entry.retry_after = self.retry_after;
                }
                // Unexecuted cancellation preserves the failure level, but
                // must not rearm a timer whose deadline is already past.
                let seconds = 60 * (1u64 << entry.failures.saturating_sub(1).min(3));
                let delay = Duration::from_secs(seconds.min(300)).max(entry.minimum_delay);
                let (delay, at) = interval_deadline(
                    tokio::time::Instant::now(),
                    delay,
                    DEFAULT_RENEW_CHECK_INTERVAL,
                );
                if !entry.minimum_delay.is_zero() {
                    entry.minimum_delay = delay;
                }
                entry.retry_at = if self.started {
                    entry
                        .failed_at
                        .and_then(|failed_at| failed_at.checked_add(entry.retry_after))
                        .map(|floor| at.max(floor))
                } else {
                    Some(entry.retry_at.map_or(at, |old| old.max(at)))
                };
            }
        }
        drop(entries);
        self.backoff.changed.notify_one();
    }
}

// ---------------------------------------------------------------------------
// MaintenanceConfig
// ---------------------------------------------------------------------------

/// Configuration for the background maintenance task.
///
/// Controls the intervals at which the maintenance loop checks for
/// certificate renewals and OCSP staple freshness.
/// Lower-level entry points keep these explicit values, independently of
/// cache option updates. Zero or unrepresentable intervals use their defaults.
#[derive(Clone)]
pub struct MaintenanceConfig {
    /// How often to check for certificate renewals.
    ///
    /// Defaults to [`DEFAULT_RENEW_CHECK_INTERVAL`] (10 minutes).
    pub renew_check_interval: Duration,

    /// How often to check OCSP staples for freshness.
    ///
    /// Defaults to [`DEFAULT_OCSP_CHECK_INTERVAL`] (1 hour).
    pub ocsp_check_interval: Duration,

    /// OCSP configuration (controls stapling behavior).
    pub ocsp: OcspConfig,

    /// Shared storage for OCSP responses and persistent revocation intent.
    pub storage: Arc<dyn Storage>,
}

impl std::fmt::Debug for MaintenanceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaintenanceConfig")
            .field("renew_check_interval", &self.renew_check_interval)
            .field("ocsp_check_interval", &self.ocsp_check_interval)
            .field("ocsp", &self.ocsp)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Type alias for the renewal callback
// ---------------------------------------------------------------------------

#[cfg(test)]
type RenewFn = dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync;

/// Why maintenance requested a certificate renewal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenewalReason {
    Expiring,
    /// OCSP identified this leaf. Recheck that the observation is still
    /// current before forcing replacement after waiting for any locks.
    Revoked {
        leaf_hash: String,
    },
}

pub type ReasonedRenewFn =
    dyn Fn(String, RenewalReason) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync;

#[derive(Clone)]
struct RenewalPolicy {
    renew: Arc<ReasonedRenewFn>,
    certificates: Arc<dyn CertStore>,
    revocations: Arc<dyn Storage>,
    ratio: f64,
    ari_manager: Option<Arc<crate::CertManager>>,
}

impl RenewalPolicy {
    fn for_certificate(&self, cert: &Certificate) -> Result<Self> {
        let Some(manager) = selected_manager(self.ari_manager.as_deref(), cert)? else {
            return Ok(self.clone());
        };
        Ok(Self {
            renew: crate::maintenance_renewal(&manager),
            certificates: Arc::clone(&manager.certificates),
            revocations: Arc::clone(&manager.storage),
            ratio: manager.policy.renewal_window_ratio,
            ari_manager: Some(manager),
        })
    }
}

fn selected_manager(
    default: Option<&crate::CertManager>,
    cert: &Certificate,
) -> Result<Option<Arc<crate::CertManager>>> {
    default.map_or(Ok(None), |manager| manager.select_maintenance_manager(cert))
}

struct ForcedRenewal {
    hash: String,
    leaf_hash: String,
    domain: String,
    _tracked: TrackedRenewal,
}

struct TrackedRenewal {
    key: String,
    tracked: Arc<Mutex<HashSet<String>>>,
}

impl Drop for TrackedRenewal {
    fn drop(&mut self) {
        self.tracked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

struct ForcedRenewals {
    sender: tokio::sync::mpsc::Sender<ForcedRenewal>,
    tracked: Arc<Mutex<HashSet<String>>>,
}

impl ForcedRenewals {
    fn new() -> (Self, tokio::sync::mpsc::Receiver<ForcedRenewal>) {
        let (sender, receiver) = tokio::sync::mpsc::channel(FORCED_RENEWAL_BACKLOG);
        (
            Self {
                sender,
                tracked: Arc::new(Mutex::new(HashSet::new())),
            },
            receiver,
        )
    }

    fn try_submit(&self, cert: &Certificate, domain: String) {
        let leaf_hash = crate::storage::certificate_leaf_hash(cert).unwrap_or_default();
        let key = if leaf_hash.is_empty() {
            cert.hash.clone()
        } else {
            leaf_hash.clone()
        };
        {
            let mut tracked = self.tracked.lock().unwrap_or_else(|e| e.into_inner());
            if !tracked.insert(key.clone()) {
                return;
            }
        }
        let request = ForcedRenewal {
            hash: cert.hash.clone(),
            leaf_hash,
            domain,
            _tracked: TrackedRenewal {
                key,
                tracked: Arc::clone(&self.tracked),
            },
        };
        if let Err(error) = self.sender.try_send(request) {
            warn!(hash = %cert.hash, %error, "maintenance: force-renewal queue unavailable; retrying on next OCSP deadline");
        }
    }
}

async fn run_forced_renewals(
    cache: &CertCache,
    renew: &ReasonedRenewFn,
    manager: Option<&crate::CertManager>,
    backoff: Option<(&Arc<CertCache>, &Arc<RenewalBackoff>)>,
    mut receiver: tokio::sync::mpsc::Receiver<ForcedRenewal>,
) {
    let mut running: Vec<Pin<Box<dyn Future<Output = ()> + Send + '_>>> =
        Vec::with_capacity(FORCED_RENEWAL_CONCURRENCY);
    let mut closed = false;
    loop {
        if closed && running.is_empty() {
            break;
        }
        tokio::select! {
            request = receiver.recv(), if !closed && running.len() < FORCED_RENEWAL_CONCURRENCY => {
                match request {
                    Some(request) => {
                        let attempt = if let Some((arc_cache, backoff)) = backoff {
                            let Some(current) = cache.get_by_hash(&request.hash).await else {
                                continue;
                            };
                            let identity = RenewalIdentity::with_leaf(&current, Some(request.leaf_hash.clone()));
                            let Some(attempt) = backoff.reserve(arc_cache, identity) else {
                                continue;
                            };
                            Some(attempt)
                        } else {
                            None
                        };
                        running.push(Box::pin(async move {
                            // Keep deduplication until the callback future is dropped,
                            // including cancellation and unwinding.
                            let _tracked = request._tracked;
                            let mut attempt = attempt;
                            if let Some(attempt) = attempt.as_mut()
                                && !attempt.begin()
                            {
                                return;
                            }
                            let Some(current) = cache.get_by_hash(&request.hash).await else {
                                if let Some(attempt) = attempt.as_mut() {
                                    attempt.success = true;
                                }
                                return;
                            };
                            if !current.managed
                                || current.ocsp_status != Some(ocsp::OcspStatus::Revoked)
                                || current.names.first() != Some(&request.domain)
                                || crate::storage::certificate_leaf_hash(&current).unwrap_or_default() != request.leaf_hash
                            {
                                if let Some(attempt) = attempt.as_mut() {
                                    attempt.success = true;
                                }
                                return;
                            }
                            let result = match selected_manager(manager, &current) {
                                Ok(Some(manager)) => manager.detached()
                                    .renew_observed_revocation(&request.domain, &request.leaf_hash).await,
                                Ok(None) => renew(request.domain.clone(), RenewalReason::Revoked { leaf_hash: request.leaf_hash }).await,
                                Err(error) => Err(error),
                            };
                            match result {
                                Ok(()) => {
                                    if let Some(attempt) = attempt.as_mut() {
                                        attempt.success = true;
                                    }
                                    info!(name = %request.domain, "maintenance: revoked certificate force-renewal finished");
                                }
                                Err(error) => {
                                    if let Some(attempt) = attempt.as_mut() {
                                        attempt.failed(&error);
                                    }
                                    error!(name = %request.domain, %error, "maintenance: revoked certificate force-renewal failed");
                                }
                            }
                        }));
                    }
                    None => closed = true,
                }
            }
            _ = std::future::poll_fn(|cx| {
                for position in 0..running.len() {
                    if running[position].as_mut().poll(cx).is_ready() {
                        drop(running.swap_remove(position));
                        return std::task::Poll::Ready(());
                    }
                }
                std::task::Poll::Pending
            }), if !running.is_empty() => {}
        }
    }
}

// ---------------------------------------------------------------------------
// MaintenanceHandle
// ---------------------------------------------------------------------------

/// Managed lifecycle handle for an individual background certificate
/// maintenance task.
///
/// Unlike [`CertCache::stop`], stopping or dropping a `MaintenanceHandle`
/// signals only the maintenance loop owned by this handle via a dedicated
/// per-handle [`tokio::sync::watch`] channel, leaving the shared [`CertCache`]
/// and any sibling maintenance loops active.
///
/// # Drop behavior
///
/// Dropping a `MaintenanceHandle` signals the maintenance loop to exit
/// gracefully (`stop_on_drop` is enabled by default so background tasks are
/// never accidentally leaked). Call [`MaintenanceHandle::shutdown`] to also
/// await task and renewal job cleanup before returning, or
/// [`MaintenanceHandle::detach`] to keep the task running until
/// [`CertCache::stop`] is called.
#[must_use = "if unused, the maintenance loop will be stopped immediately when dropped"]
pub struct MaintenanceHandle {
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    stop_on_drop: bool,
}

impl std::fmt::Debug for MaintenanceHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaintenanceHandle")
            .field("stopped", &*self.stop_tx.borrow())
            .field("finished", &self.is_finished())
            .field("stop_on_drop", &self.stop_on_drop)
            .finish()
    }
}

impl MaintenanceHandle {
    fn new(stop_tx: tokio::sync::watch::Sender<bool>, task: JoinHandle<()>) -> Self {
        Self {
            stop_tx,
            task: Some(task),
            stop_on_drop: true,
        }
    }

    /// Signal this maintenance loop to stop gracefully without stopping the
    /// shared [`CertCache`].
    pub fn stop(&self) {
        self.stop_tx.send_replace(true);
    }

    /// Ensure this handle signals the maintenance loop to stop when dropped.
    ///
    /// Stop-on-drop is already enabled by default; this builder method makes
    /// that lifecycle intent explicit at the call site.
    pub fn stop_on_drop(mut self) -> Self {
        self.stop_on_drop = true;
        self
    }

    /// Returns `true` if [`Self::stop`] has been requested on this handle.
    pub fn is_stopped(&self) -> bool {
        *self.stop_tx.borrow()
    }

    /// Returns `true` if the underlying background task has completed.
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Signal this maintenance loop to stop and await its graceful completion,
    /// including bounded cleanup of in-flight renewal jobs.
    pub async fn shutdown(mut self) {
        self.stop();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Detach the underlying [`JoinHandle`] without stopping the loop on drop.
    ///
    /// Once detached, the maintenance loop continues running until
    /// [`CertCache::stop`] is called or the returned `JoinHandle` is aborted.
    pub fn detach(mut self) -> JoinHandle<()> {
        self.stop_on_drop = false;
        self.task
            .take()
            .expect("MaintenanceHandle task is present until consumed")
    }
}

impl Drop for MaintenanceHandle {
    fn drop(&mut self) {
        if self.stop_on_drop {
            self.stop();
        }
    }
}

// ---------------------------------------------------------------------------
// start_maintenance
// ---------------------------------------------------------------------------

// Test fixtures with key-value storage and callbacks that ignore the reason.
#[cfg(test)]
fn start_maintenance(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    renew_func: Arc<RenewFn>,
) -> JoinHandle<()> {
    let certificates = Arc::new(KeyValueCertStore::new(config.storage.clone()));
    let renew = Arc::new(move |domain, _reason| renew_func(domain));
    start_maintenance_with_policy(
        cache,
        config,
        renew,
        certificates,
        DEFAULT_RENEWAL_WINDOW_RATIO,
    )
}

/// Start a custom fixed-interval loop with an explicit store and renewal policy.
/// Use [`crate::start_maintenance`] to follow a manager's live cache settings.
/// Each loop has an independent four-execution, 68-admitted expiration-renewal
/// budget, including each job's own revocation-marker read and storage preflight.
/// Full-cache marker scans coalesce independently with up to eight concurrent reads.
/// OCSP uses eight concurrent refreshes and an
/// independent force-renewal queue with four executions and 64 waiting requests. Saturation is
/// logged and retried on the certificate's next OCSP deadline. Stopping drops in-flight
/// refreshes and force-renewals, then awaits expiration jobs' cleanup.
///
/// Custom callbacks receive the domain observed at dispatch. They must recheck
/// their own persistent resource after asynchronous lock waits before forcing a
/// replacement; the manager's built-in callback performs that identity check.
pub fn start_maintenance_with_policy(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    renew: Arc<ReasonedRenewFn>,
    certificates: Arc<dyn CertStore>,
    ratio: f64,
) -> JoinHandle<()> {
    let policy = RenewalPolicy {
        renew,
        certificates,
        revocations: config.storage.clone(),
        ratio,
        ari_manager: None,
    };
    let intervals = IntervalSource::Fixed(MaintenanceIntervals::new(
        config.renew_check_interval,
        config.ocsp_check_interval,
    ));
    start_maintenance_impl(cache, config, policy, intervals)
}

/// Like [`start_maintenance_with_policy`], returning a [`MaintenanceHandle`]
/// with its own stop signal so shutting down this loop does not stop the
/// shared [`CertCache`].
pub fn start_maintenance_with_policy_managed(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    renew: Arc<ReasonedRenewFn>,
    certificates: Arc<dyn CertStore>,
    ratio: f64,
) -> MaintenanceHandle {
    let policy = RenewalPolicy {
        renew,
        certificates,
        revocations: config.storage.clone(),
        ratio,
        ari_manager: None,
    };
    let intervals = IntervalSource::Fixed(MaintenanceIntervals::new(
        config.renew_check_interval,
        config.ocsp_check_interval,
    ));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = start_maintenance_with_stop(cache, config, policy, intervals, Some(stop_rx));
    MaintenanceHandle::new(stop_tx, task)
}

pub(crate) fn start_maintenance_following_cache(
    manager: Arc<crate::CertManager>,
    renew: Arc<ReasonedRenewFn>,
) -> JoinHandle<()> {
    // Subscribe before reading. Watch retains the last pair even if options
    // change before this task starts, during a scan, or during panic recovery.
    let intervals = IntervalSource::Cache(manager.cache.subscribe_maintenance_intervals());
    let current = intervals.current();
    let config = MaintenanceConfig {
        renew_check_interval: current.renew,
        ocsp_check_interval: current.ocsp,
        ocsp: manager.policy.ocsp.clone(),
        storage: manager.storage.clone(),
    };
    let policy = RenewalPolicy {
        renew,
        certificates: manager.certificates.clone(),
        revocations: manager.storage.clone(),
        ratio: manager.policy.renewal_window_ratio,
        ari_manager: Some(manager.clone()),
    };
    start_maintenance_impl(manager.cache.clone(), config, policy, intervals)
}

pub(crate) fn start_maintenance_following_cache_managed(
    manager: Arc<crate::CertManager>,
    renew: Arc<ReasonedRenewFn>,
) -> MaintenanceHandle {
    let intervals = IntervalSource::Cache(manager.cache.subscribe_maintenance_intervals());
    let current = intervals.current();
    let config = MaintenanceConfig {
        renew_check_interval: current.renew,
        ocsp_check_interval: current.ocsp,
        ocsp: manager.policy.ocsp.clone(),
        storage: manager.storage.clone(),
    };
    let policy = RenewalPolicy {
        renew,
        certificates: manager.certificates.clone(),
        revocations: manager.storage.clone(),
        ratio: manager.policy.renewal_window_ratio,
        ari_manager: Some(manager.clone()),
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = start_maintenance_with_stop(
        manager.cache.clone(),
        config,
        policy,
        intervals,
        Some(stop_rx),
    );
    MaintenanceHandle::new(stop_tx, task)
}

fn start_maintenance_impl(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    policy: RenewalPolicy,
    intervals: IntervalSource,
) -> JoinHandle<()> {
    start_maintenance_with_stop(cache, config, policy, intervals, None)
}

fn start_maintenance_with_stop(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    policy: RenewalPolicy,
    intervals: IntervalSource,
    local_stop: Option<tokio::sync::watch::Receiver<bool>>,
) -> JoinHandle<()> {
    let current = intervals.current();

    info!(
        renew_check_secs = current.renew.as_secs(),
        ocsp_check_secs = current.ocsp.as_secs(),
        "starting certificate maintenance loop",
    );

    let maintenance = cache.maintenance_guard();
    tokio::spawn(async move {
        let _maintenance = maintenance;
        maintenance_loop_with_recovery(cache, config, policy, intervals, local_stop).await;
    })
}

async fn wait_for_stop_signal(
    cache_stop: &mut tokio::sync::watch::Receiver<bool>,
    local_stop: &mut Option<tokio::sync::watch::Receiver<bool>>,
) {
    let local = async {
        match local_stop {
            Some(rx) => {
                if rx.wait_for(|stop| *stop).await.is_err() {
                    // Sender was dropped via `MaintenanceHandle::detach()` without
                    // signaling stop; keep running until `CertCache::stop()`.
                    std::future::pending::<()>().await;
                }
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        _ = cache_stop.wait_for(|stop| *stop) => {}
        _ = local => {}
    }
}

/// Wrapper around [`maintenance_loop`] that catches panics and automatically
/// restarts the loop. This ensures a single panic inside a renewal or OCSP
/// callback does not permanently kill the maintenance task.
async fn maintenance_loop_with_recovery(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    policy: RenewalPolicy,
    intervals: IntervalSource,
    mut local_stop: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let backoff = Arc::new(RenewalBackoff::with_intervals(intervals.clone()));
    loop {
        let cache_clone = Arc::clone(&cache);
        let config_clone = config.clone();
        let policy_clone = policy.clone();
        let intervals = intervals.clone();
        let backoff_clone = Arc::clone(&backoff);
        let local_stop_clone = local_stop.clone();

        let inner_maintenance = cache_clone.maintenance_guard();
        let task = tokio::task::spawn(async move {
            let _maintenance = inner_maintenance;
            maintenance_loop(
                cache_clone,
                config_clone,
                policy_clone,
                intervals,
                backoff_clone,
                local_stop_clone,
            )
            .await;
        });
        // Aborting this outer task must not detach the inner maintenance loop.
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _abort_on_drop = AbortOnDrop(task.abort_handle());
        let result = task.await;

        match result {
            Ok(()) => {
                // Normal exit (stop signal received).
                info!("maintenance: loop exited normally");
                break;
            }
            Err(join_error) => {
                if join_error.is_panic() {
                    error!(
                        "maintenance: loop panicked, restarting after brief delay: {}",
                        join_error,
                    );
                    // Brief delay before restarting to avoid tight panic loops,
                    // remaining responsive to cache or per-handle stop signals.
                    let mut stop_rx = cache.subscribe_stop();
                    tokio::select! {
                        biased;
                        () = wait_for_stop_signal(&mut stop_rx, &mut local_stop) => {
                            info!("maintenance: stop signal received during panic recovery, exiting");
                            break;
                        }
                        () = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }

                    if *stop_rx.borrow_and_update()
                        || local_stop
                            .as_mut()
                            .is_some_and(|rx| *rx.borrow_and_update())
                    {
                        info!("maintenance: stop signal received during panic recovery, exiting");
                        break;
                    }
                    // Continue the loop to restart maintenance_loop.
                } else {
                    error!("maintenance: loop task cancelled: {}", join_error,);
                    break;
                }
            }
        }
    }
}

/// The inner maintenance loop, running inside a spawned task.
async fn maintenance_loop(
    cache: Arc<CertCache>,
    config: MaintenanceConfig,
    policy: RenewalPolicy,
    intervals: IntervalSource,
    backoff: Arc<RenewalBackoff>,
    mut local_stop: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let mut stop_rx = cache.subscribe_stop();
    if *stop_rx.borrow() || local_stop.as_ref().is_some_and(|rx| *rx.borrow()) {
        return;
    }
    // Renewals have their own bounded budget; foreground manager families do
    // not consume these slots. The budget is per maintenance loop, not global.
    let job_queue = JobQueue::certificate_jobs("renewal");
    let (forced, force_receiver) = ForcedRenewals::new();
    let force_renewals = run_forced_renewals(
        &cache,
        policy.renew.as_ref(),
        policy.ari_manager.as_deref(),
        Some((&cache, &backoff)),
        force_receiver,
    );

    let mut renew_ticker = MaintenanceTicker::new(&intervals, true);
    let ocsp_ticker = MaintenanceTicker::new(&intervals, false);

    let (marker_requests, mut marker_receiver) = tokio::sync::mpsc::channel(1);
    let renewal_marker_requests = marker_requests.clone();
    // These futures persist independently. A saturated renewal scan may wait
    // for admission for a long time without starving the OCSP ticker.
    let renewals = async {
        let mut ari_changed = cache.subscribe_ari();
        loop {
            // Subscribe before inspecting deadlines. Completion only asks us
            // to recalculate this timer; it does not rescan every certificate.
            let changed = backoff.changed.notified();
            let retry_at = backoff.deadline();
            let periodic = tokio::select! {
                tick = renew_ticker.next() => {
                    if !tick { continue; }
                    true
                },
                _ = ari_changed.changed() => false,
                _ = async {
                    match retry_at {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => false,
                _ = changed => continue,
            };
            debug!("maintenance: running renewal check");
            // The global scan is independent of renewal progress. Each bounded
            // job checks its own leaf before any preflight or callback instead
            // of waiting for an unrelated slow marker in this full-cache scan.
            // An ARI-only wakeup checks the due jobs' own markers below, not
            // every unrelated leaf. Periodic and OCSP scans keep their cadence.
            if periodic {
                let _ = renewal_marker_requests.try_send(());
            }
            check_renewals_with_backoff_and_ocsp(
                &cache,
                &policy,
                &config.ocsp,
                &job_queue,
                &backoff,
            )
            .await;
        }
    };
    let revocations = async {
        // Coalesce renewal and OCSP periodic requests in one eight-read
        // scan. Backend waits must not block renewal, OCSP or ARI scheduling.
        while marker_receiver.recv().await.is_some() {
            if let Err(error) = refresh_revocations_for(
                &cache,
                config.storage.as_ref(),
                policy.ari_manager.as_deref(),
            )
            .await
            {
                warn!(%error, "maintenance: failed to refresh revocation intent");
            }
        }
    };
    let ocsp = run_ocsp_refreshes(
        &cache,
        config.storage.as_ref(),
        &config.ocsp,
        policy.ari_manager.as_deref(),
        &forced,
        ocsp_ticker,
        marker_requests,
    );
    // Stop remains selectable throughout storage work, callback awaits, and
    // admission backpressure. Cancelling an unadmitted submit is harmless.
    let ari = async {
        match &policy.ari_manager {
            Some(manager) => crate::ari::run(manager).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        () = wait_for_stop_signal(&mut stop_rx, &mut local_stop) => {
            info!("maintenance: received stop signal, exiting");
        }
        _ = renewals => {}
        _ = ocsp => {}
        _ = force_renewals => {}
        _ = revocations => {}
        _ = ari => {}
    }
    job_queue.shutdown().await;
}

async fn run_ocsp_refreshes(
    cache: &CertCache,
    storage: &dyn Storage,
    config: &OcspConfig,
    manager: Option<&crate::CertManager>,
    forced: &ForcedRenewals,
    mut ticker: MaintenanceTicker,
    marker_requests: tokio::sync::mpsc::Sender<()>,
) {
    let mut changed = cache.subscribe_ocsp();
    let mut tracked = HashSet::new();
    let mut skipped = Vec::new();
    let can_refresh = !config.disable_stapling
        || manager.is_some_and(crate::CertManager::has_maintenance_selector);
    let mut pending: VecDeque<Arc<Certificate>> = VecDeque::new();
    let mut refreshes = Vec::with_capacity(OCSP_REFRESH_CONCURRENCY);
    loop {
        // Keep only one periodic snapshot, and borrow at most the available
        // number of due-index entries. Publications during a slow request do
        // not accumulate an unbounded queue of obsolete certificate snapshots.
        if can_refresh {
            let due = cache.due_ocsp_snapshot(&tracked, OCSP_REFRESH_CONCURRENCY - refreshes.len());
            for cert in due.into_iter().rev() {
                pending.push_front(cert);
            }
        }
        while refreshes.len() < OCSP_REFRESH_CONCURRENCY {
            let Some(cert) = pending.pop_front() else {
                break;
            };
            if !cache.ocsp_refresh_due(&cert.hash) || !tracked.insert(cert.hash.clone()) {
                continue;
            }
            let hash = cert.hash.clone();
            let selected = match selected_manager(manager, &cert) {
                Ok(selected) => selected,
                Err(error) => {
                    warn!(%hash, %error, "maintenance: skipping OCSP refresh");
                    skipped.push(hash);
                    continue;
                }
            };
            let active_config = selected
                .as_ref()
                .map_or(config, |selected| &selected.policy.ocsp);
            if active_config.disable_stapling {
                // Exclude this due hash until the next periodic policy check.
                skipped.push(hash);
                continue;
            }
            refreshes.push(Box::pin(async move {
                let (storage, config) = selected.as_ref().map_or((storage, config), |manager| {
                    (manager.storage.as_ref(), &manager.policy.ocsp)
                });
                refresh_ocsp_certificate(cache, storage, config, forced, cert).await;
                hash
            }));
        }
        // At most seven in-flight hashes are skipped here. A full pool waits
        // for completion instead of repeatedly selecting an unadmittable timer.
        let deadline = if !can_refresh || refreshes.len() == OCSP_REFRESH_CONCURRENCY {
            None
        } else {
            cache.next_ocsp_deadline_excluding(&tracked)
        };
        let due = async {
            match deadline {
                Some(deadline) => {
                    let delay = Duration::try_from(deadline.duration_since(jiff::Timestamp::now()))
                        .unwrap_or_default();
                    tokio::time::sleep(delay).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            tick = ticker.next() => {
                if tick {
                    let _ = marker_requests.try_send(());
                    if can_refresh {
                        for hash in skipped.drain(..) {
                            tracked.remove(&hash);
                        }
                        pending = cache.ocsp_snapshot(true).into();
                    }
                }
            }
            _ = due => {}
            _ = changed.changed() => {}
            hash = std::future::poll_fn(|cx| {
                for position in 0..refreshes.len() {
                    if let std::task::Poll::Ready(hash) = refreshes[position].as_mut().poll(cx) {
                        drop(refreshes.swap_remove(position));
                        return std::task::Poll::Ready(hash);
                    }
                }
                std::task::Poll::Pending
            }), if !refreshes.is_empty() => { tracked.remove(&hash); }
        }
    }
}

pub(crate) async fn refresh_revocations(cache: &CertCache, storage: &dyn Storage) -> Result<usize> {
    refresh_revocations_for(cache, storage, None).await
}

async fn refresh_revocations_for(
    cache: &CertCache,
    storage: &dyn Storage,
    manager: Option<&crate::CertManager>,
) -> Result<usize> {
    let mut invalidated = 0;
    let mut first_error: Option<(usize, crate::error::Error)> = None;
    let mut seen = std::collections::HashSet::new();
    let mut hashes = cache
        .maintenance_snapshot(true)
        .into_iter()
        .filter_map(|cert| {
            let hash = crate::storage::certificate_leaf_hash(&cert)?;
            let selected = match selected_manager(manager, &cert) {
                Ok(selected) => selected,
                Err(error) => {
                    warn!(%hash, %error, "maintenance: skipping revocation marker lookup");
                    return None;
                }
            };
            // The selector assigns the same owner to alternate chains of a leaf.
            seen.insert(hash.clone()).then_some((hash, selected))
        })
        .enumerate();
    let mut reads = Vec::with_capacity(REVOCATION_READ_CONCURRENCY);
    for (index, (hash, selected)) in hashes.by_ref().take(REVOCATION_READ_CONCURRENCY) {
        reads.push(Box::pin(read_revocation(storage, selected, index, hash)));
    }
    while !reads.is_empty() {
        // Borrowed futures need no task or runtime ownership. A slow earlier
        // read cannot block quarantine of ready later leaves; cancelling the
        // scan drops every in-flight backend read before its caller exits.
        let (index, hash, result) = std::future::poll_fn(|cx| {
            for position in 0..reads.len() {
                if let std::task::Poll::Ready(result) = reads[position].as_mut().poll(cx) {
                    drop(reads.swap_remove(position));
                    return std::task::Poll::Ready(result);
                }
            }
            std::task::Poll::Pending
        })
        .await;
        match result {
            Ok(true) => {
                cache.deny_revoked_certificate(&hash).await;
                invalidated += 1;
            }
            Ok(false) => {}
            Err(error) => {
                // One damaged or unavailable marker must not permanently
                // shield other leaves. Keep the first snapshot-order error,
                // irrespective of backend completion order.
                if first_error.as_ref().is_none_or(|(first, _)| index < *first) {
                    first_error = Some((index, error));
                }
            }
        }
        if let Some((index, (hash, selected))) = hashes.next() {
            reads.push(Box::pin(read_revocation(storage, selected, index, hash)));
        }
    }
    match first_error {
        Some((_, error)) => Err(error),
        None => Ok(invalidated),
    }
}

async fn read_revocation(
    default_storage: &dyn Storage,
    selected: Option<Arc<crate::CertManager>>,
    index: usize,
    hash: String,
) -> (usize, String, Result<bool>) {
    let storage = selected
        .as_ref()
        .map_or(default_storage, |manager| manager.storage.as_ref());
    let result = crate::storage::load_revocation(storage, &hash)
        .await
        .map(|marker| marker.is_some());
    (index, hash, result)
}

// ---------------------------------------------------------------------------
// check_renewals
// ---------------------------------------------------------------------------

/// Check all managed certificates in the cache and invoke `renew_func` for
/// each domain whose certificate needs renewal.
///
/// Only certificates with `managed == true` are considered. The renewal
/// decision is delegated to [`Certificate::needs_renewal`].
///
/// When `storage` is provided, the function first checks whether the
/// certificate in storage has already been renewed by another instance
/// (e.g. in a multi-instance deployment). If the stored certificate does
/// not need renewal, it is reloaded into the cache instead of re-issuing.
#[cfg(test)]
async fn wait_for_renewal_jobs(jobs: &JobQueue) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !jobs.is_empty().await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[cfg(test)]
async fn check_renewals_with_policy(
    cache: &Arc<CertCache>,
    policy: &RenewalPolicy,
    job_queue: &JobQueue,
) {
    check_renewals_with_backoff(
        cache,
        policy,
        job_queue,
        &Arc::new(RenewalBackoff::default()),
    )
    .await;
}

#[cfg(test)]
async fn check_renewals_with_backoff(
    cache: &Arc<CertCache>,
    policy: &RenewalPolicy,
    job_queue: &JobQueue,
    backoff: &Arc<RenewalBackoff>,
) {
    check_renewals_with_backoff_and_ocsp(cache, policy, &OcspConfig::default(), job_queue, backoff)
        .await;
}

async fn check_renewals_with_backoff_and_ocsp(
    cache: &Arc<CertCache>,
    policy: &RenewalPolicy,
    default_ocsp: &OcspConfig,
    job_queue: &JobQueue,
    backoff: &Arc<RenewalBackoff>,
) {
    let entries: Vec<_> = cache
        .renewal_snapshot()
        .into_iter()
        .map(|(cert, leaf, ari)| {
            let identity = RenewalIdentity::with_leaf(&cert, leaf);
            (cert, ari, identity)
        })
        .collect();
    let identities: Vec<_> = entries.iter().map(|(_, _, id)| id.clone()).collect();
    backoff.prune(&identities.iter().cloned().collect());

    if entries.is_empty() {
        debug!("maintenance: no managed certificates to check for renewal");
        return;
    }

    debug!(
        count = entries.len(),
        "maintenance: checking managed certificates for renewal",
    );

    for (cert, ari, identity) in &entries {
        let policy = match policy.for_certificate(cert) {
            Ok(policy) => policy,
            Err(error) => {
                backoff.suspend_if_elapsed(identity);
                warn!(hash = %cert.hash, %error, "maintenance: skipping renewal check");
                continue;
            }
        };
        if cert.not_before <= jiff::Timestamp::now()
            && !crate::ari::needs_renewal_with_ari(
                cert,
                ari.as_ref(),
                policy.ratio,
                policy
                    .ari_manager
                    .as_ref()
                    .is_some_and(|manager| manager.policy.disable_ari),
            )
        {
            backoff.suspend_if_elapsed(identity);
            continue;
        }

        // Attempt renewal for each name on the certificate. Typically the
        // first name is the primary domain, which is sufficient to trigger
        // a full renewal covering all SANs. We only renew using the first
        // name to avoid duplicate renewal attempts.
        let domain = match cert.names.first() {
            Some(name) => name.clone(),
            None => {
                backoff.suspend_if_elapsed(identity);
                warn!(
                    hash = %cert.hash,
                    "maintenance: managed certificate has no names; skipping renewal"
                );
                continue;
            }
        };

        // Admission and execution cover storage preflight as well as issuance.
        // A slow store for one domain cannot serialize all other due domains.
        let job_name = format!("renew_{}_{}", domain, identity.job_suffix());
        let Some(attempt) = backoff.reserve(cache, identity.clone()) else {
            continue;
        };
        let cache = Arc::clone(cache);
        let snapshot = Arc::clone(cert);
        let ocsp_config = policy.ari_manager.as_ref().map_or_else(
            || default_ocsp.clone(),
            |manager| manager.policy.ocsp.clone(),
        );

        job_queue
            .submit(job_name, move || async move {
                // Capture the RAII owner, not just its boolean fields.
                let mut attempt = attempt;
                // From this point cancellation is a failed attempt too. A
                // failed marker/backend preflight must not amplify ARI wakes.
                if !attempt.begin() { return; }
                let Some(current) = current_renewal_candidate(&cache, &snapshot, &domain, &policy) else {
                    attempt.success = true;
                    return;
                };
                if !renewal_marker_allows(&cache, policy.revocations.as_ref(), &current, &domain).await {
                    return;
                }
                // The marker read can await a backend while management or
                // eligibility changes. Do not begin preflight for stale work.
                let Some(current) = current_renewal_candidate(&cache, &current, &domain, &policy) else {
                    attempt.success = true;
                    return;
                };
                // Check cross-instance replacements only after taking an
                // execution slot. Publication rechecks management atomically.
                if try_reload_from_storage(
                    ReloadContext {
                        cache: &cache,
                        certificates: policy.certificates.as_ref(),
                        revocations: policy.revocations.as_ref(),
                        ocsp_config: &ocsp_config,
                        ari_manager: policy.ari_manager.as_deref(),
                        renewal_ratio: policy.ratio,
                        disable_ari: policy
                            .ari_manager
                            .as_ref()
                            .is_some_and(|manager| manager.policy.disable_ari),
                    },
                    &current,
                    &domain,
                )
                .await
                {
                    attempt.success = true;
                    return;
                }
                if current_renewal_candidate(&cache, &current, &domain, &policy).is_none() {
                    attempt.success = true;
                    return;
                }
                info!(domain = %domain, hash = %current.hash, expired = current.expired(), "maintenance: certificate needs renewal");
                match (policy.renew)(domain.clone(), RenewalReason::Expiring).await {
                    Ok(()) => {
                        attempt.success = true;
                        info!(
                            domain = %domain,
                            "maintenance: certificate renewed successfully",
                        );
                    }
                    Err(e) => {
                        attempt.failed(&e);
                        error!(
                            domain = %domain,
                            error = %e,
                            "maintenance: certificate renewal failed",
                        );
                    }
                }
            })
            .await;
    }
}

async fn renewal_marker_allows(
    cache: &CertCache,
    storage: &dyn Storage,
    cert: &Certificate,
    domain: &str,
) -> bool {
    let Some(leaf) = crate::storage::certificate_leaf_hash(cert) else {
        // Low-level metadata-only entries have no leaf to query, as in the
        // global scan. Managed credentials loaded by CertManager have a DER leaf.
        return true;
    };
    match crate::storage::load_revocation(storage, &leaf).await {
        Ok(None) => true,
        Ok(Some(_)) => {
            cache.deny_revoked_certificate(&leaf).await;
            false
        }
        Err(error) => {
            warn!(%domain, %leaf, %error, "maintenance: cannot verify renewal leaf revocation intent; skipping renewal");
            false
        }
    }
}

fn current_renewal_candidate(
    cache: &CertCache,
    snapshot: &Certificate,
    domain: &str,
    policy: &RenewalPolicy,
) -> Option<Arc<Certificate>> {
    let disable_ari = policy
        .ari_manager
        .as_ref()
        .is_some_and(|manager| manager.policy.disable_ari);
    cache
        .managed_certificate_with_ari(&snapshot.hash)
        .filter(|(current, ari)| {
            current.issuer_key == snapshot.issuer_key
                && current.names.first().is_some_and(|name| name == domain)
                && (current.not_before > jiff::Timestamp::now()
                    || crate::ari::needs_renewal_with_ari(
                        current,
                        ari.as_ref(),
                        policy.ratio,
                        disable_ari,
                    ))
        })
        .map(|(current, _)| current)
}

#[derive(Clone, Copy)]
struct ReloadContext<'a> {
    cache: &'a CertCache,
    certificates: &'a dyn CertStore,
    revocations: &'a dyn Storage,
    ocsp_config: &'a OcspConfig,
    ari_manager: Option<&'a crate::CertManager>,
    renewal_ratio: f64,
    disable_ari: bool,
}

async fn load_reload_candidate(
    ctx: ReloadContext<'_>,
    issuer_key: &str,
    cached_cert: &Certificate,
    domain: &str,
) -> std::result::Result<Option<Certificate>, ()> {
    let Some(mut resource) = (match ctx.certificates.load(issuer_key, domain).await {
        Ok(resource) => resource,
        Err(_) => return Ok(None),
    }) else {
        return Ok(None);
    };
    if resource.issuer_key.is_empty() {
        resource.issuer_key = issuer_key.to_owned();
    }
    let Ok(mut stored_cert) =
        crate::manager::CertManager::parse_managed_certificate(&resource, domain)
    else {
        return Ok(None);
    };

    if let Some(hash) = crate::storage::certificate_leaf_hash(&stored_cert) {
        match crate::storage::load_revocation(ctx.revocations, &hash).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                ctx.cache.deny_revoked_certificate(&hash).await;
                return Ok(None);
            }
            Err(error) => {
                warn!(%error, "maintenance: cannot verify revocation status for reload");
                return Err(());
            }
        }
    }
    crate::ari::attach_cached(
        ctx.revocations,
        ctx.cache,
        &mut stored_cert,
        ctx.disable_ari,
    )
    .await;
    if matches!(
        crate::manager::CertManager::evaluate_hot_reload_candidate(
            ctx.cache,
            None,
            &stored_cert,
            cached_cert,
            domain,
            ctx.renewal_ratio,
            ctx.disable_ari,
            ctx.ocsp_config.replace_revoked,
        )
        .await,
        crate::manager::HotReloadFreshness::Accept { .. }
    ) {
        Ok(Some(stored_cert))
    } else {
        Ok(None)
    }
}

async fn publish_reload_candidate(
    ctx: ReloadContext<'_>,
    cached_cert: &Certificate,
    mut stored_cert: Certificate,
    domain: &str,
) -> bool {
    if !ctx.ocsp_config.disable_stapling {
        if let Err(error) =
            ocsp::staple_ocsp(ctx.revocations, &mut stored_cert, ctx.ocsp_config).await
        {
            warn!(
                %domain,
                %error,
                "maintenance: failed to staple OCSP for storage reload"
            );
        }
        if ctx.ocsp_config.replace_revoked
            && stored_cert.ocsp_status == Some(ocsp::OcspStatus::Revoked)
        {
            return false;
        }
    }
    info!(
        domain = %domain,
        old_hash = %cached_cert.hash,
        new_hash = %stored_cert.hash,
        issuer = %stored_cert.issuer_key,
        "maintenance: certificate already renewed by another instance; reloading from storage",
    );
    ctx.cache
        .replace_managed_if_current(
            &cached_cert.hash,
            stored_cert,
            domain,
            &cached_cert.issuer_key,
        )
        .await
        .unwrap_or(false)
}

/// Check storage for a certificate that may have been renewed by another
/// instance. Only reload a currently valid certificate that outranks
/// `cached_cert` and does not need renewal, returning `true` to skip local
/// issuance.
async fn try_reload_from_storage(
    ctx: ReloadContext<'_>,
    cached_cert: &Certificate,
    domain: &str,
) -> bool {
    let mut candidates = Vec::new();
    match load_reload_candidate(ctx, &cached_cert.issuer_key, cached_cert, domain).await {
        Ok(Some(stored_cert)) => candidates.push(stored_cert),
        Ok(None) => {}
        Err(()) => return false,
    }

    if let Some(manager) = ctx.ari_manager {
        let mut seen = HashSet::from([cached_cert.issuer_key.clone()]);
        for issuer in &manager.issuers {
            let issuer_key = issuer.issuer_key();
            if !seen.insert(issuer_key.clone()) {
                continue;
            }
            match load_reload_candidate(ctx, &issuer_key, cached_cert, domain).await {
                Ok(Some(stored_cert)) => candidates.push(stored_cert),
                Ok(None) => {}
                Err(()) => return false,
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.not_before
            .cmp(&a.not_before)
            .then_with(|| b.not_after.cmp(&a.not_after))
    });
    for stored_cert in candidates {
        if publish_reload_candidate(ctx, cached_cert, stored_cert, domain).await {
            return true;
        }
    }

    false
}

// ---------------------------------------------------------------------------
// update_ocsp_staples
// ---------------------------------------------------------------------------

/// Refresh OCSP staples for all certificates in the cache whose staples are
/// stale or missing.
///
/// For each certificate that has an existing OCSP response, the function
/// checks whether it needs updating (via [`ocsp::ocsp_needs_update`]).
/// Certificates without any OCSP response are also stapled if possible.
///
/// Fresh OCSP responses are fetched and stored via [`ocsp::staple_ocsp`],
/// and the updated certificate is written back to the cache.
///
/// If a certificate's OCSP status is `Revoked` and `config.replace_revoked`
/// is enabled, a force-renewal is triggered via `renew_func`.
#[cfg(test)]
async fn update_ocsp_staples(
    cache: &CertCache,
    storage: &dyn Storage,
    config: &OcspConfig,
    renew_func: &ReasonedRenewFn,
) {
    let (forced, receiver) = ForcedRenewals::new();
    let refresh = async {
        update_ocsp_staples_for(cache, storage, config, &forced, true).await;
        drop(forced);
    };
    tokio::join!(
        refresh,
        run_forced_renewals(cache, renew_func, None, None, receiver)
    );
}

#[cfg(test)]
async fn update_ocsp_staples_for(
    cache: &CertCache,
    storage: &dyn Storage,
    config: &OcspConfig,
    forced: &ForcedRenewals,
    periodic: bool,
) {
    if config.disable_stapling {
        debug!("maintenance: OCSP stapling is disabled; skipping update");
        return;
    }

    let all_certs = cache.ocsp_snapshot(periodic);

    if all_certs.is_empty() {
        debug!("maintenance: no certificates to check for OCSP updates");
        return;
    }

    debug!(
        count = all_certs.len(),
        "maintenance: checking certificates for OCSP staple freshness",
    );

    let mut seen = HashSet::new();
    let mut certificates = all_certs
        .into_iter()
        .filter(|cert| seen.insert(cert.hash.clone()) && cache.ocsp_refresh_due(&cert.hash));
    let mut refreshes = Vec::with_capacity(OCSP_REFRESH_CONCURRENCY);
    for cert in certificates.by_ref().take(OCSP_REFRESH_CONCURRENCY) {
        refreshes.push(Box::pin(refresh_ocsp_certificate(
            cache, storage, config, forced, cert,
        )));
    }
    while !refreshes.is_empty() {
        std::future::poll_fn(|cx| {
            for position in 0..refreshes.len() {
                if refreshes[position].as_mut().poll(cx).is_ready() {
                    drop(refreshes.swap_remove(position));
                    return std::task::Poll::Ready(());
                }
            }
            std::task::Poll::Pending
        })
        .await;
        if let Some(cert) = certificates.next() {
            refreshes.push(Box::pin(refresh_ocsp_certificate(
                cache, storage, config, forced, cert,
            )));
        }
    }
}

async fn refresh_ocsp_certificate(
    cache: &CertCache,
    storage: &dyn Storage,
    config: &OcspConfig,
    forced: &ForcedRenewals,
    cert: Arc<Certificate>,
) {
    let first_name = cert.names.first().cloned().unwrap_or_default();
    let old_hash = cert.hash.clone();

    if cert.ocsp_status == Some(ocsp::OcspStatus::Revoked) {
        debug!(
            name = %first_name,
            hash = %old_hash,
            "maintenance: skipping OCSP network poll for sticky revoked leaf",
        );
        if let Some(current) = cache
            .update_ocsp_after_refresh(&old_hash, Some(ocsp::OcspStatus::Revoked), None, None)
            .await
            && config.replace_revoked
            && current.managed
        {
            forced.try_submit(&cert, current.first_name);
        }
        return;
    }

    debug!(
        name = %first_name,
        hash = %old_hash,
        "maintenance: refreshing OCSP staple",
    );

    // Retain the fetch-start version across network and issuer verification.
    // A late response cannot authorize extending a newer publication's retry.
    let mut updated_cert = cert.as_ref().clone();
    let outcome = ocsp::staple_ocsp_with_outcome(storage, &mut updated_cert, config).await;
    // Publish removal of an unusable staple as well as successful refreshes.
    // Otherwise a failed refresh keeps serving the expired response forever.
    let Some(current) = cache
        .update_ocsp_after_refresh(
            &old_hash,
            updated_cert.ocsp_status,
            updated_cert.ocsp_response.clone(),
            outcome.as_ref().ok().map(|outcome| (&cert, outcome)),
        )
        .await
    else {
        // Renewal or removal won while this response was in flight.
        return;
    };
    let first_name = current.first_name;
    match outcome {
        Ok(outcome) if outcome.usable() && current.ocsp_status == Some(ocsp::OcspStatus::Good) => {
            debug!(name = %first_name, "maintenance: OCSP staple refreshed successfully");
        }
        Ok(_) => {
            debug!(name = %first_name, "maintenance: no usable OCSP staple is available");
        }
        Err(e) => {
            warn!(name = %first_name, error = %e, "maintenance: failed to refresh OCSP staple");
        }
    }
    // Use policy and sticky status captured in the cache update, not the
    // scan's earlier snapshot. This does not serialize later policy changes
    // with the asynchronous renewal callback.
    if current.ocsp_status == Some(ocsp::OcspStatus::Revoked)
        && config.replace_revoked
        && current.managed
    {
        warn!(name = %first_name, hash = %old_hash, "maintenance: OCSP status is Revoked; triggering force-renewal");
        forced.try_submit(&updated_cert, first_name);
    }
}

// ---------------------------------------------------------------------------
// CleanStorage — garbage collection
// ---------------------------------------------------------------------------

/// Options for the [`clean_storage`] garbage-collection function.
#[derive(Debug, Clone)]
pub struct CleanStorageOptions {
    /// Delete expired certificates older than this duration past their
    /// expiration date.
    ///
    /// Defaults to 24 hours, meaning certificates are not deleted until
    /// at least 24 hours after their `notAfter` time has passed. This
    /// grace period avoids deleting certificates that might still be
    /// referenced by in-flight TLS sessions.
    /// Unrepresentable durations or expiration-plus-grace timestamps retain
    /// the certificate instead of shortening the retention period.
    pub expired_cert_grace_period: Duration,

    /// Delete OCSP staples that have not been modified in longer than
    /// this duration.
    ///
    /// Defaults to 14 days, which is generous enough to cover even
    /// long-lived OCSP responses.
    /// Unrepresentable durations or modification-plus-age timestamps retain
    /// the staple instead of shortening the retention period.
    pub ocsp_max_age: Duration,
}

impl Default for CleanStorageOptions {
    fn default() -> Self {
        Self {
            expired_cert_grace_period: Duration::from_secs(24 * 60 * 60), // 24 hours
            ocsp_max_age: Duration::from_secs(14 * 24 * 60 * 60),         // 14 days
        }
    }
}

/// The result of a [`clean_storage`] run, reporting how many assets were
/// deleted.
#[derive(Debug, Clone, Default)]
pub struct CleanStorageResult {
    /// Number of expired certificates (and their associated keys/metadata)
    /// deleted.
    pub deleted_certs: usize,

    /// Number of stale OCSP staples deleted.
    pub deleted_ocsp: usize,
}

/// Garbage-collect expired certificates, stale OCSP staples and expired ARI
/// state from storage.
///
/// This function is intended to be called periodically (e.g. daily) to
/// prevent unbounded growth of the storage backend.
///
/// For certificates:
/// - Lists legacy PEM files and private resource snapshots under `certificates/`.
/// - Loads each site's current resource and checks its `notAfter` date.
/// - Deletes snapshots and legacy `.crt` / `.key` / `.json` assets whose `notAfter` plus
///   `expired_cert_grace_period` is in the past.
///
/// Callers must externally coordinate this operation with certificate issuance
/// and renewal, all instances' ARI refreshes/metadata upgrades, and any pending
/// storage writes against the same backend. Reading expiry and deleting assets
/// are separate operations without compare-and-delete, so cleanup must not race
/// a writer publishing a replacement resource or sidecar.
///
/// For OCSP staples:
/// - Lists all entries under `ocsp/`.
/// - Deletes those whose `modified` timestamp is older than `ocsp_max_age`.
///
/// Deletion requires a representable retention deadline strictly before the
/// run's timestamp. Duration conversion or timestamp arithmetic overflow retains
/// the affected asset; a large configured duration never falls back to a shorter
/// default. Zero duration makes an asset eligible only after its base timestamp.
///
/// For ARI state:
/// - Deletes identity-matching version-1 sidecars only after their recorded leaf `notAfter` plus
///   `expired_cert_grace_period` is strictly in the past.
/// - The certificate resource need not still exist. Legacy sidecars lacking a recorded expiry are
///   retained; active refreshes upgrade them from leaf DER.
/// - Malformed, unknown-version, identity-mismatched or unrepresentable expiry records are
///   retained. ARI deletion counts are logged, not included in the certificate or OCSP counters.
///
/// # Errors
///
/// Returns an error if listing storage entries fails fatally. Individual
/// deletion failures are logged as warnings but do not abort the overall
/// operation.
pub async fn clean_storage(
    storage: &dyn Storage,
    options: &CleanStorageOptions,
) -> Result<CleanStorageResult> {
    let mut result = CleanStorageResult::default();

    // --- Clean expired certificates ---
    let certs_entries = match storage.list("certificates", true).await {
        Ok(entries) => entries,
        Err(e) => {
            warn!(error = %e, "clean_storage: failed to list certificates");
            Vec::new()
        }
    };

    let now = jiff::Timestamp::now();

    // Group old three-file layouts and new private snapshots by site. Always
    // inspect the canonical resource: a stale legacy .crt must not cause a
    // newly renewed snapshot for the same site to be deleted.
    let mut sites = std::collections::BTreeSet::new();
    for entry in &certs_entries {
        if let Some(site) = entry.strip_suffix("/_certon/resource.v1.key") {
            sites.insert(site.to_owned());
        } else if entry.ends_with(".crt")
            && let Some((site, _)) = entry.rsplit_once('/')
        {
            sites.insert(site.to_owned());
        }
    }

    // Listed paths identify physical generations, not always the original
    // names: long sites use a reserved digest directory. Recover those names
    // only from a valid snapshot whose identity maps back to this exact site.
    let mut groups = std::collections::BTreeMap::new();
    for physical_site in sites {
        let Some((issuer, folder)) = crate::storage::certificate_site_parts(&physical_site) else {
            continue;
        };
        let mut full_name = None;
        let safe_name = match crate::storage::load_certificate_snapshot_from_site(
            storage,
            &physical_site,
            &issuer,
        )
        .await
        {
            Ok(resource) => {
                let name = resource.names_key();
                let safe_name = crate::storage::safe_key(&name);
                let previous = crate::storage::truncated_names_key(&name);
                if !crate::storage::certificate_sites(&issuer, &name).contains(&physical_site)
                    && !previous.is_some_and(|old| {
                        crate::storage::certificate_sites(&issuer, old).contains(&physical_site)
                    })
                {
                    continue;
                }
                if previous.is_some() {
                    full_name = Some(name);
                }
                safe_name
            }
            Err(crate::Error::Storage(crate::error::StorageError::NotFound(_)))
                if !folder.contains('/') && !folder.ends_with("_trunc") =>
            {
                folder.to_owned()
            }
            // A digest is not a reversible name. Keep malformed, unavailable
            // or identity-less hashed sites, including legacy-only imports.
            Err(_) => continue,
        };
        let canonical = crate::storage::certificate_site_prefix_from_safe_name(&issuer, &safe_name);
        groups
            .entry(canonical)
            .or_insert_with(|| (issuer.to_owned(), full_name.unwrap_or(safe_name)));
    }

    for (site, (issuer, lookup)) in groups {
        let physical_sites = crate::storage::certificate_sites(&issuer, &lookup);
        let domain = crate::storage::safe_key(&lookup);
        let snapshots: Vec<_> = physical_sites
            .iter()
            .map(|site| crate::storage::site_snapshot_key_from_prefix(site))
            .collect();
        let cert_pem = match crate::storage::load_certificate(storage, &issuer, &lookup).await {
            Ok(mut resource) => {
                if crate::storage::safe_key(&resource.names_key()) != domain {
                    continue;
                }
                std::mem::take(&mut resource.certificate_pem)
            }
            Err(_) if crate::storage::truncated_names_key(&lookup).is_some() => continue,
            Err(_) => {
                // A prior cleanup may have removed the legacy sidecars before
                // .crt deletion failed. Retry from that cert only after proving
                // no snapshot in either generation exists. Present, malformed
                // or unreadable snapshots must not fall back to an old .crt.
                let mut snapshots_absent = true;
                for snapshot in &snapshots {
                    if !matches!(
                        storage.load(snapshot).await,
                        Err(crate::Error::Storage(crate::error::StorageError::NotFound(
                            _
                        )))
                    ) {
                        snapshots_absent = false;
                        break;
                    }
                }
                if !snapshots_absent {
                    continue;
                }
                let mut cert_pem = None;
                'certificate: for physical_site in &physical_sites {
                    let bounded = crate::storage::certificate_keys_for_site(physical_site, &domain);
                    let legacy =
                        crate::storage::legacy_certificate_keys_for_site(physical_site, &domain);
                    for key in [&bounded[0], &legacy[0]] {
                        match storage.load(key).await {
                            Ok(bytes) => {
                                cert_pem = Some(bytes);
                                break 'certificate;
                            }
                            Err(crate::Error::Storage(crate::error::StorageError::NotFound(_))) => {
                            }
                            Err(_) => break 'certificate,
                        }
                    }
                }
                let Some(cert_pem) = cert_pem else { continue };
                cert_pem
            }
        };
        let cert_pem_str = match std::str::from_utf8(&cert_pem) {
            Ok(s) => s,
            Err(_) => continue,
        };

        // Parse just enough to get the notAfter date.
        let pems = match pem::parse_many(cert_pem_str) {
            Ok(p) => p,
            Err(_) => continue,
        };

        let leaf_der = match pems.iter().find(|p| p.tag() == "CERTIFICATE") {
            Some(p) => p.contents(),
            None => continue,
        };

        let not_after = match x509_parser::parse_x509_certificate(leaf_der) {
            Ok((_, cert)) => {
                match crate::certificates::asn1_time_to_timestamp(cert.validity().not_after) {
                    Ok(dt) => dt,
                    Err(_) => continue,
                }
            }
            Err(_) => continue,
        };

        if !retention_has_elapsed(not_after, options.expired_cert_grace_period, now) {
            continue;
        }

        if let Err(error) = crate::storage::remove_truncated_assets(storage, &issuer, &lookup).await
        {
            warn!(site, error = %error, "clean_storage: failed to remove old SAN assets");
            continue;
        }
        if lookup.ends_with("_trunc") {
            continue;
        }

        // Delete every generation's legacy assets before any snapshot. This
        // keeps an old-layout authoritative snapshot available if deletion of
        // a newer-layout legacy import fails or is cancelled.
        let mut sidecars = Vec::new();
        let mut certificates = std::collections::BTreeSet::new();
        for physical_site in &physical_sites {
            for keys in [
                crate::storage::certificate_keys_for_site(physical_site, &domain),
                crate::storage::legacy_certificate_keys_for_site(physical_site, &domain),
            ] {
                let [cert, key, meta] = keys;
                certificates.insert(cert);
                // Preserve the legacy key-before-metadata deletion boundary:
                // cancelling while the first key deletion waits still leaves
                // the complete resource readable. Deduplicate without sorting.
                for sidecar in [key, meta] {
                    if !sidecars.contains(&sidecar) {
                        sidecars.push(sidecar);
                    }
                }
            }
        }
        let mut sidecars_deleted = true;
        for path in sidecars {
            match storage.delete(&path).await {
                Ok(()) | Err(crate::Error::Storage(crate::error::StorageError::NotFound(_))) => {}
                Err(error) => {
                    sidecars_deleted = false;
                    warn!(path, error = %error, "clean_storage: failed to delete expired certificate asset");
                }
            }
        }
        if !sidecars_deleted {
            continue;
        }
        let mut certificates_deleted = true;
        for cert_path in certificates {
            match storage.delete(&cert_path).await {
                Ok(()) | Err(crate::Error::Storage(crate::error::StorageError::NotFound(_))) => {}
                Err(error) => {
                    warn!(path = cert_path, error = %error, "clean_storage: failed to delete expired certificate");
                    certificates_deleted = false;
                }
            }
        }
        if !certificates_deleted {
            continue;
        }
        let mut snapshots_deleted = true;
        // Canonical is first in the read order, last in the deletion order.
        for snapshot in snapshots.iter().rev() {
            match storage.delete(snapshot).await {
                Ok(()) | Err(crate::Error::Storage(crate::error::StorageError::NotFound(_))) => {}
                Err(error) => {
                    warn!(path = snapshot, error = %error, "clean_storage: failed to delete expired certificate snapshot");
                    snapshots_deleted = false;
                    break;
                }
            }
        }
        if snapshots_deleted {
            info!(site, not_after = %not_after, "clean_storage: deleted expired certificate");
            result.deleted_certs += 1;
        }
    }

    // --- Clean stale OCSP staples ---
    let ocsp_entries = match storage.list("ocsp", true).await {
        Ok(entries) => entries,
        Err(e) => {
            warn!(error = %e, "clean_storage: failed to list OCSP staples");
            Vec::new()
        }
    };

    for entry in &ocsp_entries {
        let stat = match storage.stat(entry).await {
            Ok(s) => s,
            Err(_) => continue,
        };
        // Recursive listings include namespace directories. Their modification
        // time says nothing about refreshed descendants, so never GC a subtree
        // using the directory's age.
        if !stat.is_terminal {
            continue;
        }

        if retention_has_elapsed(stat.modified, options.ocsp_max_age, now) {
            if let Err(e) = storage.delete(entry).await {
                warn!(
                    path = entry.as_str(),
                    error = %e,
                    "clean_storage: failed to delete stale OCSP staple"
                );
            } else {
                debug!(
                    path = entry.as_str(),
                    modified = %stat.modified,
                    "clean_storage: deleted stale OCSP staple",
                );
                result.deleted_ocsp += 1;
            }
        }
    }

    crate::ari::clean_expired(storage, now, options.expired_cert_grace_period).await;

    Ok(result)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Unknown or unrepresentable deletion deadlines are not expiry evidence.
fn retention_has_elapsed(
    since: jiff::Timestamp,
    retention: Duration,
    now: jiff::Timestamp,
) -> bool {
    jiff::SignedDuration::try_from(retention)
        .ok()
        .and_then(|retention| since.checked_add(retention).ok())
        .is_some_and(|deadline| deadline < now)
}

/// Reject zero or unrepresentable monotonic deadlines, using the same defaults
/// for both explicit configuration and cache options.
fn normalize_interval(interval: Duration, default: Duration) -> Duration {
    interval_deadline(tokio::time::Instant::now(), interval, default).0
}

/// Validate and construct against the same clock reading. The small defaults
/// fit normal monotonic clocks; a synthetic clock at its absolute end is not a
/// usable scheduler clock, regardless of configuration.
fn interval_deadline(
    now: tokio::time::Instant,
    interval: Duration,
    default: Duration,
) -> (Duration, tokio::time::Instant) {
    if !interval.is_zero()
        && let Some(at) = now.checked_add(interval)
    {
        return (interval, at);
    }
    (
        default,
        now.checked_add(default)
            .expect("maintenance default fits the monotonic clock"),
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod preflight_tests;

#[cfg(test)]
mod ocsp_backoff_tests;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use jiff::{SignedDuration, Timestamp};

    use super::*;
    use crate::cache::CacheOptions;
    use crate::certificates::Certificate;

    #[test]
    fn cleanup_retention_deadlines_are_strict_and_preserve_overflow() {
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let retention = Duration::from_secs(60);
        let boundary = now - SignedDuration::from_secs(60);
        assert!(!retention_has_elapsed(boundary, retention, now));
        assert!(retention_has_elapsed(
            boundary - SignedDuration::from_nanos(1),
            retention,
            now
        ));
        assert!(!retention_has_elapsed(
            boundary + SignedDuration::from_nanos(1),
            retention,
            now
        ));
        assert!(!retention_has_elapsed(now, Duration::ZERO, now));
        assert!(retention_has_elapsed(
            now - SignedDuration::from_nanos(1),
            Duration::ZERO,
            now
        ));
        assert!(!retention_has_elapsed(boundary, Duration::MAX, now));
        assert!(!retention_has_elapsed(
            boundary,
            Duration::from_secs(10_000_000_000_000),
            now
        ));
        let maximum = Timestamp::MAX;
        assert!(!retention_has_elapsed(
            maximum,
            Duration::from_nanos(1),
            maximum
        ));
        assert!(!retention_has_elapsed(maximum, Duration::ZERO, maximum));
        assert!(retention_has_elapsed(
            maximum - SignedDuration::from_nanos(1),
            Duration::ZERO,
            maximum
        ));
    }

    /// Pause the actual OCSP cache read while another lifecycle operation runs.
    struct GatedOcspStorage {
        files: crate::FileStorage,
        loads: AtomicUsize,
        block_next_load: AtomicBool,
        offline: AtomicBool,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl GatedOcspStorage {
        fn new(path: &std::path::Path) -> Self {
            Self {
                files: crate::FileStorage::new(path),
                loads: AtomicUsize::new(0),
                block_next_load: AtomicBool::new(false),
                offline: AtomicBool::new(false),
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            }
        }
    }

    #[async_trait::async_trait]
    impl Storage for GatedOcspStorage {
        async fn load(&self, key: &str) -> Result<Vec<u8>> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            if self.block_next_load.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            if self.offline.load(Ordering::SeqCst) {
                return Err(crate::Error::Other("OCSP storage is offline".into()));
            }
            self.files.load(key).await
        }
        async fn store(&self, key: &str, value: &[u8]) -> Result<()> {
            self.files.store(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.files.delete(key).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.files.exists(key).await
        }
        async fn list(&self, path: &str, recursive: bool) -> Result<Vec<String>> {
            self.files.list(path, recursive).await
        }
        async fn stat(&self, key: &str) -> Result<crate::storage::KeyInfo> {
            self.files.stat(key).await
        }
        async fn lock(&self, name: &str) -> Result<crate::LockToken> {
            self.files.lock(name).await
        }
        async fn unlock(&self, name: &str, token: &crate::LockToken) -> Result<()> {
            self.files.unlock(name, token).await
        }
    }

    pub(super) fn signed_certificate() -> (Certificate, rcgen::KeyPair) {
        let (chain, issuer_key, leaf_key) = crate::ocsp::tests::signed_chain();
        let pem: String = chain
            .iter()
            .map(|der| ::pem::encode(&::pem::Pem::new("CERTIFICATE", der.as_ref())))
            .collect();
        let mut cert = Certificate::from_pem(pem.as_bytes(), leaf_key.as_bytes()).unwrap();
        cert.managed = true;
        (cert, issuer_key)
    }

    fn signed_status(cert: &Certificate, issuer: &rcgen::KeyPair, status: u8) -> Vec<u8> {
        crate::ocsp::tests::signed_response(
            &cert.cert_chain,
            issuer,
            status,
            Timestamp::now() - SignedDuration::from_hours(1),
            Timestamp::now() + SignedDuration::from_hours(1),
        )
    }

    pub(super) async fn read_ocsp_request(socket: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut request = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let count = socket.read(&mut chunk).await.unwrap();
            assert!(count > 0, "OCSP client closed before sending its request");
            request.extend_from_slice(&chunk[..count]);
            assert!(request.len() <= 8192);
            if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&request[..end]).unwrap();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap();
                if request.len() >= end + 4 + length {
                    return;
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn certificates_without_ocsp_support_keep_the_periodic_hour_poll() {
        let cache = CertCache::new(CacheOptions::default());
        let (mut cert, _) = signed_certificate();
        cert.managed = false;
        cache.add(cert).await;
        let directory = tempfile::tempdir().unwrap();
        let storage = Arc::new(GatedOcspStorage::new(directory.path()));
        // Make storage failure immediate; with no AIA or responder override it
        // must not convert the ordinary periodic poll into a short retry timer.
        storage.offline.store(true, Ordering::SeqCst);
        let maintenance = start_maintenance(
            cache.clone(),
            MaintenanceConfig {
                renew_check_interval: DEFAULT_RENEW_CHECK_INTERVAL,
                ocsp_check_interval: DEFAULT_OCSP_CHECK_INTERVAL,
                ocsp: OcspConfig::default(),
                storage: storage.clone(),
            },
            Arc::new(|_| Box::pin(async { Ok(()) })),
        );
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert_eq!(storage.loads.load(Ordering::SeqCst), 0);
        tokio::time::advance(DEFAULT_OCSP_CHECK_INTERVAL - Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert_eq!(storage.loads.load(Ordering::SeqCst), 1);
        assert!(cache.next_ocsp_deadline().is_none());
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert_eq!(storage.loads.load(Ordering::SeqCst), 1);
        cache.stop_and_wait().await;
        maintenance.await.unwrap();
    }

    #[tokio::test]
    async fn default_maintenance_refreshes_a_new_short_ttl_staple_before_expiry() {
        use tokio::io::AsyncWriteExt;
        let cache = CertCache::new(CacheOptions::default());
        let (mut cert, issuer) = signed_certificate();
        cert.managed = false;
        let old = crate::cache::tests::signed_staple(&cert, &issuer, 8);
        let replacement = crate::cache::tests::signed_staple(&cert, &issuer, 3600);
        cert.ocsp_status = Some(ocsp::OcspStatus::Good);
        cert.ocsp_response = Some(old.clone());
        let hash = cert.hash.clone();
        let domain = cert.names[0].clone();
        let directory = tempfile::tempdir().unwrap();
        let storage = Arc::new(crate::FileStorage::new(directory.path()));
        storage
            .store(&crate::storage::ocsp_key(&domain, &hash), &old)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server_response = replacement.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_ocsp_request(&mut socket).await;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        server_response.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(&server_response).await.unwrap();
        });
        let mut ocsp = OcspConfig::default();
        ocsp.responder_overrides.insert(domain.clone(), url);
        let maintenance = start_maintenance(
            cache.clone(),
            MaintenanceConfig {
                renew_check_interval: DEFAULT_RENEW_CHECK_INTERVAL,
                ocsp_check_interval: DEFAULT_OCSP_CHECK_INTERVAL,
                ocsp,
                storage,
            },
            Arc::new(|_| Box::pin(async { Ok(()) })),
        );
        // Publish after the idle loop is running: the watch must recompute its
        // original one-hour wait instead of missing this new short deadline.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        cache.add(cert).await;
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if cache.resolve(&domain).unwrap().key.ocsp.as_ref() == Some(&replacement) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("one-hour maintenance interval missed the signed staple's deadline");
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            cache.resolve(&domain).unwrap().key.ocsp.as_ref(),
            Some(&replacement)
        );
        cache.stop_and_wait().await;
        maintenance.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unchanged_good_and_failed_responses_back_off_and_retain_only_fresh_staples() {
        use tokio::io::AsyncWriteExt;
        for available in [false, true] {
            let cache = CertCache::new(CacheOptions::default());
            let (mut cert, issuer) = signed_certificate();
            cert.managed = false;
            let response = crate::ocsp::tests::signed_response(
                &cert.cert_chain,
                &issuer,
                0,
                Timestamp::now() - SignedDuration::from_hours(1),
                Timestamp::now() + SignedDuration::from_secs(10),
            );
            cert.ocsp_status = Some(ocsp::OcspStatus::Good);
            cert.ocsp_response = Some(response.clone());
            let hash = cert.hash.clone();
            let domain = cert.names[0].clone();
            let directory = tempfile::tempdir().unwrap();
            let storage = Arc::new(crate::FileStorage::new(directory.path()));
            storage
                .store(&crate::storage::ocsp_key(&domain, &hash), &response)
                .await
                .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let server_response = response.clone();
            let server = tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    read_ocsp_request(&mut socket).await;
                    observed.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = if available {
                        ("200 OK", server_response.as_slice())
                    } else {
                        ("503 Unavailable", b"offline".as_slice())
                    };
                    socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                    socket.write_all(body).await.unwrap();
                }
            });
            let mut ocsp = OcspConfig::default();
            ocsp.responder_overrides.insert(domain.clone(), url);
            cache.add(cert).await;
            update_ocsp_staples(&cache, storage.as_ref(), &ocsp, &|_, _| {
                Box::pin(async { Ok(()) })
            })
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                cache.resolve(&domain).unwrap().key.ocsp.as_ref(),
                Some(&response)
            );
            let deadline = cache.next_ocsp_deadline().unwrap();
            assert!(deadline > Timestamp::now());
            for _ in 0..5 {
                update_ocsp_staples(&cache, storage.as_ref(), &ocsp, &|_, _| {
                    Box::pin(async { Ok(()) })
                })
                .await;
            }
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "same or unavailable responder caused a refresh loop"
            );
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn ocsp_refresh_does_not_resurrect_removed_or_renewed_serving_keys() {
        for successful_refresh in [false, true] {
            // Also keep a control case to prove both genuine refresh outcomes
            // update the prebuilt TLS key when no lifecycle operation intervenes.
            for mutation in ["keep", "remove", "renew", "revoke", "retag"] {
                let cache = CertCache::new(CacheOptions::default());
                let (mut cert, issuer) = signed_certificate();
                cert.ocsp_status = Some(ocsp::OcspStatus::Good);
                cert.ocsp_response = Some(vec![0, 1, 2]);
                let hash = cert.hash.clone();
                let domain = cert.names[0].clone();
                let fresh_response = signed_status(&cert, &issuer, 0);
                let directory = tempfile::tempdir().unwrap();
                let storage = Arc::new(GatedOcspStorage::new(directory.path()));
                if successful_refresh {
                    storage
                        .store(&crate::storage::ocsp_key(&domain, &hash), &fresh_response)
                        .await
                        .unwrap();
                }
                cache.add(cert).await;
                assert_eq!(cache.resolve(&domain).unwrap().key.ocsp, None);
                storage.block_next_load.store(true, Ordering::SeqCst);
                let worker_cache = Arc::clone(&cache);
                let worker_storage = Arc::clone(&storage);
                let attempts = Arc::new(AtomicUsize::new(0));
                let called = Arc::clone(&attempts);
                let worker = tokio::spawn(async move {
                    let renew: Arc<ReasonedRenewFn> = Arc::new(move |_, reason| {
                        assert!(matches!(reason, RenewalReason::Revoked { .. }));
                        called.fetch_add(1, Ordering::SeqCst);
                        Box::pin(async { Ok(()) })
                    });
                    update_ocsp_staples(
                        &worker_cache,
                        worker_storage.as_ref(),
                        &OcspConfig::default(),
                        renew.as_ref(),
                    )
                    .await;
                });
                tokio::time::timeout(Duration::from_secs(2), storage.entered.notified())
                    .await
                    .unwrap();
                let replacement = match mutation {
                    "remove" => {
                        cache.remove(&hash).await;
                        None
                    }
                    "renew" => {
                        let (replacement, _) = signed_certificate();
                        cache.replace(&hash, replacement.clone()).await;
                        Some(replacement)
                    }
                    "retag" => {
                        let mut current = cache.get_by_hash(&hash).await.unwrap();
                        current.tags = vec!["updated-tag".into()];
                        current.managed = false;
                        current.issuer_key = "updated-issuer".into();
                        cache.replace(&hash, current).await;
                        None
                    }
                    "revoke" => {
                        let mut revoked = cache.get_by_hash(&hash).await.unwrap();
                        let newer = crate::FileStorage::new(directory.path().join("newer"));
                        newer
                            .store(
                                &crate::storage::ocsp_key(&domain, &hash),
                                &signed_status(&revoked, &issuer, 1),
                            )
                            .await
                            .unwrap();
                        assert!(
                            !ocsp::staple_ocsp(&newer, &mut revoked, &OcspConfig::default())
                                .await
                                .unwrap()
                        );
                        assert_eq!(revoked.ocsp_status, Some(ocsp::OcspStatus::Revoked));
                        cache.replace(&hash, revoked).await;
                        None
                    }
                    _ => None,
                };
                storage.release.notify_one();
                tokio::time::timeout(Duration::from_secs(2), worker)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    attempts.load(Ordering::SeqCst),
                    usize::from(mutation == "revoke")
                );
                match mutation {
                    "remove" => {
                        assert!(cache.get_by_hash(&hash).await.is_none());
                        assert!(cache.resolve(&domain).is_none());
                    }
                    "renew" => {
                        let replacement = replacement.unwrap();
                        assert!(cache.get_by_hash(&hash).await.is_none());
                        let serving = cache.resolve(&domain).unwrap();
                        assert_eq!(serving.hash.as_ref(), replacement.hash);
                        assert_eq!(serving.key.cert, replacement.cert_chain);
                        assert_eq!(cache.count().await, 1);
                    }
                    "revoke" => {
                        let actual = cache.get_by_hash(&hash).await.unwrap();
                        assert_eq!(actual.ocsp_status, Some(ocsp::OcspStatus::Revoked));
                        assert!(cache.resolve(&domain).is_none());
                    }
                    "retag" => {
                        let actual = cache.get_by_hash(&hash).await.unwrap();
                        assert_eq!(actual.tags, vec!["updated-tag"]);
                        assert!(!actual.managed);
                        assert_eq!(actual.issuer_key, "updated-issuer");
                        assert_eq!(
                            cache.resolve(&domain).unwrap().key.ocsp,
                            successful_refresh.then_some(fresh_response)
                        );
                    }
                    _ => {
                        let serving = cache.resolve(&domain).unwrap();
                        assert_eq!(serving.hash.as_ref(), hash);
                        assert_eq!(
                            serving.key.ocsp,
                            successful_refresh.then_some(fresh_response)
                        );
                        let actual = cache.get_by_hash(&hash).await.unwrap();
                        assert_eq!(
                            actual.ocsp_status,
                            successful_refresh.then_some(ocsp::OcspStatus::Good)
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn in_flight_revocation_respects_current_unmanaged_policy() {
        let cache = CertCache::new(CacheOptions::default());
        let (mut cert, issuer) = signed_certificate();
        let hash = cert.hash.clone();
        let domain = cert.names[0].clone();
        cert.ocsp_status = Some(ocsp::OcspStatus::Good);
        cert.ocsp_response = Some(vec![0, 1, 2]);
        let directory = tempfile::tempdir().unwrap();
        let storage = Arc::new(GatedOcspStorage::new(directory.path()));
        storage
            .store(
                &crate::storage::ocsp_key(&domain, &hash),
                &signed_status(&cert, &issuer, 1),
            )
            .await
            .unwrap();
        cache.add(cert).await;
        storage.block_next_load.store(true, Ordering::SeqCst);
        let attempts = Arc::new(AtomicUsize::new(0));
        let called = Arc::clone(&attempts);
        let worker_cache = Arc::clone(&cache);
        let worker_storage = Arc::clone(&storage);
        let worker = tokio::spawn(async move {
            let renew: Arc<ReasonedRenewFn> = Arc::new(move |_, _| {
                called.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            });
            update_ocsp_staples(
                &worker_cache,
                worker_storage.as_ref(),
                &OcspConfig::default(),
                renew.as_ref(),
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(2), storage.entered.notified())
            .await
            .unwrap();
        let mut current = cache.get_by_hash(&hash).await.unwrap();
        current.managed = false;
        current.tags = vec!["manual".into()];
        current.issuer_key = "manual-issuer".into();
        cache.replace(&hash, current).await;
        storage.release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            0,
            "an OCSP refresh must not restart management disabled while it was waiting"
        );
        let current = cache.get_by_hash(&hash).await.unwrap();
        assert!(!current.managed);
        assert_eq!(current.tags, vec!["manual"]);
        assert_eq!(current.issuer_key, "manual-issuer");
        assert_eq!(current.ocsp_status, Some(ocsp::OcspStatus::Revoked));
        assert!(cache.resolve(&domain).is_none());
    }

    #[tokio::test]
    async fn verified_revocation_remains_sticky_and_retries_failed_replacement() {
        let cache = CertCache::new(CacheOptions::default());
        let (mut cert, issuer) = signed_certificate();
        let hash = cert.hash.clone();
        let domain = cert.names[0].clone();
        let directory = tempfile::tempdir().unwrap();
        let storage = GatedOcspStorage::new(directory.path());
        let key = crate::storage::ocsp_key(&domain, &hash);
        storage
            .store(&key, &signed_status(&cert, &issuer, 1))
            .await
            .unwrap();
        // Start with a serving key that has an old staple, then discover a
        // correctly signed revocation through the production refresh path.
        cert.ocsp_status = Some(ocsp::OcspStatus::Good);
        cert.ocsp_response = Some(vec![0, 1, 2]);
        cache.add(cert.clone()).await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let called = Arc::clone(&attempts);
        let renew: Arc<ReasonedRenewFn> = Arc::new(move |_, reason| {
            assert!(matches!(reason, RenewalReason::Revoked { .. }));
            called.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(crate::Error::Other("CA is unavailable".into())) })
        });
        for step in 0..4 {
            if step == 1 {
                storage.offline.store(true, Ordering::SeqCst);
            } else if step >= 2 {
                storage.offline.store(false, Ordering::SeqCst);
                // Neither Unknown nor a still-fresh older Good response may
                // undo a revocation already verified for this certificate.
                let status = if step == 2 { 2 } else { 0 };
                storage
                    .store(&key, &signed_status(&cert, &issuer, status))
                    .await
                    .unwrap();
            }
            // Exercise each refresh outcome directly. The production scanner
            // now schedules even initially unscheduled revoked leaves with a
            // retry deadline instead of immediately forcing them repeatedly.
            let (forced, receiver) = ForcedRenewals::new();
            refresh_ocsp_certificate(
                &cache,
                &storage,
                &OcspConfig::default(),
                &forced,
                Arc::new(cache.get_by_hash(&hash).await.unwrap()),
            )
            .await;
            drop(forced);
            run_forced_renewals(&cache, renew.as_ref(), None, None, receiver).await;
            let actual = cache.get_by_hash(&hash).await.unwrap();
            assert_eq!(actual.ocsp_status, Some(ocsp::OcspStatus::Revoked));
            assert!(actual.ocsp_response.is_none());
            assert!(cache.resolve(&domain).is_none());
            assert_eq!(attempts.load(Ordering::SeqCst), step + 1);
        }
        let (replacement, _) = signed_certificate();
        cache.replace(&hash, replacement.clone()).await;
        assert_eq!(
            cache
                .get_by_hash(&replacement.hash)
                .await
                .unwrap()
                .ocsp_status,
            None
        );
    }

    #[tokio::test]
    async fn unavailable_ocsp_clears_cached_staple_without_requesting_renewal() {
        let cache = CertCache::new(CacheOptions::default());
        let mut cert = make_managed_cert(&["unavailable.example.com"], "stale-staple", 60);
        cert.ocsp_status = Some(ocsp::OcspStatus::Good);
        cert.ocsp_response = Some(vec![0, 1, 2]);
        cache.add(cert).await;
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::FileStorage::new(directory.path());
        let renew: Arc<ReasonedRenewFn> = Arc::new(|_, _| {
            Box::pin(async {
                panic!("an unavailable OCSP responder must not be interpreted as revocation")
            })
        });
        update_ocsp_staples(&cache, &storage, &OcspConfig::default(), renew.as_ref()).await;
        let cached = cache.get_by_name("unavailable.example.com").await.unwrap();
        assert!(cached.ocsp_response.is_none());
        assert!(cached.ocsp_status.is_none());
    }

    #[tokio::test]
    async fn maintenance_selects_renewal_policy_and_revocation_storage_per_leaf() {
        crate::install_default_crypto_provider();
        let cache = CertCache::new(CacheOptions::default());
        let owner_dir = tempfile::tempdir().unwrap();
        let default_dir = tempfile::tempdir().unwrap();
        let owner = Arc::new(
            crate::CertManager::builder()
                .cache(cache.clone())
                .storage(Arc::new(crate::FileStorage::new(owner_dir.path())))
                .disable_ari(true)
                .renewal_window_ratio(0.75)
                .build(),
        );
        let other_cache = Arc::new(
            crate::CertManager::builder()
                .storage(Arc::new(DummyStorage))
                .build(),
        );
        let manager = Arc::new(
            crate::CertManager::builder()
                .cache(cache.clone())
                .storage(Arc::new(crate::FileStorage::new(default_dir.path())))
                .maintenance_selector(Arc::new({
                    let owner = owner.clone();
                    move |cert| match cert.names.first().map(String::as_str) {
                        Some("owned.example.com") => Some(owner.clone()),
                        Some("invalid.example.com") => Some(other_cache.clone()),
                        _ => None,
                    }
                }))
                .build(),
        );
        let policy = RenewalPolicy {
            renew: crate::maintenance_renewal(&manager),
            certificates: manager.certificates.clone(),
            revocations: manager.storage.clone(),
            ratio: manager.policy.renewal_window_ratio,
            ari_manager: Some(manager.clone()),
        };

        for name in [
            "owned.example.com",
            "default.example.com",
            "invalid.example.com",
        ] {
            let generated = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
            let mut cert = Certificate::from_pem(
                generated.cert.pem().as_bytes(),
                generated.signing_key.serialize_pem().as_bytes(),
            )
            .unwrap();
            cert.names.retain(|entry| entry == name);
            cert.managed = true;
            let leaf = crate::storage::certificate_leaf_hash(&cert).unwrap();
            // The default and invalid certificates have markers only in the
            // selected owner's store. The scan should leave both usable.
            crate::storage::store_revocation(owner.storage.as_ref(), &leaf, true)
                .await
                .unwrap();
            match name {
                "owned.example.com" => {
                    let selected = policy.for_certificate(&cert).unwrap();
                    assert_eq!(selected.ratio, 0.75);
                    assert!(selected.ari_manager.unwrap().policy.disable_ari);
                    assert!(Arc::ptr_eq(&selected.certificates, &owner.certificates));
                }
                "default.example.com" => {
                    let selected = policy.for_certificate(&cert).unwrap();
                    assert_eq!(selected.ratio, policy.ratio);
                    assert!(Arc::ptr_eq(&selected.certificates, &manager.certificates));
                }
                _ => assert!(policy.for_certificate(&cert).is_err()),
            }
            cache.add(cert).await;
        }

        assert_eq!(
            refresh_revocations_for(&cache, manager.storage.as_ref(), Some(&manager))
                .await
                .unwrap(),
            1
        );
        assert!(cache.resolve("owned.example.com").is_none());
        assert!(cache.resolve("default.example.com").is_some());
        assert!(cache.resolve("invalid.example.com").is_some());
    }

    /// Helper: build a minimal managed test certificate.
    fn make_managed_cert(names: &[&str], hash: &str, days_remaining: i64) -> Certificate {
        let now = Timestamp::now();
        let mut cert = Certificate::without_private_key(
            Vec::new(),
            names.iter().map(|n| n.to_string()).collect(),
            hash.to_string(),
            now - SignedDuration::from_hours((90 - days_remaining) * 24),
            now + SignedDuration::from_hours(days_remaining * 24),
        );
        cert.managed = true;
        cert
    }

    #[test]
    fn test_normalize_interval_zero() {
        let result = normalize_interval(Duration::ZERO, DEFAULT_RENEW_CHECK_INTERVAL);
        assert_eq!(result, DEFAULT_RENEW_CHECK_INTERVAL);
    }

    #[test]
    fn test_normalize_interval_custom() {
        let custom = Duration::from_secs(42);
        let result = normalize_interval(custom, DEFAULT_RENEW_CHECK_INTERVAL);
        assert_eq!(result, custom);
    }

    #[tokio::test]
    async fn test_check_renewals_no_certs() {
        let cache = CertCache::new(CacheOptions::default());
        let call_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&call_count);

        let renew_func: Arc<ReasonedRenewFn> = Arc::new(move |_domain: String, _reason| {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });

        let job_queue = JobQueue::new("test");
        check_renewals_with_policy(
            &cache,
            &RenewalPolicy {
                renew: renew_func,
                revocations: Arc::new(DummyStorage),
                certificates: Arc::new(crate::cert_store::tests::InMemory::default()),
                ratio: DEFAULT_RENEWAL_WINDOW_RATIO,
                ari_manager: None,
            },
            &job_queue,
        )
        .await;
        // Wait for any background jobs to complete.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_check_renewals_fresh_cert() {
        let cache = CertCache::new(CacheOptions::default());
        // Certificate with 60 days remaining (out of 90 total) -- not in
        // the renewal window (last 1/3 = 30 days).
        let cert = make_managed_cert(&["example.com"], "h1", 60);
        cache.add(cert).await;

        let call_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&call_count);

        let renew_func: Arc<ReasonedRenewFn> = Arc::new(move |_domain: String, _reason| {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });

        let job_queue = JobQueue::new("test");
        check_renewals_with_policy(
            &cache,
            &RenewalPolicy {
                renew: renew_func,
                revocations: Arc::new(DummyStorage),
                certificates: Arc::new(crate::cert_store::tests::InMemory::default()),
                ratio: DEFAULT_RENEWAL_WINDOW_RATIO,
                ari_manager: None,
            },
            &job_queue,
        )
        .await;
        // Wait for any background jobs to complete.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_check_renewals_due_cert() {
        let cache = CertCache::new(CacheOptions::default());
        // Certificate with 10 days remaining (out of 90 total) -- well
        // within the 1/3 renewal window.
        let cert = make_managed_cert(&["renew-me.example.com"], "h2", 10);
        cache.add(cert).await;

        let call_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&call_count);

        let renew_func: Arc<ReasonedRenewFn> = Arc::new(move |_domain: String, _reason| {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });

        let job_queue = JobQueue::new("test");
        check_renewals_with_policy(
            &cache,
            &RenewalPolicy {
                renew: renew_func,
                revocations: Arc::new(DummyStorage),
                certificates: Arc::new(crate::cert_store::tests::InMemory::default()),
                ratio: DEFAULT_RENEWAL_WINDOW_RATIO,
                ari_manager: None,
            },
            &job_queue,
        )
        .await;
        // Wait for any background jobs to complete.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_check_renewals_expired_cert() {
        let cache = CertCache::new(CacheOptions::default());
        // Certificate that expired 1 day ago.
        let cert = make_managed_cert(&["expired.example.com"], "h3", -1);
        cache.add(cert).await;

        let call_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&call_count);

        let renew_func: Arc<ReasonedRenewFn> = Arc::new(move |_domain: String, _reason| {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });

        let job_queue = JobQueue::new("test");
        check_renewals_with_policy(
            &cache,
            &RenewalPolicy {
                renew: renew_func,
                revocations: Arc::new(DummyStorage),
                certificates: Arc::new(crate::cert_store::tests::InMemory::default()),
                ratio: DEFAULT_RENEWAL_WINDOW_RATIO,
                ari_manager: None,
            },
            &job_queue,
        )
        .await;
        // Wait for any background jobs to complete.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_maintenance_stops_on_signal() {
        use crate::file_storage::FileStorage;

        let cache = CertCache::new(CacheOptions::default());
        let temp_dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(temp_dir.path().to_path_buf()));

        let config = MaintenanceConfig {
            renew_check_interval: Duration::from_millis(50),
            ocsp_check_interval: Duration::from_millis(50),
            ocsp: OcspConfig::default(),
            storage,
        };

        let renew_func: Arc<RenewFn> = Arc::new(|_domain: String| Box::pin(async { Ok(()) }));

        let handle = start_maintenance(Arc::clone(&cache), config, renew_func);

        // Let it run for a short while, then signal stop.
        tokio::time::sleep(Duration::from_millis(120)).await;
        cache.stop();

        // The task should exit within a reasonable time.
        let result = tokio::time::timeout(Duration::from_secs(2), handle).await;
        assert!(result.is_ok(), "maintenance task did not stop in time");
    }

    #[test]
    fn test_maintenance_config_debug() {
        // Verify Debug impl does not panic.
        let config = MaintenanceConfig {
            renew_check_interval: DEFAULT_RENEW_CHECK_INTERVAL,
            ocsp_check_interval: DEFAULT_OCSP_CHECK_INTERVAL,
            ocsp: OcspConfig::default(),
            storage: Arc::new(DummyStorage),
        };
        let debug_str = format!("{:?}", config);
        assert!(debug_str.contains("MaintenanceConfig"));
    }

    #[tokio::test]
    async fn maintenance_uses_the_custom_renewal_ratio() {
        let cache = CertCache::new(CacheOptions::default());
        cache
            .add(make_managed_cert(&["example.com"], "custom-ratio", 40))
            .await;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let policy = RenewalPolicy {
            ari_manager: None,
            revocations: Arc::new(DummyStorage),
            ratio: 0.5,
            certificates: Arc::new(crate::cert_store::tests::InMemory::default()),
            renew: Arc::new(move |_domain, reason| {
                assert_eq!(reason, RenewalReason::Expiring);
                counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }),
        };
        let jobs = JobQueue::new("custom-ratio");
        check_renewals_with_policy(&cache, &policy, &jobs).await;
        wait_for_renewal_jobs(&jobs).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn maintenance_reloads_from_the_custom_certificate_store() {
        use crate::cert_store::CertStore;
        use crate::cert_store::tests::InMemory;
        let cache = CertCache::new(CacheOptions::default());
        let old_resource = cleanup_resource(true);
        let old =
            crate::manager::CertManager::parse_managed_certificate(&old_resource, "example.com")
                .unwrap();
        cache.add(old.clone()).await;
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let resource = crate::CertificateResource {
            sans: vec!["example.com".into()],
            certificate_pem: generated.cert.pem().into_bytes(),
            private_key_pem: generated.signing_key.serialize_pem().into_bytes(),
            issuer_key: "ca".into(),
            issuer_data: None,
        };
        let store = Arc::new(InMemory::default());
        store.save("ca", &resource).await.unwrap();
        let policy = RenewalPolicy {
            ari_manager: None,
            revocations: Arc::new(DummyStorage),
            ratio: DEFAULT_RENEWAL_WINDOW_RATIO,
            certificates: store,
            renew: Arc::new(|_, _| panic!("fresh certificate must be reloaded rather than issued")),
        };
        let jobs = JobQueue::new("reload");
        check_renewals_with_policy(&cache, &policy, &jobs).await;
        wait_for_renewal_jobs(&jobs).await;
        let current = cache.get_all().await;
        assert_eq!(current.len(), 1);
        assert_ne!(current[0].hash, old.hash);
        assert_eq!(current[0].issuer_key, "ca");
    }

    fn cleanup_resource(expired: bool) -> crate::CertificateResource {
        let mut params = rcgen::CertificateParams::new(vec!["example.com".into()]).unwrap();
        let year = i32::from(jiff::tz::Offset::UTC.to_datetime(Timestamp::now()).year());
        params.not_before = rcgen::date_time_ymd(year - 4, 1, 1);
        params.not_after = rcgen::date_time_ymd(if expired { year - 2 } else { year + 4 }, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        crate::CertificateResource {
            sans: vec!["example.com".into()],
            certificate_pem: certificate.pem().into_bytes(),
            private_key_pem: key.serialize_pem().into_bytes(),
            issuer_key: "ca".into(),
            issuer_data: None,
        }
    }

    async fn write_legacy_resource(storage: &dyn Storage, resource: &crate::CertificateResource) {
        storage
            .store(
                &crate::storage::site_cert_key("ca", "example.com"),
                &resource.certificate_pem,
            )
            .await
            .unwrap();
        storage
            .store(
                &crate::storage::site_private_key("ca", "example.com"),
                &resource.private_key_pem,
            )
            .await
            .unwrap();
        storage
            .store(
                &crate::storage::site_meta_key("ca", "example.com"),
                &serde_json::to_vec(resource).unwrap(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cleanup_removes_published_resources_and_legacy_assets_without_resurrection() {
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::FileStorage::new(directory.path());
        write_legacy_resource(&storage, &cleanup_resource(false)).await;
        crate::storage::store_certificate(&storage, "ca", &cleanup_resource(true))
            .await
            .unwrap();
        let result = clean_storage(&storage, &CleanStorageOptions::default())
            .await
            .unwrap();
        assert_eq!(result.deleted_certs, 1);
        assert!(matches!(
            crate::storage::load_certificate(&storage, "ca", "example.com").await,
            Err(crate::Error::Storage(crate::error::StorageError::NotFound(
                _
            )))
        ));
        for path in [
            crate::storage::site_cert_key("ca", "example.com"),
            crate::storage::site_private_key("ca", "example.com"),
            crate::storage::site_meta_key("ca", "example.com"),
            "certificates/ca/example.com/_certon/resource.v1.key".into(),
        ] {
            assert!(
                !storage.exists(&path).await.unwrap(),
                "resource was left behind: {path}"
            );
        }
    }

    #[tokio::test]
    async fn cleanup_does_not_let_an_expired_legacy_certificate_delete_a_fresh_publication() {
        let directory = tempfile::tempdir().unwrap();
        let storage = crate::FileStorage::new(directory.path());
        write_legacy_resource(&storage, &cleanup_resource(true)).await;
        let fresh = cleanup_resource(false);
        crate::storage::store_certificate(&storage, "ca", &fresh)
            .await
            .unwrap();
        let result = clean_storage(&storage, &CleanStorageOptions::default())
            .await
            .unwrap();
        assert_eq!(result.deleted_certs, 0);
        let loaded = crate::storage::load_certificate(&storage, "ca", "example.com")
            .await
            .unwrap();
        assert_eq!(loaded.certificate_pem, fresh.certificate_pem);
        assert_eq!(loaded.private_key_pem, fresh.private_key_pem);
    }

    struct CleanupFaultStorage {
        files: crate::FileStorage,
        fail_delete_suffix: Option<&'static str>,
        fail_delete_once: std::sync::atomic::AtomicBool,
        deny_snapshot_load: bool,
    }

    #[async_trait::async_trait]
    impl Storage for CleanupFaultStorage {
        async fn store(&self, key: &str, value: &[u8]) -> Result<()> {
            self.files.store(key, value).await
        }
        async fn load(&self, key: &str) -> Result<Vec<u8>> {
            if self.deny_snapshot_load && key.ends_with("/_certon/resource.v1.key") {
                return Err(crate::error::StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "snapshot unavailable",
                ))
                .into());
            }
            self.files.load(key).await
        }
        async fn delete(&self, key: &str) -> Result<()> {
            if self
                .fail_delete_suffix
                .is_some_and(|suffix| key.ends_with(suffix))
                && self.fail_delete_once.swap(false, Ordering::SeqCst)
            {
                return Err(crate::Error::Other(
                    "transient certificate deletion failure".into(),
                ));
            }
            self.files.delete(key).await
        }
        async fn exists(&self, key: &str) -> Result<bool> {
            self.files.exists(key).await
        }
        async fn list(&self, path: &str, recursive: bool) -> Result<Vec<String>> {
            self.files.list(path, recursive).await
        }
        async fn stat(&self, key: &str) -> Result<crate::storage::KeyInfo> {
            self.files.stat(key).await
        }
        async fn lock(&self, name: &str) -> Result<crate::LockToken> {
            self.files.lock(name).await
        }
        async fn unlock(&self, name: &str, token: &crate::LockToken) -> Result<()> {
            self.files.unlock(name, token).await
        }
    }

    #[tokio::test]
    async fn cleanup_retries_each_partial_legacy_asset_deletion() {
        for suffix in [".key", ".json", ".crt"] {
            let directory = tempfile::tempdir().unwrap();
            let storage = CleanupFaultStorage {
                files: crate::FileStorage::new(directory.path()),
                fail_delete_suffix: Some(suffix),
                fail_delete_once: std::sync::atomic::AtomicBool::new(true),
                deny_snapshot_load: false,
            };
            write_legacy_resource(&storage, &cleanup_resource(true)).await;
            let cert = crate::storage::site_cert_key("ca", "example.com");
            let key = crate::storage::site_private_key("ca", "example.com");
            let meta = crate::storage::site_meta_key("ca", "example.com");
            let first = clean_storage(&storage, &CleanStorageOptions::default())
                .await
                .unwrap();
            assert_eq!(first.deleted_certs, 0, "failure: {suffix}");
            assert!(
                storage.exists(&cert).await.unwrap(),
                "lost expiry evidence after {suffix} deletion failed"
            );
            assert_eq!(
                storage.exists(&key).await.unwrap(),
                suffix == ".key",
                "failure: {suffix}"
            );
            assert_eq!(
                storage.exists(&meta).await.unwrap(),
                suffix == ".json",
                "failure: {suffix}"
            );
            let second = clean_storage(&storage, &CleanStorageOptions::default())
                .await
                .unwrap();
            assert_eq!(second.deleted_certs, 1, "failure: {suffix}");
            for path in [&cert, &key, &meta] {
                assert!(
                    !storage.exists(path).await.unwrap(),
                    "asset left after retry: {path}; failure: {suffix}"
                );
            }
        }
    }

    #[tokio::test]
    async fn cleanup_cert_only_fallback_never_bypasses_a_snapshot() {
        let snapshot = "certificates/ca/example.com/_certon/resource.v1.key";
        for authority in ["fresh", "malformed", "unavailable"] {
            let directory = tempfile::tempdir().unwrap();
            let storage = CleanupFaultStorage {
                files: crate::FileStorage::new(directory.path()),
                fail_delete_suffix: None,
                fail_delete_once: std::sync::atomic::AtomicBool::new(false),
                deny_snapshot_load: authority == "unavailable",
            };
            write_legacy_resource(&storage, &cleanup_resource(true)).await;
            storage
                .delete(&crate::storage::site_private_key("ca", "example.com"))
                .await
                .unwrap();
            let fresh = cleanup_resource(false);
            let bytes = if authority == "malformed" {
                b"invalid snapshot JSON".to_vec()
            } else {
                serde_json::to_vec(&serde_json::json!({
                    "version": 1, "metadata": &fresh,
                    "certificate_pem": &fresh.certificate_pem,
                    "private_key_pem": &fresh.private_key_pem,
                }))
                .unwrap()
            };
            storage.store(snapshot, &bytes).await.unwrap();
            let result = clean_storage(&storage, &CleanStorageOptions::default())
                .await
                .unwrap();
            assert_eq!(result.deleted_certs, 0, "authority: {authority}");
            assert!(
                storage.exists(snapshot).await.unwrap(),
                "authority: {authority}"
            );
            assert!(
                storage
                    .exists(&crate::storage::site_cert_key("ca", "example.com"))
                    .await
                    .unwrap(),
                "authority: {authority}"
            );
            assert!(
                storage
                    .exists(&crate::storage::site_meta_key("ca", "example.com"))
                    .await
                    .unwrap(),
                "authority: {authority}"
            );
        }
    }

    /// Minimal dummy storage for testing.
    struct DummyStorage;

    #[async_trait::async_trait]
    impl Storage for DummyStorage {
        async fn store(&self, _key: &str, _value: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn load(&self, _key: &str) -> Result<Vec<u8>> {
            Err(crate::error::StorageError::NotFound("not found".into()).into())
        }
        async fn delete(&self, _key: &str) -> Result<()> {
            Ok(())
        }
        async fn exists(&self, _key: &str) -> Result<bool> {
            Ok(false)
        }
        async fn list(&self, _path: &str, _recursive: bool) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        async fn stat(&self, _key: &str) -> Result<crate::storage::KeyInfo> {
            Err(crate::error::StorageError::NotFound("not found".into()).into())
        }
        async fn lock(&self, _name: &str) -> Result<crate::LockToken> {
            Ok(crate::LockToken::new())
        }
        async fn unlock(&self, _name: &str, _: &crate::LockToken) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn maintenance_shutdown_is_registered_before_task_start() {
        for stopped_before_start in [false, true] {
            let cache = CertCache::new(CacheOptions::default());
            if stopped_before_start {
                cache.stop();
            }
            let handle = start_maintenance(
                Arc::clone(&cache),
                MaintenanceConfig {
                    renew_check_interval: Duration::from_secs(3600),
                    ocsp_check_interval: Duration::from_secs(3600),
                    ocsp: OcspConfig::default(),
                    storage: Arc::new(DummyStorage),
                },
                Arc::new(|_| Box::pin(async { Ok(()) })),
            );
            tokio::time::timeout(Duration::from_secs(1), cache.stop_and_wait())
                .await
                .unwrap();
            handle.await.unwrap();
        }
    }

    #[tokio::test]
    async fn saturated_maintenance_can_stop_and_drops_never_completing_renewals() {
        use crate::async_jobs::CERTIFICATE_JOB_CONCURRENCY;

        #[derive(Debug)]
        struct AbsentStore(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl CertStore for AbsentStore {
            async fn load(&self, _: &str, _: &str) -> Result<Option<crate::CertificateResource>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            }
            async fn save(&self, _: &str, _: &crate::CertificateResource) -> Result<()> {
                unreachable!()
            }
            async fn has(&self, _: &str, _: &str) -> Result<bool> {
                Ok(false)
            }
            async fn remove(&self, _: &str, _: &str) -> Result<()> {
                unreachable!()
            }
        }
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let cache = CertCache::new(CacheOptions::default());
        let directory = tempfile::tempdir().unwrap();
        let storage = Arc::new(GatedOcspStorage::new(directory.path()));
        for index in 0..1000 {
            cache
                .add(make_managed_cert(
                    &[&format!("host-{index}.example.com")],
                    &index.to_string(),
                    0,
                ))
                .await;
        }
        let loads = Arc::new(AtomicUsize::new(0));
        let constructed = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let handle = start_maintenance_with_policy(
            cache.clone(),
            MaintenanceConfig {
                renew_check_interval: Duration::from_millis(1),
                ocsp_check_interval: Duration::from_millis(5),
                ocsp: OcspConfig::default(),
                storage: storage.clone(),
            },
            Arc::new({
                let constructed = constructed.clone();
                let active = active.clone();
                move |_, _| {
                    // Callback construction itself must wait for execution.
                    constructed.fetch_add(1, Ordering::SeqCst);
                    let active = active.clone();
                    Box::pin(async move {
                        active.fetch_add(1, Ordering::SeqCst);
                        let _active = Active(active);
                        std::future::pending().await
                    })
                }
            }),
            Arc::new(AbsentStore(loads.clone())),
            DEFAULT_RENEWAL_WINDOW_RATIO,
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while loads.load(Ordering::SeqCst) < CERTIFICATE_JOB_CONCURRENCY
                || active.load(Ordering::SeqCst) < CERTIFICATE_JOB_CONCURRENCY
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            loads.load(Ordering::SeqCst),
            CERTIFICATE_JOB_CONCURRENCY,
            "preflight must share the execution budget with renewal"
        );
        assert_eq!(
            constructed.load(Ordering::SeqCst),
            CERTIFICATE_JOB_CONCURRENCY
        );
        // Add a real OCSP candidate only after renewal admission is saturated.
        // Its authenticated disk-cached response must still reach the TLS key
        // while the renewal scan remains blocked on its 69th submission.
        let (mut probe, issuer) = signed_certificate();
        probe.managed = false;
        let response = signed_status(&probe, &issuer, 0);
        storage
            .store(
                &crate::storage::ocsp_key(&probe.names[0], &probe.hash),
                &response,
            )
            .await
            .unwrap();
        let domain = probe.names[0].clone();
        let hash = probe.hash.clone();
        cache.add(probe).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if cache
                    .get_by_hash(&hash)
                    .await
                    .unwrap()
                    .ocsp_response
                    .as_ref()
                    == Some(&response)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("saturated renewal scan starved OCSP refresh");
        assert_eq!(cache.resolve(&domain).unwrap().key.ocsp, Some(response));
        assert_eq!(loads.load(Ordering::SeqCst), CERTIFICATE_JOB_CONCURRENCY);
        tokio::time::timeout(Duration::from_secs(1), cache.stop_and_wait())
            .await
            .unwrap();
        handle.await.unwrap();
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "stop returned before renewal futures were dropped"
        );
        assert_eq!(
            constructed.load(Ordering::SeqCst),
            CERTIFICATE_JOB_CONCURRENCY,
            "queued renewals ran during shutdown"
        );
        assert_eq!(Arc::strong_count(&cache), 1);
    }

    #[tokio::test]
    async fn aborting_outer_maintenance_joins_inner_registration() {
        let cache = CertCache::new(CacheOptions::default());
        let handle = start_maintenance(
            Arc::clone(&cache),
            MaintenanceConfig {
                renew_check_interval: Duration::from_secs(3600),
                ocsp_check_interval: Duration::from_secs(3600),
                ocsp: OcspConfig::default(),
                storage: Arc::new(DummyStorage),
            },
            Arc::new(|_| Box::pin(async { Ok(()) })),
        );
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), cache.stop_and_wait())
            .await
            .unwrap();
        assert_eq!(
            Arc::strong_count(&cache),
            1,
            "inner maintenance task was detached"
        );
    }

    #[tokio::test]
    async fn managed_maintenance_handle_stops_independently_of_shared_cache() {
        let cache = CertCache::new(CacheOptions::default());
        let storage: Arc<dyn Storage> = Arc::new(DummyStorage);
        let certificates: Arc<dyn CertStore> = Arc::new(KeyValueCertStore::new(storage.clone()));
        let make_config = || MaintenanceConfig {
            renew_check_interval: Duration::from_secs(3600),
            ocsp_check_interval: Duration::from_secs(3600),
            ocsp: OcspConfig::default(),
            storage: storage.clone(),
        };

        let first = start_maintenance_with_policy_managed(
            Arc::clone(&cache),
            make_config(),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
            Arc::clone(&certificates),
            DEFAULT_RENEWAL_WINDOW_RATIO,
        )
        .stop_on_drop();
        let second = start_maintenance_with_policy_managed(
            Arc::clone(&cache),
            make_config(),
            Arc::new(|_, _| Box::pin(async { Ok(()) })),
            Arc::clone(&certificates),
            DEFAULT_RENEWAL_WINDOW_RATIO,
        );
        assert!(format!("{first:?}").contains("MaintenanceHandle"));
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        // Shutting down `first` stops only `first`, leaving `cache` and `second` running.
        tokio::time::timeout(Duration::from_secs(1), first.shutdown())
            .await
            .expect("managed maintenance shutdown timed out");
        assert!(
            !*cache.subscribe_stop().borrow(),
            "stopping one handle must not stop CertCache"
        );
        assert!(!second.is_stopped());
        assert!(!second.is_finished());

        // Dropping `second` signals graceful stop without stopping `cache`.
        drop(second);
        tokio::time::timeout(Duration::from_secs(1), async {
            while Arc::strong_count(&cache) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropped MaintenanceHandle did not stop background task");
        assert!(!*cache.subscribe_stop().borrow());
    }
}
