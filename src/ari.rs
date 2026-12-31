//! Internal ARI lifecycle state. Advisory failures never invalidate a certificate.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
#[cfg(test)]
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::acme_client::RenewalInfo;
use crate::certificates::Certificate;
use crate::error::{Error, Result, StorageError};
use crate::manager::CertManager;
use crate::storage::{Storage, acquire, certificate_leaf_hash, resource_leaf_hash};

const FALLBACK: i64 = 6 * 60 * 60;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IN_FLIGHT: usize = 4;

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    version: u8,
    issuer: String,
    leaf: String,
    info: Option<RenewalInfo>,
    // RenewalInfo deliberately excludes this local choice from wire JSON.
    selected_time: Option<Timestamp>,
    next_check: Timestamp,
    failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    leaf_not_after: Option<Timestamp>,
}

fn digest(value: &str) -> String {
    crate::crypto::hex_encode(&crate::crypto::sha256(value.as_bytes()))
}

fn identity(issuer: &str, leaf: &str) -> String {
    format!("{}/{leaf}", digest(issuer))
}

fn key(issuer: &str, leaf: &str) -> String {
    format!("ari/{}/state.json", identity(issuer, leaf))
}

fn window(info: &RenewalInfo) -> Option<(Timestamp, Timestamp)> {
    let window = info.suggested_window.as_ref()?;
    let start = window.start.parse::<Timestamp>().ok()?;
    let end = window.end.parse::<Timestamp>().ok()?;
    (start < end).then_some((start, end))
}

/// Clamp an ARI `suggestedWindow` against the certificate's `not_after` bound.
/// Windows that start at or after `not_after` are invalid and ignored so renewal
/// falls back to the standard lifetime ratio instead of waiting until emergency.
fn clamped_window(
    info: &RenewalInfo,
    not_after: Option<Timestamp>,
) -> Option<(Timestamp, Timestamp)> {
    let (start, end) = window(info)?;
    let clamped_end = not_after.map_or(end, |limit| end.min(limit));
    (start < clamped_end).then_some((start, clamped_end))
}

/// A deterministic fallback also makes manually attached, unprepared ARI pure.
pub(crate) fn selected_time(cert: &Certificate, info: &RenewalInfo) -> Option<Timestamp> {
    let leaf = certificate_leaf_hash(cert)?;
    selected_time_for_leaf(&leaf, info, Some(cert.not_after))
}

pub(crate) fn selected_time_for_leaf(
    leaf: &str,
    info: &RenewalInfo,
    not_after: Option<Timestamp>,
) -> Option<Timestamp> {
    let (start, end) = clamped_window(info, not_after)?;
    if let Some(selected) = info
        .selected_time
        .filter(|selected| *selected >= start && *selected < end)
    {
        return Some(selected);
    }
    let digest = crate::crypto::sha256(format!("{leaf}/{start}/{end}").as_bytes());
    let random = u64::from_be_bytes(digest[..8].try_into().ok()?);
    // Whole milliseconds keep checked arithmetic bounded even for hostile dates.
    let Ok(span) = i64::try_from(end.duration_since(start).as_millis()) else {
        return Some(start);
    };
    if span <= 0 {
        return Some(start);
    }
    start
        .checked_add(SignedDuration::from_millis((random % span as u64) as i64))
        .ok()
}

pub(crate) fn needs_renewal(cert: &Certificate, ratio: f64, disabled: bool) -> bool {
    cert.needs_renewal_with_ari(ratio, !disabled)
}

pub(crate) fn needs_renewal_with_ari(
    cert: &Certificate,
    ari: Option<&RenewalInfo>,
    ratio: f64,
    disabled: bool,
) -> bool {
    cert.needs_renewal_with_ari_info(ari, ratio, !disabled)
}

async fn load(storage: &dyn Storage, issuer: &str, leaf: &str) -> Result<Option<Record>> {
    let data = match storage.load(&key(issuer, leaf)).await {
        Ok(data) => data,
        Err(Error::Storage(StorageError::NotFound(_))) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut record: Record = serde_json::from_slice(&data)
        .map_err(|error| StorageError::Deserialize(error.to_string()))?;
    if record.version != 1 || record.issuer != issuer || record.leaf != leaf {
        return Err(
            StorageError::Deserialize("ARI record identity/version mismatch".into()).into(),
        );
    }
    if let Some(info) = &mut record.info {
        let (start, end) =
            window(info).ok_or_else(|| StorageError::Deserialize("invalid ARI window".into()))?;
        if !record
            .selected_time
            .is_some_and(|time| time >= start && time < end)
        {
            return Err(StorageError::Deserialize("invalid ARI selected time".into()).into());
        }
        info.selected_time = record.selected_time;
    }
    Ok(Some(record))
}

/// Load only advisory state. Certificate/marker failures are handled by callers.
fn fingerprint(record: Option<&Record>) -> Option<String> {
    record
        .and_then(|record| {
            // Retention metadata is not a changed recommendation. In particular,
            // another instance upgrading an old sidecar must not discard a
            // locally accepted point whose last persistence attempt failed.
            let mut semantic = record.clone();
            semantic.leaf_not_after = None;
            serde_json::to_string(&semantic).ok()
        })
        .map(|json| digest(&json))
}

fn leaf_not_after(cert: &Certificate) -> Result<Timestamp> {
    let der = cert
        .cert_chain
        .first()
        .ok_or_else(|| Error::Other("ARI certificate has no leaf DER".into()))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| Error::Other(format!("cannot parse ARI leaf expiry: {error}")))?;
    crate::certificates::asn1_time_to_timestamp(parsed.validity().not_after)
        .map_err(|_| Error::Other("ARI leaf expiry is outside the supported range".into()))
}

pub(crate) async fn attach(storage: &dyn Storage, cert: &mut Certificate, disabled: bool) {
    attach_impl(storage, None, cert, disabled).await;
}

pub(crate) async fn attach_cached(
    storage: &dyn Storage,
    cache: &crate::CertCache,
    cert: &mut Certificate,
    disabled: bool,
) {
    attach_impl(storage, Some(cache), cert, disabled).await;
}

async fn attach_impl(
    storage: &dyn Storage,
    cache: Option<&crate::CertCache>,
    cert: &mut Certificate,
    disabled: bool,
) {
    cert.ari = None;
    if disabled {
        return;
    }
    let Some(leaf) = certificate_leaf_hash(cert) else {
        return;
    };
    let loaded = match tokio::time::timeout(
        Duration::from_secs(5),
        load(storage, &cert.issuer_key, &leaf),
    )
    .await
    {
        Ok(Ok(record)) => Some((
            fingerprint(record.as_ref()),
            record.and_then(|record| record.info),
        )),
        Ok(Err(error)) => {
            warn!(%error, "cannot load advisory ARI state; using renewal fallback");
            None
        }
        Err(_) => {
            warn!("advisory ARI load timed out; using renewal fallback");
            None
        }
    };
    cert.ari = match cache {
        Some(cache) => cache.reconcile_ari(&cert.hash, &cert.issuer_key, loaded),
        None => loaded.and_then(|(_, info)| info),
    };
}

fn after(seconds: i64) -> Timestamp {
    Timestamp::now() + SignedDuration::from_secs(seconds)
}

fn retry_seconds(value: Option<u64>) -> i64 {
    value.unwrap_or(FALLBACK as u64).clamp(60, 24 * 60 * 60) as i64
}

/// Called only for a managed snapshot; lifecycle locks are never acquired here.
/// The separate ARI lock serializes the selected point across processes.
pub(crate) async fn refresh(manager: &CertManager, cert: &Certificate) -> Timestamp {
    if manager.policy.disable_ari || cert.expired() {
        return after(FALLBACK);
    }
    let Some(leaf) = certificate_leaf_hash(cert) else {
        return after(FALLBACK);
    };
    match tokio::time::timeout(REQUEST_TIMEOUT, refresh_inner(manager, cert, &leaf)).await {
        Ok(Ok(next)) => next,
        Ok(Err(error)) => {
            warn!(%error, "ARI unavailable; retaining certificate and renewal fallback");
            after(FALLBACK)
        }
        Err(_) => {
            warn!("ARI refresh timed out; retaining certificate");
            after(60)
        }
    }
}

async fn refresh_inner(manager: &CertManager, cert: &Certificate, leaf: &str) -> Result<Timestamp> {
    let name = cert
        .names
        .first()
        .ok_or_else(|| Error::Other("ARI certificate has no names".into()))?;
    let _lock = acquire(
        manager.storage.clone(),
        &format!("ari_{}", digest(&identity(&cert.issuer_key, leaf))),
    )
    .await?;
    // Recheck before starting a new request. A late response is confined to its
    // own leaf's sidecar and conditional cache update, never a replacement leaf.
    let mut previous = load(manager.storage.as_ref(), &cert.issuer_key, leaf).await?;
    if !current_leaf(manager, cert, name, leaf).await? {
        return Ok(after(FALLBACK));
    }
    let leaf_not_after = leaf_not_after(cert)?;
    let upgrading = previous
        .as_ref()
        .is_some_and(|record| record.leaf_not_after.is_none());
    if let Some(record) = &mut previous
        && record.leaf_not_after.is_none()
    {
        // Upgrade only an existing, current leaf under its owned ARI lock. This
        // must also run before negative-cache/future-retry/no-issuer early exits.
        // Attach/planning remain read-only, and all scheduling fields survive.
        record.leaf_not_after = Some(leaf_not_after);
        if let Err(error) = manager
            .storage
            .store(
                &key(&cert.issuer_key, leaf),
                &serde_json::to_vec(record)
                    .map_err(|error| StorageError::Serialize(error.to_string()))?,
            )
            .await
        {
            warn!(%error, "cannot persist ARI retention metadata upgrade");
        }
    }
    manager.cache.reconcile_ari(
        &cert.hash,
        &cert.issuer_key,
        Some((
            fingerprint(previous.as_ref()),
            previous.as_ref().and_then(|record| record.info.clone()),
        )),
    );
    let unpersisted = manager
        .cache
        .has_unpersisted_ari(&cert.hash, &cert.issuer_key);
    if let Some(record) = &previous
        && record.next_check > Timestamp::now()
        && !unpersisted
    {
        manager
            .cache
            .update_ari(&cert.issuer_key, leaf, record.info.clone(), None);
        return Ok(record.next_check);
    }
    let Some(issuer) = manager
        .issuers
        .iter()
        .find(|issuer| issuer.issuer_key() == cert.issuer_key)
    else {
        return Ok(after(FALLBACK));
    };
    // Upgrading added a storage await after the original eligibility check.
    // Do not start a request for a leaf withdrawn/replaced during that write.
    if upgrading && !current_leaf(manager, cert, name, leaf).await? {
        return Ok(after(FALLBACK));
    }
    let response = tokio::time::timeout(
        Duration::from_secs(20),
        issuer.renewal_info(&cert.cert_chain[0]),
    )
    .await
    .unwrap_or_else(|_| Err(Error::Timeout("ARI endpoint timed out".into())));
    let mut record = Record {
        version: 1,
        issuer: cert.issuer_key.clone(),
        leaf: leaf.to_owned(),
        info: None,
        selected_time: None,
        next_check: after(FALLBACK),
        failures: 0,
        leaf_not_after: Some(leaf_not_after),
    };
    match response {
        Ok(Some(mut info)) if clamped_window(&info, Some(leaf_not_after)).is_some() => {
            // Ignore any selected_time supplied by an issuer; it is local state.
            info.selected_time = None;
            let current_window = clamped_window(&info, Some(leaf_not_after));
            let selected = previous
                .as_ref()
                .filter(|old| {
                    old.info
                        .as_ref()
                        .and_then(|old_info| clamped_window(old_info, Some(leaf_not_after)))
                        == current_window
                })
                .and_then(|old| old.selected_time)
                .filter(|selected| {
                    current_window.is_some_and(|(start, end)| *selected >= start && *selected < end)
                })
                .or_else(|| selected_time_for_leaf(leaf, &info, Some(leaf_not_after)));
            info.selected_time = selected;
            record.next_check = after(retry_seconds(info.retry_after));
            record.selected_time = selected;
            record.info = Some(info);
        }
        Ok(_) => {} // Unsupported or invalid responses use the original policy.
        Err(error) => {
            // A temporary outage must not discard a previously agreed point.
            record.info = manager.cache.reconcile_ari(
                &cert.hash,
                &cert.issuer_key,
                Some((
                    fingerprint(previous.as_ref()),
                    previous.as_ref().and_then(|record| record.info.clone()),
                )),
            );
            record.selected_time = record
                .info
                .as_ref()
                .and_then(|info| selected_time(cert, info));
            warn!(%error, "ARI request failed; retaining the last valid renewal point");
            // Timeout/server failures use capped exponential retry. Other
            // protocol failures use the RFC's long-term/default interval.
            if let Error::Acme(crate::error::AcmeError::RateLimited { retry_after, .. }) = &error {
                record.next_check = after(retry_seconds(
                    retry_after.map(|duration| duration.as_secs()),
                ));
            } else if matches!(
                error,
                Error::Timeout(_) | Error::Acme(crate::error::AcmeError::RenewalInfoTemporary(_))
            ) {
                record.failures = previous
                    .as_ref()
                    .map_or(1, |old| old.failures.saturating_add(1));
                record.next_check = after(if record.failures >= 8 {
                    FALLBACK
                } else {
                    60 * (1 << record.failures)
                });
            }
        }
    }
    // Persistence is advisory too: keep the in-memory schedule even if saving
    // fails, and do not retry successful certificate issuance as a result.
    let persisted = match manager
        .storage
        .store(
            &key(&cert.issuer_key, leaf),
            &serde_json::to_vec(&record).map_err(|e| StorageError::Serialize(e.to_string()))?,
        )
        .await
    {
        Ok(()) => true,
        Err(error) => {
            warn!(%error, "cannot persist advisory ARI state");
            false
        }
    };
    manager.cache.update_ari(
        &cert.issuer_key,
        leaf,
        record.info,
        (!persisted).then(|| fingerprint(previous.as_ref())),
    );
    Ok(record.next_check)
}

async fn current_leaf(
    manager: &CertManager,
    cert: &Certificate,
    name: &str,
    leaf: &str,
) -> Result<bool> {
    let Some(mut resource) = manager.certificates.load(&cert.issuer_key, name).await? else {
        return Ok(false);
    };
    let stored_leaf = resource_leaf_hash(&resource)?;
    if stored_leaf != leaf {
        try_hot_reload_rotated_resource(manager, cert, name, leaf, &stored_leaf, &mut resource)
            .await;
        return Ok(false);
    }
    Ok(!cert.expired()
        && manager
            .cache
            .ari_certificate(&cert.hash)
            .is_some_and(|current| current.issuer_key == cert.issuer_key))
}

async fn try_hot_reload_rotated_resource(
    manager: &CertManager,
    cert: &Certificate,
    name: &str,
    current_leaf: &str,
    stored_leaf: &str,
    resource: &mut crate::CertificateResource,
) {
    let still_current = manager
        .cache
        .ari_certificate(&cert.hash)
        .is_some_and(|current| {
            current.issuer_key == cert.issuer_key
                && current.names.first().is_some_and(|first| first == name)
        });
    if !still_current {
        return;
    }
    if resource.issuer_key.is_empty() {
        resource.issuer_key = cert.issuer_key.clone();
    }
    let Ok(mut stored_cert) = CertManager::parse_managed_certificate(resource, name) else {
        return;
    };
    let now = Timestamp::now();
    if stored_cert.hash == cert.hash
        || stored_cert.not_before > now
        || stored_cert.expired()
        || !CertManager::covers_certificate(&stored_cert, cert)
    {
        return;
    }
    match crate::storage::load_revocation(manager.storage.as_ref(), stored_leaf).await {
        Ok(None) => {}
        Ok(Some(_)) => {
            manager.cache.deny_revoked_certificate(stored_leaf).await;
            return;
        }
        Err(error) => {
            warn!(%error, "ARI: cannot verify revocation status for rotated storage certificate");
            return;
        }
    }
    attach_cached(
        manager.storage.as_ref(),
        &manager.cache,
        &mut stored_cert,
        manager.policy.disable_ari,
    )
    .await;
    let crate::manager::HotReloadFreshness::Accept {
        current_has_revocation_intent,
    } = CertManager::evaluate_hot_reload_candidate(
        &manager.cache,
        Some(manager.storage.as_ref()),
        &stored_cert,
        cert,
        name,
        manager.policy.renewal_window_ratio,
        manager.policy.disable_ari,
        manager.policy.ocsp.replace_revoked,
    )
    .await
    else {
        return;
    };
    if !manager.policy.ocsp.disable_stapling {
        if let Err(error) = crate::ocsp::staple_ocsp(
            manager.storage.as_ref(),
            &mut stored_cert,
            &manager.policy.ocsp,
        )
        .await
        {
            warn!(%name, %error, "ARI: failed to staple OCSP for rotated storage certificate");
        }
        if manager.policy.ocsp.replace_revoked
            && stored_cert.ocsp_status == Some(crate::ocsp::OcspStatus::Revoked)
        {
            if current_has_revocation_intent {
                manager.cache.deny_revoked_certificate(current_leaf).await;
            }
            return;
        }
    }
    if let Ok(true) = manager
        .cache
        .replace_managed_if_current(&cert.hash, stored_cert, name, &cert.issuer_key)
        .await
    {
        tracing::info!(
            domain = %name,
            old_hash = %cert.hash,
            "ARI: certificate already rotated in shared storage; hot-reloaded into cache",
        );
    }
    if current_has_revocation_intent {
        manager.cache.deny_revoked_certificate(current_leaf).await;
    }
}

/// Called by borrowed storage GC, with the same timestamp as its other scans.
/// No lock is acquired: the caller must coordinate all writers externally.
pub(crate) async fn clean_expired(storage: &dyn Storage, now: Timestamp, grace: Duration) {
    let Ok(grace) = SignedDuration::try_from(grace) else {
        return;
    };
    let entries = match storage.list("ari", true).await {
        Ok(entries) => entries,
        Err(Error::Storage(StorageError::NotFound(_))) => return,
        Err(error) => {
            warn!(%error, "clean_storage: failed to list ARI state");
            return;
        }
    };
    let mut deleted_ari = 0usize;
    for path in entries {
        let Some((issuer_hash, leaf)) = retention_identity(&path) else {
            continue;
        };
        let bytes = match storage.load(&path).await {
            Ok(bytes) => bytes,
            Err(Error::Storage(StorageError::NotFound(_))) => continue,
            Err(error) => {
                warn!(%path, %error, "clean_storage: failed to load ARI state");
                continue;
            }
        };
        let record: Record = match serde_json::from_slice(&bytes) {
            Ok(record) => record,
            Err(error) => {
                warn!(%path, %error, "clean_storage: retaining malformed ARI state");
                continue;
            }
        };
        if record.version != 1 || record.leaf != leaf || digest(&record.issuer) != issuer_hash {
            warn!(%path, "clean_storage: retaining ARI state with mismatched identity/version");
            continue;
        }
        if record
            .leaf_not_after
            .and_then(|expiry| expiry.checked_add(grace).ok())
            .is_none_or(|expiry_with_grace| expiry_with_grace >= now)
        {
            continue;
        }
        match storage.delete(&path).await {
            Ok(()) => deleted_ari += 1,
            Err(Error::Storage(StorageError::NotFound(_))) => {}
            Err(error) => {
                warn!(%path, %error, "clean_storage: failed to delete expired ARI state");
            }
        }
    }
    if deleted_ari > 0 {
        tracing::info!(deleted_ari, "clean_storage: deleted expired ARI state");
    }
}

fn retention_identity(path: &str) -> Option<(&str, &str)> {
    let mut parts = path.split('/');
    if parts.next()? != "ari" {
        return None;
    }
    let issuer_hash = parts.next()?;
    let leaf = parts.next()?;
    let is_hash = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    (parts.next()? == "state.json"
        && parts.next().is_none()
        && is_hash(issuer_hash)
        && is_hash(leaf))
    .then_some((issuer_hash, leaf))
}

struct Scheduled {
    snapshot: crate::cache::AriSnapshot,
    next_check: Timestamp,
    notified: Option<Timestamp>,
    queued: bool,
    refresh_requested: bool,
    last_seen_scan: u64,
}

impl Scheduled {
    fn deadline(&self) -> Option<Timestamp> {
        let selected = self
            .snapshot
            .ari
            .as_ref()
            .and_then(|info| {
                selected_time_for_leaf(
                    &self.snapshot.leaf_hash,
                    info,
                    Some(self.snapshot.not_after),
                )
            })
            .filter(|time| self.notified != Some(*time));
        (!self.queued)
            .then_some(self.next_check)
            .into_iter()
            .chain(selected)
            .min()
    }
}

type Timers = BTreeMap<Timestamp, HashSet<String>>;

fn unschedule(timers: &mut Timers, id: &str, entry: &Scheduled) {
    if let Some(time) = entry.deadline()
        && let Some(ids) = timers.get_mut(&time)
    {
        ids.remove(id);
        if ids.is_empty() {
            timers.remove(&time);
        }
    }
}

fn schedule(timers: &mut Timers, id: &str, entry: &Scheduled) {
    if let Some(time) = entry.deadline() {
        timers.entry(time).or_default().insert(id.to_owned());
    }
}

/// Four borrowed requests, one indexed timer per live leaf, and a low-frequency
/// membership scan. Finishing a request does not rescan every managed entry.
pub(crate) async fn run(manager: &CertManager) {
    if manager.policy.disable_ari && !manager.has_maintenance_selector() {
        std::future::pending::<()>().await;
    }
    type Work<'a> = Pin<Box<dyn Future<Output = (String, Timestamp)> + Send + 'a>>;
    let mut work: Vec<Work<'_>> = Vec::new();
    let mut entries = HashMap::<String, Scheduled>::new();
    let mut id_by_hash = HashMap::<String, String>::new();
    let mut scan_generation: u64 = 0;
    let mut timers = Timers::new();
    let mut ready = VecDeque::new();
    let mut scan = tokio::time::interval(Duration::from_secs(60));
    let mut changed = manager.cache.subscribe_ari_schedule();
    let mut reload_schedules = false;
    loop {
        while work.len() < MAX_IN_FLIGHT {
            let Some(id) = ready.pop_front() else {
                break;
            };
            let Some(entry) = entries.get(&id) else {
                continue;
            };
            let hash = entry.snapshot.hash.clone();
            work.push(Box::pin(async move {
                let deadline = match manager.cache.ari_certificate(&hash) {
                    Some(cert) => match manager.select_maintenance_manager(&cert) {
                        Ok(selected) => {
                            refresh(selected.as_deref().unwrap_or(manager), &cert).await
                        }
                        Err(error) => {
                            tracing::warn!(%hash, %error, "maintenance: skipping ARI refresh");
                            after(FALLBACK)
                        }
                    },
                    None => after(FALLBACK),
                };
                (id, deadline)
            }));
        }
        let delay = timers.first_key_value().map(|(time, _)| {
            Duration::try_from(time.duration_since(Timestamp::now()))
                .unwrap_or_default()
                .min(Duration::from_secs(86400))
        });
        tokio::select! {
            _ = scan.tick() => {
                scan_generation = scan_generation.wrapping_add(1);
                let now = Timestamp::now();
                manager.cache.visit_live_ari_entries(
                    now,
                    |hash, issuer_key, leaf_hash, not_after, ari| {
                        // Fast path: unchanged cached chain hash already mapped
                        // to its scheduled ARI leaf identity. Avoid deep-cloning
                        // AriSnapshot, hashing issuer_key, or churning timers.
                        if let Some(existing_id) = id_by_hash.get(hash)
                            && let Some(entry) = entries.get_mut(existing_id)
                            && entry.snapshot.issuer_key == issuer_key
                            && entry.snapshot.leaf_hash == leaf_hash
                        {
                            if entry.last_seen_scan == scan_generation {
                                return;
                            }
                            entry.last_seen_scan = scan_generation;
                            let metadata_changed = entry.snapshot.not_after != not_after
                                || entry.snapshot.ari.as_ref() != ari;
                            if metadata_changed || reload_schedules {
                                unschedule(&mut timers, existing_id, entry);
                                entry.snapshot.not_after = not_after;
                                if entry.snapshot.ari.as_ref() != ari {
                                    entry.snapshot.ari = ari.cloned();
                                }
                                if reload_schedules {
                                    if entry.queued {
                                        entry.refresh_requested = true;
                                    } else {
                                        entry.next_check = now;
                                    }
                                }
                                schedule(&mut timers, existing_id, entry);
                            }
                            return;
                        }

                        let id = identity(issuer_key, leaf_hash);
                        if let Some(entry) = entries.get_mut(&id) {
                            // Alternate chains share one request and selected point.
                            if entry.last_seen_scan == scan_generation {
                                return;
                            }
                            entry.last_seen_scan = scan_generation;
                            unschedule(&mut timers, &id, entry);
                            id_by_hash.remove(&entry.snapshot.hash);
                            id_by_hash.insert(hash.to_owned(), id.clone());
                            entry.snapshot = crate::cache::AriSnapshot {
                                hash: hash.to_owned(),
                                issuer_key: issuer_key.to_owned(),
                                leaf_hash: leaf_hash.to_owned(),
                                not_after,
                                ari: ari.cloned(),
                            };
                            if reload_schedules {
                                if entry.queued {
                                    entry.refresh_requested = true;
                                } else {
                                    entry.next_check = now;
                                }
                            }
                            schedule(&mut timers, &id, entry);
                        } else {
                            let snapshot = crate::cache::AriSnapshot {
                                hash: hash.to_owned(),
                                issuer_key: issuer_key.to_owned(),
                                leaf_hash: leaf_hash.to_owned(),
                                not_after,
                                ari: ari.cloned(),
                            };
                            let entry = Scheduled {
                                snapshot,
                                next_check: now,
                                notified: None,
                                queued: false,
                                refresh_requested: false,
                                last_seen_scan: scan_generation,
                            };
                            id_by_hash.insert(hash.to_owned(), id.clone());
                            schedule(&mut timers, &id, &entry);
                            entries.insert(id, entry);
                        }
                    },
                );
                entries.retain(|id, entry| {
                    if entry.last_seen_scan == scan_generation {
                        return true;
                    }
                    id_by_hash.remove(&entry.snapshot.hash);
                    unschedule(&mut timers, id, entry);
                    false
                });
                ready.retain(|id| entries.contains_key(id));
                reload_schedules = false;
            }
            _ = async {
                match delay {
                    Some(delay) => tokio::time::sleep(delay).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                while timers.first_key_value().is_some_and(|(time, _)| *time <= Timestamp::now()) {
                    let (_, ids) = timers.pop_first().unwrap();
                    let mut notify = false;
                    for id in ids {
                        let Some(entry) = entries.get_mut(&id) else { continue; };
                        if let Some(selected) = entry.snapshot.ari.as_ref().and_then(|info| {
                            selected_time_for_leaf(
                                &entry.snapshot.leaf_hash,
                                info,
                                Some(entry.snapshot.not_after),
                            )
                        }) && selected <= Timestamp::now() && entry.notified != Some(selected) {
                            entry.notified = Some(selected);
                            notify = true;
                        }
                        if !entry.queued && entry.next_check <= Timestamp::now() {
                            entry.queued = true;
                            ready.push_back(id.clone());
                        }
                        schedule(&mut timers, &id, entry);
                    }
                    if notify { manager.cache.notify_ari(); }
                }
            }
            notification = changed.recv() => {
                match notification {
                    Ok(change) => {
                        if let Some(snapshot) = manager.cache.ari_entry(&change.hash).filter(|s| s.not_after > Timestamp::now()) {
                                let id = identity(&snapshot.issuer_key, &snapshot.leaf_hash);
                                if let Some(entry) = entries.get_mut(&id) {
                                    unschedule(&mut timers, &id, entry);
                                    if entry.snapshot.hash != snapshot.hash {
                                        id_by_hash.remove(&entry.snapshot.hash);
                                        id_by_hash.insert(snapshot.hash.clone(), id.clone());
                                    }
                                    entry.snapshot = snapshot;
                                    if change.reload {
                                        if entry.queued { entry.refresh_requested = true; } else { entry.next_check = Timestamp::now(); }
                                    }
                                    schedule(&mut timers, &id, entry);
                                } else {
                                    id_by_hash.insert(snapshot.hash.clone(), id.clone());
                                    let entry = Scheduled {
                                        snapshot,
                                        next_check: Timestamp::now(),
                                        notified: None,
                                        queued: false,
                                        refresh_requested: false,
                                        last_seen_scan: scan_generation,
                                    };
                                    schedule(&mut timers, &id, &entry);
                                    entries.insert(id, entry);
                                }
                            } else {
                                scan.reset_immediately();
                            }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => { reload_schedules = true; scan.reset_immediately(); },
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
            result = poll_fn(|cx| {
                for (index, task) in work.iter_mut().enumerate() {
                    if let Poll::Ready(result) = task.as_mut().poll(cx) { return Poll::Ready((index, result)); }
                }
                Poll::Pending
            }), if !work.is_empty() => {
                let (index, (id, deadline)) = result;
                drop(work.swap_remove(index));
                if let Some(entry) = entries.get_mut(&id) {
                    unschedule(&mut timers, &id, entry);
                    entry.next_check = if entry.refresh_requested { Timestamp::now() } else { deadline };
                    entry.refresh_requested = false;
                    entry.queued = false;
                    if let Some(snapshot) = manager.cache.ari_entry(&entry.snapshot.hash) {
                        entry.snapshot = snapshot;
                    }
                    schedule(&mut timers, &id, entry);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
