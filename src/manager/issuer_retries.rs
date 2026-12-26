//! Keep Retry-After scoped to the issuer and canonical subject. Clones and
//! detached jobs share deadlines, without sleeping inside a storage lock.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use crate::async_jobs::{retry_after_hint, should_retry};
use crate::error::{AcmeError, Error, Result};

struct Wait {
    started: Instant,
    delay: Duration,
}

impl Wait {
    fn remaining(&self) -> Duration {
        self.delay.saturating_sub(self.started.elapsed())
    }
}

#[derive(Default)]
struct Schedule {
    waits: HashMap<(String, String), Wait>,
    last_pruned: Option<Instant>,
}

#[derive(Default)]
pub(super) struct IssuerRetries(Mutex<Schedule>);

impl IssuerRetries {
    pub(super) async fn run<T>(
        &self,
        domain: &str,
        issuer: &str,
        operation: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        // Direct renewals accept the original spelling. Match the canonical
        // subject used by obtain without applying a subject transformer twice.
        let key = (domain.to_lowercase(), issuer.to_owned());
        {
            let mut schedule = self.0.lock().unwrap_or_else(|e| e.into_inner());
            // Avoid a full scan per failure when many domains hit a limit at once.
            if schedule
                .last_pruned
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(60))
            {
                schedule.waits.retain(|_, wait| !wait.remaining().is_zero());
                schedule.last_pruned = Some(Instant::now());
            }
            if let Some(wait) = schedule.waits.get(&key) {
                let remaining = wait.remaining();
                if !remaining.is_zero() {
                    return Err(AcmeError::RateLimited {
                        retry_after: Some(remaining),
                        message: "waiting for this issuer's Retry-After".into(),
                    }
                    .into());
                }
                schedule.waits.remove(&key);
            }
        }
        let result = operation.await;
        if let Err(error) = &result
            && let Some(delay) = retry_after_hint(error)
            && !delay.is_zero()
        {
            let mut schedule = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if schedule
                .waits
                .get(&key)
                .is_none_or(|wait| delay > wait.remaining())
            {
                schedule.waits.insert(
                    key,
                    Wait {
                        started: Instant::now(),
                        delay,
                    },
                );
            }
        }
        result
    }
}

/// Select the earliest retryable issuer. Permanent failures only determine
/// the outcome when every issuer failed permanently. Shared transaction
/// errors never enter this selection.
#[derive(Default)]
pub(super) struct IssuerFailures(Option<(Instant, Error)>);

impl IssuerFailures {
    pub(super) fn record(&mut self, error: Error) {
        if let Some((at, previous)) = &self.0
            && should_retry(previous)
            && (!should_retry(&error)
                || retry_after_hint(previous)
                    .unwrap_or_default()
                    .saturating_sub(at.elapsed())
                    <= retry_after_hint(&error).unwrap_or_default())
        {
            return;
        }
        self.0 = Some((Instant::now(), error));
    }

    pub(super) fn finish(self) -> Option<Error> {
        let (at, mut error) = self.0?;
        // A slower fallback may already have used part of the first wait.
        if let Error::Acme(AcmeError::RateLimited {
            retry_after: Some(delay),
            ..
        }) = &mut error
        {
            *delay = delay.saturating_sub(at.elapsed());
        }
        Some(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limited(seconds: u64) -> Error {
        AcmeError::RateLimited {
            retry_after: Some(Duration::from_secs(seconds)),
            message: "controlled limit".into(),
        }
        .into()
    }

    #[tokio::test(start_paused = true)]
    async fn each_issuer_reopens_at_its_own_deadline() {
        let retries = IssuerRetries::default();
        let mut failures = IssuerFailures::default();
        for (issuer, delay) in [("a", 3600), ("b", 4000)] {
            let result: Result<()> = retries
                .run("example.com", issuer, async { Err(limited(delay)) })
                .await;
            failures.record(result.unwrap_err());
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert_eq!(
            retry_after_hint(&failures.finish().unwrap()),
            Some(Duration::from_secs(3598))
        );
        tokio::time::advance(Duration::from_secs(3597)).await;
        let blocked = retries
            .run("example.com", "a", async { Ok(()) })
            .await
            .unwrap_err();
        assert_eq!(retry_after_hint(&blocked), Some(Duration::from_secs(1)));
        tokio::time::advance(Duration::from_secs(1)).await;
        retries
            .run("example.com", "a", async { Ok(()) })
            .await
            .unwrap();
        let blocked = retries
            .run("example.com", "b", async { Ok(()) })
            .await
            .unwrap_err();
        assert_eq!(retry_after_hint(&blocked), Some(Duration::from_secs(401)));
    }
}
