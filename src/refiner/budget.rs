//! One deadline for an entire target, including fresh-session and directed retries.
use eyre::{eyre, Result};
use std::{
    future::Future,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub struct TargetDeadline(Instant);

pub fn target_budget(configured: Option<&str>) -> Duration {
    Duration::from_secs(
        configured
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(240),
    )
}

impl TargetDeadline {
    pub fn configured() -> Self {
        Self::after(target_budget(
            std::env::var("AGENTGEN_TARGET_DEADLINE_SECS")
                .ok()
                .as_deref(),
        ))
    }
    pub fn after(budget: Duration) -> Self {
        // Saturate unreasonable overrides rather than panicking on Instant overflow.
        let now = Instant::now();
        Self(
            now.checked_add(budget)
                .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 3600)),
        )
    }
    pub fn remaining(self) -> Result<Duration> {
        self.0
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| eyre!("target deadline timed out"))
    }
    pub fn current() -> Self {
        DEADLINE
            .try_with(|d| *d)
            .unwrap_or_else(|_| Self::configured())
    }
}

tokio::task_local! { static DEADLINE: TargetDeadline; }

pub async fn with_target_deadline<T>(task: impl Future<Output = Result<T>>) -> Result<T> {
    DEADLINE.scope(TargetDeadline::configured(), task).await
}

pub async fn with_deadline<T>(
    deadline: TargetDeadline,
    task: impl Future<Output = Result<T>>,
) -> Result<T> {
    let remaining = deadline.remaining()?;
    DEADLINE
        .scope(deadline, async {
            tokio::time::timeout(remaining, task)
                .await
                .map_err(|_| eyre!("target deadline timed out after shared target budget"))?
        })
        .await
}

/// Bound each awaited provider request by the target's remaining shared budget.
/// Compilation/collection is synchronous; callers check the budget between attempts.
pub async fn request_with_deadline<T>(task: impl Future<Output = Result<T>>) -> Result<T> {
    let remaining = TargetDeadline::current().remaining()?;
    tokio::time::timeout(remaining, task)
        .await
        .map_err(|_| eyre!("target deadline timed out during generation request"))?
}
