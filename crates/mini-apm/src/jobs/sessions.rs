//! Retry only the atomic, idempotent session deletion, inside the existing job lock.

use chrono_machines::{Exponential, Retry, Strategy};
use std::future::Future;
use std::num::NonZeroU8;
use std::time::Duration;

use crate::{DbPool, models, time::Stamp};

const BACKOFF: Exponential =
    Exponential::new(Duration::from_millis(100), 2.0, Duration::from_secs(1), 1.0)
        .expect("valid backoff");
const RETRY: Retry = Retry::new(Strategy::Exponential(BACKOFF), NonZeroU8::new(3));

#[derive(Debug)]
struct Cleanup {
    deleted: u64,
    attempts: u32,
}

pub(super) async fn cleanup(pool: &DbPool) -> anyhow::Result<()> {
    let Cleanup { deleted, attempts } =
        delete_with_retry(pool, Stamp::now(), tokio::time::sleep).await?;
    if deleted > 0 {
        tracing::info!(count = deleted, attempts, "Cleaned up expired sessions");
    }
    Ok(())
}

async fn delete_with_retry<S, Fut>(
    pool: &DbPool,
    cutoff: Stamp,
    sleeper: S,
) -> Result<Cleanup, sqlx::Error>
where
    S: Fn(Duration) -> Fut + Send + Sync,
    Fut: Future<Output = ()> + Send,
{
    let mut retry = RETRY;
    let mut attempts = 1;
    loop {
        let error = match models::user::delete_expired_sessions_before(pool, cutoff).await {
            Ok(deleted) => return Ok(Cleanup { deleted, attempts }),
            Err(error) => error,
        };
        if !retryable(&error) {
            return Err(error);
        }
        let Ok(delay) = retry.failed(rand::random()) else {
            return Err(error);
        };
        tracing::warn!(
            attempt = attempts,
            ?delay,
            "Transient session cleanup failure; retrying"
        );
        sleeper(delay).await;
        attempts += 1;
    }
}

fn retryable(error: &sqlx::Error) -> bool {
    let sqlx::Error::Database(error) = error else {
        // In particular, never replay ambiguous I/O failures or query cancellations.
        return false;
    };
    error.code().is_some_and(|code| retryable_code(&code))
}

#[cfg(feature = "postgres")]
fn retryable_code(code: &str) -> bool {
    // PostgreSQL has rejected/rolled back this autocommit statement.
    matches!(code, "40001" | "40P01" | "55P03")
}

#[cfg(feature = "sqlite")]
fn retryable_code(code: &str) -> bool {
    // SQLITE_BUSY and its extended variants; not SQLITE_LOCKED or constraints.
    code.parse::<u32>().is_ok_and(|code| code & 0xff == 5)
}

#[cfg(test)]
mod tests;
