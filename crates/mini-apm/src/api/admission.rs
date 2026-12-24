//! Process-local admission, after authentication and before reading ingestion bodies.

use std::hash::RandomState;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use rama::Service;
use rama::extensions::ExtensionsRef;
use rama::http::service::web::response::IntoResponse;
use rama::http::{Request, Response, StatusCode};
use throttle_machines::{GcraPolicy, KeyedGcra};
use tokio::sync::Semaphore;

use super::ProjectContext;

/// Validated per-project, per-collector request budget.
#[derive(Clone, Debug)]
pub struct AdmissionConfig {
    policy: GcraPolicy,
    max_keys_per_shard: NonZeroUsize,
}

impl AdmissionConfig {
    pub fn new(rate: f64, burst: u32, max_keys_per_shard: usize) -> anyhow::Result<Self> {
        anyhow::ensure!(
            rate.is_finite() && (0.000_001..=1_000_000.0).contains(&rate),
            "INGEST_REQUESTS_PER_SECOND must be finite and between 0.000001 and 1000000"
        );
        anyhow::ensure!(
            (1..=1_000_000).contains(&burst),
            "INGEST_BURST must be between 1 and 1000000"
        );
        anyhow::ensure!(
            (1..=65_536).contains(&max_keys_per_shard),
            "INGEST_MAX_KEYS_PER_SHARD must be between 1 and 65536"
        );
        let interval = Duration::from_secs_f64(rate.recip());
        Ok(Self {
            policy: GcraPolicy::new(interval, interval * (burst - 1))
                .context("INGEST_REQUESTS_PER_SECOND and INGEST_BURST are out of range")?,
            max_keys_per_shard: NonZeroUsize::new(max_keys_per_shard)
                .context("INGEST_MAX_KEYS_PER_SHARD must not be zero")?,
        })
    }
}

const SHARDS: NonZeroUsize = NonZeroUsize::new(16).unwrap();

#[derive(Debug)]
struct Limiter {
    keys: KeyedGcra<i64>,
    epoch: Instant,
}

/// Maximum simultaneous ingestion handlers in one collector (not a queue).
///
/// The ceiling leaves headroom in the normal ten-connection database pool.
#[derive(Clone, Copy, Debug)]
pub struct InFlightLimit(usize);

impl InFlightLimit {
    pub fn new(limit: usize) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=8).contains(&limit),
            "INGEST_MAX_IN_FLIGHT must be between 1 and 8"
        );
        Ok(Self(limit))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Admission {
    limiter: Option<Arc<Limiter>>,
    capacity: Option<Arc<Semaphore>>,
}

impl Admission {
    pub(crate) fn new(config: Option<&AdmissionConfig>, in_flight: Option<InFlightLimit>) -> Self {
        Self {
            limiter: config.map(|config| {
                Arc::new(Limiter {
                    keys: KeyedGcra::with_hasher(
                        config.policy,
                        SHARDS,
                        config.max_keys_per_shard,
                        RandomState::new(),
                    ),
                    epoch: Instant::now(),
                })
            }),
            capacity: in_flight.map(|limit| Arc::new(Semaphore::new(limit.0))),
        }
    }

    pub(crate) fn wrap<S>(&self, inner: S, transport: Transport) -> Admitted<S> {
        Admitted {
            inner,
            admission: self.clone(),
            transport,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Transport {
    Http,
    Grpc,
}

#[derive(Clone, Debug)]
pub(crate) struct Admitted<S> {
    inner: S,
    admission: Admission,
    transport: Transport,
}

impl<S> Service<Request> for Admitted<S>
where
    S: Service<Request, Output = Response>,
{
    type Output = Response;
    type Error = S::Error;

    async fn serve(&self, req: Request) -> Result<Response, Self::Error> {
        // Acquire before spending rate budget; rejected work does not queue or consume quota.
        // The guard spans body reads and persistence and drops on every return/cancellation.
        let _permit = if let Some(capacity) = &self.admission.capacity {
            match capacity.try_acquire() {
                Ok(permit) => Some(permit),
                Err(_) => return Ok(refusal(self.transport, Refusal::Capacity)),
            }
        } else {
            None
        };
        if let Some(limiter) = &self.admission.limiter {
            // A missing context is a wiring error: never admit unauthenticated work.
            let Some(project_id) = req
                .extensions()
                .get_ref::<ProjectContext>()
                .and_then(|p| p.project_id)
            else {
                return Ok(StatusCode::UNAUTHORIZED.into_response());
            };
            if let Err((_, retry_after)) = limiter
                .keys
                .check_with_retry_after(&project_id, limiter.epoch.elapsed())
            {
                return Ok(refusal(self.transport, Refusal::Rate(retry_after)));
            }
        }
        self.inner.serve(req).await
    }
}

#[derive(Clone, Copy, Debug)]
enum Refusal {
    Capacity,
    Rate(Duration),
}

fn refusal(transport: Transport, reason: Refusal) -> Response {
    let (status, retry_after, message) = match reason {
        Refusal::Capacity => (
            StatusCode::SERVICE_UNAVAILABLE,
            Duration::from_secs(1),
            "Ingestion concurrency limit reached",
        ),
        Refusal::Rate(delay) => (
            StatusCode::TOO_MANY_REQUESTS,
            delay,
            "Ingestion admission limit reached",
        ),
    };
    match transport {
        Transport::Http => {
            let seconds = retry_after
                .as_secs()
                .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
                .max(1);
            (status, [("retry-after", seconds.to_string())], message).into_response()
        }
        Transport::Grpc => rama::http::grpc::Status::unavailable(message)
            .try_into_http()
            .expect("static gRPC status contains valid headers"),
    }
}

#[cfg(test)]
mod tests;
