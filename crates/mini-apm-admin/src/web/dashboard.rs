mod flight;
pub(crate) mod slo;

use std::{sync::Arc, time::Duration};

use askama::Template;
use budget_machines::Objective;
use mini_apm::server::ShutdownSignal;
use mini_apm::time;
use rama::error::BoxError;
use rama::extensions::Extensions;
use rama::futures::{FutureExt, Stream, StreamExt, future, stream};
use rama::http::service::web::extract::State;
use rama::http::service::web::response::{IntoResponse, Sse};
use rama::http::sse::datastar::{DatastarEvent, PatchElements};
use rama::http::{Response, StatusCode};
use tokio::time::MissedTickBehavior;

use crate::{AppState, template::HtmlTemplate};
use mini_apm::{
    DbPool,
    models::{self, span},
};

use super::project_context::WebProjectContext;
use flight::Flights;
use slo::{Objectives, Observation, Slo};

const LIVE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct DashboardState {
    flights: Arc<Flights<Arc<DashboardLive>>>,
    objectives: Arc<Objectives>,
}

impl DashboardState {
    pub(crate) fn new(objectives: Objectives) -> Self {
        Self {
            flights: Arc::new(Flights::new()),
            objectives: Arc::new(objectives),
        }
    }
    // Only this scope, not the cookies or project picker, is kept by live streams.
    fn scope(&self, ctx: &WebProjectContext) -> Scope {
        Scope {
            project_id: ctx.project_id(),
            objective: ctx
                .current_project
                .as_ref()
                .and_then(|p| self.objectives.for_slug(&p.slug)),
        }
    }

    async fn load(&self, pool: &DbPool, scope: Scope) -> Option<Arc<DashboardLive>> {
        let work = async { Arc::new(DashboardLive::load(pool, scope).await) };
        match scope.project_id {
            Some(id) => self.flights.load(id.cast_unsigned(), work).await,
            None => Some(work.await),
        }
    }
}

#[derive(Clone, Copy)]
struct Scope {
    project_id: Option<i64>,
    objective: Option<Objective>,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub struct DashboardTemplate {
    pub live: Arc<DashboardLive>,
    pub ingest_base_url: Option<String>,
    pub database_backend: &'static str,
    pub database_backend_class: &'static str,
    pub ctx: WebProjectContext,
}

/// The part of the dashboard the live stream re-renders
#[derive(Template)]
#[template(path = "dashboard/live.html")]
pub struct DashboardLive {
    pub requests_24h: i64,
    pub errors_24h: i64,
    pub avg_ms: i64,
    pub p95_ms: i64,
    pub p99_ms: i64,
    pub recent_errors: Vec<models::AppError>,
    pub slow_requests: Vec<span::TraceSummary>,
    pub hourly_stats: Vec<span::TimeSeriesPoint>,
    pub deploy_hours: Vec<String>,
    pub slo: Option<Slo>,
}

impl DashboardLive {
    async fn load(
        pool: &DbPool,
        Scope {
            project_id,
            objective,
        }: Scope,
    ) -> Self {
        let since = time::hours_ago(24);

        let (
            requests_24h,
            errors_24h,
            latency_stats,
            recent_errors,
            slow_requests,
            hourly_stats,
            deploy_hours,
            slo,
        ) = tokio::join!(
            async {
                span::count_since(pool, project_id, since)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load requests 24h: {e:#}"))
                    .unwrap_or(0)
            },
            async {
                models::error::count_since(pool, project_id, since)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load errors 24h: {e:#}"))
                    .unwrap_or(0)
            },
            async {
                span::latency_stats_since(pool, project_id, since)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load latency stats: {e:#}"))
                    .unwrap_or(span::LatencyStats {
                        avg_ms: 0,
                        p95_ms: 0,
                        p99_ms: 0,
                    })
            },
            async {
                models::error::list(pool, project_id, Some("open"), 5)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load recent errors: {e:#}"))
                    .unwrap_or_default()
            },
            async {
                span::slow_traces(pool, project_id, 500.0, 5)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load slow requests: {e:#}"))
                    .unwrap_or_default()
            },
            async {
                span::hourly_stats(pool, project_id, 24)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load hourly stats: {e:#}"))
                    .unwrap_or_default()
            },
            async {
                models::deploy::list_since(pool, project_id, since)
                    .await
                    .inspect_err(|e| tracing::error!("Failed to load deploys: {e:#}"))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|deploy| deploy.deployed_at.hour_label())
                    .collect()
            },
            async {
                match project_id.zip(objective) {
                    Some((id, target)) => Some(Slo::load(pool, id, target).await),
                    None => None,
                }
            },
        );

        Self {
            requests_24h,
            errors_24h,
            avg_ms: latency_stats.avg_ms,
            p95_ms: latency_stats.p95_ms,
            p99_ms: latency_stats.p99_ms,
            recent_errors,
            slow_requests,
            hourly_stats,
            deploy_hours,
            slo,
        }
    }

    fn event(&self) -> Result<DatastarEvent, BoxError> {
        let elements = self.render()?.try_into()?;
        Ok(PatchElements::new(elements).try_into_datastar_event()?)
    }
}

pub async fn index(State(state): State<AppState>, ctx: WebProjectContext) -> Response {
    let Some(live) = state
        .dashboard
        .load(&state.pool, state.dashboard.scope(&ctx))
        .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let (database_backend, database_backend_class) = if cfg!(feature = "postgres") {
        ("PostgreSQL", "postgres")
    } else {
        ("SQLite", "sqlite")
    };
    HtmlTemplate(DashboardTemplate {
        live,
        ingest_base_url: crate::ingest_base_url(),
        database_backend,
        database_backend_class,
        ctx,
    })
    .into_response()
}

/// Datastar stream patching the live dashboard right away, then every
/// `LIVE_INTERVAL`, until the client leaves or the server shuts down
pub async fn live(
    State(state): State<AppState>,
    ctx: WebProjectContext,
    extensions: Extensions,
) -> Sse<impl Stream<Item = Result<DatastarEvent, BoxError>>> {
    let scope = state.dashboard.scope(&ctx);
    let mut ticks = tokio::time::interval(LIVE_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let updates = stream::unfold(
        (state.dashboard, state.pool, ticks),
        move |(dashboard, pool, mut ticks)| async move {
            loop {
                ticks.tick().await;
                if let Some(live) = dashboard.load(&pool, scope).await {
                    return Some((live.event(), (dashboard, pool, ticks)));
                }
            }
        },
    );

    let shutdown = match extensions.get_arc::<ShutdownSignal>() {
        Some(signal) => async move { signal.triggered().await }.boxed(),
        None => future::pending().boxed(),
    };
    Sse::new(updates.take_until(shutdown))
}
