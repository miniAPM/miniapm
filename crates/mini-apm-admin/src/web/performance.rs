use askama::Template;
use mini_apm::time;
use rama::http::service::web::extract::{Query, State};
use rama::http::service::web::response::IntoResponse;
use rama::http::{Response, StatusCode};
use serde::Deserialize;

use crate::template::HtmlTemplate;
use mini_apm::{DbPool, models::span};

use super::project_context::WebProjectContext;

#[derive(Template)]
#[template(path = "performance/index.html")]
pub struct RoutesTemplate {
    pub routes: Vec<span::RouteSummary>,
    pub total_count: i64,
    pub max_requests: i64,
    pub period: String,
    pub search: Option<String>,
    pub sort: String,
    pub ctx: WebProjectContext,
}

#[derive(Deserialize)]
pub struct RoutesQuery {
    pub period: Option<String>,
    pub search: Option<String>,
    pub sort: Option<String>,
}

pub async fn index(
    State(pool): State<DbPool>,
    ctx: WebProjectContext,
    Query(query): Query<RoutesQuery>,
) -> HtmlTemplate<RoutesTemplate> {
    let project_id = ctx.project_id();

    let period = query.period.unwrap_or_else(|| "24h".to_string());
    let sort = query.sort.unwrap_or_else(|| "requests".to_string());
    let search = query.search.filter(|s| !s.is_empty());

    let since = match period.as_str() {
        "1h" => time::hours_ago(1),
        "7d" => time::days_ago(7),
        "30d" => time::days_ago(30),
        _ => time::hours_ago(24),
    };

    let routes = span::routes_summary(&pool, project_id, since, search.as_deref(), &sort, 100)
        .await
        .inspect_err(|e| tracing::error!("Failed to load routes: {e:#}"))
        .unwrap_or_default();

    let total_count = span::routes_count(&pool, project_id, since, search.as_deref())
        .await
        .inspect_err(|e| tracing::error!("Failed to load total count: {e:#}"))
        .unwrap_or(0);

    let max_requests = routes.iter().map(|r| r.request_count).max().unwrap_or(1);

    HtmlTemplate(RoutesTemplate {
        routes,
        total_count,
        max_requests,
        period,
        search,
        sort,
        ctx,
    })
}

#[derive(Template)]
#[template(path = "performance/latency.html")]
pub struct LatencyTemplate {
    pub stats: Option<span::LatencyEstimate>,
    pub ctx: WebProjectContext,
}

pub async fn latency(State(pool): State<DbPool>, ctx: WebProjectContext) -> Response {
    let until = time::Stamp::now();
    let since = time::Stamp(until.0 - jiff::SignedDuration::from_hours(7 * 24));
    match span::estimate_web_latency(&pool, ctx.project_id(), since, until).await {
        Ok(stats) => HtmlTemplate(LatencyTemplate { stats, ctx }).into_response(),
        Err(error) => {
            tracing::error!("Failed to load web latency estimate: {error:#}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
