use super::{
    LatencyStats, ROUTE_FILTER, RouteRow, SPAN_COLUMNS, SPAN_UPSERT, SpanRow, TimeSeriesPoint,
    placeholders,
};
use crate::DbPool;
use crate::db;
use crate::time::Stamp;
use std::collections::HashMap;
use std::sync::LazyLock;

/// A root GET span is treated as a long-lived stream when at least 60 seconds
/// of recorded idle time covers 95% or more of its duration.
/// Kept inline with `COALESCE(..., FALSE)` so Postgres matches the partial
/// covering indexes without function-call overhead.
const LONG_LIVED_STREAM: &str = r"COALESCE(
    http_method = 'GET'
    AND duration_ms >= 60000
    AND CASE
        WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
        THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
        ELSE FALSE
    END,
    FALSE
)";

/// Table-qualified (`s.`) version of [`LONG_LIVED_STREAM`] for joins against `spans s`.
const LONG_LIVED_STREAM_S: &str = r"COALESCE(
    s.http_method = 'GET'
    AND s.duration_ms >= 60000
    AND CASE
        WHEN s.attributes_json->>'idle_ns' ~ '^[0-9]+$'
        THEN (s.attributes_json->>'idle_ns')::numeric >= s.duration_ms * 950000
        ELSE FALSE
    END,
    FALSE
)";

/// Matches the bounded partial covering indexes (`spans_nonstream_roots_project_happened`
/// and `spans_stream_roots_project_happened`). Keeps total variable-width INCLUDE
/// payload well below PostgreSQL's 2,704 B B-tree tuple limit.
const COMPACT_ROOT_TEXT: &str = r"octet_length(name) <= 1024
    AND (http_method IS NULL OR octet_length(http_method) <= 64)
    AND octet_length(trace_id) <= 128
    AND (root_span_type IS NULL OR octet_length(root_span_type) <= 32)";

/// Disjoint complement of [`COMPACT_ROOT_TEXT`], matching
/// `spans_oversized_roots_project_happened`. Always evaluates to TRUE or FALSE.
const OVERSIZED_ROOT_TEXT: &str = r"(
    octet_length(name) > 1024
    OR (http_method IS NOT NULL AND octet_length(http_method) > 64)
    OR octet_length(trace_id) > 128
    OR (root_span_type IS NOT NULL AND octet_length(root_span_type) > 32)
)";

pub async fn hourly_stats(
    pool: &DbPool,
    project_id: Option<i64>,
    hours: i64,
) -> anyhow::Result<Vec<TimeSeriesPoint>> {
    let rows: Vec<(String, i64, f64, i64)> = sqlx::query_as(
        r"
        SELECT
            to_char(b.hour, 'YYYY-MM-DD HH24:00'),
            COALESCE(SUM(r.requests), 0)::bigint,
            COALESCE(SUM(r.duration_ms) / NULLIF(SUM(r.timed), 0), 0),
            COALESCE(SUM(r.errors), 0)::bigint
        FROM hour_buckets($2, $3::int) AS b(hour)
        LEFT JOIN span_rollups r
            ON r.hour = b.hour AND ($1::bigint IS NULL OR r.project_id = $1)
        GROUP BY b.hour
        ORDER BY b.hour
        ",
    )
    .bind(project_id)
    .bind(Stamp::now())
    .bind(hours)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(hour, count, avg_ms, error_count)| TimeSeriesPoint {
            hour,
            count,
            avg_ms,
            error_count,
        })
        .collect())
}

/// Root spans since `since`: whole hours from the rollups, the partial hour
/// `since` falls in from the spans themselves
pub async fn count_since(
    pool: &DbPool,
    project_id: Option<i64>,
    since: Stamp,
) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT
            (SELECT COALESCE(SUM(requests), 0)::bigint FROM span_rollups
              WHERE hour > date_trunc('hour', $2, 'UTC')
                AND ($1::bigint IS NULL OR project_id = $1))
          + (SELECT COUNT(*) FROM spans
              WHERE parent_span_id IS NULL
                AND ($1::bigint IS NULL OR project_id = $1)
                AND happened_at >= $2
                AND happened_at < date_trunc('hour', $2, 'UTC') + interval '1 hour')",
    )
    .bind(project_id)
    .bind(since)
    .fetch_one(pool)
    .await?)
}

/// The unique key a resent span is matched on, which on a table partitioned
/// by `happened_at` has to include it
pub(super) const SPAN_KEY: &[&str] = &["trace_id", "span_id", "happened_at"];

/// One statement for the whole batch: each column arrives as an array and
/// `unnest` turns them back into rows. A span repeated in the batch keeps its
/// last copy, as `ON CONFLICT` may not touch the same row twice.
static INSERT_SPANS: LazyLock<String> = LazyLock::new(|| {
    let columns = SPAN_COLUMNS.join(", ");
    let values = SPAN_COLUMNS
        .map(|c| match c {
            "attributes_json" | "events_json" | "resource_attributes_json" => format!("{c}::jsonb"),
            _ => c.to_string(),
        })
        .join(", ");
    let arrays = placeholders(2, SPAN_COLUMNS.len());
    format!(
        "INSERT INTO spans (project_id, {columns})
         SELECT DISTINCT ON (trace_id, span_id) $1, {values}
         FROM unnest({arrays}) WITH ORDINALITY AS r({columns}, ord)
         ORDER BY trace_id, span_id, ord DESC
         {}",
        *SPAN_UPSERT
    )
});

fn column<'r, 'a, T>(rows: &'r [SpanRow<'a>], field: impl Fn(&'r SpanRow<'a>) -> T) -> Vec<T> {
    rows.iter().map(field).collect()
}

pub(super) async fn insert_spans(
    pool: &DbPool,
    project_id: Option<i64>,
    rows: Vec<SpanRow<'_>>,
) -> anyhow::Result<()> {
    let rows = rows.as_slice();
    sqlx::query(sqlx::AssertSqlSafe(INSERT_SPANS.as_str()))
        .bind(project_id)
        .bind(column(rows, |r| r.trace_id.as_ref()))
        .bind(column(rows, |r| r.span_id.as_ref()))
        .bind(column(rows, |r| r.parent_span_id.as_deref()))
        .bind(column(rows, |r| r.start_time_unix_nano))
        .bind(column(rows, |r| r.end_time_unix_nano))
        .bind(column(rows, |r| r.duration_ms))
        .bind(column(rows, |r| r.name))
        .bind(column(rows, |r| r.kind))
        .bind(column(rows, |r| r.status_code))
        .bind(column(rows, |r| r.status_message))
        .bind(column(rows, |r| r.span_category))
        .bind(column(rows, |r| r.root_span_type))
        .bind(column(rows, |r| r.service_name.as_deref()))
        .bind(column(rows, |r| r.http_method.as_deref()))
        .bind(column(rows, |r| r.http_url.as_deref()))
        .bind(column(rows, |r| r.http_status_code))
        .bind(column(rows, |r| r.db_system.as_deref()))
        .bind(column(rows, |r| r.db_statement.as_deref()))
        .bind(column(rows, |r| r.db_operation.as_deref()))
        .bind(column(rows, |r| r.messaging_system.as_deref()))
        .bind(column(rows, |r| r.messaging_operation.as_deref()))
        .bind(column(rows, |r| r.request_id.as_deref()))
        .bind(column(rows, |r| r.attributes_json.as_str()))
        .bind(column(rows, |r| r.events_json.as_deref()))
        .bind(column(rows, |r| r.resource_attributes_json.as_ref()))
        .bind(column(rows, |r| r.happened_at))
        .execute(pool)
        .await?;
    Ok(())
}

/// A duration as whole ms, rounded half away from zero as `percentile_ms` does
fn ms(duration: Option<f64>) -> i64 {
    duration.map_or(0, super::round_i64)
}

/// Average and nearest-rank p95/p99 of non-stream root span durations since `since`
pub async fn latency_stats_since(
    pool: &DbPool,
    project_id: Option<i64>,
    since: Stamp,
) -> anyhow::Result<LatencyStats> {
    let (avg, p95, p99): (Option<f64>, Option<f64>, Option<f64>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH oversized_ids AS MATERIALIZED (
                SELECT id, happened_at
                FROM spans
                WHERE parent_span_id IS NULL
                  AND happened_at >= $1
                  AND ($2 IS NULL OR project_id = $2)
                  AND {OVERSIZED_ROOT_TEXT}
            ),
            samples AS (
                SELECT duration_ms
                FROM spans
                WHERE parent_span_id IS NULL
                  AND happened_at >= $1
                  AND ($2 IS NULL OR project_id = $2)
                  AND {COMPACT_ROOT_TEXT}
                  AND NOT {LONG_LIVED_STREAM}
                UNION ALL
                SELECT s.duration_ms
                FROM oversized_ids o
                JOIN spans s ON s.id = o.id AND s.happened_at = o.happened_at
                WHERE NOT {LONG_LIVED_STREAM_S}
            )
            SELECT AVG(duration_ms),
                   percentile_disc(0.95) WITHIN GROUP (ORDER BY duration_ms),
                   percentile_disc(0.99) WITHIN GROUP (ORDER BY duration_ms)
            FROM samples"
        )))
        .bind(since)
        .bind(project_id)
        .fetch_one(pool)
        .await?;
    Ok(LatencyStats {
        avg_ms: ms(avg),
        p95_ms: ms(p95),
        p99_ms: ms(p99),
    })
}

/// SQL returning timed non-stream web root durations in `[since, until)` for
/// project `$1` (or all projects when `$1 IS NULL`).
pub(super) fn web_latency_durations_sql() -> String {
    format!(
        "WITH oversized_ids AS MATERIALIZED (
            SELECT id, happened_at
            FROM spans
            WHERE parent_span_id IS NULL
              AND ($1 IS NULL OR project_id = $1)
              AND happened_at >= $2 AND happened_at < $3
              AND {OVERSIZED_ROOT_TEXT}
        )
        SELECT duration_ms
        FROM spans
        WHERE parent_span_id IS NULL AND root_span_type = 'web'
          AND duration_ms IS NOT NULL
          AND ($1 IS NULL OR project_id = $1)
          AND happened_at >= $2 AND happened_at < $3
          AND {COMPACT_ROOT_TEXT}
          AND NOT {LONG_LIVED_STREAM}
        UNION ALL
        SELECT s.duration_ms
        FROM oversized_ids o
        JOIN spans s ON s.id = o.id AND s.happened_at = o.happened_at
        WHERE s.root_span_type = 'web'
          AND s.duration_ms IS NOT NULL
          AND NOT {LONG_LIVED_STREAM_S}"
    )
}

/// Route summary rows backed by compact Index Only Scans (`spans_nonstream_roots_*`
/// and `spans_stream_roots_*`) plus a fixed-width PK fallback for oversized rows.
pub(super) async fn route_summary_rows(
    pool: &DbPool,
    project_id: Option<i64>,
    since: Stamp,
    search: Option<&str>,
    limit: i64,
) -> anyhow::Result<Vec<RouteRow>> {
    let sql = format!(
        r"
        WITH oversized_ids AS MATERIALIZED (
            SELECT id, happened_at
            FROM spans
            WHERE parent_span_id IS NULL
              AND ($1 IS NULL OR project_id = $1)
              AND happened_at >= $2
              AND {OVERSIZED_ROOT_TEXT}
        ),
        combined AS (
            SELECT
                name AS path,
                COALESCE(http_method, 'GET') AS method,
                COUNT(*) AS request_count,
                CAST(0 AS BIGINT) AS stream_count,
                COUNT(duration_ms) AS timed_count,
                COALESCE(SUM(duration_ms), 0.0) AS sum_ms,
                MAX(duration_ms) AS max_ms,
                MIN(duration_ms) AS min_ms,
                SUM(CASE WHEN status_code = 2 OR http_status_code >= 500 THEN 1 ELSE 0 END) AS error_count
            FROM spans
            {ROUTE_FILTER}
              AND {COMPACT_ROOT_TEXT}
              AND NOT {LONG_LIVED_STREAM}
            GROUP BY name, COALESCE(http_method, 'GET')
            UNION ALL
            SELECT
                name AS path,
                COALESCE(http_method, 'GET') AS method,
                COUNT(*) AS request_count,
                COUNT(*) AS stream_count,
                CAST(0 AS BIGINT) AS timed_count,
                CAST(0.0 AS DOUBLE PRECISION) AS sum_ms,
                CAST(NULL AS DOUBLE PRECISION) AS max_ms,
                CAST(NULL AS DOUBLE PRECISION) AS min_ms,
                SUM(CASE WHEN status_code = 2 OR http_status_code >= 500 THEN 1 ELSE 0 END) AS error_count
            FROM spans
            {ROUTE_FILTER}
              AND {COMPACT_ROOT_TEXT}
              AND {LONG_LIVED_STREAM}
            GROUP BY name, COALESCE(http_method, 'GET')
            UNION ALL
            SELECT
                s.name AS path,
                COALESCE(s.http_method, 'GET') AS method,
                COUNT(*) AS request_count,
                SUM(CASE WHEN {LONG_LIVED_STREAM_S} THEN 1 ELSE 0 END) AS stream_count,
                COUNT(s.duration_ms) FILTER (WHERE NOT {LONG_LIVED_STREAM_S}) AS timed_count,
                COALESCE(SUM(s.duration_ms) FILTER (WHERE NOT {LONG_LIVED_STREAM_S}), 0.0) AS sum_ms,
                MAX(s.duration_ms) FILTER (WHERE NOT {LONG_LIVED_STREAM_S}) AS max_ms,
                MIN(s.duration_ms) FILTER (WHERE NOT {LONG_LIVED_STREAM_S}) AS min_ms,
                SUM(CASE WHEN s.status_code = 2 OR s.http_status_code >= 500 THEN 1 ELSE 0 END) AS error_count
            FROM oversized_ids o
            JOIN spans s ON s.id = o.id AND s.happened_at = o.happened_at
            WHERE s.root_span_type = 'web'
              AND ($3 IS NULL OR LOWER(s.name) LIKE '%' || LOWER($3) || '%' OR LOWER(s.http_url) LIKE '%' || LOWER($3) || '%')
            GROUP BY s.name, COALESCE(s.http_method, 'GET')
        )
        SELECT
            path,
            method,
            CAST(SUM(request_count) AS BIGINT) AS request_count,
            CAST(SUM(stream_count) AS BIGINT) AS stream_count,
            COALESCE(SUM(sum_ms) / NULLIF(SUM(timed_count), 0), 0.0) AS avg_ms,
            COALESCE(MAX(max_ms), 0.0) AS max_ms,
            COALESCE(MIN(min_ms), 0.0) AS min_ms,
            CAST(SUM(error_count) AS BIGINT) AS error_count,
            COUNT(*) OVER () AS total_routes
        FROM combined
        GROUP BY path, method
        ORDER BY request_count DESC
        LIMIT $4
        "
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(since)
        .bind(search)
        .bind(limit)
        .fetch_all(pool)
        .await?)
}

/// SQL computing per-route DB latency/count averages.
/// Kept as a separate `db` CTE rather than joining `DISTINCT trace_id FROM roots`
/// inside `db`: Postgres satisfies `db` in one Index Only Scan of
/// `spans_db_project_happened` (`INCLUDE (duration_ms)`) + Hash Join (~170 ms on
/// 800k DB spans), whereas joining `roots` inside `db` triggers a 100k-iteration
/// Nested Loop on `spans_trace_id_span_id_happened_at_key` (>10 s on `/performance`).
pub(super) fn route_db_stats_sql(in_paths: &str) -> String {
    format!(
        "WITH oversized_ids AS MATERIALIZED (
            SELECT id, happened_at
            FROM spans
            WHERE parent_span_id IS NULL
              AND ($1 IS NULL OR project_id = $1)
              AND happened_at >= $2
              AND {OVERSIZED_ROOT_TEXT}
        ),
        roots AS (
            SELECT trace_id, name AS path
            FROM spans
            WHERE parent_span_id IS NULL
              AND ($1 IS NULL OR project_id = $1)
              AND happened_at >= $2
              AND {COMPACT_ROOT_TEXT}
              AND NOT {LONG_LIVED_STREAM}
              AND name {in_paths}
            UNION ALL
            SELECT s.trace_id, s.name AS path
            FROM oversized_ids o
            JOIN spans s ON s.id = o.id AND s.happened_at = o.happened_at
            WHERE NOT {LONG_LIVED_STREAM_S}
              AND s.name {in_paths}
        ),
        db AS (
            SELECT trace_id, SUM(duration_ms) AS db_ms, COUNT(*) AS db_count
            FROM spans
            WHERE span_category = 'db'
              AND ($1 IS NULL OR project_id = $1)
              AND happened_at >= $4
            GROUP BY trace_id
        )
        SELECT r.path, COALESCE(AVG(db.db_ms), 0.0), AVG(CAST(db.db_count AS DOUBLE PRECISION))
        FROM roots r
        JOIN db ON db.trace_id = r.trace_id
        GROUP BY r.path"
    )
}

/// Nearest-rank p95 and p99 of non-stream root spans for each route in `paths`
pub(super) async fn route_percentiles(
    pool: &DbPool,
    project_id: Option<i64>,
    since: Stamp,
    paths: &[&str],
) -> anyhow::Result<HashMap<String, (i64, i64)>> {
    let in_paths = db::in_text_list(3);
    let rows: Vec<(String, Option<f64>, Option<f64>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH oversized_ids AS MATERIALIZED (
                SELECT id, happened_at
                FROM spans
                WHERE parent_span_id IS NULL
                  AND ($1 IS NULL OR project_id = $1)
                  AND happened_at >= $2
                  AND {OVERSIZED_ROOT_TEXT}
            ),
            samples AS (
                SELECT name, duration_ms
                FROM spans
                WHERE parent_span_id IS NULL
                  AND ($1 IS NULL OR project_id = $1)
                  AND happened_at >= $2
                  AND {COMPACT_ROOT_TEXT}
                  AND NOT {LONG_LIVED_STREAM}
                  AND name {in_paths}
                UNION ALL
                SELECT s.name, s.duration_ms
                FROM oversized_ids o
                JOIN spans s ON s.id = o.id AND s.happened_at = o.happened_at
                WHERE NOT {LONG_LIVED_STREAM_S}
                  AND s.name {in_paths}
            )
            SELECT name,
                   percentile_disc(0.95) WITHIN GROUP (ORDER BY duration_ms),
                   percentile_disc(0.99) WITHIN GROUP (ORDER BY duration_ms)
            FROM samples
            GROUP BY name"
        )))
        .bind(project_id)
        .bind(since)
        .bind(db::text_list(paths))
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(path, p95, p99)| (path, (ms(p95), ms(p99))))
        .collect())
}
