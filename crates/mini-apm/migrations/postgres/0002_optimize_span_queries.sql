-- Optimize PostgreSQL dashboard, routes, and traces queries on partitioned spans.

-- Covering partial index for compact non-stream root span queries (latency
-- stats, routes summary, route percentiles, route DB stats, web latency).
-- All variable-width INCLUDE columns are bounded in the partial predicate
-- (<= 1,248 B text total, well below PostgreSQL's 2,704 B B-tree tuple limit),
-- while any oversized root span is indexed by spans_oversized_roots_project_happened
-- so large OTLP span names never fail migration or batch ingestion.
-- On existing deployments, db::postgres::ensure_span_indexes_online builds and
-- attaches partition indexes with CREATE INDEX CONCURRENTLY before this
-- migration runs, making these IF NOT EXISTS statements instant no-ops.
CREATE INDEX IF NOT EXISTS spans_nonstream_roots_project_happened
    ON spans (project_id, happened_at DESC)
    INCLUDE (root_span_type, name, http_method, duration_ms, status_code, http_status_code, trace_id)
    WHERE parent_span_id IS NULL
      AND octet_length(name) <= 1024
      AND (http_method IS NULL OR octet_length(http_method) <= 64)
      AND octet_length(trace_id) <= 128
      AND (root_span_type IS NULL OR octet_length(root_span_type) <= 32)
      AND NOT COALESCE(
          http_method = 'GET'
          AND duration_ms >= 60000
          AND CASE
              WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
              THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
              ELSE FALSE
          END,
          FALSE
      );

-- Covering partial index for compact long-lived stream root spans so routes
-- summary counts streams via Index Only Scan without touching non-stream rows.
CREATE INDEX IF NOT EXISTS spans_stream_roots_project_happened
    ON spans (project_id, happened_at DESC)
    INCLUDE (root_span_type, name, http_method, status_code, http_status_code)
    WHERE parent_span_id IS NULL
      AND octet_length(name) <= 1024
      AND (http_method IS NULL OR octet_length(http_method) <= 64)
      AND octet_length(trace_id) <= 128
      AND (root_span_type IS NULL OR octet_length(root_span_type) <= 32)
      AND COALESCE(
          http_method = 'GET'
          AND duration_ms >= 60000
          AND CASE
              WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
              THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
              ELSE FALSE
          END,
          FALSE
      );

-- Fixed-width partial index capturing root spans excluded from the compact
-- covering indexes above (oversized name/http_method/trace_id/root_span_type).
-- Empty (8 KB) on normal workloads; INCLUDE (id) lets queries prove zero
-- oversized rows via Index Only Scan and join back via spans_pkey when present.
CREATE INDEX IF NOT EXISTS spans_oversized_roots_project_happened
    ON spans (project_id, happened_at DESC)
    INCLUDE (id)
    WHERE parent_span_id IS NULL
      AND (
          octet_length(name) > 1024
          OR (http_method IS NOT NULL AND octet_length(http_method) > 64)
          OR octet_length(trace_id) > 128
          OR (root_span_type IS NOT NULL AND octet_length(root_span_type) > 32)
      );

-- Narrow partial index for project-scoped root trace listing and counts.
CREATE INDEX IF NOT EXISTS spans_roots_project_happened
    ON spans (project_id, happened_at DESC)
    WHERE parent_span_id IS NULL;

-- Covering partial index for route_db_stats partition-pruned DB span rollups.
CREATE INDEX IF NOT EXISTS spans_db_project_happened
    ON spans (project_id, happened_at, trace_id)
    INCLUDE (duration_ms)
    WHERE span_category = 'db';

-- Partial indexes for slow_traces and duration-sorted trace listing.
CREATE INDEX IF NOT EXISTS spans_roots_project_duration
    ON spans (project_id, duration_ms DESC, happened_at DESC)
    WHERE parent_span_id IS NULL;

CREATE INDEX IF NOT EXISTS spans_roots_duration
    ON spans (duration_ms DESC, happened_at DESC)
    WHERE parent_span_id IS NULL;

-- Block concurrent span writes only for the trigger cutover + stream-only
-- rollup backfill (the six indexes above are pre-built online via
-- CREATE INDEX CONCURRENTLY on upgrades).
LOCK TABLE spans IN SHARE MODE;

-- Exclude long-lived GET streams (>= 60s with >= 95% recorded idle time) from
-- rollup latency totals while keeping them in request and error counts, so
-- hourly_stats can read span_rollups directly.
CREATE OR REPLACE FUNCTION roll_up_spans()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM 1
           FROM span_rollups r
           JOIN (SELECT DISTINCT project_id, date_trunc('hour', happened_at, 'UTC') AS hour
                   FROM old_spans WHERE parent_span_id IS NULL) g
             ON r.project_id IS NOT DISTINCT FROM g.project_id AND r.hour = g.hour
          ORDER BY r.project_id, r.hour
            FOR UPDATE OF r;
        UPDATE span_rollups r
           SET requests = r.requests - g.requests,
               errors = r.errors - g.errors,
               timed = r.timed - g.timed,
               duration_ms = r.duration_ms - g.duration_ms
          FROM (SELECT project_id, date_trunc('hour', happened_at, 'UTC') AS hour,
                       count(*) AS requests,
                       count(*) FILTER (WHERE status_code = 2 OR http_status_code >= 500) AS errors,
                       count(duration_ms) FILTER (
                           WHERE NOT COALESCE(
                               http_method = 'GET'
                               AND duration_ms >= 60000
                               AND CASE
                                   WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
                                   THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
                                   ELSE FALSE
                               END,
                               FALSE
                           )
                       ) AS timed,
                       coalesce(sum(duration_ms) FILTER (
                           WHERE NOT COALESCE(
                               http_method = 'GET'
                               AND duration_ms >= 60000
                               AND CASE
                                   WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
                                   THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
                                   ELSE FALSE
                               END,
                               FALSE
                           )
                       ), 0) AS duration_ms
                  FROM old_spans
                 WHERE parent_span_id IS NULL
                 GROUP BY 1, 2) g
         WHERE r.project_id IS NOT DISTINCT FROM g.project_id AND r.hour = g.hour;
    END IF;

    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        INSERT INTO span_rollups AS r (project_id, hour, requests, errors, timed, duration_ms)
        SELECT project_id, date_trunc('hour', happened_at, 'UTC'),
               count(*),
               count(*) FILTER (WHERE status_code = 2 OR http_status_code >= 500),
               count(duration_ms) FILTER (
                   WHERE NOT COALESCE(
                       http_method = 'GET'
                       AND duration_ms >= 60000
                       AND CASE
                           WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
                           THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
                           ELSE FALSE
                       END,
                       FALSE
                   )
               ),
               coalesce(sum(duration_ms) FILTER (
                   WHERE NOT COALESCE(
                       http_method = 'GET'
                       AND duration_ms >= 60000
                       AND CASE
                           WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
                           THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
                           ELSE FALSE
                       END,
                       FALSE
                   )
               ), 0)
          FROM new_spans
         WHERE parent_span_id IS NULL
         GROUP BY 1, 2
         ORDER BY 1, 2
        ON CONFLICT (project_id, hour) DO UPDATE
           SET requests = r.requests + excluded.requests,
               errors = r.errors + excluded.errors,
               timed = r.timed + excluded.timed,
               duration_ms = r.duration_ms + excluded.duration_ms;
    END IF;

    RETURN NULL;
END
$$;

-- Recompute existing rollup buckets that include long-lived streams so they
-- match the updated trigger without rewriting unaffected buckets.
WITH affected AS (
    SELECT DISTINCT project_id, date_trunc('hour', happened_at, 'UTC') AS hour
      FROM spans
     WHERE parent_span_id IS NULL
       AND octet_length(name) <= 1024
       AND (http_method IS NULL OR octet_length(http_method) <= 64)
       AND octet_length(trace_id) <= 128
       AND (root_span_type IS NULL OR octet_length(root_span_type) <= 32)
       AND COALESCE(
           http_method = 'GET'
           AND duration_ms >= 60000
           AND CASE
               WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$'
               THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000
               ELSE FALSE
           END,
           FALSE
       )
    UNION
    SELECT DISTINCT s.project_id, date_trunc('hour', s.happened_at, 'UTC') AS hour
      FROM (
          SELECT id, happened_at
            FROM spans
           WHERE parent_span_id IS NULL
             AND (
                 octet_length(name) > 1024
                 OR (http_method IS NOT NULL AND octet_length(http_method) > 64)
                 OR octet_length(trace_id) > 128
                 OR (root_span_type IS NOT NULL AND octet_length(root_span_type) > 32)
             )
      ) o
      JOIN spans s ON s.id = o.id AND s.happened_at = o.happened_at
     WHERE s.parent_span_id IS NULL
       AND COALESCE(
           s.http_method = 'GET'
           AND s.duration_ms >= 60000
           AND CASE
               WHEN s.attributes_json->>'idle_ns' ~ '^[0-9]+$'
               THEN (s.attributes_json->>'idle_ns')::numeric >= s.duration_ms * 950000
               ELSE FALSE
           END,
           FALSE
       )
),
recomputed AS (
    SELECT a.project_id,
           a.hour,
           count(s.duration_ms) FILTER (
               WHERE NOT COALESCE(
                   s.http_method = 'GET'
                   AND s.duration_ms >= 60000
                   AND CASE
                       WHEN s.attributes_json->>'idle_ns' ~ '^[0-9]+$'
                       THEN (s.attributes_json->>'idle_ns')::numeric >= s.duration_ms * 950000
                       ELSE FALSE
                   END,
                   FALSE
               )
           ) AS timed,
           coalesce(sum(s.duration_ms) FILTER (
               WHERE NOT COALESCE(
                   s.http_method = 'GET'
                   AND s.duration_ms >= 60000
                   AND CASE
                       WHEN s.attributes_json->>'idle_ns' ~ '^[0-9]+$'
                       THEN (s.attributes_json->>'idle_ns')::numeric >= s.duration_ms * 950000
                       ELSE FALSE
                   END,
                   FALSE
               )
           ), 0) AS duration_ms
      FROM affected a
      LEFT JOIN spans s
        ON s.parent_span_id IS NULL
       AND s.project_id IS NOT DISTINCT FROM a.project_id
       AND s.happened_at >= a.hour
       AND s.happened_at < a.hour + interval '1 hour'
     GROUP BY a.project_id, a.hour
)
UPDATE span_rollups r
   SET timed = c.timed,
       duration_ms = c.duration_ms
  FROM recomputed c
 WHERE r.project_id IS NOT DISTINCT FROM c.project_id
   AND r.hour = c.hour;
