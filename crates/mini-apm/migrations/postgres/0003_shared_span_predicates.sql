-- A root GET span is a long-lived stream when recorded idle time covers 95%
-- of at least a minute
CREATE FUNCTION idle_stream(http_method text, duration_ms double precision, attributes jsonb)
RETURNS boolean
LANGUAGE sql IMMUTABLE
RETURN COALESCE(
    http_method = 'GET'
    AND duration_ms >= 60000
    AND CASE WHEN attributes->>'idle_ns' ~ '^[0-9]+$'
             THEN (attributes->>'idle_ns')::numeric >= duration_ms * 950000 END,
    FALSE
);

-- Whether a root span's text fits the covering indexes, well under the
-- B-tree tuple limit
CREATE FUNCTION compact_root(name text, http_method text, trace_id text, root_span_type text)
RETURNS boolean
LANGUAGE sql IMMUTABLE
RETURN octet_length(name) <= 1024
   AND octet_length(trace_id) <= 128
   AND COALESCE(octet_length(http_method) <= 64, TRUE)
   AND COALESCE(octet_length(root_span_type) <= 32, TRUE);

DROP INDEX spans_nonstream_roots_project_happened;
DROP INDEX spans_stream_roots_project_happened;
DROP INDEX spans_oversized_roots_project_happened;
DROP INDEX spans_db_project_happened;
ALTER INDEX spans_roots_project_happened RENAME TO spans_roots_project;

-- DB spans of any project, as a trace crosses services
CREATE INDEX spans_db ON spans (happened_at) INCLUDE (trace_id, duration_ms)
    WHERE span_category = 'db';

-- Root span queries read compact rows from these covering indexes and the
-- rare oversized ones through spans_oversized_roots
CREATE INDEX spans_compact_roots ON spans (project_id, happened_at DESC)
    INCLUDE (root_span_type, name, http_method, duration_ms, status_code, http_status_code, trace_id)
    WHERE parent_span_id IS NULL
      AND compact_root(name, http_method, trace_id, root_span_type)
      AND NOT idle_stream(http_method, duration_ms, attributes_json);
CREATE INDEX spans_compact_streams ON spans (project_id, happened_at DESC)
    INCLUDE (root_span_type, name, http_method, status_code, http_status_code)
    WHERE parent_span_id IS NULL
      AND compact_root(name, http_method, trace_id, root_span_type)
      AND idle_stream(http_method, duration_ms, attributes_json);
CREATE INDEX spans_oversized_roots ON spans (project_id, happened_at DESC)
    WHERE parent_span_id IS NULL
      AND NOT compact_root(name, http_method, trace_id, root_span_type);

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
                       count(duration_ms) FILTER (WHERE NOT idle_stream(http_method, duration_ms, attributes_json)) AS timed,
                       coalesce(sum(duration_ms) FILTER (WHERE NOT idle_stream(http_method, duration_ms, attributes_json)), 0) AS duration_ms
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
               count(duration_ms) FILTER (WHERE NOT idle_stream(http_method, duration_ms, attributes_json)),
               coalesce(sum(duration_ms) FILTER (WHERE NOT idle_stream(http_method, duration_ms, attributes_json)), 0)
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
