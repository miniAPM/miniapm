use super::*;

#[test]
fn sql_normalization_groups_queries_that_differ_only_in_literals() {
    for (sql, expected) in [
        (
            "SELECT * FROM users WHERE name = 'John'",
            "SELECT * FROM users WHERE name = ?",
        ),
        (
            "SELECT * FROM users WHERE id = 123",
            "SELECT * FROM users WHERE id = ?",
        ),
        (
            "SELECT * FROM orders WHERE user_id = 42 AND status = 'pending'",
            "SELECT * FROM orders WHERE user_id = ? AND status = ?",
        ),
        (
            "SELECT * FROM users WHERE id IN (1, 2, 3)",
            "SELECT * FROM users WHERE id IN (?, ?, ?)",
        ),
        (
            "SELECT 'O''Reilly', 3.14 FROM users2 WHERE id=42",
            "SELECT ?, ? FROM users2 WHERE id=?",
        ),
        (
            " SELECT  *\n FROM users WHERE name = \"Jane\" ",
            "SELECT * FROM users WHERE name = ?",
        ),
    ] {
        assert_eq!(normalize_sql(sql), expected, "{sql}");
        assert_eq!(
            normalize_sql(expected),
            expected,
            "normalization is idempotent"
        );
    }
}

#[test]
fn trace_names_resolve_http_paths_with_span_name_fallbacks() {
    for (name, method, url, expected) in [
        (
            "request",
            Some("GET"),
            Some("https://example.com/users"),
            "GET /users",
        ),
        ("request", Some("GET"), Some("/orders"), "GET /orders"),
        ("POST /api/items", Some("POST"), None, "POST /api/items"),
        (
            "GET /fallback",
            Some("GET"),
            Some("https://example.com"),
            "GET /fallback",
        ),
        (
            "custom-operation",
            Some("GET"),
            None,
            "GET custom-operation",
        ),
        (
            "OrderMailer.confirmation_email",
            None,
            None,
            "OrderMailer.confirmation_email",
        ),
    ] {
        let trace = TraceSummary {
            trace_id: "trace".into(),
            root_span_name: name.into(),
            root_span_type: None,
            duration_ms: 100.0,
            span_count: 1,
            status_code: 1,
            service_name: None,
            http_method: method.map(str::to_string),
            http_url: url.map(str::to_string),
            http_status_code: None,
            happened_at: Stamp(Timestamp::UNIX_EPOCH),
        };
        assert_eq!(trace.display_name(), expected, "{name}: {url:?}");
    }
}

#[test]
fn classification_respects_attribute_precedence_and_name_fallbacks() {
    use SpanCategory::*;
    for (name, kind, attributes, expected) in [
        ("SELECT users", 0, vec![("db.system", "postgresql")], Db),
        ("search", 0, vec![("db.system", "elasticsearch")], Search),
        ("search", 0, vec![("db.system", "opensearch")], Search),
        // Database attributes take priority even if HTTP attributes/kind are present.
        (
            "HTTP GET",
            3,
            vec![("db.statement", "SELECT 1"), ("http.method", "GET")],
            Db,
        ),
        ("GET /users", 2, vec![("http.method", "GET")], HttpServer),
        (
            "GET /users",
            2,
            vec![("http.request.method", "GET")],
            HttpServer,
        ),
        (
            "HTTP GET",
            3,
            vec![("http.url", "https://example.com")],
            HttpClient,
        ),
        (
            "HTTP GET",
            3,
            vec![("url.full", "https://example.com")],
            HttpClient,
        ),
        ("send", 0, vec![("messaging.system", "sidekiq")], Job),
        ("consume", 5, vec![], Job),
        ("produce", 4, vec![], Job),
        ("MyJob.perform", 0, vec![], Job),
        ("rake db:migrate", 0, vec![], Command),
        ("rake:db:migrate", 0, vec![], Command),
        ("thor:generate:model", 0, vec![], Command),
        ("render_template users/index.html.erb", 0, vec![], View),
        ("render_partial _header.html.erb", 0, vec![], View),
        ("work", 0, vec![], Internal),
    ] {
        let attributes = attributes
            .into_iter()
            .map(|(k, v)| (k, Cow::Borrowed(v)))
            .collect();
        assert_eq!(
            SpanCategory::from_attributes(name, kind, &attributes),
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn batches_are_atomic_and_resent_spans_update_in_place() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    crate::db::reject_inserts(&pool, "spans", "name", "poison").await?;
    let batch = |spans: &[(u32, &str)]| -> serde_json::Result<OtlpTraceRequest> {
        let spans: Vec<_> = spans
            .iter()
            .map(|(i, name)| {
                serde_json::json!({
                    "traceId": "0af7651916cd43dd8448eb211c80319c",
                    "spanId": format!("{i:016x}"),
                    "name": name,
                    "startTimeUnixNano": 1_000_000_000,
                    "endTimeUnixNano": 2_000_000_000,
                    "events": [{"name": "exception", "attributes": [
                        {"key": "exception.type", "value": {"stringValue": format!("{name}Error")}}
                    ]}],
                })
            })
            .collect();
        serde_json::from_value(
            serde_json::json!({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}),
        )
    };

    let mut ids = Vec::new();
    for (names, inserted, spans, errors) in [
        (&[(0, "ok"), (1, "poison")][..], None, 0, 0),
        (&[(0, "ok"), (1, "fine")][..], Some(2), 2, 2),
        (&[(0, "ok"), (1, "renamed")][..], Some(2), 2, 3),
        (&[(1, "first"), (1, "last")][..], Some(2), 2, 5),
    ] {
        assert_eq!(
            insert_otlp_batch(&pool, &batch(names)?, None).await.ok(),
            inserted,
            "{names:?}"
        );
        for (query, expected) in [
            ("SELECT COUNT(*) FROM spans", spans),
            ("SELECT COUNT(*) FROM errors", errors),
        ] {
            let count: i64 = sqlx::query_scalar(query).fetch_one(&pool).await?;
            assert_eq!(count, expected, "{query} after {names:?}");
        }
        ids.push(
            sqlx::query_scalar::<_, i64>("SELECT id FROM spans ORDER BY span_id")
                .fetch_all(&pool)
                .await?,
        );
    }
    assert_eq!(
        (&ids[2], &ids[3]),
        (&ids[1], &ids[1]),
        "resent spans keep their ids"
    );
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM spans ORDER BY span_id")
        .fetch_all(&pool)
        .await?;
    assert_eq!(names, ["ok", "last"]);
    Ok(())
}

async fn insert_span(
    pool: &DbPool,
    id: usize,
    parent: Option<&str>,
    duration_ms: f64,
    status_code: i32,
    at: Stamp,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO spans (trace_id, span_id, parent_span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, status_code, span_category, root_span_type,
            happened_at)
         VALUES ('trace', $1, $2, 0, 1, $3, 'GET /', $4, 'http_server',
            CASE WHEN $2 IS NULL THEN 'web' END, $5)",
    )
    .bind(format!("{id:016x}"))
    .bind(parent)
    .bind(duration_ms)
    .bind(status_code)
    .bind(at)
    .execute(pool)
    .await?;
    Ok(())
}

async fn insert_route_sample(
    pool: &DbPool,
    id: usize,
    duration_ms: f64,
    long_idle_get: bool,
) -> sqlx::Result<()> {
    let query = if long_idle_get {
        "INSERT INTO spans (trace_id, span_id, start_time_unix_nano, end_time_unix_nano,
            duration_ms, name, http_method, span_category, root_span_type, attributes_json,
            happened_at)
         VALUES ('mcp-trace', $1, 0, 1, $2, 'GET /mcp', 'GET', 'http_server', 'web',
            '{\"idle_ns\":\"4981533304459\",\"busy_ns\":\"3043635\"}', $3)"
    } else {
        "INSERT INTO spans (trace_id, span_id, start_time_unix_nano, end_time_unix_nano,
            duration_ms, name, http_method, span_category, root_span_type, attributes_json,
            happened_at)
         VALUES ('mcp-trace', $1, 0, 1, $2, 'GET /mcp', 'GET', 'http_server', 'web', '{}', $3)"
    };
    sqlx::query(query)
        .bind(format!("{id:016x}"))
        .bind(duration_ms)
        .bind(Stamp::now())
        .execute(pool)
        .await?;
    Ok(())
}

#[tokio::test]
async fn hourly_stats_bucket_root_spans_inside_the_window() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    for (i, (hours, duration_ms, status_code, parent)) in [
        (0, 10.0, 0, None),
        (2, 20.0, 0, None),
        (2, 30.0, 2, None),
        (2, 99.0, 0, Some("0000000000000001")),
        (30, 99.0, 0, None),
    ]
    .into_iter()
    .enumerate()
    {
        let at = crate::time::hours_ago(hours);
        insert_span(&pool, i, parent, duration_ms, status_code, at).await?;
    }
    let label = |hours| crate::time::hours_ago(hours).hour_label();
    let by_hour = |points: &[TimeSeriesPoint]| -> HashMap<_, _> {
        points
            .iter()
            .map(|p| (p.hour.clone(), (p.count, p.avg_ms, p.error_count)))
            .collect()
    };

    let points = hourly_stats(&pool, None, 24).await?;
    let counts = by_hour(&points);
    assert_eq!(points.len(), 24);
    assert_eq!(counts[&label(0)], (1, 10.0, 0));
    assert_eq!(counts[&label(2)], (2, 25.0, 1));
    assert_eq!(points.iter().map(|p| p.count).sum::<i64>(), 3);

    for statement in [
        "UPDATE spans SET status_code = 2, duration_ms = 50.0 WHERE span_id = '0000000000000000'",
        "DELETE FROM spans WHERE span_id = '0000000000000002'",
    ] {
        sqlx::query(statement).execute(&pool).await?;
    }
    let counts = by_hour(&hourly_stats(&pool, None, 24).await?);
    assert_eq!(counts[&label(0)], (1, 50.0, 1));
    assert_eq!(counts[&label(2)], (1, 20.0, 0));
    Ok(())
}

#[tokio::test]
async fn root_spans_count_from_the_exact_instant() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let since = crate::time::hours_ago(2);
    let at = |offset_secs: i64| Stamp(since.0 + jiff::SignedDuration::from_secs(offset_secs));
    for (i, offset, parent) in [
        (0, -60, None),
        (1, 60, None),
        (2, 3_660, None),
        (3, 7_000, None),
        (4, 7_000, Some("0000000000000003")),
    ] {
        insert_span(&pool, i, parent, 1.0, 0, at(offset)).await?;
    }
    assert_eq!(count_since(&pool, None, since).await?, 3);
    Ok(())
}

#[tokio::test]
async fn latency_percentiles_use_the_nearest_rank() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    for i in 1..=32 {
        insert_span(&pool, i, None, i as f64, 0, Stamp::now()).await?;
    }
    let since = crate::time::hours_ago(1);

    let stats = latency_stats_since(&pool, None, since).await?;
    assert_eq!((stats.avg_ms, stats.p95_ms, stats.p99_ms), (17, 31, 32));
    let (routes, _) = routes_summary(&pool, None, since, None, "requests", 10).await?;
    let percentiles: Vec<_> = routes
        .iter()
        .map(|r| (r.path.as_str(), r.p95_ms, r.p99_ms))
        .collect();
    assert_eq!(percentiles, [("GET /", 31, 32)]);
    Ok(())
}

#[tokio::test]
async fn long_idle_get_streams_count_but_do_not_inflate_latency() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let since = crate::time::hours_ago(1);
    insert_route_sample(&pool, 1, 10.0, false).await?;
    insert_route_sample(&pool, 2, 20.0, false).await?;
    insert_route_sample(&pool, 3, 4_981_536.346, true).await?;

    let stats = latency_stats_since(&pool, None, since).await?;
    assert_eq!((stats.avg_ms, stats.p95_ms, stats.p99_ms), (15, 20, 20));

    let (routes, _) = routes_summary(&pool, None, since, None, "requests", 10).await?;
    let route = routes.first().expect("MCP route summary");
    assert_eq!(route.path, "GET /mcp");
    assert_eq!((route.request_count, route.stream_count), (3, 1));
    assert_eq!(
        (route.avg_ms, route.p95_ms, route.p99_ms, route.max_ms),
        (15, 20, 20, 20)
    );

    let points = hourly_stats(&pool, None, 1).await?;
    assert_eq!(points[0].count, 3);
    assert_eq!(points[0].avg_ms, 15.0);

    let until = Stamp::now();
    let estimate = estimate_web_latency(&pool, None, since, until)
        .await?
        .expect("at least one regular web request");
    assert_eq!(estimate.requests, 2);
    assert!((10..=20).contains(&estimate.p50_ms));
    assert_eq!((estimate.p95_ms, estimate.p99_ms), (20, 20));
    assert!(
        estimate_web_latency(&pool, Some(1), since, until)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn availability_counts_only_observed_web_roots_for_one_project() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let project = crate::models::project::ensure_default_project(&pool).await?;
    let other = crate::models::project::ensure_self_project(&pool).await?;
    let until = Stamp::now();
    for (i, (project_id, minutes, kind, parent, status, http)) in [
        (project.id, 1441, "web", None, 0, Some(500)),
        (project.id, 1440, "web", None, 0, None),
        (project.id, 60, "web", None, 0, Some(503)),
        (project.id, 5, "web", None, 2, Some(500)),
        (project.id, 1, "web", None, 0, Some(404)),
        (project.id, 0, "web", None, 0, Some(500)),
        (project.id, 1, "job", None, 2, None),
        (project.id, 1, "web", Some("parent"), 2, None),
        (other.id, 1, "web", None, 2, None),
    ]
    .into_iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
                end_time_unix_nano, duration_ms, name, span_category, root_span_type,
                parent_span_id, status_code, http_status_code, happened_at)
             VALUES ($1, 'slo', $2, 0, 1, 15.0, 'test', 'http_server', $3, $4, $5, $6, $7)",
        )
        .bind(project_id)
        .bind(format!("{i:016x}"))
        .bind(kind)
        .bind(parent)
        .bind(status)
        .bind(http)
        .bind(Stamp(until.0 - jiff::SignedDuration::from_mins(minutes)))
        .execute(&pool)
        .await?;
    }
    assert_eq!(
        availability_counts(&pool, project.id, until)
            .await?
            .map(|sample| (sample.total, sample.failed)),
        [(4, 2), (3, 2), (2, 1)]
    );
    Ok(())
}

#[tokio::test]
async fn trace_detail_nests_spans_under_their_parents() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let id = |i: usize| format!("{i:016x}");
    for (i, parent) in [(1, None), (2, Some(1)), (3, Some(2)), (4, Some(9))] {
        insert_span(&pool, i, parent.map(id).as_deref(), 10.0, 0, Stamp::now()).await?;
    }

    let trace = get_trace(&pool, "trace").await?.expect("trace stored");
    let mut depths: Vec<_> = trace
        .spans
        .iter()
        .map(|s| (s.span_id.clone(), s.depth))
        .collect();
    depths.sort();
    assert_eq!(depths, [(id(1), 0), (id(2), 1), (id(3), 2), (id(4), 1)]);
    assert_eq!(trace.root_span.map(|s| s.span_id), Some(id(1)));
    Ok(())
}

async fn seed_routes_summary_fixture(
    pool: &DbPool,
    project_id: i64,
    other_id: i64,
    now: Stamp,
) -> anyhow::Result<()> {
    // Project 1, route A: 2 regular web requests (with DB spans) + 1 long-lived stream
    for (trace_id, span_id, duration_ms, long_idle) in [
        ("t-a1", "0000000000000001", 40.0, false),
        ("t-a2", "0000000000000002", 60.0, false),
        ("t-a3", "0000000000000003", 4_981_536.346, true),
    ] {
        let query = if long_idle {
            "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
                end_time_unix_nano, duration_ms, name, http_method, span_category,
                root_span_type, attributes_json, happened_at)
             VALUES ($1, $2, $3, 0, 1, $4, 'GET /orders', 'GET', 'http_server', 'web',
                '{\"idle_ns\":\"4981533304459\",\"busy_ns\":\"3043635\"}', $5)"
        } else {
            "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
                end_time_unix_nano, duration_ms, name, http_method, span_category,
                root_span_type, attributes_json, happened_at)
             VALUES ($1, $2, $3, 0, 1, $4, 'GET /orders', 'GET', 'http_server', 'web', '{}', $5)"
        };
        sqlx::query(query)
            .bind(project_id)
            .bind(trace_id)
            .bind(span_id)
            .bind(duration_ms)
            .bind(now)
            .execute(pool)
            .await?;
    }

    // DB spans: t-a1 has 2 queries (10 + 20 = 30ms), t-a2 has 1 query (10ms),
    // t-a3 (long-lived stream) has a huge DB span that must be excluded from route DB avg.
    for (trace_id, span_id, parent_id, duration_ms) in [
        ("t-a1", "0000000000000011", "0000000000000001", 10.0),
        ("t-a1", "0000000000000012", "0000000000000001", 20.0),
        ("t-a2", "0000000000000021", "0000000000000002", 10.0),
        ("t-a3", "0000000000000031", "0000000000000003", 9_999.0),
    ] {
        sqlx::query(
            "INSERT INTO spans (project_id, trace_id, span_id, parent_span_id,
                start_time_unix_nano, end_time_unix_nano, duration_ms, name,
                span_category, happened_at)
             VALUES ($1, $2, $3, $4, 0, 1, $5, 'SELECT orders', 'db', $6)",
        )
        .bind(project_id)
        .bind(trace_id)
        .bind(span_id)
        .bind(parent_id)
        .bind(duration_ms)
        .bind(now)
        .execute(pool)
        .await?;
    }

    // Project 1, route B: stream-only failing route (tests timed_count == 0 branch)
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, status_code,
            span_category, root_span_type, attributes_json, happened_at)
         VALUES ($1, 't-b1', '0000000000000004', 0, 1, 120000.0, 'GET /events', 'GET', 2,
            'http_server', 'web', '{\"idle_ns\":\"119000000000\"}', $2)",
    )
    .bind(project_id)
    .bind(now)
    .execute(pool)
    .await?;

    // Project 2: unrelated project route must not leak into project 1
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, span_category,
            root_span_type, happened_at)
         VALUES ($1, 't-other', '0000000000000005', 0, 1, 500.0, 'GET /orders', 'GET',
            'http_server', 'web', $2)",
    )
    .bind(other_id)
    .bind(now)
    .execute(pool)
    .await?;

    Ok(())
}

#[tokio::test]
async fn routes_summary_handles_streams_db_stats_pagination_and_empty_results() -> anyhow::Result<()>
{
    let pool = crate::db::test_pool().await;
    let project = crate::models::project::ensure_default_project(&pool).await?;
    let other = crate::models::project::ensure_self_project(&pool).await?;
    let now = Stamp::now();
    let since = crate::time::hours_ago(1);
    seed_routes_summary_fixture(&pool, project.id, other.id, now).await?;

    let (limited, total) =
        routes_summary(&pool, Some(project.id), since, None, "requests", 1).await?;
    assert_eq!(total, 2);
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].path, "GET /orders");
    assert_eq!((limited[0].request_count, limited[0].stream_count), (3, 1));
    assert_eq!(
        (limited[0].avg_ms, limited[0].min_ms, limited[0].max_ms),
        (50, 40, 60)
    );
    // Regular traces t-a1 (30ms, 2 queries) and t-a2 (10ms, 1 query) => avg 20ms, avg 1.5 -> 2
    assert_eq!((limited[0].avg_db_ms, limited[0].avg_db_count), (20, 2));

    // Fetch both routes and verify stream-only route stays 0ms latency with error counted
    let (all_routes, all_total) =
        routes_summary(&pool, Some(project.id), since, None, "requests", 10).await?;
    assert_eq!(all_total, 2);
    let stream_only = all_routes
        .iter()
        .find(|r| r.path == "GET /events")
        .expect("stream-only route");
    assert_eq!(
        (stream_only.request_count, stream_only.stream_count),
        (1, 1)
    );
    assert_eq!(
        (stream_only.avg_ms, stream_only.min_ms, stream_only.max_ms),
        (0, 0, 0)
    );
    assert_eq!(stream_only.error_count, 1);

    // Non-matching search short-circuits cleanly
    let (empty, empty_total) = routes_summary(
        &pool,
        Some(project.id),
        since,
        Some("/no-such-route"),
        "requests",
        10,
    )
    .await?;
    assert!(empty.is_empty());
    assert_eq!(empty_total, 0);
    Ok(())
}

#[tokio::test]
async fn routes_summary_supports_matching_search_all_projects_and_null_db_duration()
-> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let project = crate::models::project::ensure_default_project(&pool).await?;
    let other = crate::models::project::ensure_self_project(&pool).await?;
    let now = Stamp::now();
    let since = crate::time::hours_ago(1);

    // Project 1 route with distinct http_url and a DB span whose duration_ms is NULL
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, http_url,
            span_category, root_span_type, happened_at)
         VALUES ($1, 't-s1', '0000000000000101', 0, 1, 25.0, 'GET /checkout', 'GET',
            'https://shop.example/checkout-flow?step=2', 'http_server', 'web', $2)",
    )
    .bind(project.id)
    .bind(now)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, parent_span_id,
            start_time_unix_nano, end_time_unix_nano, duration_ms, name,
            span_category, happened_at)
         VALUES ($1, 't-s1', '0000000000000102', '0000000000000101', 0, 1, NULL,
            'SELECT cart', 'db', $2)",
    )
    .bind(project.id)
    .bind(now)
    .execute(&pool)
    .await?;

    // Project 2 route
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, http_url,
            span_category, root_span_type, happened_at)
         VALUES ($1, 't-s2', '0000000000000103', 0, 1, 35.0, 'POST /hooks', 'POST',
            'https://shop.example/hooks', 'http_server', 'web', $2)",
    )
    .bind(other.id)
    .bind(now)
    .execute(&pool)
    .await?;

    // Matching search on http_url (requires heap read outside covering index) + NULL db duration
    let (by_url, url_total) = routes_summary(
        &pool,
        Some(project.id),
        since,
        Some("checkout-flow"),
        "requests",
        10,
    )
    .await?;
    assert_eq!(url_total, 1);
    assert_eq!(by_url.len(), 1);
    assert_eq!(by_url[0].path, "GET /checkout");
    assert_eq!((by_url[0].avg_db_ms, by_url[0].avg_db_count), (0, 1));

    // All-projects view (project_id = None) aggregates both projects cleanly
    let (all_proj, all_total) = routes_summary(&pool, None, since, None, "requests", 10).await?;
    assert_eq!(all_total, 2);
    assert_eq!(all_proj.len(), 2);
    Ok(())
}

#[tokio::test]
async fn null_duration_get_roots_do_not_break_or_skew_latency_samples() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let project = crate::models::project::ensure_default_project(&pool).await?;
    let now = Stamp::now();
    let since = crate::time::hours_ago(1);

    // One timed GET root (50ms) and one untimed GET root (duration_ms = NULL)
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, span_category,
            root_span_type, happened_at)
         VALUES
            ($1, 't-null-1', '0000000000000201', 0, 1, 50.0, 'GET /health', 'GET', 'http_server', 'web', $2),
            ($1, 't-null-2', '0000000000000202', 0, 1, NULL, 'GET /health', 'GET', 'http_server', 'web', $2)",
    )
    .bind(project.id)
    .bind(now)
    .execute(&pool)
    .await?;

    let stats = latency_stats_since(&pool, Some(project.id), since).await?;
    assert_eq!((stats.avg_ms, stats.p95_ms, stats.p99_ms), (50, 50, 50));

    let until = Stamp(now.0 + jiff::SignedDuration::from_secs(60));
    let estimate = estimate_web_latency(&pool, Some(project.id), since, until)
        .await?
        .expect("timed web span should produce a latency estimate");
    assert_eq!(
        (
            estimate.requests,
            estimate.p50_ms,
            estimate.p95_ms,
            estimate.p99_ms
        ),
        (1, 50, 50, 50)
    );

    let (routes, total) =
        routes_summary(&pool, Some(project.id), since, None, "requests", 10).await?;
    assert_eq!(total, 1);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].request_count, 2);
    assert_eq!(
        (
            routes[0].avg_ms,
            routes[0].p95_ms,
            routes[0].p99_ms,
            routes[0].min_ms,
            routes[0].max_ms
        ),
        (50, 50, 50, 50, 50)
    );
    Ok(())
}

#[tokio::test]
async fn route_db_stats_follow_the_trace_across_projects_and_skewed_clocks() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let project = crate::models::project::ensure_default_project(&pool).await?;
    let other = crate::models::project::ensure_self_project(&pool).await?;
    let since = crate::time::hours_ago(1);
    let root_ts = Stamp(since.0 + jiff::SignedDuration::from_secs(5));
    let skewed_child_ts = Stamp(since.0 - jiff::SignedDuration::from_secs(30));

    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, span_category,
            root_span_type, happened_at)
         VALUES ($1, 't-skew-1', '0000000000000301', 0, 1, 80.0, 'GET /skew', 'GET',
            'http_server', 'web', $2)",
    )
    .bind(project.id)
    .bind(root_ts)
    .execute(&pool)
    .await?;

    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, parent_span_id,
            start_time_unix_nano, end_time_unix_nano, duration_ms, name,
            span_category, happened_at)
         VALUES ($1, 't-skew-1', '0000000000000302', '0000000000000301', 0, 1, 24.0,
            'SELECT skew', 'db', $2)",
    )
    .bind(other.id)
    .bind(skewed_child_ts)
    .execute(&pool)
    .await?;

    let (routes, total) = routes_summary(
        &pool,
        Some(project.id),
        since,
        Some("/skew"),
        "requests",
        10,
    )
    .await?;
    assert_eq!(total, 1);
    assert_eq!(routes.len(), 1);
    assert_eq!((routes[0].avg_db_ms, routes[0].avg_db_count), (24, 1));
    Ok(())
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn root_span_queries_read_only_their_indexes() -> anyhow::Result<()> {
    let pool = crate::db::test_pool().await;
    let mut conn = pool.acquire().await?;
    sqlx::query("SET enable_seqscan = off")
        .execute(&mut *conn)
        .await?;
    let roots = backend::roots("name, status_code", SINCE, false);
    let streams = backend::roots("name, status_code", SINCE, true);
    for (sql, indexes) in [
        (roots, ["spans_compact_roots", "spans_oversized_roots"]),
        (streams, ["spans_compact_streams", "spans_oversized_roots"]),
    ] {
        let plan: Vec<String> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN (COSTS OFF) {sql}")))
                .bind(Some(1_i64))
                .bind(Stamp::now())
                .fetch_all(&mut *conn)
                .await?;
        let plan = plan.join("\n");
        for index in indexes {
            let partitions: Vec<String> = sqlx::query_scalar(
                "SELECT c.relname::text FROM pg_inherits i
                 JOIN pg_class c ON c.oid = i.inhrelid
                 WHERE i.inhparent = $1::regclass",
            )
            .bind(index)
            .fetch_all(&mut *conn)
            .await?;
            assert!(
                partitions.iter().any(|p| plan.contains(p.as_str())),
                "{index} unused:\n{plan}"
            );
        }
        assert!(plan.contains("Index Only Scan"), "{plan}");
    }
    Ok(())
}
