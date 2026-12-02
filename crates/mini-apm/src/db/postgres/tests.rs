use super::*;
use crate::models::project;
use crate::time;

#[tokio::test]
async fn migrations_create_schema_and_preserve_data_when_reapplied() -> anyhow::Result<()> {
    let pool = test_pool().await;
    let created = project::create(&pool, "Survives restart").await?;

    sqlx::migrate!("./migrations/postgres").run(&pool).await?;

    let stored = project::find(&pool, created.id)
        .await?
        .expect("project preserved");
    assert_eq!(stored.api_key, created.api_key);

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p')
           AND NOT c.relispartition AND c.relname <> '_sqlx_migrations'
         ORDER BY 1",
    )
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        tables,
        [
            "deploys",
            "error_occurrences",
            "errors",
            "mcp_tokens",
            "projects",
            "sessions",
            "settings",
            "span_rollups",
            "spans",
            "users"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn day_partitions_take_over_default_rows_and_expire_whole_days() -> anyhow::Result<()> {
    let pool = test_pool().await;
    for (span_id, days) in [("old", 10), ("mid", 3), ("new", 0)] {
        sqlx::query(
            "INSERT INTO spans (trace_id, span_id, name, start_time_unix_nano, end_time_unix_nano,
                span_category, happened_at)
             VALUES ('trace', $1, 'x', 0, 1, 'internal', $2)",
        )
        .bind(span_id)
        .bind(time::days_ago(days))
        .execute(&pool)
        .await?;
    }
    for days in [10, 3] {
        sqlx::query("SELECT create_day_partition('spans', ($1 AT TIME ZONE 'UTC')::date)")
            .bind(time::days_ago(days))
            .execute(&pool)
            .await?;
    }
    maintain(&pool).await?;
    let placed: Vec<(String, String)> =
        sqlx::query_as("SELECT span_id, tableoid::regclass::text FROM spans ORDER BY span_id")
            .fetch_all(&pool)
            .await?;
    assert!(
        placed.iter().all(|(_, table)| table.starts_with("spans_p")),
        "{placed:?}"
    );
    let rolled_up = || {
        sqlx::query_scalar::<_, i64>("SELECT COALESCE(SUM(requests), 0)::bigint FROM span_rollups")
            .fetch_one(&pool)
    };
    assert_eq!(rolled_up().await?, 3, "moved rows are counted once");

    expire(&pool, "spans", "happened_at", time::days_ago(5)).await?;
    let left: Vec<String> = sqlx::query_scalar("SELECT span_id FROM spans ORDER BY span_id")
        .fetch_all(&pool)
        .await?;
    assert_eq!(left, ["mid", "new"]);
    assert_eq!(
        rolled_up().await?,
        2,
        "expired days take their rollups along"
    );
    Ok(())
}

#[tokio::test]
async fn jobs_skip_while_another_instance_holds_them() -> anyhow::Result<()> {
    let pool = test_pool().await;
    let lock = "SELECT pg_advisory_lock(hashtext('miniapm'), hashtext('test.lock'))";
    let unlock = "SELECT pg_advisory_unlock(hashtext('miniapm'), hashtext('test.lock'))";
    let mut other_instance = pool.acquire().await?;
    sqlx::query(lock).execute(&mut *other_instance).await?;

    let ran = std::sync::atomic::AtomicBool::new(false);
    let job = async {
        ran.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    };
    assert!(!exclusively(&pool, "test.lock", job).await?);
    assert!(!ran.load(std::sync::atomic::Ordering::Relaxed));

    sqlx::query(unlock).execute(&mut *other_instance).await?;
    let pid_before: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await?;
    let failing = async { Err::<(), _>(anyhow::anyhow!("boom")) };
    assert_eq!(
        exclusively(&pool, "test.lock", failing)
            .await
            .unwrap_err()
            .to_string(),
        "boom"
    );
    let available: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_lock(hashtext('miniapm'), hashtext('test.lock'))",
    )
    .fetch_one(&mut *other_instance)
    .await?;
    assert!(
        available,
        "a failed run releases the lock for a different session"
    );
    sqlx::query(unlock).execute(&mut *other_instance).await?;
    assert!(
        exclusively(&pool, "test.lock", async { Ok(()) }).await?,
        "a successful run can acquire the released lock"
    );
    let pid_after: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await?;
    assert_eq!(
        pid_after, pid_before,
        "normal completion must keep the healthy session reusable"
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_jobs_release_their_session_lock() -> anyhow::Result<()> {
    use std::time::Duration;
    use tokio::sync::oneshot;

    let pool = test_pool().await;
    let observer = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone())
        .await?;
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&pool)
        .await?;
    let name = format!("{schema}.cancelled");
    let (started, running) = oneshot::channel();
    let worker = tokio::spawn({
        let pool = pool.clone();
        let name = name.clone();
        async move {
            exclusively(&pool, &name, async {
                started.send(()).expect("job observer alive");
                std::future::pending::<anyhow::Result<()>>().await
            })
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), running).await??;
    assert!(
        !exclusively(&observer, &name, async { Ok(()) }).await?,
        "another collector must skip while the job runs"
    );
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());

    // Keep the original pool alive: closing the whole pool would hide a leaked lock.
    let mut observer_session = observer.acquire().await?;
    tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query("SELECT pg_advisory_lock(hashtext('miniapm'), hashtext($1))")
            .bind(&name)
            .execute(&mut *observer_session),
    )
    .await
    .context("cancelled job left its advisory lock held")??;
    let unlocked: bool =
        sqlx::query_scalar("SELECT pg_advisory_unlock(hashtext('miniapm'), hashtext($1))")
            .bind(&name)
            .fetch_one(&mut *observer_session)
            .await?;
    assert!(
        unlocked,
        "the other collector acquired and released the lock"
    );
    drop(observer_session);
    // The lock connection must also give its pool slot back. The test pool has
    // two slots: one for the next lock holder and one for its database work.
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            exclusively(&pool, &name, async {
                let value: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&pool).await?;
                assert_eq!(value, 1);
                Ok(())
            })
        )
        .await??
    );
    observer.close().await;
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn connections_use_utc_and_plan_with_their_parameters() -> anyhow::Result<()> {
    let pool = test_pool().await;
    let settings: (String, String) =
        sqlx::query_as("SELECT current_setting('timezone'), current_setting('plan_cache_mode')")
            .fetch_one(&pool)
            .await?;
    assert_eq!(settings, ("UTC".into(), "force_custom_plan".into()));
    Ok(())
}

#[tokio::test]
async fn span_rollups_exclude_long_lived_streams_and_create_optimization_indexes()
-> anyhow::Result<()> {
    let pool = test_pool().await;
    let project = project::ensure_default_project(&pool).await?;
    let now = crate::time::Stamp::now();

    // Verify all optimization indexes from 0002 exist on partitioned spans
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes
          WHERE schemaname = current_schema() AND tablename = 'spans'
          ORDER BY 1",
    )
    .fetch_all(&pool)
    .await?;
    for expected in [
        "spans_db_project_happened",
        "spans_nonstream_roots_project_happened",
        "spans_oversized_roots_project_happened",
        "spans_roots_duration",
        "spans_roots_project_duration",
        "spans_roots_project_happened",
        "spans_stream_roots_project_happened",
    ] {
        assert!(
            indexes.iter().any(|name| name == expected),
            "expected index {expected} in {indexes:?}"
        );
    }

    // Insert 1 regular span (20ms) + 1 long-lived failing stream (120000ms)
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, status_code,
            span_category, root_span_type, attributes_json, happened_at)
         VALUES
            ($1, 't1', '0000000000000001', 0, 1, 20.0, 'GET /ok', 'GET', 0, 'http_server', 'web', '{}', $2),
            ($1, 't2', '0000000000000002', 0, 1, 120000.0, 'GET /sse', 'GET', 2, 'http_server', 'web', '{\"idle_ns\":\"119000000000\"}', $2)",
    )
    .bind(project.id)
    .bind(now)
    .execute(&pool)
    .await?;

    let rollup = || async {
        sqlx::query_as::<_, (i64, i64, i64, f64)>(
            "SELECT requests, errors, timed, duration_ms FROM span_rollups WHERE project_id = $1",
        )
        .bind(project.id)
        .fetch_one(&pool)
        .await
    };

    assert_eq!(rollup().await?, (2, 1, 1, 20.0));

    // Updating the stream into a normal fast request adds it to timed & duration_ms
    sqlx::query(
        "UPDATE spans SET duration_ms = 30.0, status_code = 0, attributes_json = '{}'::jsonb
          WHERE span_id = '0000000000000002'",
    )
    .execute(&pool)
    .await?;
    assert_eq!(rollup().await?, (2, 0, 2, 50.0));

    // Deleting the first span decrements requests, timed, and duration_ms cleanly
    sqlx::query("DELETE FROM spans WHERE span_id = '0000000000000001'")
        .execute(&pool)
        .await?;
    assert_eq!(rollup().await?, (1, 0, 1, 30.0));

    Ok(())
}

#[tokio::test]
async fn migration_0002_backfills_preexisting_stream_rollups_including_null_project()
-> anyhow::Result<()> {
    let url = std::env::var("MINIAPM_TEST_DATABASE_URL")
        .expect("MINIAPM_TEST_DATABASE_URL must name a PostgreSQL 18 database for the tests");
    let options: PgConnectOptions = url.parse()?;
    let schema = format!(
        "test_upgrade_{}_{}",
        jiff::Timestamp::now().as_second(),
        std::process::id()
    );

    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await?;

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.options([
            ("timezone", "UTC".to_string()),
            ("search_path", format!("{schema},public")),
        ]))
        .await?;

    // 1. Apply ONLY 0001_init.sql and seed preexisting data (project + NULL project + unaffected hour)
    sqlx::raw_sql(include_str!("../../../migrations/postgres/0001_init.sql"))
        .execute(&pool)
        .await?;
    let project = project::ensure_default_project(&pool).await?;
    let now = crate::time::Stamp::now();
    let prev_hour = crate::time::hours_ago(2);

    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, status_code,
            span_category, root_span_type, attributes_json, happened_at)
         VALUES
            ($1, 'u1', '0000000000000001', 0, 1, 20.0, 'GET /ok', 'GET', 0, 'http_server', 'web', '{}', $2),
            ($1, 'u2', '0000000000000002', 0, 1, 120000.0, 'GET /sse', 'GET', 2, 'http_server', 'web', '{\"idle_ns\":\"119000000000\"}', $2),
            ($1, 'u3', '0000000000000003', 0, 1, 45.0, 'GET /prev', 'GET', 0, 'http_server', 'web', '{}', $3),
            (NULL, 'u4', '0000000000000004', 0, 1, 15.0, 'GET /null-ok', 'GET', 0, 'http_server', 'web', '{}', $2),
            (NULL, 'u5', '0000000000000005', 0, 1, 180000.0, 'GET /null-sse', 'GET', 0, 'http_server', 'web', '{\"idle_ns\":\"179000000000\"}', $2)",
    )
    .bind(project.id)
    .bind(now)
    .bind(prev_hour)
    .execute(&pool)
    .await?;

    // Under 0001, streams inflated timed and duration_ms in span_rollups
    let fetch_rollups = || async {
        sqlx::query_as::<_, (Option<i64>, i64, i64, i64, f64)>(
            "SELECT project_id, requests, errors, timed, duration_ms
               FROM span_rollups
              ORDER BY project_id NULLS FIRST, hour ASC",
        )
        .fetch_all(&pool)
        .await
    };
    let before = fetch_rollups().await?;
    assert_eq!(
        before,
        vec![
            (None, 2, 0, 2, 180_015.0),
            (Some(project.id), 1, 0, 1, 45.0),
            (Some(project.id), 2, 1, 2, 120_020.0),
        ]
    );

    // 2. Apply 0002_optimize_span_queries.sql and verify exact backfill for project & NULL project
    sqlx::raw_sql(include_str!(
        "../../../migrations/postgres/0002_optimize_span_queries.sql"
    ))
    .execute(&pool)
    .await?;

    let after = fetch_rollups().await?;
    assert_eq!(
        after,
        vec![
            (None, 2, 0, 1, 15.0),
            (Some(project.id), 1, 0, 1, 45.0),
            (Some(project.id), 2, 1, 1, 20.0),
        ]
    );

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await?;
    admin.close().await;
    Ok(())
}

/// Deterministic incompressible ASCII string (> 2,704 B Postgres B-tree tuple limit)
fn incompressible_text(len: usize, seed: u64) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let mut state = seed;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let idx = ((state >> 58) & 63) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[tokio::test]
async fn online_index_build_attaches_partitions_and_accepts_oversized_span_names()
-> anyhow::Result<()> {
    let url = std::env::var("MINIAPM_TEST_DATABASE_URL")
        .expect("MINIAPM_TEST_DATABASE_URL must name a PostgreSQL 18 database for the tests");
    let options: PgConnectOptions = url.parse()?;
    let schema = format!(
        "test_online_{}_{}",
        jiff::Timestamp::now().as_second(),
        std::process::id()
    );

    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await?;

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.options([
            ("timezone", "UTC".to_string()),
            ("search_path", format!("{schema},public")),
        ]))
        .await?;

    // 1. Start from 0001_init.sql with multiple day partitions + an oversized (>10 KB) span name
    sqlx::raw_sql(include_str!("../../../migrations/postgres/0001_init.sql"))
        .execute(&pool)
        .await?;
    maintain(&pool).await?;
    let project = project::ensure_default_project(&pool).await?;
    let now = crate::time::Stamp::now();
    let huge_name = incompressible_text(10_000, 0xDEAD_BEEF);
    let huge_method = incompressible_text(3_500, 0xCAFE_BABE);

    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, span_category,
            root_span_type, happened_at)
         VALUES ($1, 'huge-pre', '0000000000000901', 0, 1, 25.0, $2, $3, 'http_server', 'web', $4)",
    )
    .bind(project.id)
    .bind(&huge_name)
    .bind(&huge_method)
    .bind(now)
    .execute(&pool)
    .await?;

    // 2. Build all six indexes online via CREATE INDEX CONCURRENTLY + ATTACH PARTITION
    ensure_span_indexes_online(&pool).await?;

    let valid_indexes: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_index i ON i.indexrelid = c.oid
          WHERE n.nspname = $1
            AND c.relname = ANY($2)
            AND i.indisvalid
          ORDER BY 1",
    )
    .bind(&schema)
    .bind(
        SPAN_QUERY_INDEXES
            .iter()
            .map(|s| s.name)
            .collect::<Vec<_>>(),
    )
    .fetch_all(&pool)
    .await?;
    assert_eq!(valid_indexes.len(), SPAN_QUERY_INDEXES.len());

    // 3. Running 0002 afterwards succeeds cleanly and post-migration oversized inserts work
    sqlx::raw_sql(include_str!(
        "../../../migrations/postgres/0002_optimize_span_queries.sql"
    ))
    .execute(&pool)
    .await?;

    assert_compact_and_oversized_queries(&pool, project.id, now, &huge_method).await?;

    // Re-running ensure_span_indexes_online is an idempotent no-op
    ensure_span_indexes_online(&pool).await?;

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await?;
    admin.close().await;
    Ok(())
}

async fn assert_compact_and_oversized_queries(
    pool: &DbPool,
    project_id: i64,
    now: crate::time::Stamp,
    huge_method: &str,
) -> anyhow::Result<()> {
    let huge_name_2 = incompressible_text(10_000, 0x1234_5678);
    let huge_stream_name = incompressible_text(10_000, 0x8765_4321);
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, start_time_unix_nano,
            end_time_unix_nano, duration_ms, name, http_method, span_category,
            root_span_type, attributes_json, happened_at)
         VALUES
            ($1, 'huge-post', '0000000000000902', 0, 1, 30.0, $2, $3, 'http_server', 'web', '{}', $5),
            ($1, 'huge-stream', '0000000000000903', 0, 1, 120000.0, $4, 'GET', 'http_server', 'web', '{\"idle_ns\":\"119000000000\"}', $5),
            ($1, 'compact-1', '0000000000000904', 0, 1, 10.0, 'GET /compact', 'GET', 'http_server', 'web', '{}', $5)",
    )
    .bind(project_id)
    .bind(&huge_name_2)
    .bind(huge_method)
    .bind(&huge_stream_name)
    .bind(now)
    .execute(pool)
    .await?;

    // Attach a child DB span to one of the oversized root spans to verify route_db_stats
    sqlx::query(
        "INSERT INTO spans (project_id, trace_id, span_id, parent_span_id,
            start_time_unix_nano, end_time_unix_nano, duration_ms, name,
            span_category, happened_at)
         VALUES ($1, 'huge-post', '0000000000000905', '0000000000000902', 0, 1, 12.0,
            'SELECT huge', 'db', $2)",
    )
    .bind(project_id)
    .bind(now)
    .execute(pool)
    .await?;

    // Verify compact + oversized (regular + stream) spans all surface accurately across queries
    let since = crate::time::hours_ago(1);
    let until = crate::time::Stamp(now.0 + jiff::SignedDuration::from_secs(60));
    let stats = crate::models::span::latency_stats_since(pool, Some(project_id), since).await?;
    // Non-stream durations: 10, 25, 30 -> avg 21.67 (~22), p95=30, p99=30
    assert_eq!((stats.avg_ms, stats.p95_ms, stats.p99_ms), (22, 30, 30));

    let estimate = crate::models::span::estimate_web_latency(pool, Some(project_id), since, until)
        .await?
        .expect("web latency estimate should include compact and oversized spans");
    assert_eq!(estimate.requests, 3);

    let (routes, total) = crate::models::span::routes_summary_with_count(
        pool,
        Some(project_id),
        since,
        None,
        "requests",
        10,
    )
    .await?;
    assert_eq!(total, 4);
    let huge_post = routes
        .iter()
        .find(|r| r.path == huge_name_2)
        .expect("oversized non-stream route missing");
    assert_eq!(
        (
            huge_post.request_count,
            huge_post.stream_count,
            huge_post.avg_ms,
            huge_post.p95_ms,
            huge_post.avg_db_ms,
            huge_post.avg_db_count
        ),
        (1, 0, 30, 30, 12, 1)
    );
    let huge_stream = routes
        .iter()
        .find(|r| r.path == huge_stream_name)
        .expect("oversized stream route missing");
    assert_eq!(
        (
            huge_stream.request_count,
            huge_stream.stream_count,
            huge_stream.avg_ms
        ),
        (1, 1, 0)
    );
    let compact = routes
        .iter()
        .find(|r| r.path == "GET /compact")
        .expect("compact route missing");
    assert_eq!(
        (compact.request_count, compact.avg_ms, compact.p95_ms),
        (1, 10, 10)
    );
    Ok(())
}

#[test]
fn partition_index_name_handles_long_multibyte_utf8() {
    for pad in 0..4 {
        let long_utf8 = format!("spans_{}{}", "a".repeat(pad), "日本語".repeat(25));
        let idx = partition_index_name("idx02_nsr", &long_utf8);
        assert!(
            idx.len() <= 63,
            "len {} exceeded 63 bytes: {idx}",
            idx.len()
        );
        assert!(idx.starts_with("idx02_nsr_spans_"));
    }
}
