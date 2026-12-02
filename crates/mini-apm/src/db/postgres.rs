use super::{DbPool, DbTransaction};
use crate::config::Config;
use crate::time::Stamp;
use anyhow::Context;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

const MIN_SERVER_VERSION: i32 = 180_000;

/// Tables partitioned by UTC day on `happened_at`
const PARTITIONED: [&str; 2] = ["spans", "error_occurrences"];
const PARTITION_DAYS_AHEAD: i32 = 7;

pub async fn init(config: &Config) -> anyhow::Result<DbPool> {
    let url = config
        .database_url
        .as_deref()
        .context("DATABASE_URL is required when MiniAPM is built for PostgreSQL")?;
    connect(url.parse()?, 10).await
}

async fn connect(options: PgConnectOptions, max_connections: u32) -> anyhow::Result<DbPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options.options([
            ("timezone", "UTC"),
            // generic plans cannot use indexes behind `$1 IS NULL OR col = $1`
            ("plan_cache_mode", "force_custom_plan"),
        ]))
        .await?;

    let (version_num, version): (i32, String) = sqlx::query_as(
        "SELECT current_setting('server_version_num')::int, current_setting('server_version')",
    )
    .fetch_one(&pool)
    .await?;
    anyhow::ensure!(
        version_num >= MIN_SERVER_VERSION,
        "MiniAPM needs PostgreSQL 18 or newer, the server runs {version}"
    );

    ensure_span_indexes_online(&pool).await?;
    sqlx::migrate!("./migrations/postgres").run(&pool).await?;
    tracing::debug!("Database schema initialized");

    Ok(pool)
}

struct SpanIndexSpec {
    name: &'static str,
    short_prefix: &'static str,
    definition: &'static str,
}

const SPAN_QUERY_INDEXES: [SpanIndexSpec; 7] = [
    SpanIndexSpec {
        name: "spans_nonstream_roots_project_happened",
        short_prefix: "idx02_nsr",
        definition: "(project_id, happened_at DESC) \
            INCLUDE (root_span_type, name, http_method, duration_ms, status_code, http_status_code, trace_id) \
            WHERE parent_span_id IS NULL \
              AND octet_length(name) <= 1024 \
              AND (http_method IS NULL OR octet_length(http_method) <= 64) \
              AND octet_length(trace_id) <= 128 \
              AND (root_span_type IS NULL OR octet_length(root_span_type) <= 32) \
              AND NOT COALESCE(\
                  http_method = 'GET' \
                  AND duration_ms >= 60000 \
                  AND CASE \
                      WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$' \
                      THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000 \
                      ELSE FALSE \
                  END, \
                  FALSE\
              )",
    },
    SpanIndexSpec {
        name: "spans_stream_roots_project_happened",
        short_prefix: "idx02_sr",
        definition: "(project_id, happened_at DESC) \
            INCLUDE (root_span_type, name, http_method, status_code, http_status_code) \
            WHERE parent_span_id IS NULL \
              AND octet_length(name) <= 1024 \
              AND (http_method IS NULL OR octet_length(http_method) <= 64) \
              AND octet_length(trace_id) <= 128 \
              AND (root_span_type IS NULL OR octet_length(root_span_type) <= 32) \
              AND COALESCE(\
                  http_method = 'GET' \
                  AND duration_ms >= 60000 \
                  AND CASE \
                      WHEN attributes_json->>'idle_ns' ~ '^[0-9]+$' \
                      THEN (attributes_json->>'idle_ns')::numeric >= duration_ms * 950000 \
                      ELSE FALSE \
                  END, \
                  FALSE\
              )",
    },
    SpanIndexSpec {
        name: "spans_oversized_roots_project_happened",
        short_prefix: "idx02_ovr",
        definition: "(project_id, happened_at DESC) \
            INCLUDE (id) \
            WHERE parent_span_id IS NULL \
              AND (\
                  octet_length(name) > 1024 \
                  OR (http_method IS NOT NULL AND octet_length(http_method) > 64) \
                  OR octet_length(trace_id) > 128 \
                  OR (root_span_type IS NOT NULL AND octet_length(root_span_type) > 32)\
              )",
    },
    SpanIndexSpec {
        name: "spans_roots_project_happened",
        short_prefix: "idx02_rph",
        definition: "(project_id, happened_at DESC) WHERE parent_span_id IS NULL",
    },
    SpanIndexSpec {
        name: "spans_db_project_happened",
        short_prefix: "idx02_db",
        definition: "(project_id, happened_at, trace_id) INCLUDE (duration_ms) WHERE span_category = 'db'",
    },
    SpanIndexSpec {
        name: "spans_roots_project_duration",
        short_prefix: "idx02_rpd",
        definition: "(project_id, duration_ms DESC, happened_at DESC) WHERE parent_span_id IS NULL",
    },
    SpanIndexSpec {
        name: "spans_roots_duration",
        short_prefix: "idx02_rd",
        definition: "(duration_ms DESC, happened_at DESC) WHERE parent_span_id IS NULL",
    },
];

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn partition_index_name(prefix: &str, partition: &str) -> String {
    use std::fmt::Write as _;

    let candidate = format!("{prefix}_{partition}");
    if candidate.len() <= 63 {
        candidate
    } else {
        let mut cut = 54;
        while !candidate.is_char_boundary(cut) {
            cut -= 1;
        }
        let mut s = candidate[..cut].to_string();
        let mut h: u32 = 2_166_136_261;
        for b in partition.bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(16_777_619);
        }
        let _ = write!(s, "_{h:08x}");
        s
    }
}

/// On upgrades from 0001 where `spans` already exists, build and attach the
/// seven 0002 partition indexes online via `CREATE INDEX CONCURRENTLY` before
/// `sqlx::migrate!` runs so collectors can continue inserting spans while the
/// indexes build. Fresh databases skip this and let 0002 build them on empty
/// tables.
pub async fn ensure_span_indexes_online(pool: &DbPool) -> anyhow::Result<()> {
    let has_spans: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = current_schema() AND c.relname = 'spans'
        )",
    )
    .fetch_one(pool)
    .await?;
    if !has_spans {
        return Ok(());
    }

    let names: Vec<&str> = SPAN_QUERY_INDEXES.iter().map(|s| s.name).collect();
    let valid_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_index i ON i.indexrelid = c.oid
          WHERE n.nspname = current_schema()
            AND c.relname = ANY($1)
            AND i.indisvalid",
    )
    .bind(&names)
    .fetch_one(pool)
    .await?;
    if usize::try_from(valid_count).ok() == Some(SPAN_QUERY_INDEXES.len()) {
        return Ok(());
    }

    let mut lock = JobLockConnection {
        connection: pool.acquire().await?,
        discard_on_drop: true,
    };
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&mut *lock.connection)
        .await?;
    let lock_key = format!("{schema}.0002.indexes");
    sqlx::query("SELECT pg_advisory_lock(hashtext('miniapm'), hashtext($1))")
        .bind(&lock_key)
        .execute(&mut *lock.connection)
        .await?;

    let build_result: anyhow::Result<()> = async {
        let q_schema = quote_ident(&schema);
        for spec in &SPAN_QUERY_INDEXES {
            build_span_index_online(&mut lock.connection, &schema, &q_schema, spec).await?;
        }
        Ok(())
    }
    .await;

    let unlocked: bool =
        sqlx::query_scalar("SELECT pg_advisory_unlock(hashtext('miniapm'), hashtext($1))")
            .bind(&lock_key)
            .fetch_one(&mut *lock.connection)
            .await?;
    anyhow::ensure!(
        unlocked,
        "Online index advisory lock was unexpectedly absent: {lock_key}"
    );
    lock.discard_on_drop = false;
    build_result
}

async fn build_span_index_online(
    conn: &mut sqlx::PgConnection,
    schema: &str,
    q_schema: &str,
    spec: &SpanIndexSpec,
) -> anyhow::Result<()> {
    let already_valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_index i ON i.indexrelid = c.oid
            WHERE n.nspname = $1 AND c.relname = $2 AND i.indisvalid
        )",
    )
    .bind(schema)
    .bind(spec.name)
    .fetch_one(&mut *conn)
    .await?;
    if already_valid {
        return Ok(());
    }

    let q_parent_idx = quote_ident(spec.name);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE INDEX IF NOT EXISTS {q_parent_idx} ON ONLY {q_schema}.spans {}",
        spec.definition
    )))
    .execute(&mut *conn)
    .await?;

    // Repeat once if a partition was created concurrently while building.
    for _ in 0..2 {
        let partitions: Vec<String> = sqlx::query_scalar(
            "SELECT p.relname::text
               FROM pg_inherits i
               JOIN pg_class p ON p.oid = i.inhrelid
               JOIN pg_class parent ON parent.oid = i.inhparent
               JOIN pg_namespace n ON n.oid = parent.relnamespace
              WHERE n.nspname = $1
                AND parent.relname = 'spans'
                AND NOT EXISTS (
                    SELECT 1
                      FROM pg_inherits ii
                      JOIN pg_class parent_idx ON parent_idx.oid = ii.inhparent
                      JOIN pg_namespace pn ON pn.oid = parent_idx.relnamespace
                      JOIN pg_index child_idx ON child_idx.indexrelid = ii.inhrelid
                     WHERE pn.nspname = $1
                       AND parent_idx.relname = $2
                       AND child_idx.indrelid = p.oid
                       AND child_idx.indisvalid
                )
              ORDER BY p.relname",
        )
        .bind(schema)
        .bind(spec.name)
        .fetch_all(&mut *conn)
        .await?;

        if partitions.is_empty() {
            break;
        }

        for part in partitions {
            let part_idx = partition_index_name(spec.short_prefix, &part);
            let q_part = quote_ident(&part);
            let q_part_idx = quote_ident(&part_idx);

            let stale_invalid: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    JOIN pg_index i ON i.indexrelid = c.oid
                    WHERE n.nspname = $1 AND c.relname = $2 AND NOT i.indisvalid
                )",
            )
            .bind(schema)
            .bind(&part_idx)
            .fetch_one(&mut *conn)
            .await?;
            if stale_invalid {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP INDEX CONCURRENTLY IF EXISTS {q_schema}.{q_part_idx}"
                )))
                .execute(&mut *conn)
                .await?;
            }

            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS {q_part_idx} ON {q_schema}.{q_part} {}",
                spec.definition
            )))
            .execute(&mut *conn)
            .await?;

            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER INDEX {q_schema}.{q_parent_idx} ATTACH PARTITION {q_schema}.{q_part_idx}"
            )))
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// The server and database `DATABASE_URL` points at, without credentials
pub fn describe(config: &Config) -> String {
    match config
        .database_url
        .as_deref()
        .map(str::parse::<PgConnectOptions>)
    {
        Some(Ok(options)) => format!(
            "PostgreSQL {}:{}/{}",
            options.get_host(),
            options.get_port(),
            options.get_database().unwrap_or_default()
        ),
        Some(Err(_)) => "PostgreSQL (invalid DATABASE_URL)".to_string(),
        None => "PostgreSQL (DATABASE_URL not set)".to_string(),
    }
}

/// SQL testing a value against the list bound as parameter `param` with
/// [`text_list`]
pub fn in_text_list(param: u8) -> String {
    format!("= ANY(${param})")
}

/// Bind value for [`in_text_list`]
pub const fn text_list<'a>(items: &'a [&'a str]) -> &'a [&'a str] {
    items
}

/// Run `job` unless another collector holds the advisory lock called `name`.
///
/// Returns whether the job ran. The lock lives on one connection.
/// Cancellation discards that session rather than returning a
/// possibly locked connection to the pool; normal completion reuses it.
pub async fn exclusively(
    pool: &DbPool,
    name: &str,
    job: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<bool> {
    // Arm cleanup before sending the acquisition query: cancellation can leave
    // its outcome unknown, just as it can interrupt the job or unlock query.
    let mut lock = JobLockConnection {
        connection: pool.acquire().await?,
        discard_on_drop: true,
    };
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext('miniapm'), hashtext($1))")
            .bind(name)
            .fetch_one(&mut *lock.connection)
            .await?;
    if !locked {
        lock.discard_on_drop = false;
        return Ok(false);
    }
    let result = job.await;
    let unlocked: bool =
        sqlx::query_scalar("SELECT pg_advisory_unlock(hashtext('miniapm'), hashtext($1))")
            .bind(name)
            .fetch_one(&mut *lock.connection)
            .await?;
    anyhow::ensure!(
        unlocked,
        "Job advisory lock was unexpectedly absent: {name}"
    );
    lock.discard_on_drop = false;
    result.map(|()| true)
}

/// Never pool a session whose advisory-lock state has not been confirmed safe.
#[derive(Debug)]
struct JobLockConnection {
    connection: sqlx::pool::PoolConnection<sqlx::Postgres>,
    discard_on_drop: bool,
}

impl Drop for JobLockConnection {
    fn drop(&mut self) {
        if self.discard_on_drop {
            // SQLx owns asynchronous connection closure and pool accounting.
            self.connection.close_on_drop();
        }
    }
}

/// Create day partitions from yesterday to a week ahead, so retention can
/// drop whole days
pub async fn maintain(pool: &DbPool) -> anyhow::Result<()> {
    for table in PARTITIONED {
        sqlx::query("SELECT create_day_partitions($1::regclass, $2)")
            .bind(table)
            .bind(PARTITION_DAYS_AHEAD)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Remove the rows of `table` whose `column` is before `cutoff`. Partitioned
/// tables drop the days that ended by then, so rows can outlive `cutoff` by
/// up to a day.
pub async fn expire(
    pool: &DbPool,
    table: &'static str,
    column: &'static str,
    cutoff: Stamp,
) -> anyhow::Result<()> {
    if PARTITIONED.contains(&table) {
        let (dropped, deleted): (i32, i64) =
            sqlx::query_as("SELECT dropped, deleted FROM drop_partitions_before($1::regclass, $2)")
                .bind(table)
                .bind(cutoff)
                .fetch_one(pool)
                .await?;
        tracing::info!("Dropped {dropped} day partitions and {deleted} old rows from {table}");
        if table == "spans" {
            sqlx::query("DELETE FROM span_rollups WHERE hour < date_trunc('hour', $1, 'UTC')")
                .bind(cutoff)
                .execute(pool)
                .await?;
        }
    } else {
        let deleted = super::delete_before(pool, table, column, cutoff).await?;
        tracing::info!("Deleted {deleted} old rows from {table}");
    }
    Ok(())
}

pub async fn begin_write(pool: &DbPool) -> sqlx::Result<DbTransaction> {
    pool.begin().await
}

pub async fn get_db_size(pool: &DbPool) -> anyhow::Result<f64> {
    let size: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
        .fetch_one(pool)
        .await?;
    Ok(size as f64 / 1_048_576.0)
}

/// A pool on a fresh schema of `MINIAPM_TEST_DATABASE_URL`. Schemas left by
/// runs older than ten minutes are dropped the first time this is called.
#[cfg(any(test, feature = "test-support"))]
pub async fn test_pool() -> DbPool {
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::OnceCell;

    static NEXT: AtomicU32 = AtomicU32::new(0);
    static SWEPT: OnceCell<()> = OnceCell::const_new();

    let url = std::env::var("MINIAPM_TEST_DATABASE_URL")
        .expect("MINIAPM_TEST_DATABASE_URL must name a PostgreSQL 18 database for the tests");
    let options: PgConnectOptions = url.parse().expect("MINIAPM_TEST_DATABASE_URL");
    let now = jiff::Timestamp::now().as_second();
    let schema = format!(
        "test_{now}_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );

    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect to MINIAPM_TEST_DATABASE_URL");
    SWEPT
        .get_or_init(|| sweep_test_schemas(&admin, now - 600))
        .await;
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .expect("create test schema");
    admin.close().await;

    connect(
        options.options([("search_path", format!("{schema},public"))]),
        2,
    )
    .await
    .expect("Failed to create test database")
}

#[cfg(any(test, feature = "test-support"))]
async fn sweep_test_schemas(admin: &DbPool, before: i64) {
    let schemas: Vec<String> =
        sqlx::query_scalar("SELECT nspname FROM pg_namespace WHERE nspname ~ '^test_[0-9]+_'")
            .fetch_all(admin)
            .await
            .expect("list test schemas");
    for schema in schemas {
        let created: i64 = schema
            .split('_')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(i64::MAX);
        if created < before {
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
                .execute(admin)
                .await
                .expect("drop stale test schema");
        }
    }
}

/// Make inserts into `table` fail when `column` equals `value`
#[cfg(test)]
pub async fn reject_inserts(
    pool: &DbPool,
    table: &str,
    column: &str,
    value: &str,
) -> sqlx::Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE OR REPLACE FUNCTION reject_insert() RETURNS trigger LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'rejected'; END $$;
         CREATE TRIGGER reject_{table} BEFORE INSERT ON {table} FOR EACH ROW
         WHEN (NEW.{column} = '{value}') EXECUTE FUNCTION reject_insert();"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
