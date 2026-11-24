# MiniAPM

The smallest useful APM. A self-hosted application performance monitor and error tracker built on OpenTelemetry.

![MiniAPM Dashboard](screenshot.png)

## Features

- **Distributed Tracing** - Full request-to-response visibility with waterfall visualization
- **Error Tracking** - Exceptions with stack traces and source context, auto-grouped by fingerprint
- **Route Performance** - P50, P95, P99 latencies with request counts and error rates
- **N+1 Query Detection** - Automatically identifies repeated query patterns
- **Deploy Tracking** - Correlate releases with performance changes
- **Availability SLOs** - Opt-in per-project error budgets and burn rates

### Dashboard performance and availability

- The Routes page links to a separate **7-day web latency estimate** using a
  streaming t-digest. It scans retained root web spans without sorting or
  loading them all into memory, excludes long-lived idle GET streams, and
  labels p50/p95/p99 as approximate. Existing dashboard, route, and MCP
  percentiles are unchanged.
- Set `MINI_APM_AVAILABILITY_SLOS=default=9990,checkout=9995` on the admin
  service to track availability for those project slugs (99.90% and 99.95%).
  Targets are integer basis points from 1 through 9999. Unlisted projects have
  no SLO. The dashboard shows a rolling 24-hour error budget and 1-hour and
  5-minute burn rates. An HTTP status of 500 or higher or an OpenTelemetry error
  status marks a request failed. Counts are based on retained, observed web
  root spans; missing telemetry is not proof of availability. There are no
  notifications or changes to ingestion.
- Overlapping dashboard refreshes for the same project share the in-flight
  result within an admin process. Completed results are not cached.

## Architecture

MiniAPM consists of two services:

| Service | Port | Description |
|---------|------|-------------|
| `miniapm` | 3000 | **Collector** - Ingestion API for traces, errors, deploys |
| `miniapm-admin` | 3001 | **Dashboard** - Web UI for viewing and managing data |

Both services share the same database.

## Database

MiniAPM is built for one database backend, chosen at compile time:

| Backend | Build | Configure |
|---------|-------|-----------|
| SQLite (default) | `cargo build --release` | `SQLITE_PATH` |
| PostgreSQL 18+ | `cargo build --release --no-default-features --features postgres` | `DATABASE_URL` |

PostgreSQL 18 or newer is required: the collector and dashboard refuse to start
against an older server. Both backends run their migrations on startup.

With Docker, build the image with `--build-arg FEATURES=postgres`, or run the
bundled compose files with `POSTGRES_PASSWORD` and `SESSION_SECRET` in `.env`:

```bash
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
```

On PostgreSQL, spans and error occurrences are partitioned by day and retention
drops whole days, so data can outlive its retention period by up to a day.
Several collectors can share one database: each background job runs on one of
them at a time.

### Background maintenance retries

Expired-session cleanup gets at most three attempts, using `chrono-machines`
exponential backoff with full jitter (up to 100 ms then 200 ms). Jiff remains the
date/time library. Every attempt uses the same expiration cutoff.

Only SQLite `BUSY` errors (including extended variants) and PostgreSQL `40001`,
`40P01`, and `55P03` are retryable. Connection failures, pool timeouts, query
cancellations, and permanent errors are not retried. PostgreSQL's job lock stays
held during backoff; another collector skips that run. Cancellation stops retries
and discards the lock session safely.

These bounds cover attempts and backoff, not database query duration. Ingestion
handlers and retention jobs do not acquire any new retries.

### Shutdown

On Ctrl+C or SIGTERM, the collector stops scheduling maintenance jobs and drains
HTTP requests and running jobs concurrently, with a 30-second grace period.
Unfinished jobs are then cancelled and joined before the database pool closes,
including when HTTP draining times out. PostgreSQL advisory-lock sessions are
discarded safely on cancellation. Cancellation does not undo work already committed.

If the HTTP listener fails (for example, because its port is occupied), the
process returns an error without waiting for a signal. Maintenance jobs are
cancelled and joined before the collector closes its database pool.
Shutdown-signal registration or reception failures use the same cleanup path
and return an error rather than panicking or reporting a successful shutdown.

The self-monitor writer groups spans and errors for flushing at 256 items or
after 20 ms of collecting a partial batch. Collection does not wait for storage
or guarantee a database write within 20 ms.

After HTTP and maintenance stop, both binaries give the self-monitor writer up
to five additional seconds to flush accepted telemetry before closing the pool.
New self-monitor records are dropped during this flush. A stalled writer is
cancelled and joined; a warning reports discarded records without masking the
server's result. Self-monitor storage remains best-effort.

## Quick Start

### Docker Compose (recommended)

```yaml
services:
  miniapm:
    image: ghcr.io/miniapm/miniapm
    command: miniapm
    ports:
      - "3000:3000"
    volumes:
      - miniapm_data:/data
    environment:
      - RUST_LOG=mini_apm=info

  miniapm-admin:
    image: ghcr.io/miniapm/miniapm
    command: miniapm-admin
    ports:
      - "3001:3001"
    volumes:
      - miniapm_data:/data
    environment:
      - RUST_LOG=miniapm_admin=info,mini_apm_admin=info,mini_apm=info
      - ENABLE_USER_ACCOUNTS=true
      - SESSION_SECRET=change-me-to-random-string
    depends_on:
      - miniapm

volumes:
  miniapm_data:
```

```bash
docker compose up -d
```

- Collector API: http://localhost:3000
- Dashboard: http://localhost:3001

On first run, check collector logs for API key:
```
INFO mini_apm::server: Single-project mode - API key: proj_abc123...
```

### RubyGems

Prebuilt binaries, no Rust toolchain needed:

```bash
gem install miniapm        # SQLite
gem install miniapm-pg     # PostgreSQL 18+
```

Both install `miniapm`, `miniapm-admin` and `miniapm-cli`. See [ruby/README.md](ruby/README.md).

### From Source

```bash
git clone https://github.com/miniapm/miniapm
cd miniapm

# Run collector
cargo run -p mini-apm

# Run admin dashboard (in another terminal)
cargo run -p mini-apm-admin
```

### Persistent background service on macOS

For Docker Compose with OrbStack or Docker Desktop, see the
[macOS setup guide](docs/macos-docker.md). It covers building this checkout,
persistent SQLite storage, automatic container restarts, logs, and backups.

## Sending Data

### Rails with lapsoss

The `miniapm` gem is the server since 2.0. To report from Rails, use
[lapsoss](https://github.com/seuros/lapsoss):

```ruby
gem "lapsoss"
```

```ruby
# config/initializers/lapsoss.rb
Lapsoss.configure do |config|
  config.use_otlp(
    endpoint: "http://localhost:3000/ingest",
    api_key: ENV["MINIAPM_API_KEY"],
    service_name: "my-app"
  )
end
```

### Any OpenTelemetry SDK

OTLP over HTTP (protobuf or JSON):
```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:3000/ingest
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer proj_abc123...
```

HTTP ingest bodies may be compressed (`Content-Encoding: gzip`, `deflate`, `br` or `zstd`);
the body size limit applies after decompression.

or OTLP over gRPC:
```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:3000
OTEL_EXPORTER_OTLP_PROTOCOL=grpc
OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer proj_abc123...
```

### Error Tracking API

Rust clients can use the [`miniapm-protocol`](crates/miniapm-protocol) crate, which holds the
request types the collector deserializes.

```bash
curl -X POST http://localhost:3000/ingest/errors \
  -H "Authorization: Bearer proj_abc123..." \
  -H "Content-Type: application/json" \
  -d '{
    "exception_class": "RuntimeError",
    "message": "Something went wrong",
    "backtrace": ["app/models/user.rb:42:in `validate'"],
    "fingerprint": "RuntimeError:app/models/user.rb:42",
    "context": {"user_id": 123}
  }'
```

### Deploy Tracking API

```bash
curl -X POST http://localhost:3000/ingest/deploys \
  -H "Authorization: Bearer proj_abc123..." \
  -H "Content-Type: application/json" \
  -d '{
    "version": "v1.2.3",
    "git_sha": "abc123",
    "deployer": "ci"
  }'
```

## Configuration

Feature flags accept `true`/`false` (case-insensitive) or `1`/`0`. Unset flags
default to false; invalid values fail startup rather than silently disabling features.
Retention defaults apply only when unset. Explicit values must be positive whole
days and produce a cutoff within the supported timestamp range.
`SLOW_REQUEST_THRESHOLD_MS` must be finite and positive; its 500 ms default applies
only when unset.
`SESSION_SECRET` must be nonblank when supplied and at least 32 characters when
accounts are enabled. Only an absent secret in single-user mode is generated
automatically. Configuration debug output redacts session secrets and database URLs.
`SQLITE_PATH`, `DATABASE_URL`, and `MINI_APM_URL` must be nonblank UTF-8 when
supplied; defaults or absence apply only when the environment variable is unset.

### Collector (`miniapm`)

| Variable | Default | Description |
|----------|---------|-------------|
| `SQLITE_PATH` | `./data/miniapm.db` | Database file location (SQLite builds) |
| `DATABASE_URL` | | PostgreSQL connection URL (PostgreSQL builds) |
| `RUST_LOG` | `mini_apm=info` | Log level |
| `RETENTION_DAYS_ERRORS` | `30` | Days to keep error data |
| `RETENTION_DAYS_SPANS` | `7` | Days to keep trace spans |
| `SLOW_REQUEST_THRESHOLD_MS` | `500` | Threshold for slow request alerts |
| `ENABLE_PROJECTS` | `false` | Enable multi-project mode |

### Dashboard (`miniapm-admin`)

| Variable | Default | Description |
|----------|---------|-------------|
| `SQLITE_PATH` | `./data/miniapm.db` | Database file location, same as collector (SQLite builds) |
| `DATABASE_URL` | | PostgreSQL connection URL, same as collector (PostgreSQL builds) |
| `ENABLE_USER_ACCOUNTS` | `false` | Enable multi-user authentication |
| `SESSION_SECRET` | (required) | Secret for session cookies |
| `MINI_APM_ADMIN_PASSWORD` | (unset) | Bootstrap password, required only when the users table is empty |
| `MINI_APM_URL` | `http://localhost:3000` | URL for generating links; set to your public dashboard URL |
| `MINI_APM_INGEST_URL` | (unset) | Public base URL of the collector, shown in the dashboard integration instructions |
| `ADMIN_PORT` | `3001` | Dashboard listen port (0–65535); invalid values abort startup |

## Ingestion admission

The collector can optionally limit ingestion requests per project:

```sh
INGEST_REQUESTS_PER_SECOND=100
INGEST_BURST=100
INGEST_MAX_KEYS_PER_SHARD=4096
```

Leave all three unset to disable admission limits. Rate must be finite and between
0.000001 and 1000000; burst is 1–1000000; keys per shard is 1–65536.
Burst defaults to 100 and keys per shard to 4096 when a rate is configured.
The burst and storage settings require a rate.

Each request/export that passes the concurrency gate costs one rate admission,
including batches and malformed payloads. HTTP JSON/protobuf, errors, deploys,
and OTLP gRPC share the
same project budget. Limits run after authentication but before reading bodies;
authentication still queries the database. Existing 10 MiB body limits remain.

HTTP refusals return `429` with a rounded-up `Retry-After` in seconds; gRPC
returns retryable `UNAVAILABLE`. Both quota exhaustion and full limiter shards
are retryable admission refusals. Clients should back off with jitter.

This is **process-local protection**, not a durable or distributed quota:
restarts reset budgets and multiple collectors each have their own budget.
The limiter has 16 bounded shards; recovered project entries are reclaimed.
Health checks, the dashboard/MCP, and internal self-monitoring are excluded.

### Bounded ingestion concurrency

Independently of the rate budget, set `INGEST_MAX_IN_FLIGHT=4` to allow at most
four simultaneous ingestion handlers **across all projects and transports in
one collector**. Unset means unlimited. Valid values are 1–8; the ceiling leaves
headroom in the normal ten-connection pool. Start conservatively (for example, 1)
for SQLite's single writer and tune using representative traffic.

The gate never queues requests. Capacity exhaustion returns HTTP `503` with
`Retry-After: 1` or gRPC `UNAVAILABLE`, without consuming rate budget. A permit
covers body parsing and storage and is released on completion, errors, or
cancellation. Slow uploads therefore occupy slots. Limits are fixed, not adaptive.

Authentication still happens first, so authentication queries and database
contention can delay even rejected requests. Health checks bypass the gate but
share the database pool: this is not a guaranteed health-query reservation.
There is no cross-project fairness or distributed limit across collectors.

## Multi-User Mode

To enable login and user management on the dashboard:

```bash
export SESSION_SECRET=$(openssl rand -hex 32)
export ENABLE_USER_ACCOUNTS=true
```

On the first run against an empty users table, set `MINI_APM_ADMIN_PASSWORD`
through your secret manager before starting the dashboard. The account is
`admin`; the supplied password is required to change after first login and is
never printed to logs. This variable is only consulted when there are no users,
so setting it later does not reset an existing account.

## CLI Commands

```bash
# Collector server
miniapm                         # Start collector (default port 3000)
miniapm -p 8080                 # Start on custom port

# Admin dashboard
miniapm-admin                   # Start dashboard (default port 3001)

# CLI tools
miniapm-cli list-projects             # List projects and their API keys
miniapm-cli regenerate-key <project>  # Regenerate a project's API key
```

## Health Checks

Both services expose health endpoints:

```bash
# Collector
curl http://localhost:3000/health

# Dashboard
curl http://localhost:3001/health
```

## Development

```bash
# Run tests
cargo test --workspace

# Run tests against PostgreSQL (each test gets its own schema in that database)
MINIAPM_TEST_DATABASE_URL=postgres://user:pass@localhost/miniapm_test \
  cargo test --workspace --no-default-features --features postgres

# Run collector
cargo run -p mini-apm

# Run dashboard
cargo run -p mini-apm-admin

# Run CLI
cargo run -p mini-apm-cli -- list-projects

# Check formatting
cargo fmt --all --check

# Run clippy
cargo clippy --workspace
```

## Tech Stack

- **Rust** with [Rama](https://github.com/plabayo/rama) web framework
- **SQLite** or **PostgreSQL 18+** - automatic migrations
- **OTLP/HTTP** - Standard OpenTelemetry protocol

## License

MIT License - see [LICENSE](LICENSE) for details.
