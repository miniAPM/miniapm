//! `MiniAPM` monitoring itself. Requests and errors of the collector and the
//! admin are recorded into the `self` project through the regular ingest
//! code, handed over in-process instead of over HTTP.

use std::convert::Infallible;
use std::fmt::{self, Write as _};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::Context as _;
use batch_machines::{Admission, Batch};
use jiff::{SignedDuration, Timestamp};
use rama::http::{Request, Response};
use rama::{Layer, Service};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};
use tracing::field::{Field, Visit};
use tracing::{Event, Instrument, Level, Subscriber};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::{LookupSpan, Registry};

use crate::DbPool;
use crate::models::error::{self, IncomingError};
use crate::models::span;

#[cfg(test)]
mod tests;

/// Records buffered for the writer; beyond this, new records are dropped
const QUEUE: usize = 1024;
/// Maximum total spans and error records staged for one flush
const BATCH: NonZeroU32 = NonZeroU32::new(256).expect("positive batch size");
const BATCH_WAIT: Duration = Duration::from_millis(20);
const DATABASE_SYSTEM: &str = if cfg!(feature = "postgres") {
    "postgresql"
} else {
    "sqlite"
};

static GLOBAL: OnceLock<SelfMonitor> = OnceLock::new();

tokio::task_local! {
    /// Set while the writer runs, so errors it logs are not recorded again
    static WRITING: ();
}

enum Record {
    Spans(Vec<span::OtlpSpan>),
    Error(Box<IncomingError>),
}

/// Handle for recording into the `self` project. Recording never waits:
/// when the writer falls behind, records are dropped.
#[derive(Clone)]
pub struct SelfMonitor {
    tx: mpsc::Sender<Record>,
    closing: Arc<AtomicBool>,
}

/// Owns the self-monitor writer. Dropping it aborts unfinished work.
#[derive(Debug)]
#[must_use = "keep the writer alive and shut it down before closing the database"]
pub struct MonitorWriter {
    stop: oneshot::Sender<()>,
    closing: Arc<AtomicBool>,
    tasks: JoinSet<()>,
}

impl MonitorWriter {
    /// Stop accepting records and flush buffered telemetry for up to five seconds.
    /// Storage failures remain best-effort and are logged by the writer.
    ///
    /// # Errors
    /// Returns an error if flushing times out or the writer task panics.
    pub async fn shutdown(self) -> anyhow::Result<()> {
        self.drain(Duration::from_secs(5)).await
    }

    async fn drain(mut self, grace: Duration) -> anyhow::Result<()> {
        self.closing.store(true, Ordering::Release);
        if self.stop.send(()).is_err() {
            tracing::debug!("Self-monitor writer already stopped");
        }
        match tokio::time::timeout(grace, self.tasks.join_next()).await {
            Ok(Some(result)) => result.context("Self-monitor writer failed")?,
            Ok(None) => {}
            Err(_) => {
                self.tasks.shutdown().await;
                anyhow::bail!("Self-monitor flush exceeded {grace:?}; remaining records discarded");
            }
        }
        Ok(())
    }
}

impl SelfMonitor {
    /// Start an owned background writer for `project_id`, reporting as `service`.
    pub fn start(pool: DbPool, project_id: i64, service: &'static str) -> (Self, MonitorWriter) {
        let (tx, rx) = mpsc::channel(QUEUE);
        let (stop, stopped) = oneshot::channel();
        let closing = Arc::new(AtomicBool::new(false));
        let mut tasks = JoinSet::new();
        tasks.spawn(WRITING.scope((), write(pool, project_id, service, rx, stopped)));
        (
            Self {
                tx,
                closing: closing.clone(),
            },
            MonitorWriter {
                stop,
                closing,
                tasks,
            },
        )
    }

    /// Make this the process-wide monitor behind [`CaptureLayer`] and
    /// [`SelfMonitorLayer::global`]
    pub fn install(self) {
        if GLOBAL.set(self).is_err() {
            tracing::warn!("Self monitor already installed");
        }
    }

    pub fn global() -> Option<&'static Self> {
        GLOBAL.get()
    }

    fn record(&self, record: Record) {
        if !self.closing.load(Ordering::Acquire) {
            // Full or closed queues drop the record: monitoring must never wait.
            self.tx.try_send(record).ok();
        }
    }

    pub async fn trace_job<F, T>(&self, name: &str, job: F) -> anyhow::Result<T>
    where
        F: Future<Output = anyhow::Result<T>>,
    {
        let trace = Trace::start();
        let result = job.instrument(trace.span.clone()).await;
        self.record_trace(&trace, name.to_string(), 5, vec![], result.is_err());
        result
    }

    fn record_trace(
        &self,
        trace: &Trace,
        name: String,
        kind: i32,
        attributes: Vec<span::KeyValue>,
        failed: bool,
    ) {
        let trace_id = format!("{:032x}", rand::random::<u128>());
        let root_id = format!("{:016x}", rand::random::<u64>());
        let queries = trace.queries.take().into_iter().map(|q| span::OtlpSpan {
            trace_id: trace_id.clone(),
            span_id: format!("{:016x}", rand::random::<u64>()),
            parent_span_id: Some(root_id.clone()),
            name: q.summary,
            kind: Some(3),
            start_time_unix_nano: nanos(q.start),
            end_time_unix_nano: nanos(q.end),
            attributes: Some(vec![
                attribute("db.system", DATABASE_SYSTEM),
                attribute("db.statement", q.statement),
            ]),
            events: None,
            status: None,
        });
        let root = span::OtlpSpan {
            trace_id: trace_id.clone(),
            span_id: root_id.clone(),
            parent_span_id: None,
            name,
            kind: Some(kind),
            start_time_unix_nano: nanos(trace.start),
            end_time_unix_nano: nanos(Timestamp::now()),
            attributes: Some(attributes),
            events: None,
            status: Some(span::SpanStatus {
                code: Some(if failed { 2 } else { 1 }),
                message: None,
            }),
        };
        self.record(Record::Spans(
            std::iter::once(root).chain(queries).collect(),
        ));
    }
}

pub async fn trace_job<F, T>(name: &str, job: F) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    match SelfMonitor::global() {
        Some(monitor) => monitor.trace_job(name, job).await,
        None => job.await,
    }
}

struct Trace {
    span: tracing::Span,
    queries: QueryLog,
    start: Timestamp,
}

impl Trace {
    fn start() -> Self {
        let span = tracing::debug_span!("self_monitor");
        let queries = QueryLog::default();
        span.with_subscriber(|(id, dispatch)| {
            if let Some(span) = dispatch.downcast_ref::<Registry>().and_then(|r| r.span(id)) {
                span.extensions_mut().insert(queries.clone());
            }
        });
        Self {
            span,
            queries,
            start: Timestamp::now(),
        }
    }
}

#[derive(Clone, Default)]
struct QueryLog(Arc<Mutex<Vec<Query>>>);

impl QueryLog {
    fn push(&self, query: Query) {
        if let Ok(mut queries) = self.0.lock() {
            queries.push(query);
        }
    }

    fn take(&self) -> Vec<Query> {
        self.0
            .lock()
            .map(|mut queries| std::mem::take(&mut *queries))
            .unwrap_or_default()
    }
}

struct Query {
    summary: String,
    statement: String,
    start: Timestamp,
    end: Timestamp,
}

fn nanos(ts: Timestamp) -> i64 {
    i64::try_from(ts.as_nanosecond()).unwrap_or(i64::MAX)
}

/// Collapse ids and tokens in a path so requests group by route
#[expect(
    clippy::literal_string_with_formatting_args,
    reason = "{id} is a route placeholder"
)]
fn route_of(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            let id = !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit());
            let token = segment.len() >= 16
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if id || token { "{id}" } else { segment }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn attribute(key: &str, value: impl Into<String>) -> span::KeyValue {
    span::KeyValue {
        key: key.to_string(),
        value: span::AttributeValue {
            string_value: Some(value.into()),
            int_value: None,
            double_value: None,
            bool_value: None,
            array_value: None,
        },
    }
}

async fn write(
    pool: DbPool,
    project_id: i64,
    service: &str,
    mut rx: mpsc::Receiver<Record>,
    mut stop: oneshot::Receiver<()>,
) {
    enum Event {
        Deadline,
        Record(Record),
        Drained,
    }
    let epoch = Instant::now();
    let mut batch = Batch::new(BATCH, BATCH_WAIT).expect("nonzero batch wait");
    let (mut spans, mut errors) = (Vec::new(), Vec::new());
    loop {
        let record = tokio::select! {
            biased;
            _ = &mut stop, if !rx.is_closed() => {
                rx.close();
                continue;
            }
            () = wait_for_batch(epoch, batch.deadline()), if !rx.is_closed() => {
                Event::Deadline
            }
            record = rx.recv() => record.map_or(Event::Drained, Event::Record),
        };
        let should_flush = match record {
            Event::Record(Record::Spans(s)) => {
                let mut incoming = s.into_iter();
                while let Some(count) = NonZeroU32::new(
                    u32::try_from(incoming.len())
                        .unwrap_or(u32::MAX)
                        .min(BATCH.get() - batch.pending_cost()),
                ) {
                    let admission = batch
                        .push_many(epoch.elapsed(), count)
                        .expect("span chunk fits the batch");
                    spans.extend(incoming.by_ref().take(count.get() as usize));
                    if let Admission::Flush(_) = admission {
                        flush(&pool, project_id, service, &mut spans, &mut errors).await;
                        batch.flush(epoch.elapsed()).expect("monotonic batch clock");
                    }
                }
                false
            }
            Event::Record(Record::Error(error)) => {
                let admission = batch.push(epoch.elapsed()).expect("room for one error");
                errors.push(*error);
                matches!(admission, Admission::Flush(_))
            }
            Event::Deadline => true,
            Event::Drained => {
                flush(&pool, project_id, service, &mut spans, &mut errors).await;
                break;
            }
        };
        if should_flush {
            flush(&pool, project_id, service, &mut spans, &mut errors).await;
            batch.flush(epoch.elapsed()).expect("monotonic batch clock");
        }
    }
}

async fn wait_for_batch(epoch: Instant, deadline: Option<Duration>) {
    if let Some(deadline) = deadline {
        sleep_until(epoch + deadline).await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn flush(
    pool: &DbPool,
    project_id: i64,
    service: &str,
    spans: &mut Vec<span::OtlpSpan>,
    errors: &mut Vec<IncomingError>,
) {
    if !spans.is_empty() {
        let batch = span::OtlpTraceRequest {
            resource_spans: vec![span::ResourceSpans {
                resource: Some(span::Resource {
                    attributes: Some(vec![attribute("service.name", service)]),
                }),
                scope_spans: Some(vec![span::ScopeSpans {
                    scope: None,
                    spans: std::mem::take(spans),
                }]),
            }],
        };
        if let Err(e) = span::insert_otlp_batch(pool, &batch, Some(project_id)).await {
            tracing::warn!("Failed to record own spans: {}", e);
        }
    }
    for e in errors.drain(..) {
        if let Err(e) = error::insert(pool, &e, Some(project_id)).await {
            tracing::warn!("Failed to record own error: {}", e);
        }
    }
}

/// Records every served request, except health checks and static assets
#[derive(Clone)]
pub struct SelfMonitorLayer {
    monitor: Option<SelfMonitor>,
}

impl SelfMonitorLayer {
    pub const fn new(monitor: Option<SelfMonitor>) -> Self {
        Self { monitor }
    }

    /// Records into the installed monitor, or does nothing without one
    pub fn global() -> Self {
        Self::new(SelfMonitor::global().cloned())
    }
}

impl<S> Layer<S> for SelfMonitorLayer {
    type Service = SelfMonitorService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SelfMonitorService {
            inner,
            monitor: self.monitor.clone(),
        }
    }
}

#[derive(Clone)]
pub struct SelfMonitorService<S> {
    inner: S,
    monitor: Option<SelfMonitor>,
}

impl<S> Service<Request> for SelfMonitorService<S>
where
    S: Service<Request, Output = Response, Error = Infallible> + Send + Sync + 'static,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let Some(monitor) = &self.monitor else {
            return self.inner.serve(req).await;
        };
        let path = req
            .uri()
            .path()
            .unwrap_or_default()
            .as_encoded_str()
            .into_owned();
        if path == "/health" || path.starts_with("/static/") {
            return self.inner.serve(req).await;
        }

        let method = req.method().as_str().to_owned();
        let trace = Trace::start();
        let res = self.inner.serve(req).instrument(trace.span.clone()).await?;
        let status = res.status().as_u16();
        monitor.record_trace(
            &trace,
            format!("{method} {}", route_of(&path)),
            2,
            vec![
                attribute("http.method", method),
                attribute("http.target", path),
                attribute("http.status_code", status.to_string()),
            ],
            status >= 500,
        );
        Ok(res)
    }
}

/// `tracing` layer feeding the `self` project: ERROR events become errors
/// grouped by the file and line that logged them, and sqlx queries become
/// child spans of the request or job they ran in
pub struct CaptureLayer {
    monitor: &'static OnceLock<SelfMonitor>,
}

impl CaptureLayer {
    pub fn global() -> Self {
        Self { monitor: &GLOBAL }
    }

    pub fn filter() -> Targets {
        Targets::new()
            .with_default(Level::ERROR)
            .with_target("sqlx::query", Level::DEBUG)
            .with_target(module_path!(), Level::DEBUG)
    }
}

impl<S> tracing_subscriber::Layer<S> for CaptureLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        if meta.target() == "sqlx::query" {
            let log = ctx
                .event_scope(event)
                .into_iter()
                .flatten()
                .find_map(|span| span.extensions().get::<QueryLog>().cloned());
            if let Some(log) = log {
                let mut query = QueryVisitor::default();
                event.record(&mut query);
                let end = Timestamp::now();
                let elapsed =
                    SignedDuration::try_from_secs_f64(query.elapsed_secs).unwrap_or_default();
                let statement = match query.statement.trim() {
                    "" => query.summary.clone(),
                    sql => sql.to_string(),
                };
                log.push(Query {
                    summary: query.summary,
                    statement,
                    start: end - elapsed,
                    end,
                });
            }
            return;
        }
        if *meta.level() != Level::ERROR || WRITING.try_with(|()| ()).is_ok() {
            return;
        }
        let Some(monitor) = self.monitor.get() else {
            return;
        };

        let mut message = MessageVisitor::default();
        event.record(&mut message);
        let location = format!(
            "{}:{}",
            meta.file().unwrap_or("unknown"),
            meta.line().unwrap_or(0)
        );
        monitor.record(Record::Error(Box::new(IncomingError {
            exception_class: meta.target().to_string(),
            message: message.0,
            backtrace: vec![format!("{location}:in `{}'", meta.target())],
            fingerprint: format!("{}:{location}", meta.target()),
            request_id: None,
            user_id: None,
            params: None,
            timestamp: None,
            source_context: None,
        })));
    }
}

#[derive(Default)]
struct QueryVisitor {
    summary: String,
    statement: String,
    elapsed_secs: f64,
}

impl Visit for QueryVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "summary" => self.summary = value.to_string(),
            "db.statement" => self.statement = value.to_string(),
            _ => {}
        }
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if field.name() == "elapsed_secs" {
            self.elapsed_secs = value;
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {}
}

/// The event's message, followed by its other fields as `key=value`
#[derive(Default)]
struct MessageVisitor(String);

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let separator = if self.0.is_empty() { "" } else { " " };
        // A Debug impl that errors leaves the message cut short rather than
        // panicking inside the tracing layer
        if field.name() == "message" {
            let fields = std::mem::take(&mut self.0);
            write!(self.0, "{value:?}{separator}{fields}").ok();
        } else {
            write!(self.0, "{separator}{}={value:?}", field.name()).ok();
        }
    }
}
