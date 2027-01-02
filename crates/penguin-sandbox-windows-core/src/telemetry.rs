//! Structured `tracing` subscriber and best-effort OTLP/HTTP JSON exporter.
//!
//! Emits JSON logs (scrubbing secret attributes) and flushes OpenTelemetry
//! logs, metrics (counters, gauges, histograms), and spans to
//! `$OTEL_EXPORTER_OTLP_ENDPOINT` without ever breaking launcher execution.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing_core::field::{Field, Visit};
use tracing_core::span::{Attributes, Id, Record};
use tracing_core::{Event, Interest, Metadata, Subscriber};

/// OTel severity number for DEBUG records.
pub const SEVERITY_DEBUG: u8 = 5;
/// OTel severity number for INFO records.
pub const SEVERITY_INFO: u8 = 9;
/// OTel severity number for WARN records.
pub const SEVERITY_WARN: u8 = 13;
/// OTel severity number for ERROR records.
pub const SEVERITY_ERROR: u8 = 17;
/// Sentinel threshold suppressing stderr log output.
pub const SEVERITY_OFF: u8 = 255;

const MAX_BUFFERED_ITEMS: usize = 512;
const HISTOGRAM_BOUNDS_MS: [f64; 6] = [5.0, 20.0, 50.0, 100.0, 250.0, 1000.0];

static GLOBAL_TELEMETRY: OnceLock<Arc<TelemetryState>> = OnceLock::new();

/// Returns current UNIX epoch time in nanoseconds.
pub fn unix_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Returns `true` if `key` names a sensitive field whose value must be scrubbed.
pub fn is_sensitive_field(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("authorization")
        || lower.contains("credential")
}

fn parse_debug_env(raw: Option<&str>) -> bool {
    raw.map(|v| {
        let norm = v.trim().to_ascii_lowercase();
        norm == "1" || norm == "true"
    })
    .unwrap_or(false)
}

fn resolve_stderr_min_severity(default_min: u8) -> u8 {
    if parse_debug_env(std::env::var("GWSHELL_DEBUG").ok().as_deref()) {
        return SEVERITY_DEBUG;
    }
    if let Some(level) = std::env::var("RUST_LOG")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
    {
        return match level.as_str() {
            "trace" | "debug" => SEVERITY_DEBUG,
            "info" => SEVERITY_INFO,
            "warn" | "warning" => SEVERITY_WARN,
            "error" => SEVERITY_ERROR,
            "off" => SEVERITY_OFF,
            _ => default_min,
        };
    }
    default_min
}

#[derive(Debug, Clone)]
struct RecordedLog {
    ts_ns: u64,
    severity: u8,
    severity_text: &'static str,
    target: String,
    body: String,
    attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct RecordedSpan {
    trace_id: String,
    span_id: String,
    name: String,
    start_ns: u64,
    end_ns: u64,
    attributes: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct LatencyHistogram {
    count: u64,
    sum: f64,
    buckets: [u64; HISTOGRAM_BOUNDS_MS.len() + 1],
}

impl LatencyHistogram {
    fn observe(&mut self, value_ms: f64) {
        self.count = self.count.saturating_add(1);
        self.sum += value_ms.max(0.0);
        let mut idx = HISTOGRAM_BOUNDS_MS.len();
        for (i, bound) in HISTOGRAM_BOUNDS_MS.iter().enumerate() {
            if value_ms <= *bound {
                idx = i;
                break;
            }
        }
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
    }

    fn snapshot(&self) -> (u64, f64, Vec<u64>) {
        (self.count, self.sum, self.buckets.to_vec())
    }
}

/// Shared telemetry buffers and atomic metric counters backing `tracing`.
pub struct TelemetryState {
    service_name: String,
    otlp_endpoint: Option<String>,
    stderr_min_severity: AtomicU8,
    next_span_id: AtomicU64,
    launches_total: AtomicU64,
    denylist_blocked: AtomicU64,
    active_mounts_gauge: AtomicU64,
    launch_duration_ms: Mutex<LatencyHistogram>,
    logs: Mutex<Vec<RecordedLog>>,
    spans: Mutex<Vec<RecordedSpan>>,
    open_spans: Mutex<BTreeMap<u64, RecordedSpan>>,
}

impl TelemetryState {
    fn new(service_name: String, otlp_endpoint: Option<String>, stderr_min: u8) -> Self {
        Self {
            service_name,
            otlp_endpoint,
            stderr_min_severity: AtomicU8::new(stderr_min),
            next_span_id: AtomicU64::new(1),
            launches_total: AtomicU64::new(0),
            denylist_blocked: AtomicU64::new(0),
            active_mounts_gauge: AtomicU64::new(0),
            launch_duration_ms: Mutex::new(LatencyHistogram::default()),
            logs: Mutex::new(Vec::new()),
            spans: Mutex::new(Vec::new()),
            open_spans: Mutex::new(BTreeMap::new()),
        }
    }

    fn push_log(&self, entry: RecordedLog) {
        if entry.severity >= self.stderr_min_severity.load(Ordering::Relaxed) {
            let line = json!({
                "ts_ns": entry.ts_ns.to_string(),
                "level": entry.severity_text,
                "target": entry.target,
                "message": entry.body,
                "fields": entry.attributes,
            });
            let _ = writeln!(std::io::stderr(), "{line}");
        }
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= MAX_BUFFERED_ITEMS {
                logs.remove(0);
            }
            logs.push(entry);
        }
    }

    fn build_logs_payload(&self, logs: &[RecordedLog]) -> Value {
        let records: Vec<Value> = logs
            .iter()
            .map(|l| {
                let attrs: Vec<Value> = l
                    .attributes
                    .iter()
                    .map(|(k, v)| {
                        json!({
                            "key": k,
                            "value": { "stringValue": v }
                        })
                    })
                    .collect();
                json!({
                    "timeUnixNano": l.ts_ns.to_string(),
                    "severityNumber": l.severity,
                    "severityText": l.severity_text,
                    "body": { "stringValue": l.body },
                    "attributes": attrs
                })
            })
            .collect();
        json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [{
                        "key": "service.name",
                        "value": { "stringValue": self.service_name }
                    }]
                },
                "scopeLogs": [{
                    "scope": { "name": "gwshell" },
                    "logRecords": records
                }]
            }]
        })
    }

    fn build_metrics_payload(&self) -> Value {
        let now = unix_time_ns().to_string();
        let launches = self.launches_total.load(Ordering::Relaxed);
        let blocked = self.denylist_blocked.load(Ordering::Relaxed);
        let mounts = self.active_mounts_gauge.load(Ordering::Relaxed);
        let (h_count, h_sum, h_buckets) = self
            .launch_duration_ms
            .lock()
            .map(|g| g.snapshot())
            .unwrap_or((0, 0.0, vec![0; HISTOGRAM_BOUNDS_MS.len() + 1]));
        let bucket_counts: Vec<String> = h_buckets.iter().map(|c| c.to_string()).collect();
        json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [{
                        "key": "service.name",
                        "value": { "stringValue": self.service_name }
                    }]
                },
                "scopeMetrics": [{
                    "scope": { "name": "gwshell" },
                    "metrics": [
                        {
                            "name": "gwshell.launches.total",
                            "sum": {
                                "isMonotonic": true,
                                "aggregationTemporality": 2,
                                "dataPoints": [{
                                    "timeUnixNano": now,
                                    "asInt": launches.to_string()
                                }]
                            }
                        },
                        {
                            "name": "gwshell.denylist.blocked",
                            "sum": {
                                "isMonotonic": true,
                                "aggregationTemporality": 2,
                                "dataPoints": [{
                                    "timeUnixNano": now,
                                    "asInt": blocked.to_string()
                                }]
                            }
                        },
                        {
                            "name": "gwshell.mounts.configured",
                            "gauge": {
                                "dataPoints": [{
                                    "timeUnixNano": now,
                                    "asInt": mounts.to_string()
                                }]
                            }
                        },
                        {
                            "name": "gwshell.launch.duration_ms",
                            "histogram": {
                                "aggregationTemporality": 2,
                                "dataPoints": [{
                                    "timeUnixNano": now,
                                    "count": h_count.to_string(),
                                    "sum": h_sum,
                                    "explicitBounds": HISTOGRAM_BOUNDS_MS,
                                    "bucketCounts": bucket_counts
                                }]
                            }
                        }
                    ]
                }]
            }]
        })
    }

    fn build_traces_payload(&self, spans: &[RecordedSpan]) -> Value {
        let otel_spans: Vec<Value> = spans
            .iter()
            .map(|s| {
                let attrs: Vec<Value> = s
                    .attributes
                    .iter()
                    .map(|(k, v)| {
                        json!({
                            "key": k,
                            "value": { "stringValue": v }
                        })
                    })
                    .collect();
                json!({
                    "traceId": s.trace_id,
                    "spanId": s.span_id,
                    "name": s.name,
                    "kind": 1,
                    "startTimeUnixNano": s.start_ns.to_string(),
                    "endTimeUnixNano": s.end_ns.to_string(),
                    "attributes": attrs
                })
            })
            .collect();
        json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [{
                        "key": "service.name",
                        "value": { "stringValue": self.service_name }
                    }]
                },
                "scopeSpans": [{
                    "scope": { "name": "gwshell" },
                    "spans": otel_spans
                }]
            }]
        })
    }
}

struct JsonFieldVisitor {
    message: String,
    attributes: BTreeMap<String, String>,
}

impl JsonFieldVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            attributes: BTreeMap::new(),
        }
    }

    fn record_pair(&mut self, field: &Field, value: String) {
        let name = field.name();
        if name == "message" {
            self.message = value;
        } else if is_sensitive_field(name) {
            self.attributes
                .insert(name.to_string(), "REDACTED".to_string());
        } else {
            self.attributes.insert(name.to_string(), value);
        }
    }
}

impl Visit for JsonFieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record_pair(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_pair(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_pair(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_pair(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_pair(field, value.to_string());
    }
}

struct GwshellSubscriber {
    state: Arc<TelemetryState>,
}

impl Subscriber for GwshellSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw_id = self.state.next_span_id.fetch_add(1, Ordering::Relaxed);
        let mut visitor = JsonFieldVisitor::new();
        span.record(&mut visitor);
        let rec = RecordedSpan {
            trace_id: format!("{raw_id:032x}"),
            span_id: format!("{raw_id:016x}"),
            name: span.metadata().name().to_string(),
            start_ns: unix_time_ns(),
            end_ns: 0,
            attributes: visitor.attributes,
        };
        if let Ok(mut open) = self.state.open_spans.lock() {
            open.insert(raw_id, rec);
        }
        Id::from_u64(raw_id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut visitor = JsonFieldVisitor::new();
        values.record(&mut visitor);
        if let Ok(mut open) = self.state.open_spans.lock()
            && let Some(entry) = open.get_mut(&span.into_u64())
        {
            for (k, v) in visitor.attributes {
                entry.attributes.insert(k, v);
            }
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let (severity, severity_text) = match *meta.level() {
            tracing_core::Level::ERROR => (SEVERITY_ERROR, "ERROR"),
            tracing_core::Level::WARN => (SEVERITY_WARN, "WARN"),
            tracing_core::Level::INFO => (SEVERITY_INFO, "INFO"),
            tracing_core::Level::DEBUG => (SEVERITY_DEBUG, "DEBUG"),
            tracing_core::Level::TRACE => (SEVERITY_DEBUG, "TRACE"),
        };
        let mut visitor = JsonFieldVisitor::new();
        event.record(&mut visitor);
        let body = if visitor.message.is_empty() {
            meta.name().to_string()
        } else {
            visitor.message
        };
        self.state.push_log(RecordedLog {
            ts_ns: unix_time_ns(),
            severity,
            severity_text,
            target: meta.target().to_string(),
            body,
            attributes: visitor.attributes,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}

    fn try_close(&self, id: Id) -> bool {
        let key = id.into_u64();
        let finished = self
            .state
            .open_spans
            .lock()
            .ok()
            .and_then(|mut open| open.remove(&key));
        if let Some(mut span) = finished {
            span.end_ns = unix_time_ns();
            if let Ok(mut spans) = self.state.spans.lock() {
                if spans.len() >= MAX_BUFFERED_ITEMS {
                    spans.remove(0);
                }
                spans.push(span);
            }
        }
        true
    }
}

/// Process-wide handle for emitting metrics and flushing OTLP/HTTP JSON payloads.
#[derive(Clone)]
pub struct TelemetryHandle {
    state: Arc<TelemetryState>,
}

impl TelemetryHandle {
    /// Initializes the global `tracing` subscriber once using `OTEL_*` environment variables.
    pub fn init(service_name: &str) -> Self {
        let state = GLOBAL_TELEMETRY.get_or_init(|| {
            let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty());
            let min_sev = resolve_stderr_min_severity(SEVERITY_WARN);
            let s = Arc::new(TelemetryState::new(
                service_name.to_string(),
                endpoint,
                min_sev,
            ));
            let subscriber = GwshellSubscriber {
                state: Arc::clone(&s),
            };
            let _ = tracing_core::dispatcher::set_global_default(tracing_core::Dispatch::new(
                subscriber,
            ));
            s
        });
        Self {
            state: Arc::clone(state),
        }
    }

    /// Creates an isolated telemetry handle for unit tests without touching global state.
    #[cfg(test)]
    pub fn new_isolated(service_name: &str, endpoint: Option<String>) -> Self {
        Self {
            state: Arc::new(TelemetryState::new(
                service_name.to_string(),
                endpoint,
                SEVERITY_OFF,
            )),
        }
    }

    /// Overrides the minimum stderr log severity threshold.
    pub fn set_stderr_min_severity(&self, min_severity: u8) {
        self.state
            .stderr_min_severity
            .store(min_severity, Ordering::Relaxed);
    }

    /// Increments the launcher invocations counter.
    pub fn record_launch(&self) {
        self.state.launches_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the blocked sensitive Windows path counter.
    pub fn record_denylist_block(&self) {
        self.state.denylist_blocked.fetch_add(1, Ordering::Relaxed);
    }

    /// Updates the configured mounts gauge.
    pub fn set_mounts_configured(&self, count: u64) {
        self.state
            .active_mounts_gauge
            .store(count, Ordering::Relaxed);
    }

    /// Records a launch resolution latency observation in milliseconds.
    pub fn record_launch_duration_ms(&self, duration_ms: f64) {
        if let Ok(mut hist) = self.state.launch_duration_ms.lock() {
            hist.observe(duration_ms);
        }
    }

    /// Flushes buffered logs, metrics, and spans to `$OTEL_EXPORTER_OTLP_ENDPOINT` best-effort.
    pub fn flush_otlp(&self) {
        let Some(ref base) = self.state.otlp_endpoint else {
            return;
        };
        let logs = self
            .state
            .logs
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        if !logs.is_empty() {
            let payload = self.state.build_logs_payload(&logs);
            let _ = post_otlp_json(&format!("{base}/v1/logs"), &payload);
        }
        let metrics_payload = self.state.build_metrics_payload();
        let _ = post_otlp_json(&format!("{base}/v1/metrics"), &metrics_payload);

        let spans = self
            .state
            .spans
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        if !spans.is_empty() {
            let payload = self.state.build_traces_payload(&spans);
            let _ = post_otlp_json(&format!("{base}/v1/traces"), &payload);
        }
    }
}

/// Parses an `http://host:port[/prefix]` URL into `(host, port, path)`.
fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// OTLP endpoint is supported by std client: {url}"))?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (h, tail) = after
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 OTLP endpoint: {url}"))?;
        let p = if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| format!("invalid port in OTLP endpoint: {url}"))?
        } else {
            80
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("invalid port in OTLP endpoint: {url}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(format!("empty host in OTLP endpoint: {url}"));
    }
    Ok((host, port, path_part.to_string()))
}

fn post_otlp_json(url: &str, body: &Value) -> Result<(), String> {
    let (host, port, path) = parse_http_url(url)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("failed resolving OTLP endpoint {host}:{port}: {e}"))?
        .collect();
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| format!("no address for OTLP endpoint {host}:{port}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|e| format!("failed connecting OTLP endpoint {addr}: {e}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let payload =
        serde_json::to_vec(body).map_err(|e| format!("failed serializing OTLP payload: {e}"))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("failed writing OTLP request headers: {e}"))?;
    stream
        .write_all(&payload)
        .map_err(|e| format!("failed writing OTLP request body: {e}"))?;
    let mut sink = [0u8; 256];
    let _ = stream.read(&mut sink);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn sensitive_fields_are_scrubbed_and_histogram_records() {
        assert!(is_sensitive_field("api_key"));
        assert!(is_sensitive_field("ANTHROPIC_TOKEN"));
        assert!(is_sensitive_field("Authorization"));
        assert!(!is_sensitive_field("sandbox_mode"));

        let h = TelemetryHandle::new_isolated("test-svc", None);
        h.record_launch();
        h.record_denylist_block();
        h.set_mounts_configured(3);
        h.record_launch_duration_ms(12.5);
        h.record_launch_duration_ms(150.0);

        let metrics = h.state.build_metrics_payload();
        let text = metrics.to_string();
        assert!(text.contains("gwshell.launches.total"));
        assert!(text.contains("gwshell.denylist.blocked"));
        assert!(text.contains("gwshell.mounts.configured"));
        assert!(text.contains("gwshell.launch.duration_ms"));
    }

    #[test]
    fn otlp_flush_posts_to_local_sink_and_ignores_dead_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind sink");
        let addr = listener.local_addr().expect("addr");
        let worker = std::thread::spawn(move || {
            let mut got = Vec::new();
            for _ in 0..3 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    got.push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
            }
            got
        });

        let h = TelemetryHandle::new_isolated("test-sink", Some(format!("http://{addr}")));
        h.record_launch();
        h.record_launch_duration_ms(8.0);
        h.state.push_log(RecordedLog {
            ts_ns: unix_time_ns(),
            severity: SEVERITY_INFO,
            severity_text: "INFO",
            target: "gwshell_core::telemetry".to_string(),
            body: "hello".to_string(),
            attributes: BTreeMap::new(),
        });
        if let Ok(mut spans) = h.state.spans.lock() {
            spans.push(RecordedSpan {
                trace_id: "00000000000000000000000000000001".to_string(),
                span_id: "0000000000000001".to_string(),
                name: "gwshell.run".to_string(),
                start_ns: 1,
                end_ns: 2,
                attributes: BTreeMap::new(),
            });
        }
        h.flush_otlp();
        let reqs = worker.join().expect("join sink");
        assert!(reqs.iter().any(|r| r.starts_with("POST /v1/logs ")));
        assert!(reqs.iter().any(|r| r.starts_with("POST /v1/metrics ")));
        assert!(reqs.iter().any(|r| r.starts_with("POST /v1/traces ")));

        let dead = TelemetryHandle::new_isolated("dead", Some("http://127.0.0.1:1".to_string()));
        dead.record_launch();
        dead.flush_otlp();
    }
}
