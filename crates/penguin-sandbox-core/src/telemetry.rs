//! Structured tracing subscriber and best-effort OTLP/HTTP JSON exporter.
//!
//! Emits structured JSON logs to stderr (scrubbing secret fields) and flushes
//! OpenTelemetry logs, metrics (counters, histograms, gauges), and spans to
//! `$OTEL_EXPORTER_OTLP_ENDPOINT` without ever failing application calls.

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

/// OTel severity number for DEBUG log records.
pub const SEVERITY_DEBUG: u8 = 5;
/// OTel severity number for INFO log records.
pub const SEVERITY_INFO: u8 = 9;
/// OTel severity number for WARN log records.
pub const SEVERITY_WARN: u8 = 13;
/// OTel severity number for ERROR log records.
pub const SEVERITY_ERROR: u8 = 17;
/// Sentinel severity threshold suppressing all stderr JSON log lines.
pub const SEVERITY_OFF: u8 = 255;

static GLOBAL_TELEMETRY: OnceLock<Arc<TelemetryState>> = OnceLock::new();

/// Returns `true` when `GSHELL_DEBUG` enables verbose stderr diagnostics (`1` or `true`).
pub fn env_debug_enabled() -> bool {
    parse_debug_flag(std::env::var("GSHELL_DEBUG").ok().as_deref())
}

fn parse_debug_flag(raw: Option<&str>) -> bool {
    raw.map(|v| {
        let norm = v.trim().to_ascii_lowercase();
        norm == "1" || norm == "true"
    })
    .unwrap_or(false)
}

fn resolve_stderr_min_severity_from(
    default_min: u8,
    gshell_debug: Option<&str>,
    rust_log: Option<&str>,
) -> u8 {
    if parse_debug_flag(gshell_debug) {
        return SEVERITY_DEBUG;
    }
    if let Some(level) = rust_log.map(|s| s.trim().to_ascii_lowercase()) {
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

fn resolve_stderr_min_severity(default_min: u8) -> u8 {
    resolve_stderr_min_severity_from(
        default_min,
        std::env::var("GSHELL_DEBUG").ok().as_deref(),
        std::env::var("RUST_LOG").ok().as_deref(),
    )
}

/// Shared telemetry state backing both the `tracing` subscriber and OTLP flushes.
///
/// Tracks atomic metrics, bounded log/span buffers, and the optional OTLP
/// endpoint read from standard `OTEL_*` environment variables.
pub struct TelemetryState {
    service_name: String,
    otlp_endpoint: Option<String>,
    stderr_min_severity: AtomicU8,
    next_span_id: AtomicU64,
    egress_allowed: AtomicU64,
    egress_denied: AtomicU64,
    vault_injections_allowed: AtomicU64,
    vault_injections_denied: AtomicU64,
    sandboxes_started: AtomicU64,
    active_sandboxes: AtomicU64,
    egress_latency_ms: Mutex<Vec<f64>>,
    boot_latency_ms: Mutex<Vec<f64>>,
    logs: Mutex<Vec<Value>>,
    spans: Mutex<Vec<Value>>,
    open_spans: Mutex<BTreeMap<u64, SpanRecord>>,
}

struct SpanRecord {
    name: String,
    trace_id: String,
    span_id: String,
    start_ns: u64,
    attrs: Vec<Value>,
}

/// Process-level handle to flush buffered OpenTelemetry signals on shutdown.
///
/// Cloning the handle shares the underlying [`TelemetryState`].
#[derive(Clone)]
pub struct TelemetryHandle {
    state: Arc<TelemetryState>,
}

impl TelemetryHandle {
    /// Initializes global structured logging and OTel collection for `service_name`
    /// with default `INFO` stderr severity (overridable via `GSHELL_DEBUG`/`RUST_LOG`).
    ///
    /// Safe to call multiple times; subsequent calls return a handle bound to
    /// the existing global [`TelemetryState`].
    pub fn init(service_name: &str) -> Self {
        Self::init_with_stderr_severity(service_name, SEVERITY_INFO)
    }

    /// Initializes global structured logging and OTel collection for `service_name`
    /// using `default_min_severity` for stderr output (OTLP capture always records all levels).
    ///
    /// `GSHELL_DEBUG=1`/`true` and `RUST_LOG` override `default_min_severity`.
    pub fn init_with_stderr_severity(service_name: &str, default_min_severity: u8) -> Self {
        let state = GLOBAL_TELEMETRY
            .get_or_init(|| {
                let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .ok()
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty());
                let svc = std::env::var("OTEL_SERVICE_NAME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| service_name.to_string());
                let min_sev = resolve_stderr_min_severity(default_min_severity);
                let st = Arc::new(TelemetryState {
                    service_name: svc,
                    otlp_endpoint: endpoint,
                    stderr_min_severity: AtomicU8::new(min_sev),
                    next_span_id: AtomicU64::new(1),
                    egress_allowed: AtomicU64::new(0),
                    egress_denied: AtomicU64::new(0),
                    vault_injections_allowed: AtomicU64::new(0),
                    vault_injections_denied: AtomicU64::new(0),
                    sandboxes_started: AtomicU64::new(0),
                    active_sandboxes: AtomicU64::new(0),
                    egress_latency_ms: Mutex::new(Vec::new()),
                    boot_latency_ms: Mutex::new(Vec::new()),
                    logs: Mutex::new(Vec::new()),
                    spans: Mutex::new(Vec::new()),
                    open_spans: Mutex::new(BTreeMap::new()),
                });
                let sub = GshellSubscriber {
                    state: Arc::clone(&st),
                };
                // Ignore AlreadySet errors in multi-test processes.
                let _ =
                    tracing_core::dispatcher::set_global_default(tracing_core::Dispatch::new(sub));
                st
            })
            .clone();
        Self { state }
    }

    /// Updates the minimum OTel severity number printed as JSON lines to stderr.
    ///
    /// Does not filter OTLP log buffering, which always captures all severities.
    pub fn set_stderr_min_severity(&self, min_severity: u8) {
        self.state
            .stderr_min_severity
            .store(min_severity, Ordering::Relaxed);
    }

    /// Returns the shared telemetry handle if [`init`](Self::init) was called.
    pub fn current() -> Option<Self> {
        GLOBAL_TELEMETRY.get().cloned().map(|state| Self { state })
    }

    /// Records an allowed or denied egress decision and its latency histogram sample.
    pub fn record_egress(&self, allowed: bool, duration_ms: f64) {
        if allowed {
            self.state.egress_allowed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.state.egress_denied.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut hist) = self.state.egress_latency_ms.lock()
            && hist.len() < 4096
        {
            hist.push(duration_ms.max(0.0));
        }
    }

    /// Records an allowed or denied credential vault injection and its latency sample.
    pub fn record_vault_injection(&self, allowed: bool, latency_ms: f64) {
        if allowed {
            self.state
                .vault_injections_allowed
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.state
                .vault_injections_denied
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut hist) = self.state.egress_latency_ms.lock()
            && hist.len() < 4096
        {
            hist.push(latency_ms.max(0.0));
        }
    }

    /// Increments started sandbox counter and records boot latency in milliseconds.
    pub fn record_sandbox_start(&self, boot_ms: f64) {
        self.state.sandboxes_started.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut hist) = self.state.boot_latency_ms.lock()
            && hist.len() < 1024
        {
            hist.push(boot_ms.max(0.0));
        }
    }

    /// Updates the gauge of currently active sandboxes.
    pub fn set_active_sandboxes(&self, count: u64) {
        self.state.active_sandboxes.store(count, Ordering::Relaxed);
    }

    /// Records a completed span directly for proxy/RPC operations.
    pub fn record_span(&self, name: &str, start_ns: u64, end_ns: u64, attrs: Vec<(&str, String)>) {
        let seq = self.state.next_span_id.fetch_add(1, Ordering::Relaxed);
        let trace_id = format!("{:016x}{:016x}", start_ns, seq);
        let span_id = format!("{:016x}", seq);
        let attributes: Vec<Value> = attrs
            .into_iter()
            .filter(|(k, _)| !is_sensitive_field(k))
            .map(|(k, v)| json!({ "key": k, "value": { "stringValue": v } }))
            .collect();
        if let Ok(mut spans) = self.state.spans.lock()
            && spans.len() < 1024
        {
            spans.push(json!({
                "traceId": trace_id,
                "spanId": span_id,
                "name": name,
                "kind": 1,
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": end_ns.max(start_ns).to_string(),
                "attributes": attributes
            }));
        }
    }

    /// Flushes buffered logs, metrics, and spans to `$OTEL_EXPORTER_OTLP_ENDPOINT`.
    ///
    /// Exporter failures are swallowed intentionally so a dead collector never
    /// disrupts sandbox or proxy operation.
    pub fn flush_otlp(&self) {
        let Some(endpoint) = self.state.otlp_endpoint.as_deref() else {
            return;
        };
        let now_ns = unix_time_ns();
        let resource = json!({
            "attributes": [
                { "key": "service.name", "value": { "stringValue": self.state.service_name } }
            ]
        });

        let drained_logs = self
            .state
            .logs
            .lock()
            .map(|mut l| std::mem::take(&mut *l))
            .unwrap_or_default();
        if !drained_logs.is_empty() {
            let body = json!({
                "resourceLogs": [{
                    "resource": resource,
                    "scopeLogs": [{
                        "scope": { "name": self.state.service_name },
                        "logRecords": drained_logs
                    }]
                }]
            });
            let _ = post_otlp_json(endpoint, "/v1/logs", &body.to_string());
        }

        let egress_allowed = self.state.egress_allowed.load(Ordering::Relaxed);
        let egress_denied = self.state.egress_denied.load(Ordering::Relaxed);
        let vault_allowed = self.state.vault_injections_allowed.load(Ordering::Relaxed);
        let vault_denied = self.state.vault_injections_denied.load(Ordering::Relaxed);
        let sandboxes_started = self.state.sandboxes_started.load(Ordering::Relaxed);
        let active = self.state.active_sandboxes.load(Ordering::Relaxed);
        let egress_samples = self
            .state
            .egress_latency_ms
            .lock()
            .map(|mut h| std::mem::take(&mut *h))
            .unwrap_or_default();
        let boot_samples = self
            .state
            .boot_latency_ms
            .lock()
            .map(|mut h| std::mem::take(&mut *h))
            .unwrap_or_default();

        let mut metrics = vec![
            sum_metric(
                "gshell_egress_requests_total",
                now_ns,
                vec![("allowed", egress_allowed), ("denied", egress_denied)],
            ),
            sum_metric(
                "gshell_vault_injections_total",
                now_ns,
                vec![("allowed", vault_allowed), ("denied", vault_denied)],
            ),
            sum_metric(
                "gshell_sandboxes_started_total",
                now_ns,
                vec![("all", sandboxes_started)],
            ),
            json!({
                "name": "gshell_active_sandboxes",
                "gauge": {
                    "dataPoints": [{
                        "timeUnixNano": now_ns.to_string(),
                        "asInt": active.to_string()
                    }]
                }
            }),
        ];
        if !egress_samples.is_empty() {
            metrics.push(histogram_metric(
                "gshell_egress_duration_ms",
                now_ns,
                &egress_samples,
            ));
        }
        if !boot_samples.is_empty() {
            metrics.push(histogram_metric(
                "gshell_sandbox_boot_ms",
                now_ns,
                &boot_samples,
            ));
        }
        let metrics_body = json!({
            "resourceMetrics": [{
                "resource": resource,
                "scopeMetrics": [{
                    "scope": { "name": self.state.service_name },
                    "metrics": metrics
                }]
            }]
        });
        let _ = post_otlp_json(endpoint, "/v1/metrics", &metrics_body.to_string());

        let drained_spans = self
            .state
            .spans
            .lock()
            .map(|mut s| std::mem::take(&mut *s))
            .unwrap_or_default();
        if !drained_spans.is_empty() {
            let traces_body = json!({
                "resourceSpans": [{
                    "resource": resource,
                    "scopeSpans": [{
                        "scope": { "name": self.state.service_name },
                        "spans": drained_spans
                    }]
                }]
            });
            let _ = post_otlp_json(endpoint, "/v1/traces", &traces_body.to_string());
        }
    }
}

/// Returns current Unix timestamp in nanoseconds.
pub fn unix_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Returns current Unix timestamp in seconds.
pub fn unix_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Builds an OTLP monotonic sum counter metric JSON object.
fn sum_metric(name: &str, now_ns: u64, series: Vec<(&str, u64)>) -> Value {
    let data_points: Vec<Value> = series
        .into_iter()
        .map(|(outcome, count)| {
            json!({
                "timeUnixNano": now_ns.to_string(),
                "asInt": count.to_string(),
                "attributes": [{
                    "key": "outcome",
                    "value": { "stringValue": outcome }
                }]
            })
        })
        .collect();
    json!({
        "name": name,
        "sum": {
            "aggregationTemporality": 2,
            "isMonotonic": true,
            "dataPoints": data_points
        }
    })
}

/// Builds an OTLP histogram metric JSON object with explicit latency buckets.
fn histogram_metric(name: &str, now_ns: u64, samples: &[f64]) -> Value {
    let bounds = [1.0, 5.0, 20.0, 100.0, 500.0, 2000.0];
    let mut buckets = vec![0u64; bounds.len() + 1];
    let mut sum = 0.0f64;
    for &s in samples {
        sum += s;
        let mut placed = false;
        for (idx, &b) in bounds.iter().enumerate() {
            if s <= b {
                buckets[idx] += 1;
                placed = true;
                break;
            }
        }
        if !placed {
            buckets[bounds.len()] += 1;
        }
    }
    json!({
        "name": name,
        "histogram": {
            "aggregationTemporality": 2,
            "dataPoints": [{
                "timeUnixNano": now_ns.to_string(),
                "count": samples.len().to_string(),
                "sum": sum,
                "explicitBounds": bounds,
                "bucketCounts": buckets.iter().map(|c| c.to_string()).collect::<Vec<_>>()
            }]
        }
    })
}

/// Sends a single HTTP/1.1 POST JSON payload to the OTLP collector endpoint.
///
/// Only plaintext `http://host:port` endpoints are dialed directly to keep
/// telemetry zero-dependency and fast on local/in-cluster OTel collectors.
fn post_otlp_json(endpoint: &str, path: &str, payload: &str) -> Option<()> {
    let rest = endpoint.strip_prefix("http://")?;
    let host_port = rest.split('/').next()?;
    let addr: SocketAddr = host_port.to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let _ = stream.flush();
    let mut resp = [0u8; 256];
    let _ = stream.read(&mut resp);
    Some(())
}

/// Returns true for field names that might carry credentials or PII.
fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("authorization")
        || lower.contains("signature")
        || lower.contains("api_key")
        || lower.contains("email")
}

struct JsonVisitor {
    message: String,
    fields: BTreeMap<String, Value>,
}

impl JsonVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            fields: BTreeMap::new(),
        }
    }
}

impl Visit for JsonVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.fields
                .insert(name.to_string(), Value::String("[REDACTED]".to_string()));
            return;
        }
        let formatted = format!("{value:?}");
        if name == "message" {
            self.message = formatted;
        } else {
            self.fields
                .insert(name.to_string(), Value::String(formatted));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if is_sensitive_field(name) {
            self.fields
                .insert(name.to_string(), Value::String("[REDACTED]".to_string()));
            return;
        }
        if name == "message" {
            self.message = value.to_string();
        } else {
            self.fields
                .insert(name.to_string(), Value::String(value.to_string()));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if !is_sensitive_field(field.name()) {
            self.fields.insert(field.name().to_string(), json!(value));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if !is_sensitive_field(field.name()) {
            self.fields.insert(field.name().to_string(), json!(value));
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if !is_sensitive_field(field.name()) {
            self.fields.insert(field.name().to_string(), json!(value));
        }
    }
}

struct GshellSubscriber {
    state: Arc<TelemetryState>,
}

impl Subscriber for GshellSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let seq = self.state.next_span_id.fetch_add(1, Ordering::Relaxed);
        let mut visitor = JsonVisitor::new();
        attrs.record(&mut visitor);
        let now = unix_time_ns();
        let rec = SpanRecord {
            name: attrs.metadata().name().to_string(),
            trace_id: format!("{:016x}{:016x}", now, seq),
            span_id: format!("{:016x}", seq),
            start_ns: now,
            attrs: visitor
                .fields
                .into_iter()
                .map(|(k, v)| {
                    json!({
                        "key": k,
                        "value": { "stringValue": v.to_string().trim_matches('"') }
                    })
                })
                .collect(),
        };
        if let Ok(mut map) = self.state.open_spans.lock() {
            map.insert(seq, rec);
        }
        Id::from_u64(seq)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let mut visitor = JsonVisitor::new();
        values.record(&mut visitor);
        if let Ok(mut map) = self.state.open_spans.lock()
            && let Some(rec) = map.get_mut(&span.into_u64())
        {
            for (k, v) in visitor.fields {
                rec.attrs.push(json!({
                    "key": k,
                    "value": { "stringValue": v.to_string().trim_matches('"') }
                }));
            }
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = JsonVisitor::new();
        event.record(&mut visitor);
        let meta = event.metadata();
        let level = meta.level().as_str();
        let now_ns = unix_time_ns();
        let severity_num = match level {
            "ERROR" => SEVERITY_ERROR,
            "WARN" => SEVERITY_WARN,
            "INFO" => SEVERITY_INFO,
            "DEBUG" => SEVERITY_DEBUG,
            _ => 1,
        };
        if severity_num >= self.state.stderr_min_severity.load(Ordering::Relaxed) {
            let log_line = json!({
                "ts_ns": now_ns.to_string(),
                "level": level,
                "target": meta.target(),
                "message": visitor.message,
                "fields": visitor.fields,
            });
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{log_line}");
        }
        let attrs: Vec<Value> = visitor
            .fields
            .into_iter()
            .map(|(k, v)| {
                json!({
                    "key": k,
                    "value": { "stringValue": v.to_string().trim_matches('"') }
                })
            })
            .collect();
        if let Ok(mut logs) = self.state.logs.lock()
            && logs.len() < 2048
        {
            logs.push(json!({
                "timeUnixNano": now_ns.to_string(),
                "severityNumber": severity_num,
                "severityText": level,
                "body": { "stringValue": visitor.message },
                "attributes": attrs
            }));
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}

    fn try_close(&self, id: Id) -> bool {
        let rec = self
            .state
            .open_spans
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&id.into_u64()));
        if let Some(r) = rec {
            let end_ns = unix_time_ns().max(r.start_ns);
            if let Ok(mut spans) = self.state.spans.lock()
                && spans.len() < 1024
            {
                spans.push(json!({
                    "traceId": r.trace_id,
                    "spanId": r.span_id,
                    "name": r.name,
                    "kind": 1,
                    "startTimeUnixNano": r.start_ns.to_string(),
                    "endTimeUnixNano": end_ns.to_string(),
                    "attributes": r.attrs
                }));
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn test_sensitive_field_filter_and_histogram() {
        assert!(is_sensitive_field("hmac_secret"));
        assert!(is_sensitive_field("GH_TOKEN"));
        assert!(is_sensitive_field("user_email"));
        assert!(!is_sensitive_field("sandbox_id"));
        let hist = histogram_metric("latency", 100, &[0.5, 4.0, 25.0, 3000.0]);
        assert_eq!(hist["histogram"]["dataPoints"][0]["count"], "4");
    }

    #[test]
    fn test_otlp_post_sends_payload_and_ignores_dead_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).expect("read");
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let ok = post_otlp_json(
            &format!("http://127.0.0.1:{port}"),
            "/v1/metrics",
            "{\"ok\":1}",
        );
        assert!(ok.is_some());
        let received = handle.join().expect("join");
        assert!(received.starts_with("POST /v1/metrics HTTP/1.1"));
        assert!(received.contains("{\"ok\":1}"));
        // Dead endpoint returns None without panicking.
        assert!(post_otlp_json("http://127.0.0.1:1", "/v1/logs", "{}").is_none());
    }

    #[test]
    fn test_resolve_stderr_min_severity_and_setter() {
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, None, None),
            SEVERITY_ERROR
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, Some("1"), None),
            SEVERITY_DEBUG
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, Some(" true "), Some("error")),
            SEVERITY_DEBUG
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, Some("0"), Some("trace")),
            SEVERITY_DEBUG
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, None, Some("debug")),
            SEVERITY_DEBUG
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, None, Some("info")),
            SEVERITY_INFO
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, None, Some("warning")),
            SEVERITY_WARN
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_INFO, None, Some("error")),
            SEVERITY_ERROR
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_INFO, None, Some("off")),
            SEVERITY_OFF
        );
        assert_eq!(
            resolve_stderr_min_severity_from(SEVERITY_ERROR, None, Some("bogus")),
            SEVERITY_ERROR
        );

        let handle = TelemetryHandle::init_with_stderr_severity("gshell-test", SEVERITY_ERROR);
        let prev = handle.state.stderr_min_severity.load(Ordering::Relaxed);
        handle.set_stderr_min_severity(SEVERITY_DEBUG);
        assert_eq!(
            handle.state.stderr_min_severity.load(Ordering::Relaxed),
            SEVERITY_DEBUG
        );
        handle.set_stderr_min_severity(SEVERITY_OFF);
        assert_eq!(
            handle.state.stderr_min_severity.load(Ordering::Relaxed),
            SEVERITY_OFF
        );
        handle.set_stderr_min_severity(prev);
    }
}
