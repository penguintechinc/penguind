//! Prometheus collectors registered with `host.metrics()` (`penguin_sdk::Metrics`).
//!
//! Tracks AA module liveness, local WSS edge request counts, Code-Mode MCP call
//! counts, 5-harness hook dispatches, and WaddleAI gRPC round-trip latency.

use penguin_sdk::{Metrics, MetricsError};
use prometheus::{CounterVec, Gauge, Histogram, HistogramOpts, Opts};

const NAMESPACE: &str = "penguin_module";
const SUBSYSTEM: &str = "aa";

const GRPC_LATENCY_BUCKETS: &[f64] = &[
    0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Prometheus collectors owned by `penguin-module-aa`.
#[derive(Clone)]
pub struct AaMetrics {
    /// Whether the AA module is currently running (`1`) or stopped (`0`).
    pub up: Gauge,
    /// Total authenticated/rejected local WSS edge requests by `route` and `status`.
    pub edge_requests_total: CounterVec,
    /// Total Code-Mode MCP tool calls by `tool` (`aa_discover`, `aa_exec`) and `outcome`.
    pub mcp_calls_total: CounterVec,
    /// Total 5-harness hook dispatches by `harness`, `event`, and `outcome`.
    pub hook_dispatches_total: CounterVec,
    /// WaddleAI `AssistantService` gRPC round-trip latency in seconds.
    pub grpc_latency_seconds: Histogram,
}

impl AaMetrics {
    /// Constructs and registers every collector with `registerer`.
    pub fn register(registerer: &dyn Metrics) -> Result<Self, MetricsError> {
        let up = new_gauge(
            "up",
            "Whether the Agentic Assistant module is running (1 = running, 0 = stopped)",
        )?;
        registerer.register(Box::new(up.clone()))?;

        let edge_requests_total = new_counter_vec(
            "edge_requests_total",
            "Total local WSS edge requests by route and HTTP-equivalent status",
            &["route", "status"],
        )?;
        registerer.register(Box::new(edge_requests_total.clone()))?;

        let mcp_calls_total = new_counter_vec(
            "mcp_calls_total",
            "Total Code-Mode MCP calls by tool and outcome",
            &["tool", "outcome"],
        )?;
        registerer.register(Box::new(mcp_calls_total.clone()))?;

        let hook_dispatches_total = new_counter_vec(
            "hook_dispatches_total",
            "Total 5-harness hook dispatches by harness, event, and outcome",
            &["harness", "event", "outcome"],
        )?;
        registerer.register(Box::new(hook_dispatches_total.clone()))?;

        let grpc_latency_seconds = new_histogram(
            "grpc_latency_seconds",
            "Wall-clock latency of WaddleAI AssistantService gRPC calls in seconds",
        )?;
        registerer.register(Box::new(grpc_latency_seconds.clone()))?;

        Ok(Self {
            up,
            edge_requests_total,
            mcp_calls_total,
            hook_dispatches_total,
            grpc_latency_seconds,
        })
    }
}

fn opts(name: &str, help: &str) -> Opts {
    Opts::new(name, help)
        .namespace(NAMESPACE)
        .subsystem(SUBSYSTEM)
}

fn new_gauge(name: &str, help: &str) -> Result<Gauge, MetricsError> {
    Gauge::with_opts(opts(name, help)).map_err(|err| MetricsError(err.to_string()))
}

fn new_counter_vec(name: &str, help: &str, labels: &[&str]) -> Result<CounterVec, MetricsError> {
    CounterVec::new(opts(name, help), labels).map_err(|err| MetricsError(err.to_string()))
}

fn new_histogram(name: &str, help: &str) -> Result<Histogram, MetricsError> {
    let hist_opts = HistogramOpts::new(name, help)
        .namespace(NAMESPACE)
        .subsystem(SUBSYSTEM)
        .buckets(GRPC_LATENCY_BUCKETS.to_vec());
    Histogram::with_opts(hist_opts).map_err(|err| MetricsError(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::RecordingMetrics;

    #[test]
    fn registers_all_collectors_and_records_samples() {
        let reg = RecordingMetrics::default();
        let metrics = AaMetrics::register(&reg).expect("register succeeds");

        metrics.up.set(1.0);
        metrics
            .edge_requests_total
            .with_label_values(&["health", "200"])
            .inc();
        metrics
            .mcp_calls_total
            .with_label_values(&["aa_exec", "ok"])
            .inc();
        metrics
            .hook_dispatches_total
            .with_label_values(&["claude", "PreToolUse", "allow"])
            .inc();
        metrics.grpc_latency_seconds.observe(0.015);

        assert_eq!(metrics.up.get() as i64, 1);
        assert_eq!(
            metrics
                .edge_requests_total
                .with_label_values(&["health", "200"])
                .get() as u64,
            1
        );
        assert_eq!(metrics.grpc_latency_seconds.get_sample_count(), 1);
    }
}
