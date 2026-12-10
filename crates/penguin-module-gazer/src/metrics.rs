//! Prometheus collectors for the `gazer` module:
//! - `gazer_api_requests_total`
//! - `gazer_api_errors_total`
//! - `gazer_up`

use penguin_sdk::{Metrics, MetricsError};
use prometheus::{Counter, Gauge, Opts};

const NAMESPACE: &str = "gazer";

/// Prometheus collectors registered by [`crate::GazerModule::init`].
pub struct GazerMetrics {
    /// Incremented on every hub-api request issued by `gazer`.
    pub api_requests_total: Counter,
    /// Incremented whenever a hub-api request fails.
    pub api_errors_total: Counter,
    /// Running state of the `gazer` module (1 = running, 0 = stopped).
    pub up: Gauge,
}

impl GazerMetrics {
    /// Registers all collectors with `registerer`.
    pub fn register(registerer: &dyn Metrics) -> Result<Self, MetricsError> {
        let api_requests_total = Counter::with_opts(
            Opts::new(
                "api_requests_total",
                "Total number of requests sent by gazer to hub-api",
            )
            .namespace(NAMESPACE),
        )
        .map_err(|err| MetricsError(err.to_string()))?;
        registerer.register(Box::new(api_requests_total.clone()))?;

        let api_errors_total = Counter::with_opts(
            Opts::new(
                "api_errors_total",
                "Total number of failed gazer requests to hub-api",
            )
            .namespace(NAMESPACE),
        )
        .map_err(|err| MetricsError(err.to_string()))?;
        registerer.register(Box::new(api_errors_total.clone()))?;

        let up = Gauge::with_opts(
            Opts::new(
                "up",
                "Whether the gazer module is running (1 = running, 0 = stopped)",
            )
            .namespace(NAMESPACE),
        )
        .map_err(|err| MetricsError(err.to_string()))?;
        registerer.register(Box::new(up.clone()))?;

        Ok(Self {
            api_requests_total,
            api_errors_total,
            up,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingRegisterer {
        registry: prometheus::Registry,
        names: Mutex<Vec<String>>,
    }

    impl Metrics for RecordingRegisterer {
        fn register(
            &self,
            collector: Box<dyn prometheus::core::Collector>,
        ) -> Result<(), MetricsError> {
            let desc = collector.desc()[0].fq_name.clone();
            self.registry
                .register(collector)
                .map_err(|err| MetricsError(err.to_string()))?;
            self.names.lock().unwrap().push(desc);
            Ok(())
        }
    }

    #[test]
    fn registers_expected_prometheus_metric_names() {
        let reg = RecordingRegisterer {
            registry: prometheus::Registry::new(),
            names: Mutex::new(Vec::new()),
        };
        let metrics = GazerMetrics::register(&reg).expect("register succeeds");
        let names = reg.names.lock().unwrap().clone();
        assert!(names.contains(&"gazer_api_requests_total".to_string()));
        assert!(names.contains(&"gazer_api_errors_total".to_string()));
        assert!(names.contains(&"gazer_up".to_string()));

        metrics.api_requests_total.inc();
        metrics.api_errors_total.inc();
        metrics.up.set(1.0);
        assert_eq!(metrics.api_requests_total.get(), 1.0);
        assert_eq!(metrics.api_errors_total.get(), 1.0);
        assert_eq!(metrics.up.get(), 1.0);
    }
}
