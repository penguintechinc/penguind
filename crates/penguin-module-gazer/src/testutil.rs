//! Test doubles for `penguin-module-gazer` unit and integration tests.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use penguin_sdk::{
    Event, EventSink, HostServices, LicenseChecker, LogLevel, Logger, Metrics, MetricsError,
    SecretError, SecretStore,
};

/// In-memory [`SecretStore`] for tests.
#[derive(Default)]
pub struct InMemorySecretStore {
    values: Mutex<HashMap<String, Vec<u8>>>,
}

#[async_trait]
impl SecretStore for InMemorySecretStore {
    /// Test double: fetches an in-memory secret.
    async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
        self.values
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or(SecretError::NotFound)
    }

    /// Test double: stores an in-memory secret.
    async fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        self.values
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }

    /// Test double: removes an in-memory secret.
    async fn delete(&self, key: &str) -> Result<(), SecretError> {
        let mut values = self.values.lock().unwrap();
        values.remove(key).map(|_| ()).ok_or(SecretError::NotFound)
    }
}

/// [`Logger`] recording every emitted line for secret-hygiene assertions.
#[derive(Default)]
pub struct RecordingLogger {
    lines: Mutex<Vec<String>>,
}

impl Logger for RecordingLogger {
    /// Test double: records a log line.
    fn log(&self, level: LogLevel, message: &str, fields: &[(&str, &str)]) {
        let mut rendered = format!("{} {message}", level.as_str());
        for (key, value) in fields {
            rendered.push_str(&format!(" {key}={value}"));
        }
        self.lines.lock().unwrap().push(rendered);
    }
}

impl RecordingLogger {
    /// Returns the recorded log lines.
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

/// [`LicenseChecker`] stub.
pub struct FakeLicenseChecker {
    /// Value returned for every feature key.
    pub enabled: bool,
}

impl LicenseChecker for FakeLicenseChecker {
    /// Test double: every feature follows `enabled` (default on).
    fn feature_enabled(&self, _key: &str) -> bool {
        self.enabled
    }

    /// Test double: fixed tier.
    fn tier(&self) -> String {
        "professional".to_string()
    }
}

/// [`EventSink`] stub.
#[derive(Default)]
pub struct FakeEventSink {
    events: Mutex<Vec<Event>>,
}

impl EventSink for FakeEventSink {
    /// Test double: discards events.
    fn publish(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

/// Private `prometheus::Registry` per test.
pub struct RecordingMetrics {
    registry: prometheus::Registry,
}

impl Default for RecordingMetrics {
    /// Returns the default value for this type.
    fn default() -> Self {
        Self {
            registry: prometheus::Registry::new(),
        }
    }
}

impl Metrics for RecordingMetrics {
    /// Test double: registers metrics in a local registry.
    fn register(
        &self,
        collector: Box<dyn prometheus::core::Collector>,
    ) -> Result<(), MetricsError> {
        self.registry
            .register(collector)
            .map_err(|err| MetricsError(err.to_string()))
    }
}

/// Minimal [`HostServices`] test double.
pub struct FakeHost {
    pub config: Vec<u8>,
    pub secrets: Arc<InMemorySecretStore>,
    pub logger: Arc<RecordingLogger>,
    license: Arc<FakeLicenseChecker>,
    metrics: Arc<RecordingMetrics>,
    data_dir: PathBuf,
    events: Arc<FakeEventSink>,
}

impl FakeHost {
    /// Builds a test host rooted at `data_dir`.
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            config: Vec::new(),
            secrets: Arc::new(InMemorySecretStore::default()),
            logger: Arc::new(RecordingLogger::default()),
            license: Arc::new(FakeLicenseChecker { enabled: true }),
            metrics: Arc::new(RecordingMetrics::default()),
            data_dir,
            events: Arc::new(FakeEventSink::default()),
        }
    }
}

impl FakeHost {
    /// Turns every feature flag (incl. `penguind.gazer`) on or off.
    pub fn with_flags(mut self, enabled: bool) -> Self {
        self.license = Arc::new(FakeLicenseChecker { enabled });
        self
    }
}

impl HostServices for FakeHost {
    /// Returns the logger.
    fn logger(&self) -> Arc<dyn Logger> {
        self.logger.clone()
    }

    /// Returns the secret store.
    fn secrets(&self) -> Arc<dyn SecretStore> {
        self.secrets.clone()
    }

    /// Returns the license checker.
    fn license(&self) -> Arc<dyn LicenseChecker> {
        self.license.clone()
    }

    /// Returns the metrics registry.
    fn metrics(&self) -> Arc<dyn Metrics> {
        self.metrics.clone()
    }

    /// Returns the canned config bytes.
    fn config(&self) -> Vec<u8> {
        self.config.clone()
    }

    /// Returns the data directory.
    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }

    /// Returns the event sink.
    fn events(&self) -> Arc<dyn EventSink> {
        self.events.clone()
    }
}
