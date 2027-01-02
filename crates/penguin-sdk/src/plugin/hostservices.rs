//! [`HostServices`] for a served [`Module`]: [`RemoteHostServices`], backed by
//! RPCs to the host's `HostService` over the broker's id=1 leg. There is no
//! fallback: a plugin that cannot reach the leg fails to start.
//!
//! [`Module`]: crate::Module
//!
//! ## Sync trait methods over an async transport
//!
//! [`HostServices::config`], [`HostServices::data_dir`], and
//! [`LicenseChecker::feature_enabled`]/[`LicenseChecker::tier`] are all
//! *synchronous* in the trait — `host.rs`'s doc comment on `LicenseChecker`
//! is explicit that this is deliberate: "they read a cache, never the wire."
//! [`RemoteHostServices::connect`] therefore prefetches `Config`, `DataDir`,
//! and the license tier exactly once, asynchronously, before the module ever
//! sees this type (the same one-shot-fetch-and-cache pattern
//! `penguin-goplugin-host::adapter::ModuleAdapter` already uses for
//! `commands`/`config_schema`).
//!
//! Flags the module names in [`Module::feature_flags`] are fetched before
//! `init` too, then every [`FLAG_REFRESH`]. Any other key is unknown until a
//! first call has fetched it: [`LicenseChecker::cached_feature`] says so with
//! `None`, and [`LicenseChecker::feature_enabled`] answers `false`, matching
//! `general.md`'s "new/never-seen flags default OFF" policy.
//!
//! [`Logger::log`] and [`EventSink::publish`] are sync-and-fire-and-forget
//! for the same reason: logging and eventing are best-effort, so neither
//! blocks the caller on its RPC. An event spawns it. A log line joins a queue
//! of [`LOG_QUEUE`] that one task sends from; lines that do not fit are
//! counted and reported.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use tokio::task::JoinSet;
use tokio::time::Instant;

use async_trait::async_trait;
use tonic::transport::Channel;

use penguin_proto::sdk::v1 as pb;
use penguin_proto::sdk::v1::host_service_client::HostServiceClient;

use crate::convert::API_VERSION;
use crate::error::{MetricsError, SecretError};
use crate::host::{Event, EventSink, HostServices, LicenseChecker, LogLevel, Logger, Metrics};
use crate::plugin::error::PluginError;

/// How often the cached feature flags are fetched again.
const FLAG_REFRESH: Duration = Duration::from_secs(60);
/// Most log lines waiting to be sent.
const LOG_QUEUE: usize = 256;
/// Longest one log request may take, so that a stuck one does not end logging.
const LOG_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest one flag request may take.
const FLAG_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest one config refresh request may take.
const CONFIG_TIMEOUT: Duration = Duration::from_secs(5);

/// Maps a `SecretsGet` wire error message back to a typed [`SecretError`].
/// The host sends the exact string `"not found"` for a missing key — see
/// `penguin-goplugin-host::adapter::secret_error_from_message`, mirrored here
/// for the same reason every other file in this module duplicates rather
/// than imports.
fn secret_error_from_message(message: &str) -> SecretError {
    if message == "not found" {
        SecretError::NotFound
    } else {
        SecretError::Other(message.to_string())
    }
}

/// Registers a metrics collector into the process-wide default prometheus
/// registry. There is no `HostService` RPC for metrics — the Go SDK's own
/// `HostServicesProxy.Metrics()` returns `prometheus.DefaultRegisterer`
/// rather than proxying to the host.
struct LocalMetrics;

impl Metrics for LocalMetrics {
    fn register(
        &self,
        collector: Box<dyn prometheus::core::Collector>,
    ) -> Result<(), MetricsError> {
        prometheus::register(collector).map_err(|e| MetricsError(e.to_string()))
    }
}

/// [`HostServices`] backed by RPCs to the host's `HostService`, dialed over
/// the broker's id=1 leg. See the module doc comment for the sync/async
/// boundary this type resolves.
pub struct RemoteHostServices {
    logger: Arc<RemoteLogger>,
    secrets: Arc<RemoteSecretStore>,
    license: Arc<RemoteLicenseChecker>,
    metrics: Arc<LocalMetrics>,
    events: Arc<RemoteEventSink>,
    config: Arc<Mutex<Vec<u8>>>,
    data_dir: PathBuf,
}

impl RemoteHostServices {
    /// Connects to the host's `HostService` over `channel` and prefetches
    /// the values [`HostServices`]'s synchronous accessors need cached.
    /// A failed `Config` or `DataDir` fetch is an error: defaulting would run
    /// the module on settings the operator did not choose, or in a temporary
    /// directory that does not hold the state it recorded earlier. Only the
    /// license tier degrades to a default.
    pub async fn connect(channel: Channel) -> Result<RemoteHostServices, PluginError> {
        let client = HostServiceClient::new(channel);

        let config = Arc::new(Mutex::new(fetch_config(client.clone()).await?));
        let data_dir = fetch_data_dir(client.clone()).await?;
        let tier = fetch_license_tier(client.clone()).await;

        Ok(RemoteHostServices {
            logger: Arc::new(RemoteLogger::to_host(client.clone())),
            secrets: Arc::new(RemoteSecretStore {
                client: client.clone(),
            }),
            license: Arc::new(RemoteLicenseChecker {
                client: client.clone(),
                tier: Mutex::new(tier),
                flags: Arc::new(Mutex::new(HashMap::new())),
                config: Arc::clone(&config),
            }),
            metrics: Arc::new(LocalMetrics),
            events: Arc::new(RemoteEventSink { client }),
            config,
            data_dir,
        })
    }
}

impl RemoteHostServices {
    /// Fetches `keys`, waiting until `deadline` at the latest, then keeps every
    /// cached flag fresh for as long as these services live. A key that did
    /// not answer in time stays unknown until it does.
    pub(crate) async fn prefetch_flags(&self, keys: &'static [&'static str], deadline: Instant) {
        self.license.prefetch(keys, deadline, FLAG_REFRESH).await;
    }
}

impl HostServices for RemoteHostServices {
    fn logger(&self) -> Arc<dyn Logger> {
        self.logger.clone()
    }
    fn secrets(&self) -> Arc<dyn crate::host::SecretStore> {
        self.secrets.clone()
    }
    fn license(&self) -> Arc<dyn LicenseChecker> {
        self.license.clone()
    }
    fn metrics(&self) -> Arc<dyn Metrics> {
        self.metrics.clone()
    }
    fn config(&self) -> Vec<u8> {
        self.config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }
    fn events(&self) -> Arc<dyn EventSink> {
        self.events.clone()
    }
}

async fn fetch_config(mut client: HostServiceClient<Channel>) -> Result<Vec<u8>, PluginError> {
    let request = pb::ConfigRequest {
        api_version: API_VERSION.to_string(),
    };
    let response = client
        .config(request)
        .await
        .map_err(|status| PluginError::HostConfig(status.to_string()))?;
    Ok(response.into_inner().config)
}

async fn fetch_data_dir(mut client: HostServiceClient<Channel>) -> Result<PathBuf, PluginError> {
    let request = pb::DataDirRequest {
        api_version: API_VERSION.to_string(),
    };
    let response = client
        .data_dir(request)
        .await
        .map_err(|status| PluginError::HostConfig(format!("data dir: {status}")))?;
    data_dir_from(response.into_inner().path)
}

fn data_dir_from(path: String) -> Result<PathBuf, PluginError> {
    if path.is_empty() {
        return Err(PluginError::HostConfig(
            "data dir: the host returned an empty path".to_string(),
        ));
    }
    Ok(PathBuf::from(path))
}

async fn fetch_license_tier(mut client: HostServiceClient<Channel>) -> String {
    let request = pb::LicenseTierRequest {
        api_version: API_VERSION.to_string(),
    };
    let Ok(response) = client.license_tier(request).await else {
        return String::new();
    };
    response.into_inner().tier
}

/// [`Logger`] backed by `HostService.Log`. See the module doc comment on why
/// this fires and forgets rather than blocking `log()`'s sync caller.
struct RemoteLogger {
    /// Events come from any thread once tracing is forwarded here.
    queue: mpsc::Sender<pb::LogRequest>,
    /// Lines that found the queue full and are not yet reported.
    dropped: Arc<AtomicU64>,
}

fn log_request(level: LogLevel, message: &str, fields: &[(&str, &str)]) -> pb::LogRequest {
    pb::LogRequest {
        api_version: API_VERSION.to_string(),
        level: level.as_str().to_string(),
        message: message.to_string(),
        fields: fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

impl RemoteLogger {
    /// A logger whose lines one task hands to `send`, in order, for as long as
    /// the logger lives.
    fn new<S, F>(mut send: S) -> Self
    where
        S: FnMut(pb::LogRequest) -> F + Send + 'static,
        F: Future<Output = ()> + Send,
    {
        let (queue, mut lines) = mpsc::channel(LOG_QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let lost = Arc::clone(&dropped);
        tokio::spawn(async move {
            // Lines are dropped only while others wait, so this comes round.
            while let Some(line) = lines.recv().await {
                let count = lost.swap(0, Ordering::Relaxed);
                if count > 0 {
                    let count = count.to_string();
                    let fields = [("dropped", count.as_str())];
                    send(log_request(LogLevel::Warn, "log lines dropped", &fields)).await;
                }
                send(line).await;
            }
        });
        Self { queue, dropped }
    }

    /// A logger that sends to the host through `client`.
    fn to_host(client: HostServiceClient<Channel>) -> Self {
        Self::new(move |request| {
            let mut client = client.clone();
            async move {
                match tokio::time::timeout(LOG_TIMEOUT, client.log(request)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(status)) => {
                        tracing::debug!(error = %status, "HostService.Log failed");
                    }
                    Err(_) => tracing::debug!("HostService.Log timed out"),
                }
            }
        })
    }
}

impl Logger for RemoteLogger {
    fn log(&self, level: LogLevel, message: &str, fields: &[(&str, &str)]) {
        let line = log_request(level, message, fields);
        if let Err(mpsc::error::TrySendError::Full(_)) = self.queue.try_send(line) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// [`SecretStore`](crate::host::SecretStore) backed by
/// `HostService.SecretsGet/Set/Delete`. These trait methods are genuinely
/// async, so unlike the logger/events sinks each call is a real RPC the
/// caller awaits.
struct RemoteSecretStore {
    client: HostServiceClient<Channel>,
}

#[async_trait]
impl crate::host::SecretStore for RemoteSecretStore {
    async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
        let request = pb::SecretsGetRequest {
            api_version: API_VERSION.to_string(),
            key: key.to_string(),
        };
        let mut client = self.client.clone();
        let response = client
            .secrets_get(request)
            .await
            .map_err(|status| SecretError::Other(status.to_string()))?
            .into_inner();
        if response.error.is_empty() {
            Ok(response.value)
        } else {
            Err(secret_error_from_message(&response.error))
        }
    }

    async fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        let request = pb::SecretsSetRequest {
            api_version: API_VERSION.to_string(),
            key: key.to_string(),
            value: value.to_vec(),
        };
        let mut client = self.client.clone();
        let response = client
            .secrets_set(request)
            .await
            .map_err(|status| SecretError::Other(status.to_string()))?
            .into_inner();
        if response.error.is_empty() {
            Ok(())
        } else {
            Err(SecretError::Other(response.error))
        }
    }

    async fn delete(&self, key: &str) -> Result<(), SecretError> {
        let request = pb::SecretsDeleteRequest {
            api_version: API_VERSION.to_string(),
            key: key.to_string(),
        };
        let mut client = self.client.clone();
        let response = client
            .secrets_delete(request)
            .await
            .map_err(|status| SecretError::Other(status.to_string()))?
            .into_inner();
        if response.error.is_empty() {
            Ok(())
        } else {
            Err(SecretError::Other(response.error))
        }
    }
}

/// [`LicenseChecker`] backed by `HostService.LicenseFeatureEnabled`/
/// `LicenseTier`, cached per the module doc comment's sync-trait contract.
/// `flags` is an `Arc` (not a bare `Mutex`) specifically so the background
/// refresh task spawned by [`RemoteLicenseChecker::feature_enabled`] can
/// share the exact same cache rather than populating an orphaned copy.
struct RemoteLicenseChecker {
    client: HostServiceClient<Channel>,
    tier: Mutex<String>,
    flags: Arc<Mutex<HashMap<String, bool>>>,
    config: Arc<Mutex<Vec<u8>>>,
}

impl RemoteLicenseChecker {
    async fn prefetch(&self, keys: &'static [&'static str], deadline: Instant, every: Duration) {
        if !keys.is_empty() {
            let mut first = JoinSet::new();
            for key in keys {
                let (client, flags) = (self.client.clone(), Arc::clone(&self.flags));
                first.spawn(refresh_feature_flag(client, key.to_string(), flags));
            }
            let all = async { while first.join_next().await.is_some() {} };
            if tokio::time::timeout_at(deadline, all).await.is_err() {
                tracing::warn!(
                    "feature flags did not all answer in time; they are unknown for now"
                );
            }
            // Late answers still count.
            first.detach_all();
        }

        let (client, flags, config) = (
            self.client.clone(),
            Arc::downgrade(&self.flags),
            Arc::downgrade(&self.config),
        );
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let (Some(flags), Some(config)) = (flags.upgrade(), config.upgrade()) else {
                    return;
                };
                let mut stale: BTreeSet<String> = keys.iter().map(|k| k.to_string()).collect();
                stale.extend(lock(&flags).keys().cloned());
                for key in stale {
                    refresh_feature_flag(client.clone(), key, Arc::clone(&flags)).await;
                }
                refresh_config(client.clone(), config).await;
            }
        });
    }
}

/// The cache holds plain values, so a panic elsewhere cannot leave it broken.
fn lock(flags: &Mutex<HashMap<String, bool>>) -> std::sync::MutexGuard<'_, HashMap<String, bool>> {
    flags.lock().unwrap_or_else(|e| e.into_inner())
}

impl LicenseChecker for RemoteLicenseChecker {
    fn feature_enabled(&self, key: &str) -> bool {
        // House policy (general.md, Feature Toggling & License Enforcement):
        // a never-seen flag defaults OFF.
        self.cached_feature(key).unwrap_or(false)
    }

    fn cached_feature(&self, key: &str) -> Option<bool> {
        let cached = lock(&self.flags).get(key).copied();
        if cached.is_none() {
            let client = self.client.clone();
            let flags = Arc::clone(&self.flags);
            tokio::spawn(refresh_feature_flag(client, key.to_string(), flags));
        }
        cached
    }

    fn tier(&self) -> String {
        self.tier.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Fetches `key`'s current value from the host and writes it into the shared
/// cache. A failed request leaves the last known value.
async fn refresh_feature_flag(
    mut client: HostServiceClient<Channel>,
    key: String,
    flags: Arc<Mutex<HashMap<String, bool>>>,
) {
    let request = pb::LicenseFeatureEnabledRequest {
        api_version: API_VERSION.to_string(),
        key: key.clone(),
    };
    let reply = client.license_feature_enabled(request);
    match tokio::time::timeout(FLAG_TIMEOUT, reply).await {
        Ok(Ok(response)) => {
            let enabled = response.into_inner().enabled;
            lock(&flags).insert(key, enabled);
        }
        Ok(Err(status)) => {
            tracing::debug!(error = %status, "HostService.LicenseFeatureEnabled failed");
        }
        Err(_) => tracing::debug!("HostService.LicenseFeatureEnabled timed out"),
    }
}

/// Fetches the latest module config from the host and updates the shared cache.
/// A failed or timed-out request leaves the last known config intact.
async fn refresh_config(mut client: HostServiceClient<Channel>, config: Arc<Mutex<Vec<u8>>>) {
    let request = pb::ConfigRequest {
        api_version: API_VERSION.to_string(),
    };
    let reply = client.config(request);
    match tokio::time::timeout(CONFIG_TIMEOUT, reply).await {
        Ok(Ok(response)) => {
            let bytes = response.into_inner().config;
            let mut guard = config.lock().unwrap_or_else(|e| e.into_inner());
            *guard = bytes;
        }
        Ok(Err(status)) => {
            tracing::debug!(error = %status, "HostService.Config failed");
        }
        Err(_) => tracing::debug!("HostService.Config timed out"),
    }
}

/// [`EventSink`] backed by `HostService.PublishEvent`. Fire-and-forget, same
/// reasoning as [`RemoteLogger`].
struct RemoteEventSink {
    client: HostServiceClient<Channel>,
}

impl EventSink for RemoteEventSink {
    fn publish(&self, event: Event) {
        let mut client = self.client.clone();
        let request = crate::convert::event_to_proto(&event);
        tokio::spawn(async move {
            if let Err(status) = client.publish_event(request).await {
                tracing::debug!(error = %status, "HostService.PublishEvent failed");
            }
        });
    }
}

#[cfg(test)]
mod data_dir_tests {
    use super::*;

    #[tokio::test]
    async fn a_failed_data_dir_call_is_an_error_not_the_temp_dir() {
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let res = fetch_data_dir(HostServiceClient::new(channel)).await;
        assert!(matches!(res, Err(PluginError::HostConfig(_))), "{res:?}");
    }

    #[test]
    fn an_empty_data_dir_is_an_error() {
        assert!(data_dir_from(String::new()).is_err());
        assert_eq!(
            data_dir_from("/d".to_string()).unwrap(),
            PathBuf::from("/d")
        );
    }
}

/// A `HostService` that answers flags, for tests.
#[cfg(test)]
pub(crate) mod fake_host {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tonic::transport::{Channel, Endpoint, Server};
    use tonic::{Request, Response, Status};

    use penguin_proto::sdk::v1 as pb;
    use penguin_proto::sdk::v1::host_service_server::{HostService, HostServiceServer};

    /// Every flag has the value of `on`, told after `delay`.
    #[derive(Clone, Default)]
    pub(crate) struct Flags {
        pub(crate) on: Arc<AtomicBool>,
        pub(crate) delay: Duration,
        /// The messages sent to the host's log.
        pub(crate) logged: Arc<std::sync::Mutex<Vec<String>>>,
        /// The config bytes returned by `HostService.Config`.
        pub(crate) config: Arc<std::sync::Mutex<Vec<u8>>>,
        /// When true, `HostService.Config` fails with `unavailable`.
        pub(crate) config_fail: Arc<AtomicBool>,
    }

    /// Serves `flags` on a loopback port and connects to it.
    pub(crate) async fn serve(flags: Flags) -> Channel {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server = Server::builder().add_service(HostServiceServer::new(flags));
        tokio::spawn(server.serve_with_incoming(incoming));
        Endpoint::from_shared(url).unwrap().connect().await.unwrap()
    }

    type Reply<T> = Result<Response<T>, Status>;

    #[tonic::async_trait]
    impl HostService for Flags {
        async fn license_feature_enabled(
            &self,
            _: Request<pb::LicenseFeatureEnabledRequest>,
        ) -> Reply<pb::LicenseFeatureEnabledResponse> {
            tokio::time::sleep(self.delay).await;
            let enabled = self.on.load(Ordering::SeqCst);
            Ok(Response::new(pb::LicenseFeatureEnabledResponse { enabled }))
        }
        async fn license_tier(
            &self,
            _: Request<pb::LicenseTierRequest>,
        ) -> Reply<pb::LicenseTierResponse> {
            Ok(Response::new(pb::LicenseTierResponse::default()))
        }
        async fn data_dir(&self, _: Request<pb::DataDirRequest>) -> Reply<pb::DataDirResponse> {
            let path = "/data".to_string();
            Ok(Response::new(pb::DataDirResponse { path }))
        }
        async fn config(&self, _: Request<pb::ConfigRequest>) -> Reply<pb::ConfigResponse> {
            if self.config_fail.load(Ordering::SeqCst) {
                return Err(Status::unavailable("daemon gone"));
            }
            let config = self.config.lock().unwrap().clone();
            Ok(Response::new(pb::ConfigResponse { config }))
        }
        async fn log(&self, request: Request<pb::LogRequest>) -> Reply<pb::LogResponse> {
            let message = request.into_inner().message;
            self.logged.lock().unwrap().push(message);
            Ok(Response::new(pb::LogResponse {}))
        }
        async fn secrets_get(
            &self,
            _: Request<pb::SecretsGetRequest>,
        ) -> Reply<pb::SecretsGetResponse> {
            Err(Status::unimplemented("secrets"))
        }
        async fn secrets_set(
            &self,
            _: Request<pb::SecretsSetRequest>,
        ) -> Reply<pb::SecretsSetResponse> {
            Err(Status::unimplemented("secrets"))
        }
        async fn secrets_delete(
            &self,
            _: Request<pb::SecretsDeleteRequest>,
        ) -> Reply<pb::SecretsDeleteResponse> {
            Err(Status::unimplemented("secrets"))
        }
        async fn publish_event(
            &self,
            _: Request<pb::PublishEventRequest>,
        ) -> Reply<pb::PublishEventResponse> {
            Ok(Response::new(pb::PublishEventResponse {}))
        }
    }
}

#[cfg(test)]
mod flag_tests {
    use std::sync::atomic::Ordering;

    use super::fake_host::{Flags, serve};
    use super::*;

    const KEYS: &[&str] = &["x.disable-a"];

    async fn checker(flags: &Flags) -> Arc<dyn LicenseChecker> {
        let remote = RemoteHostServices::connect(serve(flags.clone()).await)
            .await
            .unwrap();
        remote.license()
    }

    #[tokio::test]
    async fn a_named_flag_is_known_before_it_is_first_read_and_stays_fresh() {
        let flags = Flags::default();
        flags.on.store(true, Ordering::SeqCst);
        let channel = serve(flags.clone()).await;
        let remote = RemoteHostServices::connect(channel).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let every = Duration::from_millis(20);
        remote.license.prefetch(KEYS, deadline, every).await;
        assert_eq!(remote.license.cached_feature(KEYS[0]), Some(true));

        flags.on.store(false, Ordering::SeqCst);
        for _ in 0..200 {
            if remote.license.cached_feature(KEYS[0]) == Some(false) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the flag was never fetched again");
    }

    #[tokio::test]
    async fn a_slow_flag_is_unknown_and_does_not_hold_the_start() {
        let flags = Flags {
            delay: Duration::from_secs(30),
            ..Flags::default()
        };
        let remote = RemoteHostServices::connect(serve(flags).await)
            .await
            .unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(100);
        remote.prefetch_flags(KEYS, deadline).await;
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(remote.license().cached_feature(KEYS[0]), None);
        assert!(!remote.license().feature_enabled(KEYS[0]));
    }

    #[tokio::test]
    async fn an_unnamed_flag_is_unknown_on_first_read() {
        let flags = Flags::default();
        assert_eq!(checker(&flags).await.cached_feature("other"), None);
    }

    #[tokio::test]
    async fn config_refreshes_on_background_tick_and_preserves_last_known_on_error() {
        let host = Flags::default();
        *host.config.lock().unwrap() = b"v1: true\n".to_vec();
        let channel = serve(host.clone()).await;
        let remote = RemoteHostServices::connect(channel).await.unwrap();
        assert_eq!(remote.config(), b"v1: true\n");

        let deadline = Instant::now() + Duration::from_secs(5);
        remote
            .license
            .prefetch(&[], deadline, Duration::from_millis(20))
            .await;

        *host.config.lock().unwrap() = b"v2: true\n".to_vec();
        let mut updated = false;
        for _ in 0..200 {
            if remote.config() == b"v2: true\n" {
                updated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(updated, "config was never refreshed");

        // Errors must leave the last known config intact.
        host.config_fail.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(remote.config(), b"v2: true\n");
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[tokio::test]
    async fn a_full_log_queue_counts_what_it_drops_and_one_task_sends_the_rest() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let started = Arc::new(AtomicU64::new(0));
        let logger = {
            let (gate, sent, started) = (gate.clone(), sent.clone(), started.clone());
            RemoteLogger::new(move |request| {
                started.fetch_add(1, Ordering::SeqCst);
                let (gate, sent) = (gate.clone(), sent.clone());
                async move {
                    let _open = gate.acquire().await;
                    sent.lock().unwrap().push(request);
                }
            })
        };
        for n in 0..LOG_QUEUE + 10 {
            logger.log(LogLevel::Warn, &n.to_string(), &[]);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // One request at a time, however many lines wait.
        assert_eq!(started.load(Ordering::SeqCst), 1);
        gate.close();
        for _ in 0..200 {
            if sent.lock().unwrap().len() > LOG_QUEUE {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let sent = sent.lock().unwrap();
        // The queued lines, and the report of the other ten.
        assert_eq!(sent.len(), LOG_QUEUE + 1);
        let report = sent.iter().find(|r| r.message == "log lines dropped");
        let fields = &report.expect("no report of the dropped lines").fields;
        assert_eq!(fields.get("dropped").map(String::as_str), Some("10"));
        let last = sent.last().map(|r| r.message.clone());
        assert_eq!(last, Some((LOG_QUEUE - 1).to_string()));
    }
}
