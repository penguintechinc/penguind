//! Real-path IPC test: a gazer command travels client -> unix control socket
//! (`penguin-ipc`, peer-credential interceptor) -> `DaemonService` ->
//! `Supervisor` -> the real gazer `Module` -> response. Only the Waddles
//! hub is a wiremock loopback mock; nothing in the daemon stack is faked.
//! Modelled on `bins/penguind/tests/squawk_builtin.rs` (which drives the
//! service in-process and is opt-in); this one crosses the actual socket.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use penguin_daemon::broker::EventBroker;
use penguin_daemon::config::ConfigStore;
use penguin_daemon::host::{DaemonHostFactory, HostFactory, SecretStoreProvider};
use penguin_daemon::logring::LogRing;
use penguin_daemon::service::DaemonService;
use penguin_daemon::supervisor::{Supervisor, SupervisorConfig};
use penguin_ipc::authorize::GroupResolver;
use penguin_ipc::groups_unix::SystemGroups;
use penguin_ipc::listen_unix::{self, ListenerConfig, PeerAuthInterceptor};
use penguin_proto::daemon::v1 as pb;
use penguin_proto::daemon::v1::daemon_client::DaemonClient;
use penguin_proto::daemon::v1::daemon_server::DaemonServer;
use penguin_sdk::{EventSink, Factory, LicenseChecker, SecretStore};
use penguin_secrets::{Backend, Config as SecretsConfig, Store};
use tokio_stream::StreamExt;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Server;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const COMM: &str = "550e8400-e29b-41d4-a716-446655440000";

/// Per-module secrets view backed by the real file store.
struct Secrets(Arc<Store>);

impl SecretStoreProvider for Secrets {
    /// Returns the namespaced real store for `module`.
    fn store_for(&self, module: &str) -> Arc<dyn SecretStore> {
        Arc::new(self.0.namespaced(module))
    }
}

/// Generic entitlement double; gazer itself never gates on it.
struct AllowAll;

impl LicenseChecker for AllowAll {
    /// Every feature is on.
    fn feature_enabled(&self, _key: &str) -> bool {
        true
    }
    /// Free tier.
    fn tier(&self) -> String {
        "free".into()
    }
}

/// Sends one `Dispatch` over the socket; a module error surfaces as the RPC
/// status, a success as the first chunk.
async fn dispatch(
    client: &mut DaemonClient<tonic::transport::Channel>,
    path: &[&str],
    flags: &[(&str, &str)],
    args: &[&str],
) -> Result<pb::DispatchChunk, tonic::Status> {
    let mut stream = client
        .dispatch(pb::DispatchRequest {
            api_version: String::new(),
            module: "gazer".into(),
            path: path.iter().map(|s| s.to_string()).collect(),
            flags: flags
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
            args: args.iter().map(|s| s.to_string()).collect(),
        })
        .await?
        .into_inner();
    stream.next().await.expect("one chunk")
}

#[tokio::test(flavor = "multi_thread")]
async fn gazer_commands_round_trip_over_the_daemon_socket() {
    let hub = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/admin/{COMM}/streams/status")))
        .and(header("authorization", "Bearer wdl_c_ipc_secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "success": true,
            "status": {"is_streaming": true, "destinations_enabled": 2, "transcode_applied": false}
        })))
        .mount(&hub)
        .await;

    let state = tempfile::tempdir().expect("state");
    let config = tempfile::tempdir().expect("config");
    let secrets_dir = tempfile::tempdir().expect("secrets");
    let sock_dir = tempfile::tempdir().expect("sock");
    std::fs::create_dir_all(config.path().join("modules.d")).expect("modules.d");
    std::fs::write(
        config.path().join("modules.d/gazer.yaml"),
        format!(
            "hub_url: \"{}\"\ncommunity_id: \"{COMM}\"\ntimeout_secs: 5\n",
            hub.uri()
        ),
    )
    .expect("write config");

    let telemetry = Arc::new(penguin_telemetry::Telemetry::new("error").expect("telemetry"));
    let broker = Arc::new(EventBroker::new(64));
    let events: Arc<dyn EventSink> = broker.clone();
    let store = Arc::new(
        Store::open(SecretsConfig {
            service_name: String::new(),
            backend: Backend::FileOnly {
                file_dir: secrets_dir.path().to_path_buf(),
            },
        })
        .expect("secrets store"),
    );
    store
        .namespaced("gazer")
        .set("cat", b"wdl_c_ipc_secret")
        .await
        .expect("seed token");
    let host_factory: Arc<dyn HostFactory> = Arc::new(DaemonHostFactory::new(
        telemetry,
        Arc::new(ConfigStore::new(config.path())),
        Arc::new(Secrets(store)),
        Arc::new(AllowAll),
        events,
        state.path().to_path_buf(),
    ));
    let mut registry: BTreeMap<String, Factory> = BTreeMap::new();
    registry.insert("gazer".into(), penguin_module_gazer::factory);
    let supervisor = Supervisor::new(SupervisorConfig {
        registry,
        host_factory,
        broker: broker.clone(),
        state_dir: state.path().to_path_buf(),
        max_restarts: 5,
        health_interval: Duration::from_secs(3600),
        stability_window: Duration::from_secs(3600),
        external: None,
    });
    supervisor.load("gazer").await.expect("load gazer");

    // Real control socket with the real per-RPC peer-credential check.
    let sock = sock_dir.path().join("d.sock");
    let listener = listen_unix::listen(&ListenerConfig {
        path: sock.clone(),
        allowed_group: "root".into(),
    })
    .expect("listen");
    let resolver: Arc<dyn GroupResolver> = Arc::new(SystemGroups);
    let auth = PeerAuthInterceptor::new(nix::unistd::Uid::current().as_raw(), "root", resolver);
    let service = DaemonService::new(
        supervisor.clone(),
        broker,
        Arc::new(LogRing::new(64)),
        "itest",
        None,
    );
    let server = tokio::spawn(
        Server::builder()
            .add_service(InterceptedService::new(DaemonServer::new(service), auth))
            .serve_with_incoming(listen_unix::incoming(listener)),
    );

    let channel = penguin_ipc::dial_unix::dial(&sock).await.expect("dial");
    let mut client = DaemonClient::new(channel);

    // Authenticated hub call through the whole stack.
    let s = dispatch(&mut client, &["stream", "status"], &[], &[])
        .await
        .expect("stream status");
    assert_eq!(s.exit_code, 0, "stream status failed: {}", s.output);
    assert!(s.output.contains("is_streaming: true"), "{}", s.output);
    assert!(!s.output.contains("wdl_c_ipc_secret"), "token leaked");

    // Hardening: the daemon never reads env/stdin for the stream key.
    let env = dispatch(
        &mut client,
        &["destination", "add"],
        &[
            ("platform", "twitch"),
            ("rtmp-url", "rtmp://x/live"),
            ("stream-key-env", "SOME_VAR"),
        ],
        &[],
    )
    .await
    .expect_err("stream-key-env must be refused by the daemon");
    assert!(env.message().contains("resolved by the CLI"), "{env:?}");

    // Hardening: URL path segments are validated before any request.
    let bad = dispatch(&mut client, &["room", "show"], &[], &["../etc"])
        .await
        .expect_err("path traversal id must be refused");
    assert!(!bad.message().is_empty(), "{bad:?}");

    let unknown = dispatch(&mut client, &["bogus"], &[], &[])
        .await
        .expect_err("unknown command");
    assert!(unknown.message().contains("unknown"), "{unknown:?}");

    server.abort();
    supervisor.shutdown().await;
}
