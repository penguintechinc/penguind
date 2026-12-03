//! Real-path IPC test: a tobogganing command travels client -> unix control socket
//! (`penguin-ipc`, peer-credential interceptor) -> `DaemonService` ->
//! `Supervisor` -> the real tobogganing `Module` -> response. Only the DoH
//! endpoint is a loopback mock; nothing in the daemon stack is faked.
//! Modelled on `bins/penguind/tests/tobogganing_builtin.rs` (which drives the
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

/// Per-module secrets view backed by the real file store.
struct Secrets(Arc<Store>);

impl SecretStoreProvider for Secrets {
    /// Returns the namespaced real store for `module`.
    fn store_for(&self, module: &str) -> Arc<dyn SecretStore> {
        Arc::new(self.0.namespaced(module))
    }
}

/// Generic entitlement double; tobogganing ships in Free and never gates on it.
struct AllowAll;

impl LicenseChecker for AllowAll {
    /// Every feature is on.
    fn feature_enabled(&self, key: &str) -> bool {
        // Opt-out kill-switch keys stay off; every other flag is on.
        !key.starts_with("penguind.disable-")
    }
    /// Free tier.
    fn tier(&self) -> String {
        "free".into()
    }
}

/// Sends one `Dispatch` over the socket and returns its first chunk.
async fn dispatch(
    client: &mut DaemonClient<tonic::transport::Channel>,
    path: &[&str],
    args: &[&str],
) -> pb::DispatchChunk {
    let mut stream = client
        .dispatch(pb::DispatchRequest {
            api_version: String::new(),
            module: "tobogganing".into(),
            path: path.iter().map(|s| s.to_string()).collect(),
            flags: HashMap::new(),
            args: args.iter().map(|s| s.to_string()).collect(),
        })
        .await
        .expect("dispatch rpc over socket")
        .into_inner();
    stream.next().await.expect("one chunk").expect("chunk ok")
}

#[tokio::test(flavor = "multi_thread")]
async fn tobogganing_commands_round_trip_over_the_daemon_socket() {
    let state = tempfile::tempdir().expect("state");
    let config = tempfile::tempdir().expect("config");
    let secrets_dir = tempfile::tempdir().expect("secrets");
    let sock_dir = tempfile::tempdir().expect("sock");
    std::fs::create_dir_all(config.path().join("modules.d")).expect("modules.d");

    // The manager is unreachable on purpose: `status` and `disconnect` must
    // work without a tunnel, and the module must start without one.
    std::fs::write(
        config.path().join("modules.d/tobogganing.yaml"),
        "manager_url: \"http://127.0.0.1:9\"\nnode_id: ipc-node\n",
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
    let host_factory: Arc<dyn HostFactory> = Arc::new(DaemonHostFactory::new(
        telemetry,
        Arc::new(ConfigStore::new(config.path())),
        Arc::new(Secrets(store)),
        Arc::new(AllowAll),
        events,
        state.path().to_path_buf(),
    ));
    let mut registry: BTreeMap<String, Factory> = BTreeMap::new();
    registry.insert("tobogganing".into(), penguin_module_tobogganing::factory);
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
    supervisor
        .load("tobogganing")
        .await
        .expect("load tobogganing");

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

    let status = dispatch(&mut client, &["status"], &[]).await;
    assert_eq!(status.exit_code, 0, "status failed: {}", status.output);
    assert!(status.output.contains("tunnel: down"), "{}", status.output);
    assert!(
        status.output.contains("node_id: ipc-node"),
        "{}",
        status.output
    );

    let d = dispatch(&mut client, &["disconnect"], &[]).await;
    assert_eq!(d.exit_code, 0, "disconnect failed: {}", d.output);

    let bad = dispatch(&mut client, &["bogus"], &[]).await;
    assert_eq!(bad.exit_code, 1);
    assert!(bad.output.contains("unknown command"), "{}", bad.output);

    server.abort();
    supervisor.shutdown().await;
}
