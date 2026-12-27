//! Real-path IPC test: a waddlebot command travels client -> unix control socket
//! (`penguin-ipc`, peer-credential interceptor) -> `DaemonService` ->
//! `Supervisor` -> the real waddlebot `Module` -> response. Only the hub
//! is a loopback mock; nothing in the daemon stack is faked.
//! Modelled on `bins/penguind/tests/waddlebot_builtin.rs` (which drives the
//! service in-process and is opt-in); this one crosses the actual socket.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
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

/// Generic entitlement double; waddlebot itself never gates on it.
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

/// Serves one fixed hub answer per connection on loopback, recording the
/// `Authorization` header of every request it sees.
async fn mock_hub(auth_seen: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hub");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let auth_seen = auth_seen.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut r = BufReader::new(r);
                let mut line = String::new();
                while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("authorization:") {
                        auth_seen
                            .lock()
                            .expect("lock")
                            .push(line["authorization:".len()..].trim().to_string());
                    }
                    line.clear();
                }
                let body = r#"{"communities":[{"id":7,"name":"ipc","displayName":"IPC Community","role":"admin","memberCount":3}]}"#;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = w.write_all(head.as_bytes()).await;
                let _ = w.write_all(body.as_bytes()).await;
                let _ = w.shutdown().await;
            });
        }
    });
    url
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
            module: "waddlebot".into(),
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
async fn waddlebot_commands_round_trip_over_the_daemon_socket() {
    let state = tempfile::tempdir().expect("state");
    let config = tempfile::tempdir().expect("config");
    let secrets_dir = tempfile::tempdir().expect("secrets");
    let sock_dir = tempfile::tempdir().expect("sock");
    std::fs::create_dir_all(config.path().join("modules.d")).expect("modules.d");

    let auth_seen = Arc::new(Mutex::new(Vec::new()));
    let hub_url = mock_hub(auth_seen.clone()).await;
    std::fs::write(
        config.path().join("modules.d/waddlebot.yaml"),
        format!("hub:\n  base_url: \"{hub_url}\"\ncommunity_id: 7\n"),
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
    // The Community Access Token lives in the real secret store, never config.
    store
        .namespaced("waddlebot")
        .set("cat", b"wdl_c_ipc-secret-token")
        .await
        .expect("seed cat");
    let host_factory: Arc<dyn HostFactory> = Arc::new(DaemonHostFactory::new(
        telemetry,
        Arc::new(ConfigStore::new(config.path())),
        Arc::new(Secrets(store)),
        Arc::new(AllowAll),
        events,
        state.path().to_path_buf(),
    ));
    let mut registry: BTreeMap<String, Factory> = BTreeMap::new();
    registry.insert("waddlebot".into(), penguin_module_waddlebot::factory);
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
    supervisor.load("waddlebot").await.expect("load waddlebot");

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

    let c = dispatch(&mut client, &["community", "list"], &[]).await;
    assert_eq!(c.exit_code, 0, "community list failed: {}", c.output);
    assert!(
        c.output.contains("7 IPC Community role=admin"),
        "{}",
        c.output
    );
    assert!(!c.output.contains("ipc-secret-token"), "token leaked");
    let seen = auth_seen.lock().expect("lock").clone();
    assert_eq!(
        seen,
        ["Bearer wdl_c_ipc-secret-token"],
        "hub must see the secret-store CAT"
    );

    let bad = dispatch(&mut client, &["bogus"], &[]).await;
    assert_eq!(bad.exit_code, 1);
    assert!(bad.output.contains("unknown command"), "{}", bad.output);

    server.abort();
    supervisor.shutdown().await;
}
