//! Real-path IPC test: an elder command travels client -> unix control socket
//! (`penguin-ipc`, peer-credential interceptor) -> `DaemonService` ->
//! `Supervisor` -> the real elder `Module` -> response. Only Elder itself is a
//! wiremock loopback mock (mirroring its handlers); nothing in the daemon
//! stack is faked, and the session tokens live in the real file secret store.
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
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Per-module secrets view backed by the real file store.
struct Secrets(Arc<Store>);

impl SecretStoreProvider for Secrets {
    /// Returns the namespaced real store for `module`.
    fn store_for(&self, module: &str) -> Arc<dyn SecretStore> {
        Arc::new(self.0.namespaced(module))
    }
}

/// Entitlement double: every flag (incl. `penguind.elder`) is on.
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
            module: "elder".into(),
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

/// Current epoch seconds.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// An unsigned portal access JWT expiring `secs` from now.
fn portal_access(tag: &str, secs: u64) -> String {
    elder_client::jwt::fixture_token(
        &serde_json::json!({"type":"portal_user","sub":"7","tag":tag,"exp":now()+secs}),
    )
}

/// A portal refresh JWT.
fn portal_refresh(tag: &str) -> String {
    elder_client::jwt::fixture_token(
        &serde_json::json!({"type":"portal_refresh","sub":"7","tag":tag,"exp":now()+86_400}),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn elder_commands_round_trip_over_the_daemon_socket() {
    // The seeded access token is inside the 60s refresh skew, so the first
    // authenticated call must refresh through the real stack and persist the
    // rotated pair in the real file secret store.
    let (seed_access, seed_refresh) = (portal_access("seed", 20), portal_refresh("seed-r"));
    let (new_access, new_refresh) = (portal_access("rotated", 3600), portal_refresh("rotated-r"));

    let elder = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "operational", "service": "elder", "version": "4.0.1", "environment": "alpha"
        })))
        .mount(&elder)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/portal-auth/refresh"))
        .and(wiremock::matchers::body_json(
            serde_json::json!({"refresh_token": seed_refresh}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": new_access, "refresh_token": new_refresh,
            "token_type": "Bearer", "expires_in": 3600
        })))
        .expect(1)
        .mount(&elder)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/portal-auth/me"))
        .and(header(
            "authorization",
            format!("Bearer {new_access}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": 7, "username": "ann@x.io", "email": "ann@x.io", "full_name": "Ann",
            "tenant_id": 1, "tenant_role": "admin", "global_role": null, "is_active": true
        })))
        .mount(&elder)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues"))
        .and(query_param("assignee_id", "12"))
        .and(query_param("status", "open"))
        .and(header(
            "authorization",
            format!("Bearer {new_access}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "items": [{"id": 5, "title": "Disk full", "status": "open", "priority": "high",
                       "assignee_id": 12, "description": null}],
            "total": 1, "page": 1, "per_page": 50, "pages": 1
        })))
        .mount(&elder)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/issues/5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": 5, "title": "Disk full", "status": "open", "priority": "high",
            "assignee_id": 12, "description": "df says 100%"
        })))
        .mount(&elder)
        .await;

    let state = tempfile::tempdir().expect("state");
    let config = tempfile::tempdir().expect("config");
    let secrets_dir = tempfile::tempdir().expect("secrets");
    let sock_dir = tempfile::tempdir().expect("sock");
    std::fs::create_dir_all(config.path().join("modules.d")).expect("modules.d");
    std::fs::write(
        config.path().join("modules.d/elder.yaml"),
        format!("base_url: \"{}\"\ntimeout_secs: 5\n", elder.uri()),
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
    let seeded = elder_client::Tokens {
        access_token: seed_access.clone(),
        refresh_token: seed_refresh.clone(),
        expires_at: Some(now() + 20),
    };
    store
        .namespaced("elder")
        .set("session", &serde_json::to_vec(&seeded).expect("ser"))
        .await
        .expect("seed session");
    let host_factory: Arc<dyn HostFactory> = Arc::new(DaemonHostFactory::new(
        telemetry,
        Arc::new(ConfigStore::new(config.path())),
        Arc::new(Secrets(store.clone())),
        Arc::new(AllowAll),
        events,
        state.path().to_path_buf(),
    ));
    let mut registry: BTreeMap<String, Factory> = BTreeMap::new();
    registry.insert("elder".into(), penguin_module_elder::factory);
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
    supervisor.load("elder").await.expect("load elder");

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

    // Unauthenticated status through the whole stack.
    let s = dispatch(&mut client, &["status"], &[], &[])
        .await
        .expect("status");
    assert_eq!(s.exit_code, 0, "status failed: {}", s.output);
    assert!(
        s.output.contains("server: operational (v4.0.1, alpha)"),
        "{}",
        s.output
    );
    assert!(
        s.output.contains("session: logged in (portal_user)"),
        "{}",
        s.output
    );

    // Authenticated call: refreshes first (token inside the skew), then reads.
    let who = dispatch(&mut client, &["whoami"], &[], &[])
        .await
        .expect("whoami");
    assert_eq!(who.exit_code, 0, "{}", who.output);
    assert!(
        who.output.contains("ann@x.io") && who.output.contains("portal_user"),
        "{}",
        who.output
    );

    // The rotated pair was persisted in the real secret store.
    let stored: elder_client::Tokens = serde_json::from_slice(
        &store
            .namespaced("elder")
            .get("session")
            .await
            .expect("session stored"),
    )
    .expect("session json");
    assert_eq!(
        (stored.access_token.as_str(), stored.refresh_token.as_str()),
        (new_access.as_str(), new_refresh.as_str())
    );

    let issues = dispatch(
        &mut client,
        &["issues"],
        &[("assignee-id", "12"), ("status", "open")],
        &[],
    )
    .await
    .expect("issues");
    assert!(
        issues
            .output
            .contains("#5 [open/high] Disk full (assignee 12)"),
        "{}",
        issues.output
    );

    let one = dispatch(&mut client, &["issue"], &[], &["5"])
        .await
        .expect("issue");
    assert!(one.output.contains("df says 100%"), "{}", one.output);

    // Hardening: a portal session cannot resolve "my issues"; refused loudly.
    let mine = dispatch(&mut client, &["issues"], &[], &[])
        .await
        .expect_err("portal 'mine' must be refused");
    assert!(mine.message().contains("--assignee-id"), "{mine:?}");

    // No token ever crosses back over the socket.
    for out in [&s.output, &who.output, &issues.output, &one.output] {
        for secret in [&seed_access, &seed_refresh, &new_access, &new_refresh] {
            assert!(!out.contains(secret.as_str()), "token leaked: {out}");
        }
    }

    let unknown = dispatch(&mut client, &["bogus"], &[], &[])
        .await
        .expect_err("unknown command");
    assert!(unknown.message().contains("unknown"), "{unknown:?}");

    server.abort();
    supervisor.shutdown().await;
}
