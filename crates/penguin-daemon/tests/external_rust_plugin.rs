//! External Rust plugins through the daemon's real loader and supervisor,
//! with the real `plugin-hello-rs` and `penguin-ai-sandbox` binaries.
//!
//! A Rust plugin refuses to start unless the daemon serves it `HostService`,
//! and what it is served there decides its config, data directory, secrets
//! and managed policy. Not gated: the binaries are built by this test with
//! the same Cargo that runs it.

#![cfg(unix)]

use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use penguin_daemon::broker::EventBroker;
use penguin_daemon::config::ConfigStore;
use penguin_daemon::external::{ExternalLoader, PluginDirLoader};
use penguin_daemon::host::{DaemonHostFactory, HostFactory, SecretStoreProvider};
use penguin_daemon::supervisor::{Supervisor, SupervisorConfig};
use penguin_sdk::{EventSink, LicenseChecker, ModuleState, SecretError, SecretStore};

/// Builds both plugin binaries and returns `(hello-rs, ai-sandbox)`.
fn build_plugins() -> (PathBuf, PathBuf) {
    let output = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["build", "--locked", "--message-format=json", "--bins"])
        .args(["-p", "plugin-hello-rs", "-p", "penguin-ai-sandbox"])
        .stderr(std::process::Stdio::inherit())
        .output()
        .expect("run cargo build for the plugin binaries");
    assert!(output.status.success(), "building the plugins failed");

    let mut built = HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let message: serde_json::Value = serde_json::from_str(line).expect("cargo JSON message");
        if let (Some(name), Some(path)) = (
            message["target"]["name"].as_str(),
            message["executable"].as_str(),
        ) {
            built.insert(name.to_string(), PathBuf::from(path));
        }
    }
    (
        built["plugin-hello-rs"].clone(),
        built["penguin-ai-sandbox"].clone(),
    )
}

/// Installs `source` as the signed plugin `<plugins_dir>/<name>`.
fn install(plugins_dir: &Path, name: &str, source: &Path, keys: &minisign::KeyPair) {
    let dir = plugins_dir.join(name);
    std::fs::create_dir(&dir).expect("plugin dir");
    let bytes = std::fs::read(source).expect("read plugin binary");
    let binary = dir.join("plugin-bin");
    std::fs::write(&binary, &bytes).expect("write plugin binary");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let signature = minisign::sign(
        Some(&keys.pk),
        &keys.sk,
        Cursor::new(bytes.as_slice()),
        None,
        None,
    )
    .expect("sign plugin");
    std::fs::write(dir.join("plugin-bin.minisig"), signature.to_string()).expect("signature");
    let sha256: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let manifest = format!(
        r#"{{"name":"{name}","version":"1.0.0","sdk_version":"v1","binary":"plugin-bin","sha256":"{sha256}","publisher":"test"}}"#
    );
    std::fs::write(dir.join("plugin.json"), manifest).expect("manifest");
}

#[derive(Default)]
struct MemoryStore(Mutex<HashMap<String, Vec<u8>>>);

#[async_trait]
impl SecretStore for MemoryStore {
    async fn get(&self, key: &str) -> Result<Vec<u8>, SecretError> {
        let values = self.0.lock().expect("lock");
        values.get(key).cloned().ok_or(SecretError::NotFound)
    }
    async fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        let mut values = self.0.lock().expect("lock");
        values.insert(key.to_string(), value.to_vec());
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), SecretError> {
        let mut values = self.0.lock().expect("lock");
        values.remove(key).map(drop).ok_or(SecretError::NotFound)
    }
}

/// One store per module, kept so the test can see who wrote what.
#[derive(Default)]
struct Stores(Mutex<HashMap<String, Arc<MemoryStore>>>);

impl Stores {
    fn of(&self, module: &str) -> Arc<MemoryStore> {
        let mut stores = self.0.lock().expect("lock");
        Arc::clone(stores.entry(module.to_string()).or_default())
    }
    fn keys(&self, module: &str) -> Vec<String> {
        let mut keys: Vec<String> = self
            .of(module)
            .0
            .lock()
            .expect("lock")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }
}

impl SecretStoreProvider for Stores {
    fn store_for(&self, module: &str) -> Arc<dyn SecretStore> {
        self.of(module)
    }
}

struct License;
impl LicenseChecker for License {
    fn feature_enabled(&self, _key: &str) -> bool {
        false
    }
    fn tier(&self) -> String {
        "free".to_string()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_plugins_start_and_each_is_served_only_its_own_host() {
    let (hello_bin, sandbox_bin) = build_plugins();

    let plugins = TempDir::new().expect("plugins dir");
    let config = TempDir::new().expect("config dir");
    let state = TempDir::new().expect("state dir");
    let sockets = TempDir::new().expect("socket dir");
    let ipc = TempDir::new().expect("ipc dir");
    let keys = minisign::KeyPair::generate_unencrypted_keypair().expect("keypair");

    // Two instances of the sandbox under different names, so that one asking
    // for the other's settings would have something different to find.
    install(plugins.path(), "hello-rs", &hello_bin, &keys);
    install(plugins.path(), "sandbox-a", &sandbox_bin, &keys);
    install(plugins.path(), "sandbox-b", &sandbox_bin, &keys);

    let modules = config.path().join("modules.d");
    std::fs::create_dir(&modules).expect("modules.d");
    let etag = "a".repeat(64);
    let socket_a = ipc.path().join("a.sock");
    let socket_b = ipc.path().join("b.sock");
    std::fs::write(
        modules.join("sandbox-a.yaml"),
        format!(
            "auto_install_runtime: false\nuser_socket_path: {}\npolicy_etag: {etag}\npolicy:\n  version: 1\n",
            socket_a.display()
        ),
    )
    .expect("config a");
    std::fs::write(
        modules.join("sandbox-b.yaml"),
        format!(
            "auto_install_runtime: false\nuser_socket_path: {}\n",
            socket_b.display()
        ),
    )
    .expect("config b");

    let broker = Arc::new(EventBroker::new(64));
    let mut events = broker.subscribe();
    let sink: Arc<dyn EventSink> = broker.clone();
    let stores = Arc::new(Stores::default());
    let host_factory: Arc<dyn HostFactory> = Arc::new(DaemonHostFactory::new(
        Arc::new(penguin_telemetry::Telemetry::new("error").expect("telemetry")),
        Arc::new(ConfigStore::new(config.path())),
        stores.clone(),
        Arc::new(License),
        sink,
        state.path().to_path_buf(),
    ));
    let public_key = keys.pk.to_box().expect("public key").into_string();
    let uid =
        std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(plugins.path()).expect("stat"));
    let loader: Arc<dyn ExternalLoader> = Arc::new(PluginDirLoader::with_keys(
        plugins.path().to_path_buf(),
        sockets.path().to_path_buf(),
        uid,
        vec![public_key],
    ));
    let supervisor = Supervisor::new(SupervisorConfig {
        registry: BTreeMap::new(),
        host_factory,
        broker,
        state_dir: state.path().to_path_buf(),
        max_restarts: 1,
        health_interval: Duration::from_secs(3600),
        stability_window: Duration::from_secs(3600),
        external: Some(loader),
    });

    for name in ["hello-rs", "sandbox-a", "sandbox-b"] {
        let loaded = supervisor.load(name).await;
        assert_eq!(loaded.expect(name), ModuleState::Running, "{name}");
    }

    // Config, managed policy and data directory arrived, each its own.
    let a = supervisor
        .status("sandbox-a")
        .await
        .expect("status a")
        .detail;
    let b = supervisor
        .status("sandbox-b")
        .await
        .expect("status b")
        .detail;
    assert_eq!(a["managed"], "true");
    assert_eq!(a["applied_policy_etag"], etag);
    assert_eq!(b["managed"], "false");
    assert!(!b.contains_key("applied_policy_etag"));
    assert!(Path::new(&a["gvisor_path"]).starts_with(state.path().join("sandbox-a")));
    assert!(Path::new(&b["gvisor_path"]).starts_with(state.path().join("sandbox-b")));
    assert!(socket_a.exists() && socket_b.exists());

    // Secrets stay in the namespace of the module whose plugin wrote them.
    let checked = supervisor
        .dispatch("hello-rs", &["hostcheck".to_string()], &HashMap::new(), &[])
        .await
        .expect("hostcheck");
    assert_eq!(checked.exit_code, 0, "{}", checked.output);
    assert_eq!(stores.keys("hello-rs"), ["hello-rs.hostcheck"]);
    assert_eq!(stores.keys("sandbox-a"), ["managed_marker"]);
    assert!(stores.keys("sandbox-b").is_empty());

    // An event is attributed to the name the plugin was loaded under.
    let published = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await.expect("event stream");
            if event.message == "hello-rs initialised" {
                return event;
            }
        }
    })
    .await
    .expect("the plugin's event");
    assert_eq!(published.module, "hello-rs");

    // One private socket directory per plugin, removed with it.
    let dirs: Vec<_> = std::fs::read_dir(sockets.path())
        .expect("socket dir")
        .map(|e| e.expect("entry"))
        .collect();
    assert_eq!(dirs.len(), 3);
    for dir in &dirs {
        let mode = dir.metadata().expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
    supervisor.shutdown().await;
    assert_eq!(
        std::fs::read_dir(sockets.path())
            .expect("socket dir")
            .count(),
        0
    );
}
