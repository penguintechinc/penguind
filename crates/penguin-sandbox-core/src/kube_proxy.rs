//! Host-side encrypted Kubernetes API proxy bridge over `GSHELL_ENC_V1`.
//!
//! Accepts `ChannelPurpose::KubeProxy` connections from `gshell-guest`, verifies
//! peer UID and mutual HMAC + ChaCha20-Poly1305 encryption, lazily spawns the
//! host-side `gshell-kube-proxy` worker inside a **host-only `0700` directory**
//! (strictly outside `<state_dir>/socks/<sandbox_id>/`), atomically hot-swaps
//! `policy.json` on live reload, and relays decrypted HTTP/1.1 + `101` upgrade
//! streams to the worker without exposing cluster credentials to sandboxes.

use crate::peer_cred::{ensure_user_scoped_dir, verify_uds_peer_same_user};
use crate::policy::{KubeAccessMode, KubernetesPolicy, resolve_host_home_dir};
use crate::proxy::AuditEvent;
use crate::secure_channel::{ChannelPurpose, server_handshake};
use crate::telemetry::unix_time_secs;
use crate::yaml::parse_yaml;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DEFAULT_MAX_CONCURRENT: usize = 32;
const WORKER_READY_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_BUF_SIZE: usize = 16 * 1024;
const MAX_AUDIT_EVENTS: usize = 4096;

/// Placeholder replaced by `gshell-guest` with the in-guest loopback kube bridge port.
pub const KUBE_PORT_PLACEHOLDER: &str = "__GSHELL_KUBE_PORT__";

/// Curated host environment keys passed to `gshell-kube-proxy` (and its `exec:` plugins).
const ALLOWED_WORKER_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "KUBECONFIG",
    "CLOUDSDK_CONFIG",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AWS_PROFILE",
    "AWS_DEFAULT_REGION",
    "AWS_REGION",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "DIGITALOCEAN_ACCESS_TOKEN",
    "AZURE_CONFIG_DIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
];

/// Non-secret summary of a context discovered in host kubeconfig file(s).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostKubeContextSummary {
    /// Context name as declared in kubeconfig.
    pub name: String,
    /// Associated cluster name.
    pub cluster: String,
    /// Optional default namespace configured on the context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Cluster API server URL (non-secret).
    pub server: String,
    /// Whether this context is the host `current-context`.
    pub is_current: bool,
}

/// Resolves existing regular host kubeconfig file paths from `KUBECONFIG` or `~/.kube/config`.
pub fn resolve_host_kubeconfig_paths() -> Vec<PathBuf> {
    if let Some(raw) = env::var_os("KUBECONFIG").filter(|v| !v.is_empty()) {
        return env::split_paths(&raw).filter(|p| p.is_file()).collect();
    }
    if let Some(home) = resolve_host_home_dir() {
        let def = home.join(".kube").join("config");
        if def.is_file() {
            return vec![def];
        }
    }
    Vec::new()
}

/// Parses non-secret context metadata from `paths` using Kubernetes first-definition-wins rules.
///
/// Never returns or persists certificates, private keys, bearer tokens, or `exec:` payloads.
pub fn discover_host_kube_contexts(
    paths: &[PathBuf],
) -> Result<(Vec<HostKubeContextSummary>, Option<String>), String> {
    let mut clusters: BTreeMap<String, String> = BTreeMap::new();
    let mut contexts: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    let mut current_context: Option<String> = None;

    for path in paths {
        if !path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading kubeconfig {}: {e}", path.display()))?;
        if raw.trim().is_empty() {
            continue;
        }
        let doc = parse_yaml(&raw)
            .map_err(|e| format!("failed parsing kubeconfig {}: {e}", path.display()))?;
        if current_context.is_none()
            && let Some(cc) = doc.get("current-context").and_then(|v| v.as_str())
        {
            let trimmed = cc.trim();
            if !trimmed.is_empty() {
                current_context = Some(trimmed.to_string());
            }
        }
        if let Some(arr) = doc.get("clusters").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if clusters.contains_key(name) {
                    continue;
                }
                let server = item
                    .get("cluster")
                    .and_then(|c| c.get("server"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                clusters.insert(name.to_string(), server);
            }
        }
        if let Some(arr) = doc.get("contexts").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if contexts.contains_key(name) {
                    continue;
                }
                let Some(ctx_obj) = item.get("context") else {
                    continue;
                };
                let cluster = ctx_obj
                    .get("cluster")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let namespace = ctx_obj
                    .get("namespace")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                contexts.insert(name.to_string(), (cluster, namespace));
            }
        }
    }

    let mut out = Vec::with_capacity(contexts.len());
    for (name, (cluster, namespace)) in contexts {
        let server = clusters.get(&cluster).cloned().unwrap_or_default();
        let is_current = current_context.as_deref() == Some(name.as_str());
        out.push(HostKubeContextSummary {
            name,
            cluster,
            namespace,
            server,
            is_current,
        });
    }
    Ok((out, current_context))
}

/// Percent-encodes a context name for safe placement inside `/ctx/<encoded>/...`.
pub fn percent_encode_ctx(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Quotes a YAML scalar safely using JSON double-quoted escaping.
fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Renders a credential-free synthetic kubeconfig seed containing only allowed contexts.
///
/// Returns `Ok(None)` when `policy` disables Kubernetes or permits zero host contexts.
pub fn render_sandbox_kubeconfig_seed(
    paths: &[PathBuf],
    policy: &KubernetesPolicy,
) -> Result<Option<(String, usize)>, String> {
    if !policy.enabled || paths.is_empty() {
        return Ok(None);
    }
    let (contexts, host_current) = discover_host_kube_contexts(paths)?;
    let allowed: Vec<HostKubeContextSummary> = contexts
        .into_iter()
        .filter(|c| policy.evaluate_context(&c.name) != KubeAccessMode::Deny)
        .collect();
    if allowed.is_empty() {
        return Ok(None);
    }

    let selected_current = host_current
        .filter(|cc| allowed.iter().any(|c| c.name == *cc))
        .unwrap_or_else(|| allowed[0].name.clone());

    let mut yaml = String::new();
    yaml.push_str("apiVersion: v1\n");
    yaml.push_str("kind: Config\n");
    yaml.push_str(&format!(
        "current-context: {}\n",
        yaml_quote(&selected_current)
    ));
    yaml.push_str("clusters:\n");
    for ctx in &allowed {
        let encoded = percent_encode_ctx(&ctx.name);
        let server_url = format!("http://127.0.0.1:{KUBE_PORT_PLACEHOLDER}/ctx/{encoded}");
        yaml.push_str(&format!("  - name: {}\n", yaml_quote(&ctx.name)));
        yaml.push_str("    cluster:\n");
        yaml.push_str(&format!("      server: {}\n", yaml_quote(&server_url)));
    }
    yaml.push_str("contexts:\n");
    for ctx in &allowed {
        yaml.push_str(&format!("  - name: {}\n", yaml_quote(&ctx.name)));
        yaml.push_str("    context:\n");
        yaml.push_str(&format!("      cluster: {}\n", yaml_quote(&ctx.name)));
        yaml.push_str("      user: gshell-proxy\n");
        if let Some(ref ns) = ctx.namespace {
            yaml.push_str(&format!("      namespace: {}\n", yaml_quote(ns)));
        }
    }
    yaml.push_str("users:\n");
    yaml.push_str("  - name: gshell-proxy\n");
    yaml.push_str("    user: {}\n");
    Ok(Some((yaml, allowed.len())))
}

/// Renders a credential-free kubeconfig seed, or an empty valid Config when 0 contexts match.
pub fn render_sandbox_kubeconfig_seed_or_empty(
    paths: &[PathBuf],
    policy: &KubernetesPolicy,
) -> Result<(String, usize), String> {
    if let Some((yaml, count)) = render_sandbox_kubeconfig_seed(paths, policy)? {
        Ok((yaml, count))
    } else {
        Ok((
            "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n".to_string(),
            0,
        ))
    }
}

/// Atomically writes `0444` `<seed_dir>/kubeconfig.seed` inside a user-scoped `0700` dir.
pub fn write_kube_seed_atomic(seed_dir: &Path, seed_yaml: &str) -> Result<PathBuf, String> {
    ensure_user_scoped_dir(seed_dir)?;
    let seed_path = seed_dir.join("kubeconfig.seed");
    let tmp_path = seed_dir.join(format!(".kubeconfig.seed.tmp.{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o444)
        .open(&tmp_path)
        .map_err(|e| format!("failed creating {}: {e}", tmp_path.display()))?;
    file.write_all(seed_yaml.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed writing {}: {e}", tmp_path.display()))?;
    drop(file);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
    fs::rename(&tmp_path, &seed_path).map_err(|e| {
        format!(
            "failed renaming {} to {}: {e}",
            tmp_path.display(),
            seed_path.display()
        )
    })?;
    let _ = fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o444));
    Ok(seed_path)
}

/// Resolves the host `gshell-kube-proxy` helper binary path when installed.
pub fn find_host_kube_proxy() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("GSHELL_KUBE_PROXY_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("gshell-kube-proxy");
        if sibling.is_file() {
            return Some(fs::canonicalize(&sibling).unwrap_or(sibling));
        }
    }
    if let Some(path_env) = env::var_os("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("gshell-kube-proxy");
            if candidate.is_file() {
                return Some(fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    None
}

/// Runtime configuration for a per-sandbox host-side Kubernetes API proxy listener.
#[derive(Debug, Clone)]
pub struct KubeProxyConfig {
    /// Sandbox identifier owning this listener.
    pub sandbox_id: String,
    /// Per-sandbox 256-bit hex HMAC secret shared with `gshell-guest`.
    pub hmac_secret: String,
    /// Initial context access policy written to `<internal_dir>/policy.json`.
    pub policy: KubernetesPolicy,
    /// Host-only `0700` directory holding `worker.sock` and `policy.json` (NEVER mounted in sandbox).
    pub internal_dir: PathBuf,
    /// Optional separate read-only directory holding credential-free `kubeconfig.seed` for live sync.
    pub seed_dir: Option<PathBuf>,
    /// Path to the host `gshell-kube-proxy` executable.
    pub kube_proxy_binary: PathBuf,
    /// Host kubeconfig files supplied to the worker via `--kubeconfig`.
    pub kubeconfig_paths: Vec<PathBuf>,
    /// Maximum concurrent proxied requests (`0` defaults to `32`).
    pub max_concurrent: usize,
}

/// Atomically writes `0600` `policy.json` inside `internal_dir`.
fn write_policy_json_atomic(
    internal_dir: &Path,
    policy: &KubernetesPolicy,
) -> Result<PathBuf, String> {
    ensure_user_scoped_dir(internal_dir)?;
    let policy_path = internal_dir.join("policy.json");
    let tmp_path = internal_dir.join(format!(".policy.json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(policy)
        .map_err(|e| format!("failed serializing kubernetes policy.json: {e}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("failed creating {}: {e}", tmp_path.display()))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("failed writing {}: {e}", tmp_path.display()))?;
    drop(file);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp_path, &policy_path).map_err(|e| {
        format!(
            "failed renaming {} to {}: {e}",
            tmp_path.display(),
            policy_path.display()
        )
    })?;
    let _ = fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600));
    Ok(policy_path)
}

/// Internal state tracking the lazily spawned `gshell-kube-proxy` worker process.
struct WorkerState {
    child: Option<Child>,
    worker_uds: PathBuf,
    policy_path: PathBuf,
    kube_proxy_binary: PathBuf,
    kubeconfig_paths: Vec<PathBuf>,
    sandbox_id: String,
    max_concurrent: usize,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl WorkerState {
    fn ensure_running(&mut self) -> io::Result<PathBuf> {
        if let Some(ref mut child) = self.child {
            match child.try_wait() {
                Ok(None) if self.worker_uds.exists() => return Ok(self.worker_uds.clone()),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    self.child = None;
                }
            }
        }
        let mut cmd = Command::new(&self.kube_proxy_binary);
        cmd.arg("--listen-uds")
            .arg(&self.worker_uds)
            .arg("--policy-file")
            .arg(&self.policy_path)
            .arg("--max-concurrent")
            .arg(self.max_concurrent.to_string())
            .env_clear();
        for &key in ALLOWED_WORKER_ENV_KEYS {
            if let Some(val) = env::var_os(key) {
                cmd.env(key, val);
            }
        }
        if !self.kubeconfig_paths.is_empty() {
            let joined = env::join_paths(&self.kubeconfig_paths)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            cmd.arg("--kubeconfig").arg(&joined);
            cmd.env("KUBECONFIG", joined);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let Some(stderr) = child.stderr.take() {
            let sb_id = self.sandbox_id.clone();
            let audit = self.audit_log.clone();
            self.stderr_thread = Some(thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                        let allowed = val
                            .get("allowed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let ctx = val.get("context").and_then(|v| v.as_str()).unwrap_or("");
                        let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        let path = val.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        let reason = val.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                        let access = val.get("access").and_then(|v| v.as_str()).unwrap_or("");
                        if allowed {
                            tracing::info!(
                                sandbox_id = %sb_id,
                                context = %ctx,
                                access = %access,
                                method = %method,
                                path = %path,
                                reason = %reason,
                                "kube-proxy request allowed"
                            );
                        } else {
                            tracing::warn!(
                                sandbox_id = %sb_id,
                                context = %ctx,
                                access = %access,
                                method = %method,
                                path = %path,
                                reason = %reason,
                                "kube-proxy request denied"
                            );
                        }
                        if let Some(ref log) = audit
                            && let Ok(mut guard) = log.lock()
                        {
                            if guard.len() >= MAX_AUDIT_EVENTS {
                                guard.remove(0);
                            }
                            guard.push(AuditEvent {
                                ts_secs: unix_time_secs(),
                                sandbox_id: sb_id.clone(),
                                target_host: format!("kube:{ctx}"),
                                target_port: 0,
                                sni: None,
                                resolved_ip: None,
                                binary_path: Some("kubectl".to_string()),
                                allowed,
                                matched_rule: Some(format!("kube:{access}")),
                                reason: format!("{method} {path} ({reason})"),
                            });
                        }
                    } else if !line.trim().is_empty() {
                        tracing::debug!(sandbox_id = %sb_id, msg = %line.trim(), "kube-proxy stderr");
                    }
                }
            }));
        }
        let deadline = Instant::now() + WORKER_READY_TIMEOUT;
        while Instant::now() < deadline {
            if self.worker_uds.exists() && UnixStream::connect(&self.worker_uds).is_ok() {
                self.child = Some(child);
                return Ok(self.worker_uds.clone());
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("gshell-kube-proxy exited early with {status}"),
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for gshell-kube-proxy worker socket",
        ))
    }

    #[allow(unsafe_code)] // Sends SIGTERM to the owned worker child PID before fallback SIGKILL.
    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            unsafe {
                let _ = libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        if let Some(thr) = self.stderr_thread.take() {
            let _ = thr.join();
        }
        let _ = fs::remove_file(&self.worker_uds);
        let _ = fs::remove_file(&self.policy_path);
    }
}

/// Lifecycle handle for a running per-sandbox host-side Kubernetes API proxy.
pub struct KubeProxyHandle {
    uds_path: Option<PathBuf>,
    tcp_addr: Option<SocketAddr>,
    internal_dir: PathBuf,
    seed_dir: Option<PathBuf>,
    kubeconfig_paths: Vec<PathBuf>,
    stop: Arc<AtomicBool>,
    worker: Arc<Mutex<WorkerState>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl KubeProxyHandle {
    /// Returns the bound UDS socket path when started via [`start_uds_kube_proxy_bridge`].
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound local TCP socket address when started via [`start_tcp_kube_proxy_bridge`].
    pub fn local_tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Atomically hot-swaps `<internal_dir>/policy.json` and live `kubeconfig.seed`.
    pub fn update_policy(&self, next: KubernetesPolicy) -> Result<(), String> {
        write_policy_json_atomic(&self.internal_dir, &next)?;
        if let Some(ref sd) = self.seed_dir {
            let paths = if self.kubeconfig_paths.is_empty() {
                resolve_host_kubeconfig_paths()
            } else {
                self.kubeconfig_paths.clone()
            };
            let (seed_yaml, _count) = render_sandbox_kubeconfig_seed_or_empty(&paths, &next)?;
            write_kube_seed_atomic(sd, &seed_yaml)?;
        }
        Ok(())
    }

    /// Stops accepting connections, terminates any running worker, and removes sockets and state.
    pub fn shutdown(&self) {
        let already = self.stop.swap(true, Ordering::SeqCst);
        if !already {
            if let Some(addr) = self.tcp_addr {
                let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            }
            if let Some(ref uds) = self.uds_path {
                let _ = UnixStream::connect(uds);
            }
        }
        if let Ok(mut guard) = self.thread.lock()
            && let Some(thr) = guard.take()
        {
            let _ = thr.join();
        }
        if let Ok(mut wk) = self.worker.lock() {
            wk.stop();
        }
        if let Some(ref uds) = self.uds_path {
            let _ = fs::remove_file(uds);
        }
        let _ = fs::remove_dir_all(&self.internal_dir);
        if let Some(ref sd) = self.seed_dir {
            let _ = fs::remove_dir_all(sd);
        }
    }
}

impl Drop for KubeProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

trait KubeRawStream: Read + Write + Send + 'static {
    fn try_clone_raw(&self) -> io::Result<Self>
    where
        Self: Sized;
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()>;
}

impl KubeRawStream for UnixStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

impl KubeRawStream for TcpStream {
    fn try_clone_raw(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_raw(&self, how: Shutdown) -> io::Result<()> {
        self.shutdown(how)
    }
}

fn handle_kube_stream<S: KubeRawStream>(
    stream: S,
    hmac_secret: &str,
    sandbox_id: &str,
    worker: Arc<Mutex<WorkerState>>,
) {
    let clone_res = stream.try_clone_raw();
    let Ok(write_half) = clone_res else {
        return;
    };
    let (mut client_rd, mut client_wr) = match server_handshake(
        stream,
        write_half,
        hmac_secret,
        ChannelPurpose::KubeProxy,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(sandbox_id = %sandbox_id, error = %err, "rejected kube-proxy handshake");
            return;
        }
    };

    let worker_uds = match worker.lock() {
        Ok(mut wk) => match wk.ensure_running() {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(sandbox_id = %sandbox_id, error = %err, "failed starting gshell-kube-proxy worker");
                let _ = client_wr.finish();
                return;
            }
        },
        Err(_) => return,
    };

    let Ok(mut up_rd) = UnixStream::connect(&worker_uds) else {
        tracing::warn!(sandbox_id = %sandbox_id, path = %worker_uds.display(), "failed connecting to gshell-kube-proxy worker");
        let _ = client_wr.finish();
        return;
    };
    let Ok(mut up_wr) = up_rd.try_clone() else {
        let _ = client_wr.finish();
        return;
    };

    let reader_sock = client_rd.inner_mut().try_clone_raw().ok();
    let c2s = thread::spawn(move || {
        let mut buf = [0u8; STREAM_BUF_SIZE];
        loop {
            match client_rd.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if up_wr.write_all(&buf[..n]).is_err() || up_wr.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = up_wr.shutdown(Shutdown::Write);
    });

    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        match up_rd.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client_wr.write_all(&buf[..n]).is_err() || client_wr.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = client_wr.finish();
    let _ = client_wr.inner_mut().shutdown_raw(Shutdown::Write);
    if let Some(sock) = reader_sock {
        let _ = sock.shutdown_raw(Shutdown::Read);
    }
    let _ = c2s.join();
}

/// Starts a per-sandbox `0600` UDS Kubernetes proxy listener in a `0700` dir.
///
/// Fails loudly if `cfg.internal_dir` resides inside `uds_path`'s parent directory
/// because `compiler.rs` bind-mounts the socket parent into the sandbox.
pub fn start_uds_kube_proxy_bridge(
    uds_path: &Path,
    cfg: KubeProxyConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<KubeProxyHandle, String> {
    let uds_parent = uds_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "kube-proxy UDS {} missing parent directory",
                uds_path.display()
            )
        })?;
    ensure_user_scoped_dir(uds_parent)?;
    ensure_user_scoped_dir(&cfg.internal_dir)?;
    let canon_parent = fs::canonicalize(uds_parent).unwrap_or_else(|_| uds_parent.to_path_buf());
    let canon_internal =
        fs::canonicalize(&cfg.internal_dir).unwrap_or_else(|_| cfg.internal_dir.clone());
    if canon_internal.starts_with(&canon_parent) {
        return Err(format!(
            "kube-proxy internal_dir {} must not reside inside sandbox-mounted socket dir {}",
            canon_internal.display(),
            canon_parent.display()
        ));
    }
    let canon_seed_dir = if let Some(ref sd) = cfg.seed_dir {
        ensure_user_scoped_dir(sd)?;
        let csd = fs::canonicalize(sd).unwrap_or_else(|_| sd.clone());
        if csd.starts_with(&canon_internal) || canon_internal.starts_with(&csd) {
            return Err(format!(
                "kube-proxy seed_dir {} must be strictly separate from internal_dir {}",
                csd.display(),
                canon_internal.display()
            ));
        }
        if csd.starts_with(&canon_parent) {
            return Err(format!(
                "kube-proxy seed_dir {} must not reside inside socket dir {}",
                csd.display(),
                canon_parent.display()
            ));
        }
        let init_paths = if cfg.kubeconfig_paths.is_empty() {
            resolve_host_kubeconfig_paths()
        } else {
            cfg.kubeconfig_paths.clone()
        };
        let (seed_yaml, _count) =
            render_sandbox_kubeconfig_seed_or_empty(&init_paths, &cfg.policy)?;
        write_kube_seed_atomic(&csd, &seed_yaml)?;
        Some(csd)
    } else {
        None
    };

    let policy_path = write_policy_json_atomic(&canon_internal, &cfg.policy)?;
    let worker_uds = canon_internal.join("worker.sock");
    let kc_paths_saved = cfg.kubeconfig_paths.clone();
    let worker = Arc::new(Mutex::new(WorkerState {
        child: None,
        worker_uds,
        policy_path,
        kube_proxy_binary: cfg.kube_proxy_binary,
        kubeconfig_paths: cfg.kubeconfig_paths,
        sandbox_id: cfg.sandbox_id.clone(),
        max_concurrent: if cfg.max_concurrent == 0 {
            DEFAULT_MAX_CONCURRENT
        } else {
            cfg.max_concurrent
        },
        audit_log,
        stderr_thread: None,
    }));

    if uds_path.exists() {
        fs::remove_file(uds_path).map_err(|e| {
            format!(
                "failed removing stale kube-proxy UDS {}: {e}",
                uds_path.display()
            )
        })?;
    }
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("failed binding kube-proxy UDS {}: {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed setting 0600 on kube-proxy UDS {}: {e}",
            uds_path.display()
        )
    })?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let worker_clone = Arc::clone(&worker);
    let secret = cfg.hmac_secret;
    let sb_id = cfg.sandbox_id;
    let thr = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    if let Err(err) = verify_uds_peer_same_user(&stream) {
                        tracing::warn!(sandbox_id = %sb_id, error = %err, "rejected kube-proxy UDS peer UID mismatch");
                        continue;
                    }
                    let sec = secret.clone();
                    let sid = sb_id.clone();
                    let wk = Arc::clone(&worker_clone);
                    thread::spawn(move || {
                        handle_kube_stream(stream, &sec, &sid, wk);
                    });
                }
                Err(err) => {
                    if stop_clone.load(Ordering::SeqCst) {
                        break;
                    }
                    tracing::warn!(error = %err, "kube-proxy UDS accept error");
                    break;
                }
            }
        }
    });

    Ok(KubeProxyHandle {
        uds_path: Some(uds_path.to_path_buf()),
        tcp_addr: None,
        internal_dir: canon_internal,
        seed_dir: canon_seed_dir,
        kubeconfig_paths: kc_paths_saved,
        stop,
        worker,
        thread: Mutex::new(Some(thr)),
    })
}

/// Starts a per-sandbox loopback TCP Kubernetes proxy listener (macOS `sentrydarwin`).
pub fn start_tcp_kube_proxy_bridge(
    bind_addr: SocketAddr,
    cfg: KubeProxyConfig,
    audit_log: Option<Arc<Mutex<Vec<AuditEvent>>>>,
) -> Result<KubeProxyHandle, String> {
    ensure_user_scoped_dir(&cfg.internal_dir)?;
    let canon_internal =
        fs::canonicalize(&cfg.internal_dir).unwrap_or_else(|_| cfg.internal_dir.clone());
    let canon_seed_dir = if let Some(ref sd) = cfg.seed_dir {
        ensure_user_scoped_dir(sd)?;
        let csd = fs::canonicalize(sd).unwrap_or_else(|_| sd.clone());
        if csd.starts_with(&canon_internal) || canon_internal.starts_with(&csd) {
            return Err(format!(
                "kube-proxy seed_dir {} must be strictly separate from internal_dir {}",
                csd.display(),
                canon_internal.display()
            ));
        }
        let init_paths = if cfg.kubeconfig_paths.is_empty() {
            resolve_host_kubeconfig_paths()
        } else {
            cfg.kubeconfig_paths.clone()
        };
        let (seed_yaml, _count) =
            render_sandbox_kubeconfig_seed_or_empty(&init_paths, &cfg.policy)?;
        write_kube_seed_atomic(&csd, &seed_yaml)?;
        Some(csd)
    } else {
        None
    };
    let policy_path = write_policy_json_atomic(&canon_internal, &cfg.policy)?;
    let worker_uds = canon_internal.join("worker.sock");
    let kc_paths_saved = cfg.kubeconfig_paths.clone();
    let worker = Arc::new(Mutex::new(WorkerState {
        child: None,
        worker_uds,
        policy_path,
        kube_proxy_binary: cfg.kube_proxy_binary,
        kubeconfig_paths: cfg.kubeconfig_paths,
        sandbox_id: cfg.sandbox_id.clone(),
        max_concurrent: if cfg.max_concurrent == 0 {
            DEFAULT_MAX_CONCURRENT
        } else {
            cfg.max_concurrent
        },
        audit_log,
        stderr_thread: None,
    }));

    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed binding kube-proxy TCP {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading kube-proxy local TCP addr: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let worker_clone = Arc::clone(&worker);
    let secret = cfg.hmac_secret;
    let sb_id = cfg.sandbox_id;
    let thr = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            match incoming {
                Ok(stream) => {
                    let sec = secret.clone();
                    let sid = sb_id.clone();
                    let wk = Arc::clone(&worker_clone);
                    thread::spawn(move || {
                        handle_kube_stream(stream, &sec, &sid, wk);
                    });
                }
                Err(err) => {
                    if stop_clone.load(Ordering::SeqCst) {
                        break;
                    }
                    tracing::warn!(error = %err, "kube-proxy TCP accept error");
                    break;
                }
            }
        }
    });

    Ok(KubeProxyHandle {
        uds_path: None,
        tcp_addr: Some(local_addr),
        internal_dir: canon_internal,
        seed_dir: canon_seed_dir,
        kubeconfig_paths: kc_paths_saved,
        stop,
        worker,
        thread: Mutex::new(Some(thr)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_capability_token;
    use crate::secure_channel::client_handshake;

    #[test]
    fn test_discover_and_render_seed_strips_secrets_and_rejects_overlap() {
        let root = env::temp_dir().join(format!(
            "gshell-kube-seed-{}",
            generate_capability_token().expect("rand")
        ));
        let socks = root.join("socks");
        let internal_bad = socks.join("internal");
        fs::create_dir_all(&socks).expect("mkdir socks");
        fs::set_permissions(&socks, fs::Permissions::from_mode(0o700)).expect("chmod socks");

        let kc = root.join("kubeconfig.yaml");
        fs::write(
            &kc,
            r#"
apiVersion: v1
kind: Config
current-context: prod/main
clusters:
  - name: c-alpha
    cluster:
      server: https://alpha.example:6443
      certificate-authority-data: SUPER_SECRET_CA
  - name: c-prod
    cluster:
      server: https://prod.example:6443
users:
  - name: u-admin
    user:
      token: DO_NOT_LEAK_TOKEN
      client-key-data: DO_NOT_LEAK_KEY
contexts:
  - name: dal2 alpha
    context:
      cluster: c-alpha
      user: u-admin
      namespace: dev
  - name: prod/main
    context:
      cluster: c-prod
      user: u-admin
"#,
        )
        .expect("write kubeconfig");

        let mut policy = KubernetesPolicy {
            enabled: true,
            default_access: KubeAccessMode::Deny,
            deny_secrets_on_readonly: false,
            contexts: BTreeMap::new(),
        };
        policy
            .contexts
            .insert("*alpha*".to_string(), KubeAccessMode::ReadWrite);
        policy
            .contexts
            .insert("*prod*".to_string(), KubeAccessMode::Deny);

        let (seed, count) = render_sandbox_kubeconfig_seed(std::slice::from_ref(&kc), &policy)
            .expect("render")
            .expect("some seed");
        assert_eq!(count, 1);
        assert!(seed.contains("dal2%20alpha"), "{seed}");
        assert!(seed.contains("namespace: \"dev\""), "{seed}");
        assert!(!seed.contains("prod/main"), "{seed}");
        assert!(!seed.contains("DO_NOT_LEAK_TOKEN"), "{seed}");
        assert!(!seed.contains("DO_NOT_LEAK_KEY"), "{seed}");
        assert!(!seed.contains("SUPER_SECRET_CA"), "{seed}");

        let err = start_uds_kube_proxy_bridge(
            &socks.join("kube.sock"),
            KubeProxyConfig {
                sandbox_id: "sb-bad".to_string(),
                hmac_secret: "00".repeat(32),
                policy,
                internal_dir: internal_bad,
                seed_dir: None,
                kube_proxy_binary: PathBuf::from("/bin/true"),
                kubeconfig_paths: vec![kc],
                max_concurrent: 4,
            },
            None,
        )
        .err()
        .expect("must reject internal_dir inside socket parent");
        assert!(err.contains("must not reside inside"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_uds_kube_proxy_encrypted_roundtrip_and_live_reload() {
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kube/kube_proxy.py");
        if !script.is_file() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock k8s");
        let port = listener.local_addr().expect("addr").port();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_t = Arc::clone(&stop_srv);
        let srv_thr = thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !stop_srv_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf);
                        let body = b"{\"items\":[]}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.write_all(body);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let tok = generate_capability_token().expect("rand");
        let root = env::temp_dir().join(format!("gk-{}", &tok[..12]));
        let socks = root.join("socks");
        let internal = root.join("int");
        let seed_dir = root.join("seed");
        fs::create_dir_all(&socks).expect("mkdir socks");
        fs::set_permissions(&socks, fs::Permissions::from_mode(0o700)).expect("chmod");
        let kc = root.join("kubeconfig.yaml");
        fs::write(
            &kc,
            format!(
                "apiVersion: v1\nkind: Config\ncurrent-context: dal2alpha\nclusters:\n  - name: c1\n    cluster:\n      server: http://127.0.0.1:{port}\n  - name: c2\n    cluster:\n      server: http://127.0.0.1:{port}\nusers:\n  - name: u1\n    user:\n      token: secret-xyz\ncontexts:\n  - name: dal2alpha\n    context:\n      cluster: c1\n      user: u1\n  - name: do-ric1-beta\n    context:\n      cluster: c2\n      user: u1\n"
            ),
        )
        .expect("write kc");

        let mut policy = KubernetesPolicy {
            enabled: true,
            default_access: KubeAccessMode::Deny,
            deny_secrets_on_readonly: false,
            contexts: BTreeMap::new(),
        };
        policy
            .contexts
            .insert("dal2alpha".to_string(), KubeAccessMode::ReadOnly);
        policy
            .contexts
            .insert("do-*".to_string(), KubeAccessMode::Deny);
        let secret = "ab".repeat(32);
        let audit = Arc::new(Mutex::new(Vec::new()));
        let handle = start_uds_kube_proxy_bridge(
            &socks.join("kube.sock"),
            KubeProxyConfig {
                sandbox_id: "sb-kube-1".to_string(),
                hmac_secret: secret.clone(),
                policy: policy.clone(),
                internal_dir: internal.clone(),
                seed_dir: Some(seed_dir.clone()),
                kube_proxy_binary: script,
                kubeconfig_paths: vec![kc],
                max_concurrent: 8,
            },
            Some(Arc::clone(&audit)),
        )
        .expect("start kube proxy");

        let init_seed = fs::read_to_string(seed_dir.join("kubeconfig.seed")).expect("read seed");
        assert!(init_seed.contains("dal2alpha"), "{init_seed}");
        assert!(!init_seed.contains("do-ric1-beta"), "{init_seed}");

        let call = |uds: &Path, req: &[u8]| -> String {
            let s = UnixStream::connect(uds).expect("connect");
            let sw = s.try_clone().expect("clone");
            let (mut rd, mut wr) =
                client_handshake(s, sw, &secret, ChannelPurpose::KubeProxy).expect("hs");
            wr.write_all(req).expect("write");
            wr.flush().expect("flush");
            let mut out = Vec::new();
            rd.read_to_end(&mut out).expect("read");
            String::from_utf8_lossy(&out).into_owned()
        };

        let r1 = call(
            handle.uds_path().expect("uds"),
            b"GET /ctx/dal2alpha/api/v1/pods HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r1.contains("200 OK"), "{r1}");

        // Live reload adds exact do-ric1-beta and removes dal2alpha without restarting worker.
        policy
            .contexts
            .insert("dal2alpha".to_string(), KubeAccessMode::Deny);
        policy
            .contexts
            .insert("do-ric1-beta".to_string(), KubeAccessMode::ReadWrite);
        handle.update_policy(policy.clone()).expect("update policy");
        let reloaded_seed =
            fs::read_to_string(seed_dir.join("kubeconfig.seed")).expect("read reloaded seed");
        assert!(!reloaded_seed.contains("dal2alpha"), "{reloaded_seed}");
        assert!(reloaded_seed.contains("do-ric1-beta"), "{reloaded_seed}");
        // Ensure mtime advances on coarse filesystems.
        thread::sleep(Duration::from_millis(20));
        let r2 = call(
            handle.uds_path().expect("uds"),
            b"GET /ctx/dal2alpha/api/v1/pods HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r2.contains("403 Forbidden"), "{r2}");
        let r3 = call(
            handle.uds_path().expect("uds"),
            b"GET /ctx/do-ric1-beta/api/v1/pods HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(r3.contains("200 OK"), "{r3}");

        // Denying do-ric1-beta again removes it from the live seed.
        policy
            .contexts
            .insert("do-ric1-beta".to_string(), KubeAccessMode::Deny);
        handle.update_policy(policy).expect("deny do-ric1-beta");
        let empty_seed =
            fs::read_to_string(seed_dir.join("kubeconfig.seed")).expect("read empty seed");
        assert!(!empty_seed.contains("do-ric1-beta"), "{empty_seed}");
        assert!(empty_seed.contains("contexts: []"), "{empty_seed}");

        handle.shutdown();
        assert!(!seed_dir.exists(), "shutdown must remove seed_dir");
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv_thr.join();
        let _ = fs::remove_dir_all(&root);
        let events = audit.lock().expect("audit lock");
        assert!(events.len() >= 3, "{events:?}");
        assert!(events.iter().all(|e| !e.reason.contains("secret-xyz")));
    }
}
