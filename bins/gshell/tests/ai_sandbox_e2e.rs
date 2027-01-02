//! End-to-end integration tests wiring `gshell` CLI, `penguin_sandbox_core`,
//! and `penguin_ai_sandbox` IPC + upstream egress proxy chaining.

#![cfg(unix)]

use penguin_ai_sandbox::flags::ResolvedFlags;
use penguin_ai_sandbox::ipc::{IpcRequest, IpcResponse, MAX_IPC_LINE_BYTES, PolicySnapshot};
use penguin_ai_sandbox::policy::{EffectivePolicy, PlaywrightPolicy};
use penguin_ai_sandbox::store::{AuditEvent, SandboxRecord};
use penguin_ai_sandbox::user_proxy::{AUDIT_CHANNEL_CAPACITY, start_egress_proxy};
use penguin_sandbox_core::ai_sandbox_ipc::{
    AiSandboxAuditEvent, AiSandboxPolicySnapshot, AiSandboxRequest, AiSandboxResponse,
    ENV_PENGUIN_AI_SANDBOX_SOCK, McpIsolationMode, OrcaMetadata, send_ai_sandbox_request,
};
use penguin_sandbox_core::crypto::{generate_capability_token, hmac_sha256_hex};
use penguin_sandbox_core::flags::FeatureFlags;
use penguin_sandbox_core::policy::{EndpointRule, NetworkRule, PolicyManifest};
use penguin_sandbox_core::proxy::{ProxySessionConfig, UpstreamProxyConfig, start_uds_proxy};
use penguin_sandbox_core::secure_channel::{ChannelPurpose, client_handshake};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{RwLock, mpsc, watch};

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_http_head<R: Read>(reader: &mut R) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
        match reader.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => buf.push(byte[0]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn make_hmac_connect(
    sandbox_id: &str,
    secret: &str,
    host: &str,
    port: u16,
    binary: &str,
    ts: u64,
) -> String {
    let canonical = format!("{sandbox_id}\n{host}:{port}\n{binary}\n{ts}");
    let sig = hmac_sha256_hex(secret.as_bytes(), canonical.as_bytes());
    format!(
        "CONNECT {host}:{port} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         X-GShell-Sandbox: {sandbox_id}\r\n\
         X-GShell-Binary: {binary}\r\n\
         X-GShell-Timestamp: {ts}\r\n\
         X-GShell-Signature: {sig}\r\n\r\n"
    )
}

fn gshell_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gshell")
}

/// Proves every `penguin_sandbox_core::ai_sandbox_ipc` request/response variant
/// round-trips directly against `penguin_ai_sandbox::ipc::{IpcRequest, IpcResponse}`.
#[test]
fn wire_format_parity_with_penguin_ai_sandbox_ipc() {
    let requests = vec![
        AiSandboxRequest::Ping,
        AiSandboxRequest::GetPolicy,
        AiSandboxRequest::ReloadPolicy,
        AiSandboxRequest::ListSandboxes,
        AiSandboxRequest::StopSandbox {
            sandbox_id: "gs-parity-1".to_string(),
        },
        AiSandboxRequest::CleanSandboxes {
            all: true,
            max_age_secs: 3600,
        },
        AiSandboxRequest::GetAuditEvents {
            sandbox_id: Some("gs-parity-1".to_string()),
            limit: 10,
        },
        AiSandboxRequest::RegisterSandbox {
            sandbox_id: "gs-parity-1".to_string(),
            agent: "claude".to_string(),
            started_at: "2027-01-01T00:00:00Z".to_string(),
            pid: Some(std::process::id()),
            name: Some("dev".to_string()),
            workdir: Some("/tmp/ws".to_string()),
            orca: Some(OrcaMetadata {
                pane_key: Some("pane-1".to_string()),
                workspace_id: Some("ws-1".to_string()),
                worktree_id: Some("wt-1".to_string()),
                tab_id: Some("tab-1".to_string()),
            }),
            gshell_version: Some("0.2.0".to_string()),
            guest_fingerprint: Some("0123456789abcdef".to_string()),
            features: vec!["git_sign".to_string()],
        },
        AiSandboxRequest::UpdateSandboxState {
            sandbox_id: "gs-parity-1".to_string(),
            state: "stopped".to_string(),
        },
        AiSandboxRequest::RecordAudit {
            events: vec![AiSandboxAuditEvent {
                event_id: "11111111-1111-4111-8111-111111111111".to_string(),
                occurred_at: "2027-01-01T00:00:01Z".to_string(),
                sandbox_id: "gs-parity-1".to_string(),
                host: Some("api.anthropic.com".to_string()),
                port: 443,
                allowed: true,
                reason: Some("allowed".to_string()),
                binary_path: Some("/usr/bin/curl".to_string()),
                matched_rule: Some("api.anthropic.com:443".to_string()),
            }],
        },
        AiSandboxRequest::CheckFsAccess {
            path: "/tmp/ws".to_string(),
        },
        AiSandboxRequest::PlanMcpIsolation {
            mode: McpIsolationMode::Os,
            extra_ro: vec!["/usr".to_string()],
            extra_rw: vec!["/tmp".to_string()],
            ports: vec![443],
            server: Some("github".to_string()),
        },
    ];

    for req in &requests {
        let json = serde_json::to_vec(req).expect("serialize core req");
        let parsed: IpcRequest = serde_json::from_slice(&json)
            .unwrap_or_else(|e| panic!("penguin-ai-sandbox rejected {req:?}: {e}"));
        let back_json = serde_json::to_vec(&parsed).expect("serialize daemon req");
        let _back: AiSandboxRequest =
            serde_json::from_slice(&back_json).expect("deserialize back to core req");
    }

    let responses = vec![
        IpcResponse::Pong {
            version: "0.2.0".to_string(),
            pid: 4242,
            active_sandboxes: 1,
            managed: true,
            runtime_installed: true,
            policy_etag: Some("a".repeat(64)),
        },
        IpcResponse::Policy {
            snapshot: Box::new(PolicySnapshot {
                policy: EffectivePolicy::default(),
                etag: Some("b".repeat(64)),
                managed: true,
                allow_new_sandboxes: true,
                deny_reason: None,
                stop_sandbox_ids: vec!["gs-stop".to_string()],
                flags: ResolvedFlags::default(),
                runtime_path: Some("/usr/bin/runsc".to_string()),
                daemon_version: "0.2.0".to_string(),
                daemon_pid: 4242,
            }),
        },
        IpcResponse::Registered {
            egress_proxy_addr: "127.0.0.1:12345".to_string(),
            proxy_token: "f".repeat(64),
        },
        IpcResponse::FsDecision {
            access: "read_write".to_string(),
            resolved_path: Some("/tmp/ws".to_string()),
        },
        IpcResponse::SandboxList {
            sandboxes: vec![SandboxRecord {
                sandbox_id: "gs-parity-1".to_string(),
                agent: "claude".to_string(),
                state: "running".to_string(),
                started_at: "2027-01-01T00:00:00Z".to_string(),
                pid: Some(std::process::id()),
                pending_stop: false,
                owner_uid: Some(1000),
                boot_id: None,
                pid_seen: true,
                pid_started: None,
                name: Some("dev".to_string()),
                workdir: Some("/tmp/ws".to_string()),
                orca: None,
                gshell_version: Some("0.2.0".to_string()),
                guest_fingerprint: None,
                features: vec!["git_sign".to_string()],
            }],
        },
        IpcResponse::CleanReport {
            examined: 2,
            cleaned: 1,
            skipped: 1,
        },
        IpcResponse::AuditList {
            events: vec![AuditEvent {
                event_id: "22222222-2222-4222-8222-222222222222".to_string(),
                occurred_at: "2027-01-01T00:00:02Z".to_string(),
                sandbox_id: "gs-parity-1".to_string(),
                host: Some("api.anthropic.com".to_string()),
                port: 443,
                allowed: true,
                reason: Some("allowed".to_string()),
                binary_path: Some("/usr/bin/curl".to_string()),
                matched_rule: Some("api.anthropic.com:443".to_string()),
            }],
        },
        IpcResponse::Ok { audit: None },
        IpcResponse::Error {
            message: "denied".to_string(),
        },
    ];

    for resp in &responses {
        let json = serde_json::to_vec(resp).expect("serialize daemon resp");
        let parsed: AiSandboxResponse =
            serde_json::from_slice(&json).unwrap_or_else(|e| panic!("core rejected {resp:?}: {e}"));
        if matches!(parsed, AiSandboxResponse::Policy { .. }) {
            let AiSandboxResponse::Policy { snapshot } = parsed else {
                unreachable!();
            };
            let _: Box<AiSandboxPolicySnapshot> = snapshot;
        }
    }
}

/// Proves the full `gshell` CLI contract against a mock `penguin-ai-sandbox` UDS server
/// speaking the exact `IpcRequest`/`IpcResponse` wire protocol.
#[tokio::test]
async fn gshell_cli_contract_against_ai_sandbox_ipc_wire_server() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("ipc.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind uds");
    let (cancel_tx, mut cancel_rx) = watch::channel(false);

    let stopped: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stopped_srv = Arc::clone(&stopped);
    let reloaded: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let reloaded_srv = Arc::clone(&reloaded);

    let srv = tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                _ = cancel_rx.changed() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                }
            };
            let stopped_conn = Arc::clone(&stopped_srv);
            let reloaded_conn = Arc::clone(&reloaded_srv);
            tokio::spawn(async move {
                let (rd, mut wr) = stream.into_split();
                let mut reader = BufReader::new(rd).take(MAX_IPC_LINE_BYTES + 1);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let req: IpcRequest = serde_json::from_str(&line).expect("decode IpcRequest");
                let resp = match req {
                    IpcRequest::Ping => IpcResponse::Pong {
                        version: "0.2.0".to_string(),
                        pid: 4242,
                        active_sandboxes: 1,
                        managed: true,
                        runtime_installed: true,
                        policy_etag: Some("a".repeat(64)),
                    },
                    IpcRequest::GetPolicy => IpcResponse::Policy {
                        snapshot: Box::new(PolicySnapshot {
                            policy: EffectivePolicy::default(),
                            etag: Some("a".repeat(64)),
                            managed: true,
                            allow_new_sandboxes: true,
                            deny_reason: None,
                            stop_sandbox_ids: Vec::new(),
                            flags: ResolvedFlags::default(),
                            runtime_path: Some("/usr/bin/runsc".to_string()),
                            daemon_version: "0.2.0".to_string(),
                            daemon_pid: 4242,
                        }),
                    },
                    IpcRequest::ReloadPolicy => {
                        *reloaded_conn.lock().expect("lock") += 1;
                        IpcResponse::Ok { audit: None }
                    }
                    IpcRequest::ListSandboxes => IpcResponse::SandboxList {
                        sandboxes: vec![SandboxRecord {
                            sandbox_id: "gs-e2e001".to_string(),
                            agent: "claude".to_string(),
                            state: "running".to_string(),
                            started_at: "2027-01-01T00:00:00Z".to_string(),
                            pid: Some(std::process::id()),
                            pending_stop: false,
                            owner_uid: Some(1000),
                            boot_id: None,
                            pid_seen: true,
                            pid_started: None,
                            name: Some("feature-box".to_string()),
                            workdir: Some("/tmp/proj".to_string()),
                            orca: Some(penguin_ai_sandbox::policy::OrcaMetadata {
                                pane_key: Some("pane-9".to_string()),
                                workspace_id: Some("ws-9".to_string()),
                                worktree_id: Some("wt-9".to_string()),
                                tab_id: Some("tab-9".to_string()),
                            }),
                            gshell_version: Some("0.2.0".to_string()),
                            guest_fingerprint: Some("deadbeefcafebabe".to_string()),
                            features: vec!["git_sign".to_string(), "mcp_gateway".to_string()],
                        }],
                    },
                    IpcRequest::StopSandbox { sandbox_id } => {
                        stopped_conn.lock().expect("lock").push(sandbox_id);
                        IpcResponse::Ok { audit: None }
                    }
                    IpcRequest::CleanSandboxes { all, max_age_secs } => {
                        assert!(all);
                        assert_eq!(max_age_secs, 24 * 3600);
                        IpcResponse::CleanReport {
                            examined: 3,
                            cleaned: 2,
                            skipped: 1,
                        }
                    }
                    IpcRequest::GetAuditEvents { sandbox_id, limit } => {
                        assert_eq!(sandbox_id.as_deref(), Some("gs-e2e001"));
                        assert_eq!(limit, 5);
                        IpcResponse::AuditList {
                            events: vec![AuditEvent {
                                event_id: "33333333-3333-4333-8333-333333333333".to_string(),
                                occurred_at: "2027-01-01T00:00:05Z".to_string(),
                                sandbox_id: "gs-e2e001".to_string(),
                                host: Some("api.anthropic.com".to_string()),
                                port: 443,
                                allowed: true,
                                reason: Some("allowed".to_string()),
                                binary_path: Some("/usr/bin/curl".to_string()),
                                matched_rule: Some("api.anthropic.com:443".to_string()),
                            }],
                        }
                    }
                    IpcRequest::CheckFsAccess { path } => IpcResponse::FsDecision {
                        access: if path.contains("secret") {
                            "deny"
                        } else {
                            "read_write"
                        }
                        .to_string(),
                        resolved_path: if path.contains("secret") {
                            None
                        } else {
                            Some(path)
                        },
                    },
                    other => IpcResponse::Error {
                        message: format!("unexpected request: {other:?}"),
                    },
                };
                let mut payload = serde_json::to_vec(&resp).expect("encode IpcResponse");
                payload.push(b'\n');
                let _ = wr.write_all(&payload).await;
            });
        }
    });

    let sock_str = sock_path.to_string_lossy().into_owned();
    let run_cli = move |args: &[&str]| {
        let s = sock_str.clone();
        let owned: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        tokio::task::spawn_blocking(move || {
            Command::new(gshell_bin())
                .env(ENV_PENGUIN_AI_SANDBOX_SOCK, s)
                .args(&owned)
                .output()
                .expect("run gshell")
        })
    };

    // 1. daemon status matches gshell.mjs regexes.
    let status_out = run_cli(&["daemon", "status"]).await.expect("join");
    assert!(
        status_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_txt = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_txt.contains("pid=4242"), "got {status_txt}");
    assert!(status_txt.contains("version=0.2.0"), "got {status_txt}");

    // 2. daemon status exits 1 when unreachable.
    let missing_sock = dir.path().join("missing.sock");
    let down_out = tokio::task::spawn_blocking(move || {
        Command::new(gshell_bin())
            .env(ENV_PENGUIN_AI_SANDBOX_SOCK, missing_sock)
            .args(["daemon", "status"])
            .output()
            .expect("run gshell down")
    })
    .await
    .expect("join");
    assert_eq!(down_out.status.code(), Some(1));

    // 3. daemon start / stop fail loudly without spawning gshelld.
    for verb in ["start", "stop"] {
        let out = run_cli(&["daemon", verb]).await.expect("join");
        assert!(!out.status.success(), "daemon {verb} must fail loudly");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("penguind-user.service"),
            "missing unit hint in: {err}"
        );
    }

    // 4. daemon reload hits ReloadPolicy.
    let reload_out = run_cli(&["daemon", "reload"]).await.expect("join");
    assert!(reload_out.status.success());
    assert_eq!(*reloaded.lock().expect("lock"), 1);

    // 5. ps --json matches gshell.mjs exact schema.
    let ps_out = run_cli(&["ps", "--json"]).await.expect("join");
    assert!(ps_out.status.success());
    let rows: Vec<Value> = serde_json::from_slice(&ps_out.stdout).expect("parse ps json");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["sandbox_id"], "gs-e2e001");
    assert_eq!(row["name"], "feature-box");
    assert_eq!(row["agent"], "claude");
    assert!(row["pid"].as_u64().unwrap_or(0) > 0);
    assert_eq!(row["status"], "running");
    assert_eq!(row["workdir"], "/tmp/proj");
    assert_eq!(row["created_at_secs"], 1_798_761_600u64);
    assert_eq!(row["gshell_version"], "0.2.0");
    assert!(row["outdated"].is_boolean());
    assert_eq!(row["features"][0], "git_sign");
    assert_eq!(row["orca"]["pane_key"], "pane-9");
    assert_eq!(row["orca"]["workspace_id"], "ws-9");
    assert_eq!(row["orca"]["worktree_id"], "wt-9");
    assert_eq!(row["orca"]["tab_id"], "tab-9");

    // 6. stop <id> hits StopSandbox.
    let stop_out = run_cli(&["stop", "gs-e2e001"]).await.expect("join");
    assert!(stop_out.status.success());
    assert_eq!(stopped.lock().expect("lock").as_slice(), &["gs-e2e001"]);

    // 7. clean --all --json preserves exact report keys.
    let clean_out = run_cli(&["clean", "--all", "--json"]).await.expect("join");
    assert!(clean_out.status.success());
    let report: Value = serde_json::from_slice(&clean_out.stdout).expect("parse clean json");
    assert_eq!(report["examined"], 3);
    assert_eq!(report["cleaned"], 2);
    assert_eq!(report["skipped"], 1);
    assert!(report["stale_sessions_cleaned"].is_number());

    // 8. logs --sandbox --limit --json hits GetAuditEvents.
    let logs_out = run_cli(&["logs", "--sandbox", "gs-e2e001", "--limit", "5", "--json"])
        .await
        .expect("join");
    assert!(logs_out.status.success());
    let events: Vec<Value> = serde_json::from_slice(&logs_out.stdout).expect("parse logs json");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["host"], "api.anthropic.com");

    // 9. healthcheck succeeds.
    let hc_out = run_cli(&["healthcheck"]).await.expect("join");
    assert!(hc_out.status.success());
    let hc_txt = String::from_utf8_lossy(&hc_out.stdout);
    assert!(hc_txt.contains("healthy: pid=4242"), "got {hc_txt}");

    // 10. CheckFsAccess via core client helper returns expected allow/deny.
    let sock_allow = sock_path.clone();
    let allow_fs = tokio::task::spawn_blocking(move || {
        send_ai_sandbox_request(
            &sock_allow,
            &AiSandboxRequest::CheckFsAccess {
                path: "/tmp/proj".to_string(),
            },
        )
    })
    .await
    .expect("join fs allow")
    .expect("check fs allow");
    assert_eq!(
        allow_fs,
        AiSandboxResponse::FsDecision {
            access: "read_write".to_string(),
            resolved_path: Some("/tmp/proj".to_string()),
        }
    );
    let sock_deny = sock_path.clone();
    let deny_fs = tokio::task::spawn_blocking(move || {
        send_ai_sandbox_request(
            &sock_deny,
            &AiSandboxRequest::CheckFsAccess {
                path: "/tmp/secret".to_string(),
            },
        )
    })
    .await
    .expect("join fs deny")
    .expect("check fs deny");
    assert_eq!(
        deny_fs,
        AiSandboxResponse::FsDecision {
            access: "deny".to_string(),
            resolved_path: None,
        }
    );

    let _ = cancel_tx.send(true);
    let _ = srv.await;
}

/// Proves real `penguin_sandbox_core::proxy::start_uds_proxy` chains upstream into
/// `penguin_ai_sandbox::user_proxy::start_egress_proxy` using `Proxy-Authorization: Bearer`
/// + `X-Penguin-Binary`, enforcing `PlaywrightPolicy` allow/deny and recording audit events.
#[tokio::test]
async fn chained_core_proxy_to_ai_sandbox_egress_proxy_enforces_playwright_policy() {
    // 1. Local TCP echo server on loopback.
    let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
    let echo_port = echo_listener.local_addr().expect("echo addr").port();
    let echo_thread = std::thread::spawn(move || {
        if let Ok((mut s, _)) = echo_listener.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    // 2. Start real penguin-ai-sandbox upstream SandboxEgressProxy.
    let (audit_tx, mut audit_rx) = mpsc::channel::<AuditEvent>(AUDIT_CHANNEL_CAPACITY);
    let eff = EffectivePolicy {
        playwright: PlaywrightPolicy {
            enabled: true,
            allow_cidrs: vec!["127.0.0.1/32".to_string()],
            allow_fqdns: Vec::new(),
            allow_ports: vec![echo_port],
            deny_cidrs: vec!["10.0.0.0/8".to_string()],
        },
        ..EffectivePolicy::default()
    };
    let owner_uid = unsafe_free_euid();
    let upstream = start_egress_proxy(
        "gs-chain-1".to_string(),
        Arc::new(RwLock::new(eff)),
        audit_tx,
        owner_uid,
    )
    .await
    .expect("start upstream egress proxy");

    // 3. Start real penguin-sandbox-core local UDS proxy chained upstream.
    let dir = TempDir::new().expect("tempdir");
    let uds_path = dir.path().join("egress.sock");
    let hmac_secret = generate_capability_token().expect("hmac secret");
    let mut local_policy = PolicyManifest::default();
    local_policy.network_policies.insert(
        "loopback_pw".to_string(),
        NetworkRule {
            name: Some("loopback_pw".to_string()),
            endpoints: vec![
                EndpointRule {
                    host: "127.0.0.1".to_string(),
                    port: echo_port,
                    allow_private: true,
                },
                EndpointRule {
                    host: "10.0.0.1".to_string(),
                    port: echo_port,
                    allow_private: true,
                },
            ],
            binaries: Vec::new(),
        },
    );
    let local_proxy = start_uds_proxy(
        &uds_path,
        ProxySessionConfig {
            sandbox_id: "gs-chain-1".to_string(),
            policy: Arc::new(local_policy.clone()),
            hmac_secret: hmac_secret.clone(),
            require_hmac: true,
            flags: FeatureFlags::default(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: Some(UpstreamProxyConfig {
                addr: upstream.listen_addr.to_string(),
                bearer_token: upstream.auth_token.clone(),
                send_binary_header: true,
            }),
        },
        None,
    )
    .expect("start local UDS proxy");

    // 4. Allowed Playwright CONNECT chains cleanly and relays bytes.
    let uds_allow = uds_path.clone();
    let sec_allow = hmac_secret.clone();
    let echoed = tokio::task::spawn_blocking(move || {
        let c = UnixStream::connect(&uds_allow).expect("connect uds allow");
        let cw = c.try_clone().expect("clone");
        let (mut rd, mut wr) =
            client_handshake(c, cw, &sec_allow, ChannelPurpose::Egress).expect("handshake");
        let req = make_hmac_connect(
            "gs-chain-1",
            &sec_allow,
            "127.0.0.1",
            echo_port,
            "/usr/bin/chromium",
            unix_now_secs(),
        );
        wr.write_all(req.as_bytes()).expect("write connect");
        wr.flush().expect("flush");
        let head = read_http_head(&mut rd);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "expected 200, got: {head}"
        );
        wr.write_all(b"ping-chain").expect("write body");
        wr.flush().expect("flush body");
        let mut resp = [0u8; 10];
        rd.read_exact(&mut resp).expect("read echo");
        resp
    })
    .await
    .expect("join allow");
    assert_eq!(&echoed, b"ping-chain");

    // 5. Denied Playwright CIDR is blocked upstream (proxy closes tunnel cleanly after 200 handshake).
    let uds_deny = uds_path.clone();
    let sec_deny = hmac_secret.clone();
    let deny_bytes = tokio::task::spawn_blocking(move || {
        let c = UnixStream::connect(&uds_deny).expect("connect uds deny");
        let cw = c.try_clone().expect("clone");
        let (mut rd, mut wr) =
            client_handshake(c, cw, &sec_deny, ChannelPurpose::Egress).expect("handshake");
        let req = make_hmac_connect(
            "gs-chain-1",
            &sec_deny,
            "10.0.0.1",
            echo_port,
            "/usr/bin/chromium",
            unix_now_secs(),
        );
        wr.write_all(req.as_bytes()).expect("write connect deny");
        wr.flush().expect("flush");
        let _head = read_http_head(&mut rd);
        let mut body = Vec::new();
        let _ = rd.read_to_end(&mut body);
        body
    })
    .await
    .expect("join deny");
    assert!(
        deny_bytes.is_empty(),
        "denied tunnel must not relay bytes, got {deny_bytes:?}"
    );
    let local_events = local_proxy.audit_events();
    assert!(
        local_events.iter().any(|e| !e.allowed
            && e.target_host == "10.0.0.1"
            && e.reason.contains("upstream_proxy")),
        "missing local upstream denial audit event: {local_events:?}"
    );

    // 6. Wrong upstream bearer token is rejected (tunnel closed with no bytes relayed).
    let bad_uds = dir.path().join("bad-egress.sock");
    let bad_proxy = start_uds_proxy(
        &bad_uds,
        ProxySessionConfig {
            sandbox_id: "gs-chain-1".to_string(),
            policy: Arc::new(local_policy),
            hmac_secret: hmac_secret.clone(),
            require_hmac: true,
            flags: FeatureFlags::default(),
            host_gateway_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            upstream_proxy: Some(UpstreamProxyConfig {
                addr: upstream.listen_addr.to_string(),
                bearer_token: "0".repeat(64),
                send_binary_header: true,
            }),
        },
        None,
    )
    .expect("start bad token proxy");
    let bad_bytes = tokio::task::spawn_blocking(move || {
        let c = UnixStream::connect(&bad_uds).expect("connect bad");
        let cw = c.try_clone().expect("clone");
        let (mut rd, mut wr) =
            client_handshake(c, cw, &hmac_secret, ChannelPurpose::Egress).expect("handshake");
        let req = make_hmac_connect(
            "gs-chain-1",
            &hmac_secret,
            "127.0.0.1",
            echo_port,
            "/usr/bin/chromium",
            unix_now_secs(),
        );
        wr.write_all(req.as_bytes()).expect("write connect bad");
        wr.flush().expect("flush");
        let _head = read_http_head(&mut rd);
        let mut body = Vec::new();
        let _ = rd.read_to_end(&mut body);
        body
    })
    .await
    .expect("join bad");
    assert!(
        bad_bytes.is_empty(),
        "bad-token tunnel must not relay bytes, got {bad_bytes:?}"
    );
    let bad_events = bad_proxy.audit_events();
    assert!(
        bad_events
            .iter()
            .any(|e| !e.allowed && e.reason.contains("upstream_proxy")),
        "missing bad-token upstream denial audit event: {bad_events:?}"
    );

    // 7. Verify upstream emitted audit events including X-Penguin-Binary attribution.
    let mut events = Vec::new();
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(300), audit_rx.recv()).await
    {
        events.push(ev);
    }
    assert!(
        events
            .iter()
            .any(|e| e.allowed && e.binary_path.as_deref() == Some("/usr/bin/chromium")),
        "missing allowed chromium audit event: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| !e.allowed && e.host.as_deref() == Some("10.0.0.1")),
        "missing denied 10.0.0.1 audit event: {events:?}"
    );

    bad_proxy.shutdown();
    local_proxy.shutdown();
    upstream.stop();
    let _ = echo_thread.join();
}

/// Reads effective UID without `unsafe` via `/proc/self/status` on Linux or `id -u` fallback.
fn unsafe_free_euid() -> u32 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && let Some(euid) = rest.split_whitespace().nth(1)
                && let Ok(uid) = euid.parse::<u32>()
            {
                return uid;
            }
        }
    }
    let out = Command::new("id").arg("-u").output().expect("id -u");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .expect("parse uid")
}
