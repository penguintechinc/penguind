# penguin-ai-sandbox

The `penguin-ai-sandbox` module provides policy enforcement, egress proxying,
audit queuing, plugin/harness validation, and pinned gVisor (`runsc`) runtime
management for sandboxed AI agents. It replaces the standalone `gshelld` daemon
from `experiments/gshell`.

## Architecture

- **`penguind` + `penguin-ai-sandbox`**: Registered as the built-in
  `"penguin-ai-sandbox"` module in `penguin-registry` (with no license gate)
  and also buildable as a standalone `penguin-ai-sandbox` plugin binary.
- **`bins/gshell` launcher**: Runs per-sandbox user-session bridges over
  encrypted `GSHELL_ENC_V1` channels — `git_sign`, `git_cred`, `kube_proxy`,
  `mcp_bridge` (`safe-fetch`), `mcp_gateway` (with OS Landlock/Seatbelt
  confinement planned via `PlanMcpIsolation`), and `orca_bot_rpc`/`orca_bot_mcp`
  (`orca_bot_proxy`) — and chains guest egress through the daemon's
  `SandboxEgressProxy` using `Proxy-Authorization: Bearer <token>` (or `Basic`
  password) plus the sanitized `X-Penguin-Binary` header.
- **Control plane**:
  - Hub `settings["penguin-ai-sandbox"]` syncs live via
    `HubSettingsStore` -> `DaemonHost::config()` -> `sync_host_config` (which
    re-reads `host.config()`, preserves managed mode, and keeps the last-good
    policy for running sandboxes on invalid reloads while refusing new ones).
  - External plugin processes use `RemoteHostServices`, which fetches
    `Config` and `DataDir` before `init`, prefetches flags within the start
    deadline, and refreshes both flags and module config every 60 seconds
    (preserving the last-known value on error).
  - Commands such as `status`, `setup`, `plugin`, and `broker` are dispatched
    through `penguind`.

## Platforms

Exactly 5 platforms are supported:

| Platform | Runtime & State | CI (`ai-sandbox-platforms`) |
|---|---|---|
| Linux `amd64` (`x86_64`) | Pinned upstream `runsc` (`release-20261222.0`, `runsc --rootless --platform=systrap`). | `ubuntu-latest` (`dal2alpha` on non-main). |
| Linux `arm64` (`aarch64`) | Pinned upstream `runsc` (`release-20261222.0`, `runsc --rootless --platform=systrap`). | `ubuntu-24.04-arm` (native hosted runner). |
| macOS 26+ `arm64` (`aarch64`, Darwin `>= 25`) | `mrene/gvisor` commit `771270e24ac0e0076b9095c56cf96b056290c992` (`sentrydarwin --platform=hvf --name <id>`), enabled only when both `macos_runtime_url` and `macos_runtime_sha256` are configured. macOS `x86_64` (Intel) is explicitly **unsupported**. | `macos-26` (plus manual `.github/workflows/build-sentrydarwin.yml`). |
| Windows 11 `amd64` (`x86_64-pc-windows-msvc`) | Runs via `gwshell.exe` targeting WSL2 (`wsl.exe -d <distro> --exec gshell run --sandbox-id <id>`). | Native `windows-latest`. |
| Windows 11 `arm64` (`aarch64-pc-windows-msvc`) | Runs via `gwshell.exe` targeting WSL2 (`wsl.exe -d <distro> --exec gshell run --sandbox-id <id>`). | Cross-checked/built on `windows-latest` (`--target aarch64-pc-windows-msvc`). |

## Workspace Crates & Assets

| Path | Role |
|---|---|
| `crates/penguin-ai-sandbox` | Daemon module (`penguind` built-in and standalone plugin binary): IPC server, policy compiler, `SandboxEgressProxy`, audit queue, gVisor installer/verifier, `CoreSystemBroker`. |
| `crates/penguin-sandbox-core` | Shared sandbox primitives: policy, compiler, crypto, `ai_sandbox_ipc` client, `git_sign`, `git_cred`, `kube_proxy`, `mcp_bridge`, `mcp_isolation`, `orca_bot_proxy`, `landlock`, `host_rootfs`, `oci_pull`, `proxy`, `secure_channel`, `tls_sni`, `tools`, `vault`, `flags`, `telemetry`, `yaml`. |
| `crates/penguin-sandbox-guest` | `gshell-guest` binary — zero external dependencies (pure `std`), in-sandbox PID-1 init and `/proc`-attributing local `CONNECT` proxy bridge. |
| `crates/penguin-sandbox-windows-core` | Windows launcher core: app/Orca resolver, sensitive-path denylist, Windows Credential Manager stdin framing, and `wsl.exe` command construction. |
| `bins/gshell` | Unix CLI launcher and user-session bridge host. |
| `bins/gwshell` | Windows CLI launcher (`gwshell.exe`) forwarding into WSL2/WSL3. |
| `sandbox/` | Bundled assets: `.gshell-plugin/marketplace.json`, `config/` (`agent-policy.yaml`, `daemon.toml`, `tools.yaml`, `searxng-settings.yml`, `examples/`, `firecrawl/`, `profiles/`), `mcp/safe-fetch/` (`safe_fetch.py`, `safe_docker.py`, `egress_proxy.py`, `hook-enforce-safe-fetch.sh`, `tests/`), and 25 plugins under `sandbox/plugins/`. |
| `integrations/orca-plugin` | Orca desktop plugin managing `penguind-user.service` (Linux) and `io.penguintech.penguind` (macOS) with legacy fallbacks to `penguintech-gshelld.service` / `io.penguintech.gshelld`, plus `gwshell.exe service` on Windows. |
| `packaging/systemd/penguind-user.service` | Desktop user-session systemd unit replacing `penguintech-gshelld.service` (intentionally omits `ProtectHome=true` and `PrivateTmp=true` so `gshell` can reach home worktrees and user-session sockets). |

Bundled plugins (25) under `sandbox/plugins/`: `docker-buildkit`, `github-mcp`,
`google-workspace-mcp`, `harness-agy`, `harness-aider`, `harness-claude`,
`harness-codex`, `harness-goose`, `harness-hermes`, `harness-opencode`,
`huggingface`, `kubernetes-nonprod-only`, `local-llm`, `macos-homebrew`,
`penguin-agentic-assistant`, `penguin-coderag`, `penguin-gemini`,
`penguin-ollama`, `penguin-phone-a-friend`, `penguintech-suite`, `playwright`,
`profile-local-ai`, `profile-penguintech`, `security-scanners`, `windows-host`.

## Settings

An unknown key is refused.

| Setting | Default | Meaning |
|---|---|---|
| `mode` | `auto` | `auto`, `managed` or `unmanaged`. |
| `policy` | unset | The managed policy (`version: 1`). |
| `policy_etag` | unset | Its version, 64 lowercase hex characters; shown in `status`. |
| `local_policy_path` | unset | Policy file for an unmanaged machine. |
| `local_overlays` | empty | Overlay files; they may only tighten. |
| `user_socket_path` | unset | Socket path (mode 0660). Unset: a `penguin-ai-sandbox` directory (see below). |
| `allowed_uids` | empty | UIDs that may connect. Empty means only the UID the module runs as. Root is not implied. |
| `socket_gid` | unset | Group given to the socket. |
| `runtime_bin_dir` | `<data_dir>/bin` | Where the runtime releases and `g<agent>` wrappers are installed. |
| `runtime_asset_dir` | unset | Directory holding `gvisor.tar.bz2` (Linux) or `sentrydarwin.tar.gz` (macOS 26+ `arm64`), used instead of downloading (still SHA-256-verified). |
| `macos_runtime_sha256` | unset | 64 lowercase hex SHA-256 digest pinning the macOS 26+ `arm64` `sentrydarwin.tar.gz` archive (e.g. from `.github/workflows/build-sentrydarwin.yml`). |
| `macos_runtime_url` | unset | HTTPS download URL for the pinned macOS 26+ `arm64` `sentrydarwin.tar.gz` archive. Both `macos_runtime_url` and `macos_runtime_sha256` must be set to enable macOS runtime installs. |
| `auto_install_runtime` | `true` | Install the pinned runtime on start if it is missing or does not verify. |
| `audit_queue_capacity` | 10000 | Audit events kept on disk; at least 1. |
| `audit_queue_max_bytes` | 67108864 | Bytes of audit events kept on disk; at least 1. |
| `plugins_enabled` | `true` | Allow plugins and their harnesses. |
| `allowed_plugins` | unset | Plugin names allowed; unset allows any. |
| `disabled_harnesses` | empty | Harness names refused. |
| `mcp_isolation_mode` | `host` | `host` or `os`. |

## Kill Switches

Kill switches use opt-out `ai-sandbox.disable-*` semantics resolved through
`HostServices::license()`. Under `ClampedLicense`:

- Normal opt-in flags evaluate `effective = license && hub`.
- `disable-*` kill switches evaluate `effective = license || hub`: the hub can
  trip a kill switch, and cannot lift a kill switch set by the licence.
- In `deny_all` mode (corrupt offline hub cache), `cached_feature()` returns
  `None` for `disable-*` keys so callers take their safe side: **protections
  stay ON** and **additions stay OFF**.

A positive opt-in flag can never override a kill switch. All 20 keys:

**Protections (7 — safe-side ON when unknown):**

- `ai-sandbox.disable-sni-check`
- `ai-sandbox.disable-binary-check`
- `ai-sandbox.disable-guest-landlock`
- `ai-sandbox.disable-mcp-isolation`
- `ai-sandbox.disable-landlock`
- `ai-sandbox.disable-seatbelt`
- `ai-sandbox.disable-guest-userns`

**Additions (13 — safe-side OFF when unknown):**

- `ai-sandbox.disable-plugins`
- `ai-sandbox.disable-hot-reload`
- `ai-sandbox.disable-auto-install`
- `ai-sandbox.disable-kube-proxy`
- `ai-sandbox.disable-git-cred`
- `ai-sandbox.disable-git-sign`
- `ai-sandbox.disable-mcp-gateway`
- `ai-sandbox.disable-persistent-sessions`
- `ai-sandbox.disable-orca-bot-bridge`
- `ai-sandbox.disable-git-parent-mount`
- `ai-sandbox.disable-host-rootfs`
- `ai-sandbox.disable-vault-injection`
- `ai-sandbox.disable-pty`

## Socket & UDS IPC Contract

For a user other than the module's own user to connect, the socket path must be
traversable by that user, `socket_gid` must be a group the user belongs to, and
`allowed_uids` must list the user. All three must agree. If a directory on the
way to the socket lets neither its group nor others pass (e.g.
`RuntimeDirectoryMode=0700`), the socket is not bound and the module reports
unhealthy, naming the directory. ACLs and group membership are not checked.

Only one instance serves a socket path: a `<socket>.lock` file beside it is
held while serving and stays on disk. A socket that something still listens on
is never removed.

Socket path resolution precedence (client checks `PENGUIN_AI_SANDBOX_SOCK`
first; server uses `user_socket_path`):

1. `PENGUIN_AI_SANDBOX_SOCK` (client override) / `user_socket_path` (server);
2. `$RUNTIME_DIRECTORY/penguin-ai-sandbox/ipc.sock` (first `:` entry, absolute);
3. `$XDG_RUNTIME_DIR/penguin-ai-sandbox/ipc.sock` (server: non-root with
   `allowed_uids` empty; client: when present on disk);
4. `/run/penguin-ai-sandbox/ipc.sock` (Linux) or
   `/var/run/penguin-ai-sandbox/ipc.sock` (macOS).

IPC connections use newline-delimited JSON (1 MiB max line), are capped at 64
in total and 16 per UID, and idle ones close after 60 seconds. A failing
`accept` is retried and shows as degraded. Peer identity is checked with
`SO_PEERCRED` (Linux) / `getpeereid` (macOS) on every connection.

### Request Operations (`IpcRequest`)

- `Ping` — liveness and status (`Pong` with `version`, `pid`,
  `active_sandboxes`, `managed`, `runtime_installed`, `policy_etag`).
- `GetPolicy` — returns `Policy { snapshot: PolicySnapshot }`.
- `ReloadPolicy` — forces a reload of host module config and returns the
  updated `PolicySnapshot`.
- `ListSandboxes` — returns `SandboxList { sandboxes }` owned by the peer UID.
- `StopSandbox { sandbox_id }` — requests stop for an owned sandbox.
- `CleanSandboxes { all, max_age_secs }` — prunes stopped/dead-PID records
  owned by the caller (`CleanReport { examined, cleaned, skipped }`).
- `GetAuditEvents { sandbox_id, limit }` — returns recent owned audit events
  (`AuditList { events }`, default limit 100, capped at 1000).
- `RegisterSandbox { sandbox_id, agent, started_at, pid, name, workdir, orca, gshell_version, guest_fingerprint, features }` — validates policy, runtime, and
  PID, starts a per-sandbox `SandboxEgressProxy`, and returns `Registered { egress_proxy_addr, proxy_token }`. `orca` carries sanitized `OrcaMetadata`
  (`pane_key`, `workspace_id`, `worktree_id`, etc.).
- `UpdateSandboxState { sandbox_id, state }` — marks `"running"` or `"stopped"`.
- `RecordAudit { events }` — persists audit batch and returns `Ok { audit }`.
- `BrokerCall { request }` — invokes `CoreSystemBroker` scoped to
  `penguin-ai-sandbox`.
- `CheckFsAccess { path }` — evaluates filesystem access against the peer's
  own home directory (`FsDecision { access, resolved_path }`).
- `PlanMcpIsolation { mode, extra_ro, extra_rw, ports, server }` — compiles an
  OS-native MCP isolation plan (`McpPlan { plan }`).

### `PolicySnapshot` Fields

`policy`, `etag`, `managed`, `allow_new_sandboxes`, `deny_reason`,
`stop_sandbox_ids`, `flags` (`ResolvedFlags` — all 20 kill switches),
`runtime_path` (`<bin_dir>/current/runsc` on Linux or `<bin_dir>/current/sentrydarwin` on macOS 26+ `arm64` when verified), `daemon_version`, and
`daemon_pid`.

## Sandboxes

`RegisterSandbox` is refused unless the id and agent are valid, the policy
allows the agent, the runtime verifies, and `pid` names a process the daemon
can see.

- **`pid` must be the process that lives as long as the sandbox**, not a wrapper
  or shell that exits while the sandbox runs on.
- On Linux the process must be running (a zombie has ended) and its real UID
  must be the caller's. The caller must be in the daemon's PID namespace. A
  launcher running `sudo runsc` that stays alive as the user registers its own
  PID; a non-root caller naming a root-owned PID is refused. Other OSes check
  only that the process exists.
- On Linux the daemon records the process start time with the PID to prevent
  PID-reuse confusion.
- When that process ends, the sandbox is marked stopped and its proxy closed.
  The id stays in `stop_sandbox_ids` (newest 100 per user) until its owner
  reports it `stopped`, preventing another UID from claiming it.
- Records from an earlier boot are marked stopped and owe no report.
- A UID holds at most 64 non-stopped sandboxes.
- `SandboxEgressProxy` demands `proxy_token` (via `Proxy-Authorization: Bearer`
  or `Basic` password) and on Linux admits only the registering user or root.

Connections across all proxies and IPC share a single FD budget sized from the
process limit at start (soft limit raised to hard first; shipped units set
`LimitNOFILE=65536`). One quarter is held back, plus up to 64 slots for proxy
owner lookups; each UID gets at most half the rest, reserving the last 16 slots
of each share for IPC. Over-budget connections are closed (or answered `503`).

`CheckFsAccess` resolves against the caller's own home from the peer UID; open
the returned `resolved_path` without following links.

`stop` waits a bounded time for requests, installs, and queued audit events;
events a stuck queue cannot take are counted as dropped. Filesystem checks run
on 8 threads (at most 2 per UID).

## Audit Batches

`RecordAudit` replies `ok` with `audit: {accepted, refused, refused_positions}`.
Do not resend accepted events. Events are refused if the sender does not own the
sandbox, an event is too large, or its write fails. One invalid field refuses
the entire batch. Each UID may occupy at most three quarters of the queue (by
count and bytes); past that, its own oldest events are dropped and counted.

## Policy, `PlaywrightPolicy` & `hermes` Harness

On a managed machine a policy with no `harnesses` refuses every agent, and one
with no `mcp_servers` allows no MCP server.

Replace policy and overlay files atomically (write temp file in same directory,
then rename). On an unmanaged machine a broken/empty/unparseable file keeps its
last-good version for 10 seconds before refusing new sandboxes and denying
egress; parsed-and-rejected content takes effect immediately. Managed machines
have no grace period.

### `PlaywrightPolicy`

Browser-scoped egress policy matched strictly against Playwright browser
binaries identified via `X-Penguin-Binary` (under `/opt/ms-playwright/...` or
`.../.cache/ms-playwright/...`):

- `enabled` — enables browser-scoped egress confinement.
- `allow_cidrs` — allowed destination IPv4/IPv6 CIDRs/literals (e.g.
  `127.0.0.0/8`, `::1/128`).
- `allow_fqdns` — allowed destination FQDNs or `*.domain.tld` wildcards.
  `*.localhost` is explicitly rejected (use `localhost` or `127.0.0.0/8`).
- `allow_ports` — allowed TCP ports (`1..=65535`; `0` is rejected).
- `deny_cidrs` — denied destination IPv4/IPv6 CIDRs/literals; **always wins**
  over `allow_cidrs` and `allow_fqdns`.
- Bundled plugin `sandbox/plugins/playwright/policy.yaml` optionally mounts
  `~/.cache/ms-playwright` read-only at `/opt/ms-playwright` and allows port
  443 egress to the 6 Playwright browser CDN hosts:
  1. `playwright.azureedge.net`
  2. `playwright-akamai.azureedge.net`
  3. `playwright-verizon.azureedge.net`
  4. `cdn.playwright.dev`
  5. `storage.googleapis.com`
  6. `playwright.download.prss.microsoft.com`

### `hermes` Harness

`hermes` (Nous Research Hermes Agent, binary `hermes`, dot-dir `.hermes`,
persistent sessions enabled) is a built-in harness alongside `claude`, `codex`,
`agy`, and `opencode`, with its companion plugin in
`sandbox/plugins/harness-hermes/`.

## The gVisor Runtime

### Install

`setup` installs the pinned release; `setup --force` reinstalls it. The same
runs on start when `auto_install_runtime` is enabled (unless
`ai-sandbox.disable-auto-install` is set). Failed automatic installs back off
from 30 s exponentially up to 1 hour. For offline installs, place
`gvisor.tar.bz2` (Linux) or `sentrydarwin.tar.gz` (macOS 26+ `arm64`) in
`runtime_asset_dir` (still verified against the pin).

On macOS 26+ `arm64` (Darwin kernel `>= 25`; Intel `x86_64` is unsupported),
no upstream release or tag exists for `mrene/gvisor` commit
`771270e24ac0e0076b9095c56cf96b056290c992`. Build and package it using the
manual `.github/workflows/build-sentrydarwin.yml` workflow (`workflow_dispatch`,
`macos-26`, Bazel 8.5.1 with `--config=hvf --macos_minimum_os=26.0`, ad-hoc
codesigned with `cmd/sentrydarwin/entitlements.plist` and never stripped after
signing). That workflow uploads `sentrydarwin-darwin-arm64.tar.gz` and
`sentrydarwin-darwin-arm64.tar.gz.sha256`. Host the tarball over HTTPS and set
both `macos_runtime_url` and `macos_runtime_sha256` (or stage the archive as
`sentrydarwin.tar.gz` in `runtime_asset_dir` alongside those settings). Hot
reloads via `sync_host_config` update the active pin and clear the verification
cache immediately.

```text
<runtime_bin_dir>/
  releases/<release>-<id>/        gvisor.tar.bz2       runsc         gvisor-bin/
  releases/sentrydarwin-<id>/     sentrydarwin.tar.gz  sentrydarwin
  current -> releases/<release-or-sentrydarwin>-<id>
```

Releases are built and verified beside the active release and activated by
swapping `current`. `uninstall` removes releases (`release-*` and
`sentrydarwin-*`), the link, leftovers, and wrappers (refused on managed
machines).

### Verification

The pinned archive digest is compiled in (`installer.rs`). The installed archive
is verified against the pin and every file hash is derived from it. Missing or
modified files, extra entries, symlinks (other than `current`), or
group/world-writable ownership are refused. Verification runs on start, on every
registration, after `setup`, and every 30 seconds (cached while file metadata
is unchanged; transient tool/IO failures refuse registrations without triggering
reinstalls). Already-registered sandboxes keep running under the current policy
if a check fails; stop them explicitly if untrusted.

For multi-user system daemons, `runtime_bin_dir` must be reachable by the
launcher's UID rather than inside a mode-0700 data directory.

## MCP Isolation Plans

`PlanMcpIsolation` compiles an OS-native Landlock/Seatbelt plan for the launcher
(`gshell`'s `mcp_gateway`) to enforce; this daemon module itself does not spawn
the MCP server. Extra paths may not reach secret directories (`.ssh`, `.gnupg`,
`.aws`, `.kube`, `.config/gh`, `.config/gshell`, `.config/gcloud`, `.docker`,
`.netrc`, `.git-credentials`) of any user or root. On a managed machine,
`server` must be listed in `mcp_servers`, ports must match policy endpoints,
extra paths must be allowed grants, and `mode: host` is refused.

Every plan includes a baseline of read-only system trees (`/usr`, `/usr/local`,
`/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/opt/homebrew`, `/nix/store`,
`/run/systemd/resolve`, `/proc`, `/sys`), devices (`/dev/null`, `/dev/zero`,
`/dev/random`, `/dev/urandom`, `/dev/tty`), and `/tmp`. On managed machines,
denies prune overlapping baseline entries (including through symlinks), only
`/dev/null` and `/dev/zero` are writable unless explicitly granted, host `/tmp`
is replaced by `private_tmp`, `allowed_tcp_ports` is emptied, and
`allowed_endpoints` carries host/port/binary/`allow_private` rules (Seatbelt
allows no network because it cannot match hostnames).

## Plugins

Plugin manifests are validated on `plugin install` and on every load. Failing
entries are disabled and listed under `plugin_warnings` in `status`. Only the
manifest hash is recorded (no plugin binary is hashed). Harnesses from plugins
are ignored on managed machines.

**Plugins are not isolated from each other:** external `penguind` plugins run
as the daemon's OS user and can read what that user can, including stored
secrets of other modules. Treat installed plugins as trusted.

## Host Broker

`CoreSystemBroker` advertises only what succeeds in-process:

- `SandboxExec` (`"plan"` only): succeeds on Linux
  (`runsc --rootless --platform=systrap run <id>`), Windows
  (`wsl.exe -d <distro> --exec gshell run --sandbox-id <id>`, invoked via
  `gwshell`), and macOS 26+ `arm64` when pinned
  (`sentrydarwin --platform=hvf --name <id>`). Refused on unpinned macOS and
  on macOS `x86_64`.
- `GitSign`: validates payloads (rejects NUL bytes and missing `\n\n`) and on
  Unix probes host signer readiness via
  `penguin_sandbox_core::git_sign::probe_host_git_sign_status()`, then fails
  loud (`"not supported"`) because `penguin_sandbox_core::git_sign` only exposes
  the per-sandbox `GSHELL_ENC_V1` bridge rather than a one-shot broker call.
- `McpGateway`: enforces `effective_policy.mcp_servers`, validates non-empty
  control-char-free `method` and valid `params_json`, then fails loud
  (`"not configured/supported on this host"`) because live calls run through
  the per-sandbox `GSHELL_ENC_V1` `mcp_gateway` bridge.
- `HostConfigPatch`, `DnsForward`, `TunnelNet`: remain unimplemented
  (`"not supported"`) and omitted from `capabilities()`.

## Migration Guide: `experiments/gshell` -> `penguind` + `penguin-ai-sandbox`

1. **Stop and disable the legacy daemon:**
   - Linux: `systemctl --user disable --now penguintech-gshelld.service`
   - macOS: `launchctl bootout gui/$(id -u)/io.penguintech.gshelld` (and remove
     the legacy plist once verified).
2. **Install and start the desktop `penguind` user unit:**
   - Copy `packaging/systemd/penguind-user.service` to
     `~/.config/systemd/user/penguind-user.service` (note: a comment inside the
     file mentions `penguind.service`, while `gwshell` and `integrations/orca-plugin`
     expect the unit name `penguind-user.service`).
   - Run:
     ```bash
     systemctl --user daemon-reload
     systemctl --user enable --now penguind-user.service
     ```
   - Do **not** add `ProtectHome=true` or `PrivateTmp=true` to the desktop user
     unit, or `gshell` will be unable to reach user worktrees and sockets.
3. **Configure socket path and policy:**
   - If overriding the default socket path, export
     `PENGUIN_AI_SANDBOX_SOCK=/path/to/ipc.sock` (matching `user_socket_path`
     in `penguind` config). Otherwise clients discover
     `$RUNTIME_DIRECTORY/penguin-ai-sandbox/ipc.sock`,
     `$XDG_RUNTIME_DIR/penguin-ai-sandbox/ipc.sock`, or
     `/run/penguin-ai-sandbox/ipc.sock` (`/var/run/penguin-ai-sandbox/ipc.sock`
     on macOS).
   - Unmanaged machines: point `local_policy_path` / `local_overlays` at your
     policy YAML files.
   - Managed machines: push policy via hub `settings["penguin-ai-sandbox"]`
     (live-synced through `HubSettingsStore` -> `DaemonHost::config()` ->
     `sync_host_config`).
4. **Install/verify the pinned gVisor runtime:**
   - Earlier flat runtime directories are no longer accepted; let
     `auto_install_runtime: true` run on startup or invoke `setup` to populate
     the `releases/` + `current` layout.
5. **Update Orca plugin:**
   - Reload the updated plugin from `integrations/orca-plugin`. It prefers
     `penguind-user.service` (Linux) and `io.penguintech.penguind` (macOS),
     falling back to `penguintech-gshelld.service` / `io.penguintech.gshelld`
     only when the new unit/agent is not installed. On Windows it delegates to
     `gwshell.exe service <show|start|stop|restart>`.
6. **Verify end-to-end:**
   ```bash
   gshell daemon status
   gshell doctor
   ```
   On Windows, run `gwshell.exe service show` as well.

## Breaking Changes

Daemon-wide:

- A module config file that is not a YAML mapping or fails the module's schema
  fails that module's load instead of starting on defaults.

This module:

- Config keys `max_stale_s` and `hot_reload_interval_s` and unknown keys are
  refused; metrics `sync_total` and `sync_latency_seconds` are removed.
- New settings `allowed_uids`, `socket_gid`, `user_socket_path`; only the
  module's own UID connects by default.
- Managed policies without `harnesses` refuse all agents; empty `mcp_servers`
  denies all servers. `mode: unmanaged` on a managed machine refuses new
  sandboxes.
- Overlays never widen access; paths through `/proc`, `/sys`, or `/dev/fd` are
  refused; `*.localhost` is rejected in `PlaywrightPolicy.allow_fqdns`.
- `SandboxEgressProxy` requires `proxy_token`; `CheckFsAccess` no longer accepts
  `home_dir`; `RegisterSandbox` requires a visible, live `pid` and verified
  runtime; zero resource limits are refused.
- `PlanMcpIsolation` requires `server` on managed machines and blocks secret
  paths across all users.
- `RecordAudit` replies `ok` with an `audit` receipt on partial refusal
  (`IpcResponse::Ok` is a struct variant in Rust).
- Unimplemented broker operations fail loudly instead of reporting success.
- Runtime installs require the `releases/` layout; macOS `x86_64` is unsupported
  and macOS 26+ `arm64` requires both `macos_runtime_url` and
  `macos_runtime_sha256` (plus Darwin kernel `>= 25`).
- Plugin manifests are validated; failing stored entries are disabled.

## Limits

- The proxy's owner check exists on Linux only; elsewhere the bearer token is
  the only control.
- System-mode `penguind.service` sets `ProtectHome=true` and `PrivateTmp=true`;
  use `penguind-user.service` for desktop user-session sandboxes.
- Dropped egress-proxy audit counts are held in memory until flushed with the
  audit queue.
- Runtime verification unpacks the archive under the system temporary directory
  and assumes `runsc` at the archive root and plain files in `gvisor-bin/`.
- CI (`ai-sandbox-platforms` in `.github/workflows/ci.yml`) lints, builds, and
  tests all 6 sandbox crates (`penguin-ai-sandbox`, `penguin-sandbox-core`,
  `penguin-sandbox-guest`, `penguin-sandbox-windows-core`, `gshell`, `gwshell`)
  across all 5 supported platforms (Linux `amd64`/`arm64`, macOS 26+ `arm64`,
  Windows 11 `amd64` native, and Windows 11 `arm64` cross-checked/built via
  `--target aarch64-pc-windows-msvc`). Linux legs verify zero `ring` dependency
  workspace-wide; macOS and Windows legs verify zero `ring` dependency across
  the 6 sandbox crates.
