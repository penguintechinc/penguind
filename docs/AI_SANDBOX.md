# penguin-ai-sandbox

The `penguin-ai-sandbox` module holds the policy, egress proxies, audit queue
and pinned gVisor (`runsc`) runtime for sandboxed AI agents.

**No launcher exists.** Nothing runs a sandbox through this module yet, on any
operating system. The module answers requests from a per-user component; that
component, or a launcher, has to start and confine the process.

- The per-user component talks to the module over a Unix socket.
- Configuration, including the managed policy, comes from penguind through
  `HostServices::config()`, which penguind fills from its own configuration.
  The hub client does not yet pass a hub policy's `settings` to modules, so
  nothing set in hub-api reaches these settings. The module has no server
  connection of its own.
- Commands such as `status`, `setup` and `plugin` reach it through penguind's
  command dispatch.

## Platforms

| OS | State |
|---|---|
| Linux (x86_64, aarch64) | Runtime pinned and installable. |
| macOS | The module runs, but no runtime is pinned, so every registration is refused. |
| Windows | The binary prints that it runs inside WSL2 and exits non-zero. |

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
| `runtime_asset_dir` | unset | Directory holding `gvisor.tar.bz2`, used instead of downloading. |
| `auto_install_runtime` | `true` | Install the pinned runtime on start if it is missing or does not verify. |
| `audit_queue_capacity` | 10000 | Audit events kept on disk; at least 1. |
| `audit_queue_max_bytes` | 67108864 | Bytes of audit events kept on disk; at least 1. |
| `plugins_enabled` | `true` | Allow plugins and their harnesses. |
| `allowed_plugins` | unset | Plugin names allowed; unset allows any. |
| `disabled_harnesses` | empty | Harness names refused. |
| `mcp_isolation_mode` | `host` | `host` or `os`. |

## Kill switches

The `ai-sandbox.disable-*` flags come from the host's licence checker. With the
hub client running, penguind answers "licence and hub": a flag reads as set only
when the licence sets it and the hub has not turned it off. A hub therefore
cannot set one of these kill switches by itself, its `false` lifts one the
licence sets, and the deny-all state after a corrupt hub cache reads them all as
unset. A plugin
process fetches them before `init`, within the start deadline, and again every
60 seconds. One that has not answered takes its safe side until it does: the SNI
check, binary check, guest Landlock and MCP isolation stay on; plugins, hot
reload and auto-install stay off.

## The socket

For a user other than the module's own user to connect, the socket path must be
traversable by that user, `socket_gid` must be a group the user belongs to, and
`allowed_uids` must list the user. All three must agree. If a directory on the
way to the socket lets neither its group nor others pass (systemd
`RuntimeDirectoryMode=0700`), the socket is not bound and the module reports
unhealthy, naming the directory. ACLs and group membership are not checked.

Only one instance serves a socket path: a `<socket>.lock` file beside it is
held while serving and stays on disk. A socket that something still listens on
is never removed.

When `user_socket_path` is unset, the socket goes in a `penguin-ai-sandbox`
directory, in this order:

1. under systemd's `RUNTIME_DIRECTORY`, if set;
2. under `XDG_RUNTIME_DIR`, only for a non-root service with `allowed_uids` empty;
3. `/run/penguin-ai-sandbox` (`/var/run/penguin-ai-sandbox` on macOS).

A non-root service in case 3 must be able to create that directory. The service
creates it mode 0755.

IPC connections are capped at 64 in total and 16 per UID, and idle ones are
closed after 60 seconds. A failing `accept` is retried and shows as degraded.

## Sandboxes

`RegisterSandbox` is refused unless all of these hold: the id and agent are
valid and the policy allows the agent, the runtime verifies (below), and `pid`
names a process the daemon can see.

- **`pid` must be the process that lives as long as the sandbox**, not a wrapper
  or shell that exits while the sandbox runs on.
- On Linux the process must be running (a zombie has ended) and its real UID
  must be the caller's. The caller must be in the daemon's PID namespace,
  because a number from another one names another process, so a launcher in a
  container of its own is refused. A launcher that runs `sudo runsc` and stays
  alive as the user while it waits registers its own pid and is accepted. What
  is refused is a non-root caller naming a root-owned pid, such as that of
  `runsc` itself started by `sudo`. Other systems check only that the process
  exists.
- The daemon records the process's start time with the pid (Linux), so a later
  process given the same pid is not taken for it. A pidfd is not used: it cannot
  be kept across a daemon restart.
- When that process ends, the sandbox is marked stopped and its proxy closed.
  The id stays in `stop_sandbox_ids` (the newest 100 such ids of each user are
  kept) until its owner reports it `stopped`, in
  case only the registered process ended. Until then another UID cannot take
  the id.
- A record of an earlier boot is marked stopped and owes no such report.
- A UID holds at most 64 sandboxes that are not stopped.
- The reply carries the egress proxy's address and a token. The proxy demands
  the token, and on Linux admits only the registering user or root.

Connections of every proxy and of the IPC socket come from one budget of file
descriptors, sized from the process limit at start (the soft limit is raised to
the hard one first; the shipped unit sets `LimitNOFILE=65536`). A quarter of the
limit is kept back, as is a pool of at most 64 for proxy connections whose
owner is still being looked up, and one UID gets at most half of the rest. A
proxy connection counts against its owner only once the owner check has passed.
Proxy connections
and their upstreams leave the last 16 of each share to the IPC socket. A
connection over budget is closed, or answered `503` when its upstream cannot be
opened.

`CheckFsAccess` decides for the caller's own home, taken from the peer UID. Use
the `resolved_path` it returns; do not open the path you sent.

`stop` waits a bounded time for requests, installs and queued audit events.
Events a stuck queue cannot take are counted as dropped. Filesystem checks run
on 8 threads, at most 2 per UID; a check stuck past its deadline is refused and
shows in health as degraded.

## Audit batches

`RecordAudit` replies `ok` with `audit: {accepted, refused, refused_positions}`.
Do not send the accepted events again. Events are refused when the sender does
not own the sandbox, when one is too large for the queue, or when its write
fails. The reply is an error only when nothing was stored. One event with an
invalid field refuses the whole batch, so nothing from it is stored.

One UID's events, from the socket or from its proxies, take at most three
quarters of the queue (by count and by bytes); past that its own oldest events
are dropped and counted.

## The gVisor runtime

### Install

`setup` installs the pinned release; `setup --force` reinstalls it. The same
happens on start when `auto_install_runtime` is on (unless the
`ai-sandbox.disable-auto-install` flag is set). A failed automatic install is
tried again while the module runs, after 30 s and then twice as long each time,
up to an hour. Without network access, put the
release's `gvisor.tar.bz2` in `runtime_asset_dir`; it is checked against the pin
like a download.

```
<runtime_bin_dir>/
  releases/<release>-<id>/   gvisor.tar.bz2  runsc  gvisor-bin/
  current -> releases/<release>-<id>
```

A release is built and verified beside the ones in use, then taken into use by
replacing the `current` link. A failed or interrupted install leaves the old one
as it was, and the next install removes what it left. The replaced release is
kept until the install after. `setup`, the automatic install and `uninstall`
share one lock within the daemon. `uninstall` removes the releases, the link,
leftovers and wrappers, and reports whatever it could not remove. It is refused
on a managed machine.

A newer daemon with a newer pin accepts only the new release: until that is
installed, registrations are refused.

### Verification

The pinned archive digest is compiled in (`installer.rs`). The installed archive
is kept, checked against the pin, and the expected hash of every file is derived
from it. Nothing else written beside the runtime is trusted. The check refuses:

- a missing or different archive, `runsc` or helper;
- an extra entry in the release directory or `gvisor-bin`;
- a link in place of any of them (`current` is the only link allowed);
- `runtime_bin_dir`, or anything checked inside it, owned by someone other than
  the module's user or root, or writable by group or others. If
  `runtime_bin_dir` is a link, the directory it leads to is judged the same way.
  Directories above it are not checked.

The default `runtime_bin_dir`, when it belongs to the module's user and is
writable by group or others, is repaired at start and before an install. A
configured one is left as it is: the refusal gives the `chmod go-w` command to
run.

It runs when the module starts, on every registration, after `setup` and every
30 seconds. A pass or a mismatch is remembered while the inode, size, mtime,
ctime, mode and owner of the files stay the same, except for files changed in
the last second; an install always hashes again. A check that could not be
carried out (an I/O error, no `tar`, a full temporary directory) refuses
registrations but says nothing about the runtime: it is not remembered as a
mismatch and does not cause a reinstall, and it is made again on the next
request, at most every 5 seconds. `status` and `health` show the last result.

**Sandboxes already registered when a check fails are left running.** Their
proxies keep enforcing the current policy; only new registrations are refused,
and health is degraded. End them with `stop <sandbox_id>` if you distrust them.

### Open question for the launcher

The default `runtime_bin_dir` is inside the module's data directory, which
penguind creates mode 0700. Components running as other users cannot reach
`runsc` there. Whether the launcher runs it as the module's user, or
`runtime_bin_dir` must point somewhere world-readable, is not decided.

## Policy

On a managed machine a policy with no `harnesses` refuses every agent, and one
with no `mcp_servers` allows no MCP server.

Replace policy and overlay files atomically: write a temporary file in the same
directory, then rename it over the old one. A file half written in place can
still parse, as a smaller and possibly looser policy.

On an unmanaged machine a file that cannot be read, is empty or does not parse
keeps its last good version for 10 seconds after it is first seen broken, then
new sandboxes are refused and egress is denied. Content that parses and is
rejected takes effect at once. A managed machine gets no grace period.

## MCP isolation plans

`PlanMcpIsolation` returns a plan; nothing in this module applies it, and the
plan reports itself as not enforced. An extra path may not reach a secret
directory (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.config/gh`, `.config/gshell`,
`.config/gcloud`, `.docker`, `.netrc`, `.git-credentials`) of any user or of
root. Users are those in `/etc/passwd` and the directories in `/home` and
`/Users`. On a managed machine the request must name a `server` listed in
`mcp_servers`, ports must be among the policy's endpoints, and every extra
path must be a grant the policy allows. `mode: host` is refused there.

Every plan also carries a fixed runtime baseline that the policy need not name:

- read-only: `/usr`, `/usr/local`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`,
  `/opt/homebrew`, `/nix/store`, `/run/systemd/resolve`, `/proc`, `/sys`;
- devices: `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`,
  `/dev/tty`;
- scratch: `/tmp`.

On an unmanaged machine the devices and the host's `/tmp` are writable. On a
managed machine:

- an entry is left out when a `deny` lies above, at or beneath it, also through
  a link (`deny: [/usr]` removes `/bin` where it links into `/usr`);
- `/dev/null` and `/dev/zero` are writable, so that `2>/dev/null` works. Any
  other device is writable only where the policy grants it `read_write`;
- the host's `/tmp` is not granted. `private_tmp` asks the launcher to give the
  server its own empty `/tmp`, and is off when a `deny` or `read_only` entry
  touches `/tmp`;
- `allowed_tcp_ports` is empty. `allowed_endpoints` holds the policy's endpoint
  rules (host, port, binaries, `allow_private`) for the requested ports, which
  the launcher must enforce by host. A Seatbelt profile cannot name hosts, so
  the managed one allows no network.

## Plugins

Plugin manifests are checked on `plugin install` and again each time they are
loaded. A stored entry that fails is disabled, cannot be enabled, and is listed
under `plugin_warnings` in `status`; the others work. Only the hash of the
manifest is recorded. No plugin binary is hashed. Harnesses from plugins are
ignored on managed machines.

**Plugins are not isolated from each other.** penguind serves each external
penguind plugin its own `HostService` connection, which limits what the plugin
is handed. Every plugin still runs as the daemon's OS user and can read what
that user can, including the stored secrets of every module. Treat every
installed plugin as trusted with all of them.

## Host broker

Only the `SandboxExec` launch plan succeeds, and not on macOS. `GitSign`,
`HostConfigPatch`, `McpGateway`, `DnsForward` and `TunnelNet` return "not
supported", and `broker capabilities` does not list them.

## Breaking changes

Daemon-wide:

- A module config file that is not a YAML mapping now fails that module's load,
  as does one that fails the module's schema, for every module with a schema.
  Neither starts on defaults.

This module:

- Config keys `max_stale_s` and `hot_reload_interval_s` are refused, as is any
  unknown key.
- Metrics `sync_total` and `sync_latency_seconds` are removed.
- New settings `allowed_uids`, `socket_gid`, `user_socket_path`; only the
  module's own UID connects by default.
- A managed policy without `harnesses` refuses all agents; an empty MCP server
  list denies all servers.
- `mode: unmanaged` on a machine under a managed policy refuses new sandboxes.
- Overlay and path rules are stricter: overlays never widen access, and paths
  through `/proc`, `/sys` or `/dev/fd` are refused.
- The egress proxy requires its token.
- `CheckFsAccess` no longer accepts `home_dir`.
- `RegisterSandbox` requires `pid`, alive and visible to the daemon, and a
  verified runtime.
- A resource limit (`cpus`, `mem_mib`, `pids_max`, `nofile`) of 0 is refused.
- `PlanMcpIsolation` requires `server` on a managed machine, and refuses more
  secret paths, of every user.
- Policy files: a broken one is covered for 10 seconds on unmanaged machines
  only (above). A socket that allowed users cannot reach is an error.
- `RecordAudit` replies `ok` with counts for a partly refused batch. The wire
  format of `ok` is unchanged apart from the added `audit` field; in Rust,
  `IpcResponse::Ok` is now a struct variant.
- Broker operations listed above fail instead of reporting success.
- Runtime installs use the `releases/` layout. An earlier flat install is not
  accepted: run `setup`, or let the automatic install do it.
- macOS runtime installs are refused.
- Plugin manifests are validated; stored ones that fail are disabled.

## Limits

- The proxy's owner check exists on Linux only; elsewhere the token is the only
  control. On Linux it depends on whoever connects to the proxy for a sandbox
  running as the UID that registered it, or as root. A launcher that relays
  sandbox traffic as another user is refused.
- The shipped systemd unit sets `ProtectHome=true` and `PrivateTmp=true`, so the
  daemon cannot see users' homes or their `/tmp`. Checks of paths under a home
  refuse. `/tmp` is the daemon's own: a check of a path there judges the name as
  written, not the user's files, so a launcher must open the returned path
  without following links.
- Events the egress proxies dropped are counted in memory and saved with the
  audit queue; a crash loses the counts not yet saved.
- Verification unpacks the archive under the system temporary directory, which
  needs room for the runtime.
- The install assumes `runsc` at the top of the archive and
  plain files in `gvisor-bin/`; other entries are not installed.
- CI lints, builds and tests the crate on Linux, macOS and Windows
  (`ai-sandbox-platforms` in `.github/workflows/ci.yml`). This has not been run
  on those platforms yet.
