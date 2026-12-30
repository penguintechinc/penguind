# penguin-ai-sandbox

The `penguin-ai-sandbox` module runs agent processes inside gVisor (`runsc`) on
Linux, through `sentrydarwin` on macOS when a pinned build exists, and refuses
to run where it has none. The user-side client (webui, CLI, MCP) talks to
penguind's hub-api, which talks to this module over a Unix socket.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `user_socket_path` | unset | Socket path (mode 0660). Unset: a `penguin-ai-sandbox` directory (see below). |
| `allowed_uids` | empty | UIDs that may connect. Empty means only the UID the module runs as. Root is not implied. |
| `socket_gid` | unset | Group given to the socket. |
| `runtime_bin_dir` | unset | Where `runsc`, helpers and `g<agent>` wrappers are installed. |
| `runtime_asset_dir` | unset | Directory with a pre-staged gVisor archive (no download). |
| `auto_install_runtime` | false | Install the pinned runtime on start if it is missing or does not verify. |

For a user other than the module's own user to connect, the socket path must be
traversable by that user, `socket_gid` must be a group the user belongs to, and
`allowed_uids` must list the user. All three must agree. If a directory on the
way to the socket lets neither its group nor others pass (systemd
`RuntimeDirectoryMode=0700`), the socket is not bound and the module reports
unhealthy, naming the directory. ACLs and group membership are not checked.

Only one instance serves a socket path: a `<socket>.lock` file beside it is
held while serving and stays on disk. A socket that something still listens on
is never removed.

### Default socket directory

When `user_socket_path` is unset, the socket goes in a `penguin-ai-sandbox`
directory, in this order:

1. systemd `RuntimeDirectory=`, if set;
2. `XDG_RUNTIME_DIR`, only for a non-root service that serves only its own user;
3. `/run/penguin-ai-sandbox` (`/var/run/penguin-ai-sandbox` on macOS).

A non-root service in case 3 must be able to create that directory. It is
created with traversal for the sandbox's user and is writable only by the service.

## Sandboxes, connections and shutdown

- Each sandbox's egress proxy admits only the registering user or root
  (Linux; elsewhere the proxy token is the only check).
- A UID holds at most 64 sandboxes that are not stopped. A record is marked
  stopped on its own only when it was made in an earlier boot, or the process
  registered with it no longer exists. The `pid` must therefore be the process
  that lives as long as the sandbox.
- IPC connections are capped at 64 in total and 16 per UID, and idle ones are
  closed after 60 seconds. A failing `accept` is retried and shows as degraded.
- Filesystem checks run on 8 threads, at most 2 per UID. A check stuck past
  its deadline is refused and shows in health as degraded.
- `stop` waits a bounded time for requests, installs and queued audit events.
  Events a stuck queue cannot take are counted as dropped. `uninstall` waits
  for an install that is still writing. A later start installs again if
  `auto_install_runtime` is on.
- In an audit batch, events for sandboxes the sender does not own are refused
  and counted. The rest are stored and the reply is an error saying how many
  were refused, so do not resend the whole batch.

## Local policy files

Replace policy and overlay files atomically: write a temporary file in the same
directory, then rename it over the old one. A file half written in place can
still parse, as a smaller and possibly looser policy.

On an unmanaged machine a file that cannot be read, is empty or does not parse
keeps its last good version for 10 seconds after it is first seen broken, then
new sandboxes are refused and egress is denied. Content that parses and is
rejected takes effect at once. A managed machine gets no grace period.

## MCP isolation plans

`PlanMcpIsolation` returns a plan; nothing in this module applies it, and the
plan reports itself as not enforced. On a managed machine the request must name
a `server` listed in `mcp_servers`, ports must be among the policy's endpoints,
and every path must be a grant the policy allows.

## External plugins

penguind serves each external plugin its own `HostService` connection, so
`penguin-sdk` plugins can start. A plugin still runs as the daemon's user: the
connection limits what it is handed, not what that user can read.

## Runtime verification

- Linux: the pinned gVisor archive digest lives in `installer.rs`. A
  `runtime-manifest.json` written last by the installer records the release,
  the verified archive digest and a SHA-256 for every installed file. The
  runtime is reported installed only when the manifest and pin match and every
  file re-hashes to its recorded value. A mismatch refuses sandboxes.
- macOS: no pinned binary hash exists in this build, so the runtime is refused.
  A checksum file beside the binary is never trusted.
- Windows: gVisor is not run natively. Use WSL2 (Ubuntu).

Limitation: the per-file hashes in the manifest come from the verified archive.
They are not separate pinned constants, so a process that can write
`bin_dir` can also rewrite the manifest.

## Breaking changes in this batch

- `CheckFsAccess` no longer accepts `home_dir`. The caller's home comes from the
  kernel-checked peer UID. An unknown home is denied.
- Broker operations this build does not perform (`GitSign`, `HostConfigPatch`,
  `McpGateway`, `DnsForward`, `TunnelNet`) return a "not supported" error
  instead of success.
- Plugin manifests are validated on install: name, bare binary, safe dot
  directory, and no builtin harness name or `builtin: true`.
- MCP paths that reach secret directories (`~/.ssh`, and similar) are refused.
- macOS runtime installs are refused, and a Linux runtime without a
  manifest is no longer reported installed. Existing installs must be
  reinstalled (`install` with force).

- `RegisterSandbox` requires `pid`, a running process the daemon can see.
- A policy resource limit (`cpus`, `mem_mib`, `pids_max`, `nofile`) of 0 is
  refused.

## Limits

- There is no launcher. Callers must go through `CheckFsAccess` and use the
  `resolved_path` it returns. Do not open the path you sent.
- Plugin binaries recorded at install are not re-hashed before each run.
- Events the egress proxies dropped are counted in memory and saved with the
  audit queue; a crash loses the counts not yet saved.
- CI builds and tests the crate on Linux, macOS and Windows (`ai-sandbox-platforms`
  in `.github/workflows/ci.yml`). This has not been run on those platforms yet.
