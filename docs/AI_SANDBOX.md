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
`allowed_uids` must list the user. All three must agree.

### Default socket directory

When `user_socket_path` is unset, the socket goes in a `penguin-ai-sandbox`
directory, in this order:

1. systemd `RuntimeDirectory=`, if set;
2. `XDG_RUNTIME_DIR`, only for a non-root service that serves only its own user;
3. `/run/penguin-ai-sandbox` (`/var/run/penguin-ai-sandbox` on macOS).

A non-root service in case 3 must be able to create that directory. It is
created with traversal for the sandbox's user and is writable only by the service.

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

## Limits

- There is no launcher. Callers must go through `CheckFsAccess` and use the
  `resolved_path` it returns. Do not open the path you sent.
- Plugin binaries recorded at install are not re-hashed before each run.
- CI builds and tests the crate on Linux, macOS and Windows (`ai-sandbox-platforms`
  in `.github/workflows/ci.yml`). This has not been run on those platforms yet.
