# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## Versioning Note (Go → Rust)

This repository's only published git tag/release, **`v1.0.0`**, points at the
**retired Go implementation** (commit `7b6795b`, the frozen initial commit —
see `docs/PARITY.md` and the workspace `Cargo.toml` header comment). The
Go→Rust migration is now complete and the Go source tree has been removed
from the live branches; the Rust line starts its own version history fresh
from `Cargo.toml`'s current `0.2.0` and has **never been tagged or
released**.

Practically: `git describe`/tag-based tooling will report `v1.0.0` as the
"latest" release, which is misleading — it describes a different
implementation in a different language. **Recommendation:** the next tag cut
from `release/v0.1.X`/`release/v0.2.X` should NOT continue the Go line's
`v1.x` sequence (that would imply upgrade compatibility that does not exist
across the language rewrite). A fresh `v0.2.0` (matching the current
`Cargo.toml` workspace version, with no tag published yet so no sequence gap
is created — see the root `CLAUDE.md` Version Increment Rule) more honestly
signals "first real release of a new implementation." This is a
recommendation for the maintainer to confirm, not an action taken by this
change — no tag has been created or moved.

## [Unreleased]

Everything below has landed on `release/v0.1.X` since the Go→Rust relaunch
(`M0: restructure to Rust workspace; freeze Go client at go-client/`); none
of it has shipped in a tagged release yet.

### Added

- Rust workspace foundation: `penguin-proto`, `penguin-sdk`, `penguin-telemetry`,
  config store (M1).
- Daemon core, local IPC transport (Unix `SO_PEERCRED`-authorized socket /
  Windows named pipe), and the external-plugin (go-plugin-compatible) loading
  path (M2+M3).
- `pdcli` control CLI, tray model, secrets store, and licensing client (M4).
  CLI binary later renamed `penguin` → `pdcli`.
- `squawk` module: DoH client, `:53` forwarder, resolver management (M5).
- `tobogganing` module: userspace WireGuard data plane via `boringtun`,
  verified end-to-end with a network-namespace integration test (M6).
- Self-update, packaging, and the `waddlebot` module with an OBS
  dial-out/dial-in bridge adapter (M7).
- M8 scripted Go↔Rust parity harness (`scripts/parity/`, `scripts/cli-parity/`,
  `scripts/wire-compat/`) auditing CLI tree, config verdicts, events, RPC
  semantics, file permissions, and perf — the final Go→Rust cutover gate.
- Desktop client (Tauri shell + `penguin-desktop-core`): user-session hub
  proxy, IPC/session/auth client, published-dist webui contract, remote
  action executor, approval-dialog UI, and OBS command-out/webhook dispatch
  (Phases 1 through 4c).
- `waddleai` module: agent-hooks installer (Claude Code / Gemini / VS Code
  shims).
- OTLP telemetry emission (logs, metrics, traces) behind a feature flag, plus
  a blocking Telemetry Validation CI gate.
- `SECURITY.md` security policy; `.github/CODEOWNERS`.
- Pre-commit/pre-push git hooks (secrets scan, Dockerfile rootless check,
  linters).

### Changed

- CLI binary renamed `penguin` → `pdcli` (and the parity gate's cargo package
  specs updated to match).
- Dependabot retargeted from `main` to `release/v0.1.X`.
- GitHub Actions pins bumped (`actions/checkout` v7.0.1, `cosign` v4.1.2).
- `tokio-util`, `base64`, `base64-url` bumped; vulnerable desktop npm deps
  (including `vitest` 3.0.0 → 3.2.7 for Critical CVEs) bumped.
- `make smoke-test` now actually gates CI instead of always passing; PRs are
  gated on it.
- Dead `cargo-deny` advisory ignores pruned, stale rationale fixed.
- Frozen `go-client/` Go module removed now that parity cutover is complete.

### Fixed

- Self-update reads the GitHub `/releases` list instead of `/releases/latest`
  so pre-releases are discoverable.
- `squawk_builtin` integration test no longer asserts a stale doubled-prefix
  metric name.
- `background_refresh_starts_and_stops_and_ticks_more_than_once` deflaked.
- `pdcli` supports `--version`/`-V` flags.
- Removed a malformed embedded publisher key; unblocked a `Send + Sync` bound;
  added coverage for `external.rs`.
- `tobogganing` module now defaults `embedded=false` so it connects out of
  the box.
- OTLP shutdown flush bounded to a fixed budget instead of risking an
  unbounded hang.
- Desktop Docker build environment now runs as non-root.
- Pre-existing pre-commit hygiene findings fixed once the hooks actually ran
  for the first time.

### Security

- `rustls` updated 0.23.42 → 0.23.45 (RUSTSEC-2026-0285).
- `chacha20` updated 0.10.1 → 0.10.2 after the prior version was yanked.
- `penguin-secrets` migrated to `chacha20poly1305` 0.11.0, dropping the
  deprecated `from_slice` constructor.
- `scripts/hooks/check-dockerfile-rootless.sh` hardened: `set -euo pipefail`
  (was missing `-e`, so an internal command failure could silently pass the
  gate), with two `grep`/`head`/`tail` pipelines fixed so legitimate
  "no match" results no longer abort the script before it reports the real
  finding.
- `.github/workflows/ci.yml` gained a `windows-verify` job (`windows-latest`)
  that compiles and checks `penguin-ipc`'s Windows named-pipe listener/dialer
  (`listen_windows.rs`, `dial_windows.rs`) on every PR — previously this
  code, which is the IPC trust boundary for a privileged daemon on Windows,
  was compiled nowhere except at release time.
