# `gazer` Built-in Module

`gazer` is a standalone built-in `penguind` module (`crates/penguin-module-gazer`) backed by `crates/gazer-client`. It exposes Waddles' `svc-streaming` control plane (stream config, output destinations, live pipeline control, RTC call rooms, raised hands, and Town Hall) through `pdcli gazer ...`.

`gazer` is completely independent from `waddlebot` (`waddlebot-client` / `penguin-module-waddlebot`).

## Configuration (`gazer.yaml`)

| Field | Type | Default | Description |
|---|---|---|---|
| `hub_url` | string | `https://waddles.app` | Waddles hub origin URL |
| `community_id` | string | `""` | Target community UUID or ID |
| `ca_cert_path` | string \| null | `null` | Optional PEM CA certificate bundle path |
| `timeout_secs` | integer (1..=300) | `30` | HTTP request timeout in seconds |

## Authentication

Tokens are **never** stored in `gazer.yaml` or passed on the CLI. `gazer` reads the Community Access Token from `HostServices::secrets()` under key `"cat"` (falling back to `"token"`).

## Secret Hygiene

- `pdcli gazer config create` and `pdcli gazer config rotate-key` mask the one-time `streamKey` in both human and `--json` output by default. Pass `--reveal` explicitly to print the plaintext key.
- `pdcli gazer destination add` and `pdcli gazer destination update` **never** accept a plaintext `--stream-key` CLI flag. Supply the destination stream key via `--stream-key-env <VAR>` or `--stream-key-stdin`.

## Commands

Every leaf command supports `--json`.

- `pdcli gazer status`
- `pdcli gazer config {show, create, update, delete, rotate-key}`
- `pdcli gazer destination {list, add, update, remove, force-cut}`
- `pdcli gazer stream {status, start, stop, live}`
- `pdcli gazer room {list, show, create, update, delete, lock, unlock, participants, kick, mute, unmute, mute-all}`
- `pdcli gazer hand {list, ack, lower, reset}`
- `pdcli gazer town-hall {show, ensure}`

## Metrics

- `gazer_api_requests_total` — total hub-api requests issued by `gazer`
- `gazer_api_errors_total` — failed hub-api requests
- `gazer_up` — module running state (`1` = running, `0` = stopped)
