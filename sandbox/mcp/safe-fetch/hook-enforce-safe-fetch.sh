#!/usr/bin/env bash
#
# hook-enforce-safe-fetch.sh — PreToolUse hook that blocks raw curl/wget/httpie
# commands targeting external arbitrary URLs and directs the agent to use the
# `safe_fetch` MCP tool instead.
#
# Allowed exceptions (exit 0):
# - Loopback / sandbox bridge calls (127.0.0.1, localhost, [::1], host.gshell.internal)
# - Approved PenguinTech & GitHub endpoints (*.penguintech.cloud, github.com, api.github.com, *.githubusercontent.com)
#
# Reads Claude/Agy/Codex PreToolUse JSON payload from stdin.
# Bash 3.2 compatible.

set -euo pipefail

payload="$(cat)"
[ -n "$payload" ] || exit 0

urls="$(printf '%s' "$payload" | python3 -c '
import json, re, sys

raw = sys.stdin.read().strip()
if not raw:
    sys.exit(0)
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    sys.exit(0)

ti = data.get("tool_input") or {}
cmd = ti.get("command") or ti.get("CommandLine") or ""
if not cmd:
    sys.exit(0)

if not re.search(r"(^|[;&|\s])(curl|wget|http)(\s|$)", cmd):
    sys.exit(0)

for match in re.findall(r"https?://[^\s\"'\''`]+", cmd):
    print(match)
')"

[ -n "$urls" ] || exit 0

while IFS= read -r u; do
  [ -n "$u" ] || continue
  host="$(printf '%s' "$u" | sed -E 's|^https?://([^/:]+).*|\1|' | tr '[:upper:]' '[:lower:]')"
  case "$host" in
    localhost|127.0.0.1|"[::1]"|host.gshell.internal|*.penguintech.cloud|github.com|api.github.com|*.githubusercontent.com)
      continue
      ;;
    *)
      printf 'BLOCKED: Use the safe_fetch MCP tool instead of raw curl/wget for external URL "%s" (host "%s").\n' "$u" "$host" >&2
      exit 2
      ;;
  esac
done <<EOF
$urls
EOF

exit 0
