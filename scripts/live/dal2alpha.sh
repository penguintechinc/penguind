#!/usr/bin/env bash
# shellcheck disable=SC2317  # product functions are invoked indirectly via with_cleanup
# Live tests against products on the dal2alpha cluster, over kubectl port-forward.
#
# Usage: dal2alpha.sh <waddles|elder|waddleai|all>
#
# Opens `kubectl --context dal2alpha port-forward`, waits for readiness,
# exports the product's PENGUIN_LIVE / *_LIVE_* environment (credentials are
# read from k8s secrets into this process's env only and never printed), runs
# the product's `#[ignore]` live tests, and tears the forward down on exit.
# Zero tests run, or any failure, exits non-zero.
set -euo pipefail

CTX="${KUBE_CONTEXT:-dal2alpha}"
LOG_DIR="${LIVE_LOG_DIR:-$(mktemp -d)}"
WADDLES_TEST_COMMUNITY="${WADDLES_LIVE_COMMUNITY:-9c885831-593b-4e96-83d6-7cd7afac96a2}"
PF_PID=""

cleanup() {
  if [ -n "$PF_PID" ]; then kill "$PF_PID" 2>/dev/null || true; wait "$PF_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

die() { echo "dal2alpha: $*" >&2; exit 1; }

# Prints a free local TCP port.
free_port() {
  python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

# Starts a port-forward (ns, target, remote port) in THIS shell (never a
# command-substitution subshell, so PF_PID is visible to the cleanup trap) and
# sets FWD_PORT once the probe answers under `scheme`. Returns 1 on failure.
open_forward() {
  local ns="$1" target="$2" remote="$3" scheme="$4" probe="$5" port
  FWD_PORT=""
  port=$(free_port) || { echo "dal2alpha: no free port" >&2; return 1; }
  [ -n "$port" ] || { echo "dal2alpha: empty free port" >&2; return 1; }
  kubectl --context "$CTX" -n "$ns" port-forward "$target" "$port:$remote" \
    >"$LOG_DIR/pf-$ns.log" 2>&1 &
  PF_PID=$!
  for _ in $(seq 1 50); do
    if curl -sk -m 2 -o /dev/null -w '%{http_code}' "$scheme://127.0.0.1:$port$probe" | grep -q '^2'; then
      FWD_PORT="$port"; return 0
    fi
    kill -0 "$PF_PID" 2>/dev/null || { cat "$LOG_DIR/pf-$ns.log" >&2; echo "dal2alpha: port-forward to $ns/$target exited" >&2; return 1; }
    sleep 0.3
  done
  echo "dal2alpha: $ns/$target not ready via port-forward" >&2
  return 1
}

# Runs one live test target and prints "<product> passed=N failed=M"; returns
# non-zero when failed>0 or no tests ran.
run_tests() {
  local product="$1" pkg="$2" test="$3" log="$LOG_DIR/test-$1.log" rc=0 passed failed
  PENGUIN_LIVE=dal2alpha cargo test --offline -p "$pkg" --test "$test" -- --ignored >"$log" 2>&1 || rc=$?
  passed=$(grep -E '^test result:' "$log" | sed -E 's/.* ([0-9]+) passed.*/\1/' | awk '{s+=$1} END{print s+0}')
  failed=$(grep -E '^test result:' "$log" | sed -E 's/.* ([0-9]+) failed.*/\1/' | awk '{s+=$1} END{print s+0}')
  echo "RESULT $product passed=$passed failed=$failed"
  if [ "$rc" -ne 0 ] || [ "$failed" -gt 0 ]; then grep -E 'panicked|FAILED|error' "$log" | head -20 >&2 || true; return 1; fi
  [ "$passed" -gt 0 ] || { echo "$product: zero live tests ran" >&2; return 1; }
}

# Reads one key from a k8s secret (value goes to stdout; callers capture it).
# An empty value is a hard failure, never an empty credential.
secret_key() {
  local val
  val=$(kubectl --context "$CTX" -n "$1" get secret "$2" -o "jsonpath={.data.$3}" | base64 -d) || return 1
  [ -n "$val" ] || { echo "dal2alpha: secret $1/$2 key $3 is empty or missing" >&2; return 1; }
  printf '%s' "$val"
}

# Product functions run with errexit disabled (they are called under `||`),
# so every step carries an explicit `|| return 1`.
live_waddles() {
  local email pass token
  open_forward waddlebot deploy/waddlebot-hub-api-v3 8204 https /health || return 1
  email=$(secret_key waddlebot waddlebot-hub-admin-bootstrap INITIAL_ADMIN_EMAIL) || return 1
  pass=$(secret_key waddlebot waddlebot-hub-admin-bootstrap INITIAL_ADMIN_PASSWORD) || return 1
  # Credentials travel via jq's environment and curl's stdin, never argv.
  token=$(E="$email" P="$pass" jq -n '{email:env.E,password:env.P}' \
    | curl -sk -m 15 -X POST -H 'content-type: application/json' -d @- \
        "https://127.0.0.1:$FWD_PORT/api/v1/auth/login" | jq -er '.token') \
    || { echo "dal2alpha: waddles login failed" >&2; return 1; }
  [ -n "$token" ] || { echo "dal2alpha: empty waddles token" >&2; return 1; }
  export WADDLES_LIVE_BASE_URL="https://127.0.0.1:$FWD_PORT/api/v1"
  export WADDLES_LIVE_TOKEN="$token"
  export WADDLES_LIVE_COMMUNITY="$WADDLES_TEST_COMMUNITY"
  run_tests waddles waddlebot-client live_dal2alpha
}

live_elder() {
  # Elder's hub-api serves plain HTTP on 5000 today.
  open_forward elder svc/hub-api 5000 http /healthz || return 1
  export ELDER_LIVE_BASE_URL="http://127.0.0.1:$FWD_PORT"
  run_tests elder elder-client live_dal2alpha
}

live_waddleai() {
  local deployments
  deployments=$(kubectl --context "$CTX" -n waddleai get deploy -o name 2>/dev/null | wc -l) || return 1
  if [ "$deployments" -eq 0 ]; then
    echo "RESULT waddleai passed=0 failed=0 (BLOCKED: not deployed - namespace waddleai has no Deployments)"
    echo "waddleai: not deployed on $CTX" >&2
    return 1
  fi
  run_tests waddleai penguin-module-waddleai live_dal2alpha
}

# Runs one product function, then always tears its port-forward down.
with_cleanup() {
  local rc=0
  "$@" || rc=$?
  cleanup
  PF_PID=""
  return "$rc"
}

main() {
  local what="${1:-}" rc=0
  command -v jq >/dev/null || die "jq is required"
  command -v kubectl >/dev/null || die "kubectl is required"
  case "$what" in
    waddles) with_cleanup live_waddles || rc=1 ;;
    elder) with_cleanup live_elder || rc=1 ;;
    waddleai) with_cleanup live_waddleai || rc=1 ;;
    all)
      with_cleanup live_waddles || rc=1
      with_cleanup live_waddleai || rc=1
      with_cleanup live_elder || rc=1 ;;
    *) die "usage: $0 waddles|elder|waddleai|all" ;;
  esac
  exit "$rc"
}

main "$@"
