#!/usr/bin/env bash
# Fail if any workflow, rust-toolchain file or Dockerfile selects a nightly Rust toolchain,
# and if the active rustc is nightly. Guards the curve25519-dalek AVX-512 advisory, which is
# only exploitable on nightly builds.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
word='night''ly'
mapfile -t files < <(git ls-files -- '.github/workflows/*' '*rust-toolchain*' '*Dockerfile*' | sort -u)
if [ "${#files[@]}" -eq 0 ]; then
  echo "check-stable-toolchain: FAIL - zero files examined" >&2
  exit 1
fi
hits=$(grep -inH -- "$word" "${files[@]}" || true)
echo "check-stable-toolchain: examined ${#files[@]} files"
if [ -n "$hits" ]; then
  echo "check-stable-toolchain: FAIL - nightly toolchain referenced:" >&2
  echo "$hits" >&2
  exit 1
fi
if ! command -v rustc >/dev/null 2>&1; then
  echo "check-stable-toolchain: FAIL - rustc not found" >&2
  exit 1
fi
v=$(rustc -V)
echo "check-stable-toolchain: $v"
if grep -qi -- "$word" <<<"$v"; then
  echo "check-stable-toolchain: FAIL - active rustc is nightly" >&2
  exit 1
fi
echo "check-stable-toolchain: OK"
