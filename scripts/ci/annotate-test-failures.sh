#!/usr/bin/env bash
# Run a test command; if it fails, repeat each failed test's panic message as a
# GitHub annotation (check-run annotations stay readable when the job log does
# not). Usage: annotate-test-failures.sh cargo test ...
# Exits with the command's status. Runs on bash 3.2, Git Bash, BSD and GNU tools.
# No -e, even if inherited: the failing status is handled below.
set +e
set -uo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <test command...>" >&2
  exit 2
fi

log=$(mktemp "${TMPDIR:-/tmp}/test-output.XXXXXX") || exit 1
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"
status=$?
[ "$status" -eq 0 ] && exit 0

# GitHub keeps at most 10 error annotations per step, so the tenth carries every
# remaining failure.
LC_ALL=C awk '
  # Message data: % CR LF must be escaped (lines are joined with %0A).
  function data(s) { gsub(/%/, "%25", s); gsub(/\r/, "%0D", s); return s }
  # Property values additionally escape : and , (test names contain ::).
  function prop(s) { s = data(s); gsub(/:/, "%3A", s); gsub(/,/, "%2C", s); return s }
  function append(msg, line) {
    if (length(msg) >= 4000) return msg
    line = data(substr(line, 1, 1000))
    return msg == "" ? line : msg "%0A" line
  }
  { sub(/\r$/, ""); gsub(/\033\[[0-9;]*[A-Za-z]/, "") }

  /^---- .* stdout ----$/ {
    name[++n] = substr($0, 6, length($0) - 17)
    inside = 1; panicked = 0
    next
  }
  inside && (/^failures:$/ || /^test result:/) { inside = 0 }
  inside {
    if ($0 == "" || $0 ~ /^note: run with .RUST_BACKTRACE/) next
    # Drop captured output printed before the panic.
    if (!panicked && $0 ~ /^thread .* panicked at /) { panicked = 1; body[n] = "" }
    body[n] = append(body[n], $0)
    next
  }

  # For failures with no per-test block: compile errors, crashes, aborts.
  /^error/ || /panicked at / || /^Caused by:/ || /has overflowed its stack/ { grab = 1 }
  grab && $0 != "" { other = append(other, $0) }
  $0 == "" { grab = 0 }
  $0 != "" { tail[++t % 30] = $0 }

  END {
    if (n == 0) {
      if (other == "")
        for (i = (t > 30 ? t - 29 : 1); i <= t; i++) other = append(other, tail[i % 30])
      print "::error title=test command failed::" other
      exit
    }
    single = n > 10 ? 9 : n
    for (i = 1; i <= single; i++)
      print "::error title=" prop(name[i]) "::" body[i]
    if (n > single) {
      # Name every remaining test first, so truncation cannot hide one.
      rest = data(name[single + 1])
      for (i = single + 2; i <= n; i++)
        rest = rest "%0A" data(name[i])
      for (i = single + 1; i <= n && length(rest) < 30000; i++)
        rest = rest "%0A%0A" data(name[i]) "%0A" substr(body[i], 1, 600)
      print "::error title=" (n - single) " more failed tests::" rest
    }
  }
' "$log"

exit "$status"
