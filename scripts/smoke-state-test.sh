#!/usr/bin/env bash
# Offline regression for the shared smoke-suite state guard. It never reads or
# changes the repository's real .env or starts Docker.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
state_library="$repo_root/scripts/lib/smoke-state.sh"
scratch=$(mktemp -d)
holder_pid=""
control_fd=""

cleanup() {
  if [[ -n "$holder_pid" ]]; then
    kill -KILL "$holder_pid" >/dev/null 2>&1 || true
    wait "$holder_pid" >/dev/null 2>&1 || true
  fi
  if [[ -n "$control_fd" ]]; then
    exec {control_fd}>&- || true
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

printf 'MIRAGE_TEST_POLICY=original\n' >"$scratch/original.env"
cp "$scratch/original.env" "$scratch/.env"
chmod 640 "$scratch/.env"
mkfifo "$scratch/holder-control"
exec {control_fd}<>"$scratch/holder-control"

# Simulate a suite that has snapshotted and changed policy, then becomes
# unavailable before its normal EXIT trap can restore the configuration.
(
  cd "$scratch"
  source "$state_library"
  mirage_smoke_acquire
  mirage_smoke_snapshot
  printf 'MIRAGE_TEST_POLICY=temporary\n' >.env
  chmod 600 .env
  : >holder-ready
  # A shell builtin blocks here, so killing the holder cannot leave an
  # inherited lock descriptor in a child process.
  IFS= read -r <holder-control
) &
holder_pid=$!

for _ in $(seq 1 50); do
  [[ -f "$scratch/holder-ready" ]] && break
  sleep 0.1
done
[[ -f "$scratch/holder-ready" ]] || { echo 'Smoke-state holder never reached its mutated-policy state.' >&2; exit 1; }

# A second suite must not acquire the lock or alter the first suite's active
# temporary policy.
concurrent_status=0
(
  cd "$scratch"
  source "$state_library"
  mirage_smoke_acquire
) >/dev/null 2>&1 || concurrent_status=$?
[[ "$concurrent_status" -eq 2 ]] || { echo "Concurrent smoke suite returned $concurrent_status, want lock refusal 2." >&2; exit 1; }
grep -Fxq 'MIRAGE_TEST_POLICY=temporary' "$scratch/.env"
[[ $(stat -c '%a' "$scratch/.env") == 600 ]]

# SIGKILL bypasses the ordinary suite cleanup path. The next invocation must
# recover the saved content and mode before it can begin another mutation.
kill -KILL "$holder_pid"
if wait "$holder_pid" >/dev/null 2>&1; then
  echo 'Interrupted smoke-state holder exited successfully instead of being killed.' >&2
  exit 1
fi
holder_pid=""

(
  cd "$scratch"
  source "$state_library"
  mirage_smoke_acquire
  if mirage_smoke_recover_interrupted false; then
    echo 'Expected interrupted recovery to fail when runtime verification failed.' >&2
    exit 1
  fi
  cmp -s .env original.env
  [[ $(stat -c '%a' .env) == 640 ]]
  [[ -f .mirage-smoke-state/original.env && -f .mirage-smoke-state/original.mode ]]
  mirage_smoke_recover_interrupted true
  cmp -s .env original.env
  [[ $(stat -c '%a' .env) == 640 ]]
  [[ ! -e .mirage-smoke-state/original.env ]]
  [[ ! -e .mirage-smoke-state/original.mode ]]
  mirage_smoke_release
)

(
  cd "$scratch"
  source "$state_library"
  mirage_smoke_acquire
  mirage_smoke_snapshot sentinel
  verify_scope() { [[ "$1" == sentinel ]]; }
  mirage_smoke_recover_interrupted verify_scope
  [[ ! -e "$MIRAGE_SMOKE_SCOPE" ]]
  mirage_smoke_release
)

echo 'PASS smoke-state lock refuses concurrent mutation and retains interrupted recovery state until runtime verification succeeds'
