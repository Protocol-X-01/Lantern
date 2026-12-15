#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/smoke-state.sh
source scripts/lib/running-images.sh
umask 077

[[ $# -eq 0 ]] || { echo "Usage: bash scripts/policy-rollback-smoke.sh" >&2; exit 2; }
mirage_smoke_acquire
trap mirage_smoke_release EXIT
mirage_smoke_recover_interrupted mirage_smoke_recover_stack
bash scripts/verify-local-posture.sh
docker compose config --format json | python3 -c '
import json, sys
p = json.load(sys.stdin)["services"]["sentinel"]["environment"]
if p.get("MIRAGE_SHADOW") != "true" or p.get("MIRAGE_ENFORCE") != "false":
    sys.exit("Baseline Compose configuration must render the shadow policy")
'
before=$(mirage_running_images)
baseline_dependencies=$(awk '$1 != "sentinel"' <<< "$before")
binding=$(docker compose port edge 8080)
[[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
base="http://$binding"
receipt=$(mktemp)
trap 'unlink "$receipt" || true; mirage_smoke_release' EXIT
python3 scripts/continuity-journey.py "$base" save-receipt "$receipt"
observation=$(mktemp)
probe_pid=''
trap 'unlink "$receipt" || true; unlink "$observation" || true; mirage_smoke_release' EXIT
mirage_smoke_snapshot sentinel

verify_receipt() {
  local current
  current=$(mirage_running_images) || return 1
  [[ "$(awk '$1 != "sentinel"' <<< "$current")" == "$baseline_dependencies" ]] || {
    echo 'A service other than Sentinel changed during the rollback rehearsal.' >&2
    return 1
  }
  python3 scripts/continuity-journey.py "$base" verify-references "$receipt"
}

restore() {
  local result=$? restored=0
  trap - EXIT INT TERM
  if cmp -s "$MIRAGE_SMOKE_BACKUP" .env &&
    mirage_smoke_recover_stack sentinel &&
    bash scripts/verify-local-posture.sh &&
    verify_receipt &&
    [[ "$(stat -c '%a' .env)" == "$(<"$MIRAGE_SMOKE_MODE")" ]] &&
    mirage_smoke_clear; then
    restored=1
    echo 'PASS Sentinel rolled back to shadow with original receipt and origin intact'
  fi
  if [[ -n "$probe_pid" ]]; then
    kill -TERM "$probe_pid" 2>/dev/null || true
    wait "$probe_pid" || result=1
    grep -E '^Rollback observations: ' "$observation" || result=1
  fi
  unlink "$observation" || result=1
  unlink "$receipt" || result=1
  mirage_smoke_release || result=1
  if [[ "$restored" -eq 0 ]]; then
    echo 'Policy rollback was not verified; saved recovery state retained.' >&2
    exit 1
  fi
  exit "$result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

python3 scripts/continuity-journey.py "$base" observe-rollback >"$observation" &
probe_pid=$!
for _ in {1..40}; do
  grep -Fxq READY "$observation" && break
  kill -0 "$probe_pid" 2>/dev/null || break
  sleep 0.1
done
grep -Fxq READY "$observation" || { echo 'Rollback observer did not become ready.' >&2; exit 1; }

# A blank User-Agent on this ordinary synthetic GET is sufficient to exercise
# the isolated route under a temporary threshold. Other probes use normal UAs.
MIRAGE_SHADOW=false MIRAGE_ENFORCE=true MIRAGE_THRESHOLD=25 MIRAGE_RATE_SCORE=0 mirage_smoke_recover_stack sentinel
metrics=$(docker compose exec -T gateway sh -ceu 'wget -q -O - --header="X-Mirage-Gateway-Key: $MIRAGE_GATEWAY_TOKEN" http://sentinel:8080/metrics')
grep -Eq '^mirage_sentinel_policy_decisions_total\{mode="enforce",decision="allow",would_decide="allow"\} [0-9]+$' <<< "$metrics"
verify_receipt
echo 'PASS enforced policy reported by Sentinel and original receipt still works'

probe_headers=(
  -H 'User-Agent:'
  -H 'Authorization: Bearer synthetic-marker'
  -H 'Cookie: lab-test=synthetic-marker'
  -H 'Referer: http://localhost/synthetic-marker'
)
response=$(curl --noproxy '*' -fsSi --max-time 5 "${probe_headers[@]}" "$base/demo-route?marker=synthetic-marker")
response=${response//$'\r'/}
grep -Eq '^HTTP/1\.[01] 200( |$)' <<< "$response"
grep -Fq 'Internal service directory' <<< "$response"
request_id=$(awk 'tolower($1) == "x-mirage-request-id:" {print $2}' <<< "$response")
[[ "$request_id" =~ ^[A-Za-z0-9._-]{1,128}$ ]]
for _ in {1..10}; do
  if grep -Fqx "request_id=$request_id status=200" < <(docker compose logs --no-color --no-log-prefix --tail 50 labyrinth); then
    echo 'PASS Labyrinth received the canonical request without client credentials and emitted a correlated access record'
    exit 0
  fi
  sleep 0.2
done
echo 'Labyrinth did not emit the expected correlated access record.' >&2
exit 1
