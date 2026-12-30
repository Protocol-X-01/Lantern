#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ ! -f .env ]]; then
  echo "Create .env from .env.example and set MIRAGE_HMAC_KEY first." >&2
  exit 2
fi
source scripts/lib/smoke-state.sh
release_unstarted_smoke_lock() { mirage_smoke_release || true; }
trap release_unstarted_smoke_lock EXIT
mirage_smoke_acquire
mirage_smoke_recover_interrupted mirage_smoke_recover_stack
if ! docker info >/dev/null 2>&1; then
  echo "Docker is unavailable or this user cannot access it; no configuration was changed." >&2
  exit 2
fi
docker compose config --quiet

umask 077
headers=$(mktemp)
body=$(mktemp)
refs=$(mktemp)
mirage_smoke_snapshot
backup=$MIRAGE_SMOKE_BACKUP
original_mode=$(<"$MIRAGE_SMOKE_MODE")
key=$(sed -n 's/^MIRAGE_HMAC_KEY=//p' .env)
gateway_token=$(sed -n 's/^MIRAGE_GATEWAY_TOKEN=//p' .env)
ingress_token=$(sed -n 's/^MIRAGE_INGRESS_TOKEN=//p' .env)
labyrinth_token=$(sed -n 's/^MIRAGE_LABYRINTH_TOKEN=//p' .env)
port=$(sed -n 's/^MIRAGE_PORT=//p' .env)
port=${port:-8088}
base="http://127.0.0.1:${port}"

restore() {
  local result=$? cleanup_result=0 restored=0
  trap - EXIT INT TERM
  if cp -p "$backup" .env && chmod "$original_mode" .env; then
    restored=1
  else
    echo 'ERROR: continuity smoke could not restore the original .env file.' >&2
    cleanup_result=1
  fi
  if [[ "$restored" -eq 1 ]] && ! docker compose up -d --force-recreate sentinel backend labyrinth gateway edge; then
    echo 'ERROR: continuity smoke could not recreate the restored local stack.' >&2
    cleanup_result=1
  elif [[ "$restored" -eq 1 ]] && { ! wait_for_sentinel || ! wait_for_gateway; }; then
    echo 'ERROR: continuity smoke restored configuration but the local stack is not ready.' >&2
    cleanup_result=1
  elif [[ "$restored" -eq 1 ]] && ! curl -fsS --max-time 4 -H 'Host: localhost' "$base/" | grep -Fq 'Protected demo service'; then
    echo 'ERROR: continuity smoke restored configuration but the protected path did not recover.' >&2
    cleanup_result=1
  fi
  if [[ "$restored" -eq 1 && "$cleanup_result" -eq 0 ]] && ! mirage_smoke_clear; then
    echo 'ERROR: continuity smoke restored configuration but could not clear its recovery state.' >&2
    cleanup_result=1
  fi
  if ! mirage_smoke_release; then
    echo 'ERROR: continuity smoke could not release its local policy lock.' >&2
    cleanup_result=1
  fi
  rm -f "$headers" "$body" "$refs"
  if [[ "$result" -ne 0 ]]; then
    exit "$result"
  fi
  exit "$cleanup_result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

compose_id() {
  docker compose ps --status running --status paused -q "$1"
}

wait_for_sentinel() {
  local health="" sentinel_id=""
  for _ in $(seq 1 30); do
    sentinel_id=$(compose_id sentinel)
    health=$(docker inspect "$sentinel_id" --format '{{.State.Health.Status}}' 2>/dev/null || true)
    [[ "$health" == healthy ]] && return 0
    sleep 1
  done
  echo "Sentinel did not become healthy (state: ${health:-unknown})." >&2
  return 1
}

wait_for_gateway() {
  local gateway_id="" edge_id=""
  for _ in $(seq 1 30); do
    gateway_id=$(compose_id gateway)
    edge_id=$(compose_id edge)
    if [[ $(docker inspect "$gateway_id" --format '{{.State.Status}}' 2>/dev/null || true) == running ]] && \
      [[ $(docker inspect "$edge_id" --format '{{.State.Status}}' 2>/dev/null || true) == running ]] && \
      docker compose exec -T gateway nginx -t >/dev/null 2>&1 && \
      docker compose exec -T edge nginx -t >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo 'Core gateway and public edge did not become ready.' >&2
  return 1
}

write_policy() {
  cat > .env <<EOF
MIRAGE_PORT=${port}
MIRAGE_HMAC_KEY=${key}
MIRAGE_GATEWAY_TOKEN=${gateway_token}
MIRAGE_INGRESS_TOKEN=${ingress_token}
MIRAGE_LABYRINTH_TOKEN=${labyrinth_token}
MIRAGE_OUTAGE_POLICY=$1
MIRAGE_THRESHOLD=60
MIRAGE_SHADOW=true
MIRAGE_ENFORCE=false
MIRAGE_RATE_LIMIT=30
MIRAGE_RATE_SCORE=25
MIRAGE_RATE_WINDOW_SECONDS=10
EOF
  chmod 600 .env
  docker compose up -d --force-recreate gateway >/dev/null
  docker compose up -d --force-recreate edge >/dev/null
  wait_for_gateway
}

assert_invalid_outage_policy_is_rejected() {
  local output
  # Omit a replacement command so the official NGINX entrypoint runs the
  # checked-in validation hook before it would start the server.
  if output=$(timeout 15s docker compose run --rm --no-deps -e 'MIRAGE_OUTAGE_POLICY=untrusted;include /tmp/unsafe.conf' gateway 2>&1); then
    echo 'Gateway unexpectedly accepted an invalid rendered outage policy.' >&2
    return 1
  fi
  if ! grep -Fq 'MIRAGE startup refused: MIRAGE_OUTAGE_POLICY' <<<"$output"; then
    echo 'Gateway rejected an invalid outage policy without the expected safe validation error.' >&2
    printf '%s\n' "$output" >&2
    return 1
  fi
}

write_shadow_config() {
  local outage_policy
  outage_policy=$(sed -n 's/^MIRAGE_OUTAGE_POLICY=//p' "$backup")
  outage_policy=${outage_policy:-fail_closed}
  cat > .env <<EOF
MIRAGE_PORT=${port}
MIRAGE_HMAC_KEY=${key}
MIRAGE_GATEWAY_TOKEN=${gateway_token}
MIRAGE_INGRESS_TOKEN=${ingress_token}
MIRAGE_LABYRINTH_TOKEN=${labyrinth_token}
MIRAGE_OUTAGE_POLICY=${outage_policy}
MIRAGE_THRESHOLD=60
MIRAGE_SHADOW=true
MIRAGE_ENFORCE=false
MIRAGE_RATE_LIMIT=30
MIRAGE_RATE_SCORE=25
MIRAGE_RATE_WINDOW_SECONDS=10
EOF
  chmod 600 .env
}

verify_response() {
  local expected_code=$1 expected_policy=$2 expected_text=$3 code
  code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 "$base/")
  [[ "$code" == "$expected_code" ]]
  grep -Fqi "X-Mirage-Outage-Policy: $expected_policy" "$headers"
  grep -Fq "$expected_text" "$body"
}

verify_journey_unavailable() {
  local expected_policy=$1 expected_text=$2 code
  code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 6 \
    -X POST -H 'Content-Type: application/json' -d '{"kind":"payment-status"}' "$base/api/requests")
  [[ "$code" == 503 ]]
  grep -Fqi "X-Mirage-Outage-Policy: $expected_policy" "$headers"
  grep -Fq "$expected_text" "$body"
}

docker compose up -d --build
assert_invalid_outage_policy_is_rejected
echo 'PASS gateway refuses malformed rendered outage-policy values'
docker compose up -d --force-recreate gateway labyrinth >/dev/null
docker compose up -d --force-recreate edge >/dev/null
docker compose up -d --force-recreate backend >/dev/null
write_shadow_config
docker compose up -d --force-recreate sentinel >/dev/null
wait_for_sentinel
wait_for_gateway
sleep 11

python3 - "$base" <<'PY'
import concurrent.futures
import sys
import time
import urllib.request

url = sys.argv[1] + "/"

def request(_):
    start = time.perf_counter()
    req = urllib.request.Request(url, headers={"User-Agent": "MIRAGE-continuity-smoke"})
    with urllib.request.urlopen(req, timeout=4) as response:
        body = response.read()
        if response.status != 200 or b"Protected demo service" not in body:
            raise RuntimeError(f"unexpected essential-page response: HTTP {response.status}")
    return time.perf_counter() - start

with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    durations = sorted(pool.map(request, range(256)))
p95 = durations[int(len(durations) * 0.95) - 1]
if p95 >= 3.0:
    raise RuntimeError(f"local burst p95 exceeded 3 seconds: {p95:.3f}s")
print(f"PASS 256-request local burst preserved demo journey; p95={p95:.3f}s")
PY
python3 scripts/continuity-journey.py "$base" journey
write_policy fail_closed
docker update --cpus 0.01 "$(compose_id sentinel)" >/dev/null
python3 scripts/continuity-journey.py "$base" pressure "$refs"
docker compose up -d --force-recreate sentinel >/dev/null
wait_for_sentinel
python3 scripts/continuity-journey.py "$base" verify-references "$refs"
echo 'PASS fail_closed Sentinel recovered and accepted submissions remained retrievable'

write_policy fail_closed
docker compose stop sentinel >/dev/null
verify_response 503 fail_closed 'MIRAGE Sentinel is unavailable'
echo 'PASS fail_closed returns HTTP 503 and does not forward to the origin'

docker compose start sentinel >/dev/null
wait_for_sentinel
write_policy fail_closed
sentinel_id=$(compose_id sentinel)
docker pause "$sentinel_id" >/dev/null
verify_journey_unavailable fail_closed 'MIRAGE Sentinel is unavailable'
docker unpause "$sentinel_id" >/dev/null
wait_for_sentinel
echo 'PASS unresponsive Sentinel deadline fails closed for the synthetic task journey'

write_policy degraded
docker compose stop sentinel >/dev/null
verify_response 503 degraded 'published alternative support route'
verify_journey_unavailable degraded 'published alternative support route'
echo 'PASS degraded serves the configured static support message'

docker compose start sentinel >/dev/null
wait_for_sentinel
code=$(curl -sS -o "$body" -w '%{http_code}' --max-time 4 "$base/")
[[ "$code" == 200 ]]
grep -Fq 'Protected demo service' "$body"
echo 'PASS normal policy path recovers after Sentinel health returns'
echo 'PASS restoring original .env policy and restarting the local services'
