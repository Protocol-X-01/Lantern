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
body=$(mktemp)
headers=$(mktemp)

restore() {
  local result=$? cleanup_result=0 restored=0
  trap - EXIT INT TERM
  if cp -p "$backup" .env && chmod "$original_mode" .env; then
    restored=1
  else
    echo 'ERROR: red-team smoke could not restore the original .env file.' >&2
    cleanup_result=1
  fi
  if [[ "$restored" -eq 1 ]] && ! docker compose up -d --force-recreate sentinel backend labyrinth gateway edge; then
    echo 'ERROR: red-team smoke could not recreate the restored local stack.' >&2
    cleanup_result=1
  elif [[ "$restored" -eq 1 ]] && { ! wait_for_sentinel || ! wait_for_gateway; }; then
    echo 'ERROR: red-team smoke restored configuration but the local stack is not ready.' >&2
    cleanup_result=1
  elif [[ "$restored" -eq 1 ]] && ! curl -fsS --max-time 4 -H 'Host: localhost' "$base/" | grep -Fq 'Protected demo service'; then
    echo 'ERROR: red-team smoke restored configuration but the protected path did not recover.' >&2
    cleanup_result=1
  fi
  if [[ "$restored" -eq 1 && "$cleanup_result" -eq 0 ]] && ! mirage_smoke_clear; then
    echo 'ERROR: red-team smoke restored configuration but could not clear its recovery state.' >&2
    cleanup_result=1
  fi
  if ! mirage_smoke_release; then
    echo 'ERROR: red-team smoke could not release its local policy lock.' >&2
    cleanup_result=1
  fi
  rm -f "$body" "$headers"
  if [[ "$result" -ne 0 ]]; then
    exit "$result"
  fi
  exit "$cleanup_result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

write_test_config() {
  local rate_limit=$1
  cat > .env <<EOF
MIRAGE_PORT=${port}
MIRAGE_HMAC_KEY=${key}
MIRAGE_GATEWAY_TOKEN=${gateway_token}
MIRAGE_INGRESS_TOKEN=${ingress_token}
MIRAGE_LABYRINTH_TOKEN=${labyrinth_token}
MIRAGE_THRESHOLD=60
MIRAGE_SHADOW=false
MIRAGE_ENFORCE=true
MIRAGE_RATE_LIMIT=${rate_limit}
MIRAGE_RATE_SCORE=25
MIRAGE_RATE_WINDOW_SECONDS=10
EOF
  chmod 600 .env
}

write_shadow_test_config() {
  cat > .env <<EOF
MIRAGE_PORT=${port}
MIRAGE_HMAC_KEY=${key}
MIRAGE_GATEWAY_TOKEN=${gateway_token}
MIRAGE_INGRESS_TOKEN=${ingress_token}
MIRAGE_LABYRINTH_TOKEN=${labyrinth_token}
MIRAGE_THRESHOLD=60
MIRAGE_SHADOW=true
MIRAGE_ENFORCE=false
MIRAGE_RATE_LIMIT=100
MIRAGE_RATE_SCORE=25
MIRAGE_RATE_WINDOW_SECONDS=10
EOF
  chmod 600 .env
}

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

assert_sentinel_event() {
  local since=$1 expected=$2 logs=""
  for _ in $(seq 1 5); do
    logs=$(docker compose logs --no-color --since "$since" sentinel || true)
    if grep -F "$expected" <<<"$logs" | grep -F '"request_id":"' | \
      grep -F '"policy_id":"sha256-' | grep -F '"build_id":"' >/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "Sentinel did not emit expected post-probe event: $expected" >&2
  printf '%s\n' "$logs" >&2
  return 1
}

sentinel_log_mark() {
  date -u +%Y-%m-%dT%H:%M:%S.%NZ
}

assert_audit_correlation() {
  local since=$1 request_id=$2 private_marker=$3 supplied_id=$4 edge_logs="" core_logs="" sentinel_logs=""
  for _ in $(seq 1 5); do
    edge_logs=$(docker compose logs --no-color --since "$since" edge || true)
    core_logs=$(docker compose logs --no-color --since "$since" gateway || true)
    sentinel_logs=$(docker compose logs --no-color --since "$since" sentinel || true)
    if grep -F "request_id=$request_id " <<<"$edge_logs" | grep -Fq 'method=GET path_class=root status=200' && \
      grep -F "request_id=$request_id " <<<"$core_logs" | grep -Fq 'method=GET path_class=root status=200 decision=allow upstream_status=200' && \
      grep -F "\"request_id\":\"$request_id\"" <<<"$sentinel_logs" | grep -Fq '"policy_schema_version":"mirage-policy-schema-v4"'; then
      if grep -Fq "$private_marker" <<<"$edge_logs$core_logs$sentinel_logs" || grep -Fq "$supplied_id" <<<"$edge_logs$core_logs$sentinel_logs"; then
        echo 'A raw query marker or client-supplied correlation ID reached retained proxy/audit logs.' >&2
        return 1
      fi
      return 0
    fi
    sleep 1
  done
  echo 'Edge, core, and Sentinel did not emit a complete correlated audit trail.' >&2
  printf '%s\n' "$edge_logs" "$core_logs" "$sentinel_logs" >&2
  return 1
}

assert_body() {
  local needle=$1
  grep -Fq "$needle" "$body" || { echo "Expected response body to contain: $needle" >&2; exit 1; }
}

docker compose up -d --build >/dev/null
docker compose up -d --force-recreate gateway labyrinth >/dev/null
docker compose up -d --force-recreate edge >/dev/null
write_test_config 100
docker compose up -d --force-recreate sentinel >/dev/null
wait_for_sentinel
wait_for_gateway
sleep 11 # Expire NGINX's short-lived Docker DNS cache after Sentinel recreation.

curl -fsS -A 'Mozilla/5.0' "$base/" -o "$body"
assert_body 'Protected demo service'
echo 'PASS benign traffic reaches the protected demo origin'

correlation_since=$(sentinel_log_mark)
private_marker="mirage-private-marker-$(date +%s%N)"
supplied_id='attacker-supplied-audit-id'
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -A 'Mozilla/5.0' \
  -H "X-Mirage-Request-ID: $supplied_id" "$base/?access_token=$private_marker")
[[ "$code" == 200 ]]
assert_body 'Protected demo service'
correlation_id=$(awk 'BEGIN { IGNORECASE=1 } /^X-Mirage-Request-ID:/{gsub("\r", "", $2); print $2; exit}' "$headers")
[[ "$correlation_id" =~ ^[A-Za-z0-9._-]{1,128}$ && "$correlation_id" != "$supplied_id" ]]
assert_audit_correlation "$correlation_since" "$correlation_id" "$private_marker" "$supplied_id"
echo 'PASS edge-generated audit ID correlates edge, core, and Sentinel records without retaining raw query or client correlation values'

python3 - "$base" <<'PY'
import http.client, ipaddress, json, subprocess, sys, urllib.error, urllib.request
base=sys.argv[1]
def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)

def compose_id(service):
    return subprocess.check_output(["docker", "compose", "ps", "--status", "running", "--status", "paused", "-q", service], text=True).strip()

gateway=json.loads(subprocess.check_output(["docker", "inspect", compose_id("gateway")]))[0]
project=gateway.get("Config", {}).get("Labels", {}).get("com.docker.compose.project")
require(project, "could not determine current Compose project for bridge checks")
for service, path in (("backend", "/"), ("sentinel", "/auth"), ("sentinel", "/metrics"), ("labyrinth", "/"), ("gateway", "/")):
    name=compose_id(service)
    obj=json.loads(subprocess.check_output(["docker", "inspect", name]))[0]
    require(obj.get("Config", {}).get("Labels", {}).get("com.docker.compose.project") == project, (name, "outside current Compose project"))
    ip=next(iter(obj["NetworkSettings"]["Networks"].values()))["IPAddress"]
    require(ipaddress.ip_address(ip).is_private, (name, ip, "non-private bridge address"))
    req=urllib.request.Request(f"http://{ip}:8080{path}",headers={"X-Mirage-Gateway-Key":"attacker-controlled"})
    try:
        with urllib.request.urlopen(req,timeout=2) as response: code=response.status
    except urllib.error.HTTPError as error: code=error.code
    require(code == 403, (name, code))
req=urllib.request.Request(base+"/",headers={"X-Mirage-Gateway-Key":"attacker-controlled", "X-Mirage-Ingress-Key":"attacker-controlled", "X-Mirage-Edge-Client":"198.51.100.77"})
with urllib.request.urlopen(req,timeout=3) as response:
    require(response.status == 200, response.status)

pivot=subprocess.run(
    ["docker", "compose", "exec", "-T", "labyrinth", "sh", "-c", "wget -S -O /dev/null --header='Host: localhost' http://gateway:8080/"],
    text=True,
    capture_output=True,
    timeout=5,
)
require("403" in pivot.stdout + pivot.stderr, (pivot.returncode, pivot.stdout, pivot.stderr))
print("PASS direct bridge calls, including Sentinel metrics and core gateway, reject attacker credentials; Labyrinth cannot relay through the core gateway")

conn=http.client.HTTPConnection("127.0.0.1", int(base.rsplit(":",1)[1]), timeout=3)
conn.request("GET", "/", headers={"Host":"attacker.invalid"})
code=conn.getresponse().status
conn.close()
require(code == 421, code)
print("PASS unapproved Host header is rejected")

import socket
def raw_status(payload):
    with socket.create_connection(("127.0.0.1", int(base.rsplit(":",1)[1])),timeout=3) as sock:
        sock.sendall(payload)
        sock.settimeout(3)
        data=sock.recv(512)
    return int(data.split(b" ",2)[1])

oversized=(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Fill: "+b"a"*9000+b"\r\nConnection: close\r\n\r\n")
require(raw_status(oversized) == 400, "oversized header")
print("PASS oversized request header is rejected at the gateway")

too_large=(b"POST /journey HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n")
require(raw_status(too_large) == 413, "oversized body")
print("PASS body larger than the configured gateway limit is rejected")

ambiguous=(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
require(raw_status(ambiguous) == 400, "ambiguous framing")
print("PASS conflicting content-length and transfer-encoding framing is rejected")
PY

log_since=$(sentinel_log_mark)
python3 - "$base" <<'PY'
import socket, sys
base = sys.argv[1]
chunked=(b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
with socket.create_connection(("127.0.0.1", int(base.rsplit(":",1)[1])),timeout=3) as sock:
    sock.sendall(chunked)
    sock.settimeout(3)
    data=sock.recv(512)
status=int(data.split(b" ",2)[1])
if status != 200:
    raise SystemExit(f"chunked read request status {status}, want 200")
print("PASS chunked-framed read request is served")
PY
assert_sentinel_event "$log_since" '"score":10,"reasons":["chunked_upload"],"decision":"allow"'
echo 'PASS chunked upload framing is scored even without a Content-Length'

code=$(curl -sS -A 'Mozilla/5.0' -o "$body" -w '%{http_code}' "$base/wp-admin/")
[[ "$code" == 404 ]]
echo 'PASS one sensitive-path signal stays below the deception threshold'

curl -fsS -A sqlmap "$base/" -o "$body"
assert_body 'Protected demo service'
echo 'PASS scanner User-Agent alone stays below the deception threshold'

log_since=$(sentinel_log_mark)
curl -fsS -A 'Mozilla/5.0' "$base/?next=/.env" -o "$body"
assert_body 'Protected demo service'
assert_sentinel_event "$log_since" '"score":35,"reasons":["sensitive_query_probe"],"decision":"allow"'
echo 'PASS sensitive path in a query is recorded below threshold'

log_since=$(sentinel_log_mark)
curl --path-as-is -fsS -A 'Mozilla/5.0' "$base/%252e%252e" -o "$body"
assert_body 'Internal service directory'
echo 'PASS double-encoded traversal crosses threshold and reaches synthetic decoy'
assert_sentinel_event "$log_since" '"score":95,"reasons":["sensitive_path_probe","encoded_path_probe"],"decision":"deceive"'
echo 'PASS Sentinel telemetry records encoded traversal and deterministic decision'

log_since=$(sentinel_log_mark)
code=$(curl --path-as-is -sS -A 'Mozilla/5.0' -X POST --data 'synthetic-body' -o "$body" -w '%{http_code}' "$base/%252e%252e")
[[ "$code" == 403 ]]
assert_sentinel_event "$log_since" '"score":95,"reasons":["sensitive_path_probe","encoded_path_probe","unsafe_method_or_body_no_deception"],"decision":"deny","mode":"enforce","would_decide":"deny"'
echo 'PASS threshold-crossing unsafe methods are denied before either origin or the Labyrinth receives a body'

log_since=$(sentinel_log_mark)
code=$(curl --path-as-is -sS -A 'Mozilla/5.0' -X GET --data 'synthetic-body' -o "$body" -w '%{http_code}' "$base/%252e%252e")
[[ "$code" == 403 ]]
assert_sentinel_event "$log_since" '"score":95,"reasons":["sensitive_path_probe","encoded_path_probe","unsafe_method_or_body_no_deception"],"decision":"deny","mode":"enforce","would_decide":"deny"'
echo 'PASS threshold-crossing body-bearing read methods are denied before decoy routing'

log_since=$(sentinel_log_mark)
curl --path-as-is -fsS -A 'Mozilla/5.0' "$base/%2525252e%2525252e" -o "$body"
assert_body 'Internal service directory'
assert_sentinel_event "$log_since" '"score":95,"reasons":["sensitive_path_probe","encoded_path_probe"],"decision":"deceive"'
echo 'PASS four-layer encoded traversal reaches the synthetic decoy'

for layers in 16 65; do
  deep_path=$(python3 - "$layers" <<'PY'
import sys
layers=int(sys.argv[1])
path="%2e%2e"
for _ in range(layers-1):
    path=path.replace("%", "%25")
print(path)
PY
)
  log_since=$(sentinel_log_mark)
  curl --path-as-is -fsS -A 'Mozilla/5.0' "$base/$deep_path" -o "$body"
  assert_body 'Internal service directory'
  assert_sentinel_event "$log_since" '"score":95,"reasons":["sensitive_path_probe","encoded_path_probe"],"decision":"deceive"'
done
echo 'PASS 16-layer and over-limit traversal attempts reach the synthetic decoy'

deep_path=$(python3 - <<'PY'
value="/wp-admin"
for _ in range(20):
    value=value.replace("%", "%25")
    value=value.replace("/", "%2F")
print(value)
PY
)
log_since=$(sentinel_log_mark)
code=$(curl --path-as-is -sS -A 'Mozilla/5.0' -o "$body" -w '%{http_code}' "$base/$deep_path")
[[ "$code" == 404 ]]
assert_sentinel_event "$log_since" '"score":35,"reasons":["sensitive_path_probe"],"decision":"allow"'
echo 'PASS deeply encoded sensitive path is scored even when the demo origin returns its normal 404'

deep_query=$(python3 - <<'PY'
value="/.env"
for _ in range(20):
    value=value.replace("%", "%25")
    value=value.replace("/", "%2F")
print(value)
PY
)
log_since=$(sentinel_log_mark)
curl --path-as-is -fsS -A 'Mozilla/5.0' "$base/?next=$deep_query" -o "$body"
assert_body 'Protected demo service'
assert_sentinel_event "$log_since" '"score":35,"reasons":["sensitive_query_probe"],"decision":"allow"'
echo 'PASS deeply encoded sensitive query is observed below threshold'

curl -fsS -A 'Mozilla/5.0' -H 'X-Original-URL: /.env' -H 'X-Rewrite-URL: /.env' -H 'X-HTTP-Method-Override: DELETE' "$base/" -o "$body"
assert_body 'Protected demo service'
echo 'PASS client-supplied URL and method override headers do not alter the inspected route'

write_shadow_test_config
docker compose up -d --force-recreate sentinel >/dev/null
wait_for_sentinel
sleep 11
log_since=$(sentinel_log_mark)
code=$(curl -sS -A sqlmap -o "$body" -w '%{http_code}' "$base/wp-admin/")
[[ "$code" == 404 ]]
assert_sentinel_event "$log_since" '"decision":"allow","mode":"shadow","would_decide":"deceive"'
echo 'PASS shadow telemetry records the would-enforce decision while traffic stays on the demo origin'

log_since=$(sentinel_log_mark)
code=$(curl --path-as-is -sS -A 'Mozilla/5.0' -X POST --data 'synthetic-body' -o "$body" -w '%{http_code}' "$base/%252e%252e")
[[ "$code" == 404 ]]
assert_sentinel_event "$log_since" '"score":95,"reasons":["sensitive_path_probe","encoded_path_probe","unsafe_method_or_body_no_deception"],"decision":"allow","mode":"shadow","would_decide":"deny"'
echo 'PASS shadow mode records would-deny for unsafe requests while preserving the protected origin route'

write_test_config 3
docker compose up -d --force-recreate sentinel >/dev/null
wait_for_sentinel
sleep 11
for address in 198.51.100.11 198.51.100.12 198.51.100.13 198.51.100.14; do
  code=$(curl -sS -A 'Mozilla/5.0' -H "X-Forwarded-For: ${address}" -o "$body" -w '%{http_code}' "$base/")
  [[ "$code" == 200 ]]
done
log_since=$(sentinel_log_mark)
curl -fsS -A 'Mozilla/5.0' -H 'X-Forwarded-For: 203.0.113.222' "$base/.env" -o "$body"
assert_body 'Internal service directory'
assert_sentinel_event "$log_since" '"score":60,"reasons":["sensitive_path_probe","request_rate_threshold"],"decision":"deceive"'
echo 'PASS forwarded-address spoofing does not evade per-peer rate threshold'
echo 'PASS low-rate local attack simulations complete; restoring prior Compose policy'
