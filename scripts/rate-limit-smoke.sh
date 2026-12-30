#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -gt 1 || ( $# -eq 1 && $1 != --journeys ) ]]; then
  echo "Usage: $0 [--journeys]" >&2
  exit 2
fi

if [[ ! -f .env ]]; then
  echo "Create .env from .env.example and set the required secrets first." >&2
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
body=$(mktemp)
headers=$(mktemp)
audit_ids=$(mktemp)
rotation_clients=()
rotation_artifacts=()
rotation_log_mark=0
mirage_smoke_snapshot
backup=$MIRAGE_SMOKE_BACKUP
original_mode=$(<"$MIRAGE_SMOKE_MODE")

port=$(sed -n 's/^MIRAGE_PORT=//p' "$backup")
port=${port:-8088}
base="http://127.0.0.1:${port}"

restore() {
  local result=$? cleanup_result=0 restored=0
  trap - EXIT INT TERM
  cleanup_rotation_clients
  if cp -p "$backup" .env && chmod "$original_mode" .env; then
    restored=1
  else
    echo 'ERROR: rate-limit smoke could not restore the original .env file.' >&2
    cleanup_result=1
  fi
  if [[ "$restored" -eq 1 ]] && ! docker compose up -d --force-recreate sentinel backend labyrinth gateway edge; then
    echo 'ERROR: rate-limit smoke could not recreate the restored local stack.' >&2
    cleanup_result=1
  elif [[ "$restored" -eq 1 ]] && { ! wait_for_sentinel || ! wait_for_gateway; }; then
    echo 'ERROR: rate-limit smoke restored configuration but the local stack is not ready.' >&2
    cleanup_result=1
  elif [[ "$restored" -eq 1 ]] && ! curl -fsS --max-time 4 -H 'Host: localhost' "$base/" | grep -Fq 'Protected demo service'; then
    echo 'ERROR: rate-limit smoke restored configuration but the protected path did not recover.' >&2
    cleanup_result=1
  fi
  if [[ "$restored" -eq 1 && "$cleanup_result" -eq 0 ]] && ! mirage_smoke_clear; then
    echo 'ERROR: rate-limit smoke restored configuration but could not clear its recovery state.' >&2
    cleanup_result=1
  fi
  if ! mirage_smoke_release; then
    echo 'ERROR: rate-limit smoke could not release its local policy lock.' >&2
    cleanup_result=1
  fi
  rm -f "$body" "$headers" "$audit_ids" "${rotation_artifacts[@]}"
  if [[ "$result" -ne 0 ]]; then
    exit "$result"
  fi
  exit "$cleanup_result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

write_rate_policy() {
  local dry_run=$1 global_rate=$2 global_burst=$3 client_rate=$4 client_burst=$5 global_conn=$6 output
  output=$(mktemp)
  awk -v dry_run="$dry_run" -v global_rate="$global_rate" -v global_burst="$global_burst" \
    -v client_rate="$client_rate" -v client_burst="$client_burst" -v global_conn="$global_conn" '
function managed(key) {
  return key == "MIRAGE_EDGE_RATE_DRY_RUN" || key == "MIRAGE_EDGE_GLOBAL_RATE_RPS" ||
    key == "MIRAGE_EDGE_GLOBAL_BURST" || key == "MIRAGE_EDGE_CLIENT_RATE_RPS" ||
    key == "MIRAGE_EDGE_CLIENT_BURST" || key == "MIRAGE_EDGE_GLOBAL_CONN_LIMIT"
}
function value(key) {
  if (key == "MIRAGE_EDGE_RATE_DRY_RUN") return dry_run
  if (key == "MIRAGE_EDGE_GLOBAL_RATE_RPS") return global_rate
  if (key == "MIRAGE_EDGE_GLOBAL_BURST") return global_burst
  if (key == "MIRAGE_EDGE_CLIENT_RATE_RPS") return client_rate
  if (key == "MIRAGE_EDGE_CLIENT_BURST") return client_burst
  return global_conn
}
BEGIN {
  order[1] = "MIRAGE_EDGE_RATE_DRY_RUN"
  order[2] = "MIRAGE_EDGE_GLOBAL_RATE_RPS"
  order[3] = "MIRAGE_EDGE_GLOBAL_BURST"
  order[4] = "MIRAGE_EDGE_CLIENT_RATE_RPS"
  order[5] = "MIRAGE_EDGE_CLIENT_BURST"
  order[6] = "MIRAGE_EDGE_GLOBAL_CONN_LIMIT"
}
{
  key = $0
  sub(/^[[:space:]]*/, "", key)
  if (key ~ /^[A-Za-z_][A-Za-z0-9_]*=/) {
    sub(/=.*/, "", key)
    if (managed(key)) {
      if (seen[key] == 0) print key "=" value(key)
      seen[key]++
      next
    }
  }
  print
}
END {
  for (i = 1; i <= 6; i++) {
    key = order[i]
    if (seen[key] == 0) print key "=" value(key)
  }
}' "$backup" > "$output"
  chmod 600 "$output"
  cp "$output" .env
  rm -f "$output"
}

compose_id() {
  docker compose ps --status running --status paused -q "$1"
}

wait_for_sentinel() {
  local health="" sentinel_id=""
  for _ in $(seq 1 45); do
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
  echo "Core gateway and public edge did not become ready." >&2
  return 1
}

recreate_stack_for_policy() {
  docker compose up -d --force-recreate sentinel backend labyrinth >/dev/null
  wait_for_sentinel
  docker compose up -d --force-recreate gateway >/dev/null
  docker compose up -d --force-recreate edge >/dev/null
  wait_for_gateway
  # Do not let readiness checks consume the deliberately tiny test budget.
  sleep 2
}

cleanup_rotation_clients() {
  local client
  for client in "${rotation_clients[@]}"; do
    # The clients are short-lived, local test containers. Ignore an already
    # auto-removed name, but never leave a running identity-rotation client
    # behind when a smoke run is interrupted.
    docker rm -f "$client" >/dev/null 2>&1 || true
  done
  rotation_clients=()
}

edge_network_for_rotation_clients() {
  local edge_id candidate kind
  edge_id=$(docker compose ps -q edge)
  [[ -n "$edge_id" ]] || {
    echo 'Could not resolve the running public edge container for the source-rotation test.' >&2
    return 1
  }
  while IFS= read -r candidate; do
    kind=$(docker network inspect "$candidate" --format '{{index .Labels "com.docker.compose.network"}}')
    if [[ "$kind" == edge ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done < <(docker inspect "$edge_id" --format '{{range $name, $details := .NetworkSettings.Networks}}{{println $name}}{{end}}')
  echo 'Could not resolve the Compose edge network for the source-rotation test.' >&2
  return 1
}

run_rotating_source_batch() {
  local nonce=$1 edge_id edge_network edge_image first second first_pid second_pid first_output second_output first_ip second_ip
  edge_id=$(docker compose ps -q edge)
  edge_network=$(edge_network_for_rotation_clients)
  edge_image=$(docker inspect "$edge_id" --format '{{.Config.Image}}')
  first="mirage-rate-source-${nonce}-a"
  second="mirage-rate-source-${nonce}-b"

  for client in "$first" "$second"; do
    docker run -d --rm --name "$client" --network "$edge_network" \
      --read-only --tmpfs /tmp:rw,noexec,nosuid,size=8m --cap-drop ALL \
      --security-opt no-new-privileges --pids-limit 16 --memory 32m --cpus 0.10 \
      --entrypoint /bin/sh "$edge_image" -ceu 'while :; do sleep 60; done' >/dev/null
    rotation_clients+=("$client")
  done

  # Wait for Docker DNS registration before the bounded request burst. This
  # prevents a just-created local client from losing one request to startup
  # timing and producing misleading identity-rotation evidence.
  sleep 1

  first_ip=$(docker inspect "$first" --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}')
  second_ip=$(docker inspect "$second" --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}')
  if [[ -z "$first_ip" || -z "$second_ip" || "$first_ip" == "$second_ip" ]]; then
    echo 'Source-rotation clients did not receive two distinct Compose-network identities.' >&2
    return 1
  fi
  first_output=$(mktemp)
  second_output=$(mktemp)
  rotation_artifacts+=("$first_output" "$second_output")
  # The edge logs only non-sensitive request classes and IDs. Mark the stream
  # before this isolated phase so the assertion can inspect exactly its 20
  # request records without retaining a test query marker in production logs.
  rotation_log_mark=$(docker compose logs --no-color edge | wc -l)

  # Each client has its own Docker-network address. Their requests are sent in
  # parallel while the per-peer limiter is deliberately high, so a 429 proves
  # that the aggregate zone cannot be sidestepped merely by rotating peers.
  docker exec -e "MIRAGE_TARGET=http://edge:8080/?mirage_rate_rotation=${nonce}&source=a" "$first" /bin/sh -ceu '
    i=0
    while [ "$i" -lt 10 ]; do
      i=$((i + 1))
      wget -S -O /dev/null --header="Host: localhost" "${MIRAGE_TARGET}&n=${i}" || :
    done
  ' >"$first_output" 2>&1 &
  first_pid=$!
  docker exec -e "MIRAGE_TARGET=http://edge:8080/?mirage_rate_rotation=${nonce}&source=b" "$second" /bin/sh -ceu '
    i=0
    while [ "$i" -lt 10 ]; do
      i=$((i + 1))
      wget -S -O /dev/null --header="Host: localhost" "${MIRAGE_TARGET}&n=${i}" || :
    done
  ' >"$second_output" 2>&1 &
  second_pid=$!
  wait "$first_pid"
  wait "$second_pid"

  local first_count second_count
  # BusyBox wget intentionally omits individual response headers for 4xx
  # replies. Its status lines still prove each client completed ten attempts;
  # the edge log watermark below provides the authoritative request IDs.
  first_count=$({ grep -E '^[[:space:]]+HTTP/1\.[01] (200|429) ' "$first_output" || true; } | wc -l)
  second_count=$({ grep -E '^[[:space:]]+HTTP/1\.[01] (200|429) ' "$second_output" || true; } | wc -l)
  if [[ "$first_count" -ne 10 || "$second_count" -ne 10 ]]; then
    echo "Source-rotation request evidence was incomplete: first=$first_count second=$second_count." >&2
    return 1
  fi
}

assert_invalid_edge_policy_is_rejected() {
  local name=$1 value=$2 output
  # Omit a replacement command so the official NGINX entrypoint runs the
  # checked-in validation hook before it would start the server.
  if output=$(timeout 15s docker compose run --rm --no-deps -e "$name=$value" edge 2>&1); then
    echo "Edge unexpectedly accepted invalid rendered policy value for $name." >&2
    return 1
  fi
  if ! grep -Fq "MIRAGE startup refused: $name" <<<"$output"; then
    echo "Edge rejected invalid $name without the expected safe validation error." >&2
    printf '%s\n' "$output" >&2
    return 1
  fi
}

run_batch() {
  local mode=$1 nonce=$2
  : >"$audit_ids"
  python3 - "$base" "$mode" "$nonce" "$audit_ids" <<'PY'
import concurrent.futures
import http.client
import re
import sys
import urllib.parse

base, mode, nonce, audit_ids_path = sys.argv[1:]
parsed = urllib.parse.urlsplit(base)
path = f"/?mirage_rate_smoke={nonce}"

def request(_):
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
    try:
        conn.request("GET", path, headers={
            "Host": "localhost",
            "User-Agent": "MIRAGE-rate-limit-smoke",
            "Connection": "close",
        })
        response = conn.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        conn.close()

with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
    results = list(pool.map(request, range(20)))

codes = [status for status, _, _ in results]
ids = [headers.get("x-mirage-request-id", "") for _, headers, _ in results]
if any(not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id) for request_id in ids):
    raise RuntimeError(f"edge response lacked a safe generated request ID: {ids}")
with open(audit_ids_path, "w", encoding="ascii") as handle:
    handle.write("\n".join(ids) + "\n")
if mode == "dry-run":
    if any(status != 200 or b"Protected demo service" not in body for status, _, body in results):
        raise RuntimeError(f"dry-run must forward all synthetic requests; statuses={codes}")
    print(f"PASS dry-run observed a 20-request burst without rejecting it; statuses={codes.count(200)}x200")
else:
    rejected = [(headers, body) for status, headers, body in results if status == 429]
    accepted = [(headers, body) for status, headers, body in results if status == 200]
    if not accepted or not rejected or any(status not in (200, 429) for status in codes):
        raise RuntimeError(f"expected both allowed and edge-limited requests; statuses={codes}")
    if any(headers.get("x-mirage-edge-limit") != "rate" or headers.get("retry-after") != "1" or b"MIRAGE edge request-rate limit" not in body for headers, body in rejected):
        raise RuntimeError("edge-limited response was missing its explicit 429 contract")
    if any(b"Protected demo service" not in body for _, body in accepted):
        raise RuntimeError("an allowed request did not reach the protected demo origin")
    print(f"PASS enforcement allowed {len(accepted)} and rejected {len(rejected)} requests with explicit 429 responses")
PY
}

run_invalid_host_burst() {
  local nonce=$1
  : >"$audit_ids"
  python3 - "$base" "$nonce" "$audit_ids" <<'PY'
import concurrent.futures
import http.client
import re
import sys
import urllib.parse

base, nonce, audit_ids_path = sys.argv[1:]
parsed = urllib.parse.urlsplit(base)

def request(_):
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
    try:
        conn.request("GET", f"/?mirage_invalid_host={nonce}", headers={
            "Host": "attacker.invalid",
            "User-Agent": "MIRAGE-invalid-host-smoke",
            "Connection": "close",
        })
        response = conn.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        conn.close()

with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
    results = list(pool.map(request, range(20)))

codes = [status for status, _, _ in results]
ids = [headers.get("x-mirage-request-id", "") for _, headers, _ in results]
if any(not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id) for request_id in ids):
    raise RuntimeError(f"invalid-Host response lacked a safe generated request ID: {ids}")
accepted = [(headers, body) for status, headers, body in results if status == 421]
rejected = [(headers, body) for status, headers, body in results if status == 429]
if not accepted or not rejected or any(status not in (421, 429) for status in codes):
    raise RuntimeError(f"invalid-Host burst must contain both 421 and rate 429 results: {codes}")
if any(headers.get("x-mirage-edge-limit") != "rate" or headers.get("retry-after") != "1" or b"request-rate limit" not in body for headers, body in rejected):
    raise RuntimeError("invalid-Host rate rejection was missing its explicit request-rate contract")
with open(audit_ids_path, "w", encoding="ascii") as handle:
    handle.write("\n".join(ids) + "\n")
print(f"PASS invalid-Host burst returned {len(accepted)}x421 and {len(rejected)}x429 behind the edge limiter")
PY
}

require_rate_log() {
  local expected=$1 phase=$2 logs="" request_id
  # Docker's stdout collector can lag a just-finished burst briefly. Poll a
  # bounded number of times so a valid NGINX audit event is not mistaken for a
  # failed policy. The output contains access/error records only, never the
  # gateway credential.
  for _ in $(seq 1 5); do
    logs=$(docker compose logs --no-color --tail=300 edge || true)
    while IFS= read -r request_id; do
      [[ -n "$request_id" ]] || continue
      if grep -F "request_id=$request_id " <<<"$logs" | grep -Fq "limit_req=$expected"; then
        return 0
      fi
    done <"$audit_ids"
    sleep 1
  done
  echo "Public edge did not record the expected $phase rate-limit audit event ($expected)." >&2
  grep -F 'request_id=' <<<"$logs" >&2 || true
  return 1
}

require_connection_cap_log() {
  local logs="" request_id
  for _ in $(seq 1 5); do
    logs=$(docker compose logs --no-color --tail=500 edge || true)
    while IFS= read -r request_id; do
      [[ -n "$request_id" ]] || continue
      if grep -F "request_id=$request_id " <<<"$logs" | grep -Fq 'status=429 limit_req=PASSED limit_conn=REJECTED'; then
        return 0
      fi
    done <"$audit_ids"
    sleep 1
  done
  echo 'Connection-cap test did not record an explicitly attributed limiter event.' >&2
  grep -F 'request_id=' <<<"$logs" >&2 || true
  return 1
}

require_rotation_aggregate_evidence() {
  local logs matches requests allowed rejected start_line
  for _ in $(seq 1 5); do
    logs=$(docker compose logs --no-color --tail=500 edge || true)
    start_line=$((rotation_log_mark + 1))
    # Two distinct Compose-network clients each completed ten requests. Match
    # only the structured access records after their log watermark; raw peer
    # addresses and query strings deliberately never enter the edge log.
    matches=$(tail -n +"$start_line" <<<"$logs" | grep -E 'request_id=[A-Za-z0-9._-]+ method=GET path_class=root status=(200|429) ' || true)
    requests=$(grep -c . <<<"$matches" || true)
    allowed=$(grep -Ec 'method=GET path_class=root status=200 limit_req=PASSED' <<<"$matches" || true)
    rejected=$(grep -Ec 'method=GET path_class=root status=429 limit_req=REJECTED' <<<"$matches" || true)
    if [[ "$requests" -eq 20 && "$allowed" -gt 0 && "$rejected" -gt 0 ]]; then
      printf 'PASS aggregate limiter rejected rotating-source traffic from two Compose peers: allowed=%s, rejected=%s\n' "$allowed" "$rejected"
      return 0
    fi
    sleep 1
  done
  echo 'Aggregate limiter did not produce complete rotating-source evidence (expected 20 request IDs from two peers, both 200 and 429).' >&2
  printf '%s\n' "$matches" >&2
  return 1
}

run_paced_benign_journey() {
  python3 - "$base" <<'PY'
import http.client
import json
import sys
import time
import urllib.parse

base = urllib.parse.urlsplit(sys.argv[1])

def request(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(base.hostname, base.port, timeout=5)
    try:
        request_headers = {"Host": "localhost", "User-Agent": "MIRAGE-rate-benign-journey"}
        if headers:
            request_headers.update(headers)
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()

code, body = request("GET", "/journey")
if code != 200 or b"Submit synthetic request" not in body:
    raise RuntimeError(f"paced journey landing response = {code}: {body[:160]!r}")
time.sleep(0.5)
code, body = request("POST", "/api/requests", b'{"kind":"payment-status"}', {"Content-Type": "application/json"})
if code != 202:
    raise RuntimeError(f"paced journey submit response = {code}: {body[:160]!r}")
receipt = json.loads(body)
time.sleep(0.5)
code, body = request("GET", "/api/requests/" + receipt["reference"],
                     headers={"Authorization": "Bearer " + receipt["receipt_token"]})
state = json.loads(body)
if code != 200 or state.get("kind") != "payment-status" or state.get("status") != "received":
    raise RuntimeError(f"paced journey status response = {code}: {state!r}")
print("PASS paced benign synthetic journey remains available at the isolated aggregate limit")
PY
}

run_connection_cap() {
  local nonce=$1 phase=$2
  : >"$audit_ids"
  python3 - "$base" "$nonce" "$phase" "$audit_ids" <<'PY'
import re
import socket
import sys
import time
import urllib.parse

base, nonce, phase, audit_ids_path = sys.argv[1:]
parsed = urllib.parse.urlsplit(base)
held = []
responses = []
probe = None
request = (
    f"POST /journey?mirage_connection_cap={nonce} HTTP/1.1\r\n"
    "Host: localhost\r\n"
    "Content-Length: 1\r\n"
    "Connection: keep-alive\r\n\r\n"
).encode()

def parse_response(data, label):
    head, separator, body = data.partition(b"\r\n\r\n")
    if not separator:
        raise RuntimeError(f"{label} had no complete HTTP headers: {data[:160]!r}")
    lines = head.split(b"\r\n")
    if not lines or not lines[0].startswith(b"HTTP/"):
        raise RuntimeError(f"{label} had no HTTP status line: {lines[:1]!r}")
    try:
        status = int(lines[0].split(b" ", 2)[1])
    except (IndexError, ValueError) as exc:
        raise RuntimeError(f"{label} malformed HTTP status: {lines[:1]!r}") from exc
    headers = {}
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if separator:
            headers[name.lower()] = value.strip()
    return status, headers, body

def receive_response(connection, label, timeout=6):
    deadline = time.monotonic() + timeout
    data = b""
    while time.monotonic() < deadline:
        try:
            chunk = connection.recv(4096)
        except socket.timeout:
            continue
        if not chunk:
            return parse_response(data, label)
        data += chunk
        head, separator, body = data.partition(b"\r\n\r\n")
        if not separator:
            continue
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            name, colon, value = line.partition(b":")
            if colon:
                headers[name.lower()] = value.strip()
        if b"content-length" in headers:
            try:
                expected = int(headers[b"content-length"])
            except ValueError as exc:
                raise RuntimeError(f"{label} invalid content length: {headers!r}") from exc
            if len(body) >= expected:
                return parse_response(data, label)
    raise RuntimeError(f"{label} did not finish before the bounded response deadline")

def assert_connection_rejection(status, headers, body, label):
    if status != 429:
        raise RuntimeError(f"{label} status = {status}, want 429")
    if headers.get(b"x-mirage-edge-limit") != b"connection":
        raise RuntimeError(f"{label} attribution = {headers!r}")
    if b"retry-after" in headers:
        raise RuntimeError(f"{label} advertised an unsafe fixed retry: {headers!r}")
    request_id = headers.get(b"x-mirage-request-id", b"").decode("ascii", "ignore")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id):
        raise RuntimeError(f"{label} lacked a safe generated request ID: {headers!r}")
    if b"MIRAGE edge connection capacity reached" not in body:
        raise RuntimeError(f"{label} response body = {body!r}")
    return request_id

try:
    for _ in range(129):
        connection = socket.create_connection((parsed.hostname, parsed.port), timeout=3)
        connection.settimeout(5)
        connection.sendall(request)
        held.append(connection)
    # Let NGINX process every complete header and account the held requests
    # before any body is completed and a connection slot can be released.
    time.sleep(0.5)
    # A no-body retry while all 128 accepted requests remain held must receive
    # the connection-cap response immediately. It intentionally carries no
    # fixed Retry-After because a body trickle can retain capacity longer.
    probe = socket.create_connection((parsed.hostname, parsed.port), timeout=3)
    probe.settimeout(1)
    probe.sendall((
        f"GET /?mirage_connection_cap_probe={nonce} HTTP/1.1\r\n"
        "Host: localhost\r\nConnection: close\r\n\r\n"
    ).encode())
    probe_id = assert_connection_rejection(*receive_response(probe, "connection-cap retry while held"), "connection-cap retry while held")
    probe.close()
    probe = None
    # NGINX must receive the declared byte before it can emit an HTTP response
    # to a deliberately incomplete request. Complete each synthetic body only
    # after all 129 headers are held, then identify the cap-rejected response.
    for connection in held:
        connection.sendall(b"x")
    for position, connection in enumerate(held, start=1):
        responses.append(receive_response(connection, f"held connection {position}"))
finally:
    if probe is not None:
        probe.close()
    for connection in held:
        connection.close()

rejected = []
accepted = 0
for status, headers, body in responses:
    if status == 405:
        accepted += 1
        continue
    rejected.append(assert_connection_rejection(status, headers, body, "held connection"))
if accepted != 128 or len(rejected) != 1:
    raise RuntimeError(f"connection-cap result = accepted={accepted}, rejected={len(rejected)}")
with open(audit_ids_path, "w", encoding="ascii") as handle:
    handle.write(probe_id + "\n")
    handle.write("\n".join(rejected) + "\n")
print(f"PASS always-on connection cap rejects the 129th held local request and a concurrent retry while request-rate mode is {phase}")
PY
}

run_global_connection_cap() {
  local nonce=$1 edge_id edge_network edge_image first second first_pid second_pid first_output second_output first_ip second_ip code request_id
  edge_id=$(docker compose ps -q edge)
  edge_network=$(edge_network_for_rotation_clients)
  edge_image=$(docker inspect "$edge_id" --format '{{.Config.Image}}')
  first="mirage-global-connection-${nonce}-a"
  second="mirage-global-connection-${nonce}-b"
  for client in "$first" "$second"; do
    docker run -d --rm --name "$client" --network "$edge_network" \
      --read-only --tmpfs /tmp:rw,noexec,nosuid,size=8m --cap-drop ALL \
      --security-opt no-new-privileges --pids-limit 64 --memory 32m --cpus 0.10 \
      --entrypoint /bin/sh "$edge_image" -ceu 'while :; do sleep 60; done' >/dev/null
    rotation_clients+=("$client")
  done
  first_ip=$(docker inspect "$first" --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}')
  second_ip=$(docker inspect "$second" --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}')
  if [[ -z "$first_ip" || -z "$second_ip" || "$first_ip" == "$second_ip" ]]; then
    echo 'Global-connection test clients did not receive two distinct Compose-network identities.' >&2
    return 1
  fi
  first_output=$(mktemp)
  second_output=$(mktemp)
  rotation_artifacts+=("$first_output" "$second_output")
  : >"$audit_ids"

  # Five incomplete-body requests from each distinct local bridge peer remain
  # well below the 128 per-peer cap. With the test-only aggregate cap set to
  # eight, a ninth host retry must be rejected by the fixed-key aggregate
  # connection zone while neither peer approaches its direct cap.
  docker exec -e "MIRAGE_NONCE=$nonce" "$first" /bin/sh -ceu '
    i=0
    while [ "$i" -lt 5 ]; do
      i=$((i + 1))
      (
        { printf "POST /journey?mirage_global_connection=%s&source=a&n=%s HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nConnection: close\r\n\r\n" "$MIRAGE_NONCE" "$i"; sleep 5; printf x; } \
          | nc -w 8 edge 8080 >/dev/null
      ) &
    done
    wait
  ' >"$first_output" 2>&1 &
  first_pid=$!
  docker exec -e "MIRAGE_NONCE=$nonce" "$second" /bin/sh -ceu '
    i=0
    while [ "$i" -lt 5 ]; do
      i=$((i + 1))
      (
        { printf "POST /journey?mirage_global_connection=%s&source=b&n=%s HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nConnection: close\r\n\r\n" "$MIRAGE_NONCE" "$i"; sleep 5; printf x; } \
          | nc -w 8 edge 8080 >/dev/null
      ) &
    done
    wait
  ' >"$second_output" 2>&1 &
  second_pid=$!

  # Allow all complete headers to be accounted before issuing the no-body
  # retry. This exercises pressure while the accepted body-bearing requests
  # are still held, not only after cleanup.
  sleep 2
  code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -H 'Host: localhost' "$base/?mirage_global_connection_probe=$nonce")
  if [[ "$code" != 429 ]] || ! grep -Eiq '^X-Mirage-Edge-Limit: connection' "$headers" || grep -Eiq '^Retry-After:' "$headers" || ! grep -Fq 'MIRAGE edge connection capacity reached' "$body"; then
    echo "Global aggregate-connection probe contract failed with HTTP $code." >&2
    cat "$headers" >&2
    cat "$body" >&2
    wait "$first_pid" || true
    wait "$second_pid" || true
    cat "$first_output" "$second_output" >&2
    return 1
  fi
  request_id=$(awk 'BEGIN { IGNORECASE=1 } /^X-Mirage-Request-ID:/{gsub("\r", "", $2); print $2; exit}' "$headers")
  [[ "$request_id" =~ ^[A-Za-z0-9._-]{1,128}$ ]]
  printf '%s\n' "$request_id" >>"$audit_ids"

  wait "$first_pid"
  wait "$second_pid"
  # Successful completion of both bounded clients confirms that each local
  # peer released its five held sockets after the pressure check.
  if [[ $(wc -l <"$audit_ids") -ne 1 || $(sort -u "$audit_ids" | wc -l) -ne 1 ]]; then
    echo 'Global aggregate-connection test did not capture its unique rejected request ID.' >&2
    return 1
  fi
  echo 'PASS aggregate connection cap holds across two Compose peers and rejects a concurrent retry without fixed retry advice'
}

# Exercise the checked-out Sentinel and demo source, not a stale local image.
docker compose build sentinel backend >/dev/null

if [[ ${1:-} == --journeys ]]; then
  for mode in on off; do
    write_rate_policy "$mode" 3 2 1000 512 768
    # Scope the short scoring window experiment to this recreation only.
    MIRAGE_SHADOW=true MIRAGE_ENFORCE=false MIRAGE_THRESHOLD=60 \
      MIRAGE_RATE_LIMIT=2 MIRAGE_RATE_SCORE=25 MIRAGE_RATE_WINDOW_SECONDS=10 \
      recreate_stack_for_policy
    python3 scripts/rate-journey-replay.py "$base" "$mode"
  done
  exit 0
fi

assert_invalid_edge_policy_is_rejected MIRAGE_EDGE_RATE_DRY_RUN 'unexpected;directive'
assert_invalid_edge_policy_is_rejected MIRAGE_EDGE_GLOBAL_RATE_RPS '3;return 200'
assert_invalid_edge_policy_is_rejected MIRAGE_EDGE_GLOBAL_BURST 1000001
assert_invalid_edge_policy_is_rejected MIRAGE_EDGE_GLOBAL_CONN_LIMIT 1025
echo 'PASS edge refuses malformed or out-of-range rendered rate-policy values'

# Connection pressure is an always-on resource guard rather than a request-rate
# policy. Keep both request-rate zones high so either mode cannot masquerade as
# the source of the overflow response.
for connection_mode in on off; do
  nonce="$(date +%s%N)"
  write_rate_policy "$connection_mode" 100000 1000000 100000 1000000 768
  recreate_stack_for_policy
  run_connection_cap "$nonce" "$connection_mode"
  require_connection_cap_log
  sleep 1
  code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -H 'Host: localhost' "$base/?mirage_connection_cap_recovery=$nonce")
  [[ "$code" == 200 ]]
  grep -Fq 'Protected demo service' "$body"
done
echo 'PASS connection-cap pressure is separately attributed and releases after held clients close'

nonce="$(date +%s%N)"
write_rate_policy off 100000 1000000 100000 1000000 8
recreate_stack_for_policy
run_global_connection_cap "$nonce"
require_connection_cap_log
cleanup_rotation_clients
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -H 'Host: localhost' "$base/?mirage_global_connection_recovery=$nonce")
[[ "$code" == 200 ]]
grep -Fq 'Protected demo service' "$body"
echo 'PASS aggregate connection pressure is separately attributed and releases after two-peer clients close'

nonce="$(date +%s%N)"
write_rate_policy on 3 1 1000 512 768
recreate_stack_for_policy
run_batch dry-run "$nonce"
require_rate_log REJECTED_DRY_RUN dry-run
echo 'PASS gateway logs record dry-run requests that would have been rejected'

nonce="$(date +%s%N)"
write_rate_policy off 3 1 1000 512 768
recreate_stack_for_policy
run_batch enforce "$nonce"
require_rate_log REJECTED enforcement
echo 'PASS aggregate limiter logs enforced rejections'

sleep 2
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -H 'Host: localhost' "$base/?mirage_rate_smoke_recovery=$nonce")
[[ "$code" == 200 ]]
grep -Fq 'Protected demo service' "$body"
echo 'PASS aggregate limiter recovers after its configured rate interval'
run_paced_benign_journey

nonce="$(date +%s%N)"
# Host rejection is deliberately routed through the same server-level limiter,
# not returned in the server rewrite phase where rate controls would be skipped.
write_rate_policy off 3 1 1000 512 768
recreate_stack_for_policy
run_invalid_host_burst "$nonce"
require_rate_log REJECTED invalid-host
sleep 2
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -H 'Host: attacker.invalid' "$base/?mirage_invalid_host_recovery=$nonce")
[[ "$code" == 421 ]]
grep -Eiq '^X-Mirage-Request-ID: [A-Za-z0-9._-]{1,128}' "$headers"
echo 'PASS unapproved Host traffic is rate-controlled and recovers to the explicit 421 contract'

nonce="$(date +%s%N)"
# This explicitly uses two distinct Compose-network peers. Keep the direct-peer
# zone high so the aggregate zone is the only limiter eligible to reject.
write_rate_policy off 3 1 1000 512 768
recreate_stack_for_policy
run_rotating_source_batch "$nonce"
require_rotation_aggregate_evidence
cleanup_rotation_clients
echo 'PASS aggregate limiter remains effective when local test sources rotate'

nonce="$(date +%s%N)"
# Keep the aggregate zone deliberately high here. Any rejections in this phase
# must therefore be caused by the direct-peer zone rather than shared gateway
# pressure.
write_rate_policy off 1000 512 3 1 768
recreate_stack_for_policy
run_batch enforce "$nonce"
require_rate_log REJECTED enforcement
echo 'PASS per-peer limiter logs enforced rejections independently of aggregate pressure'

sleep 2
code=$(curl -sS -D "$headers" -o "$body" -w '%{http_code}' --max-time 4 -H 'Host: localhost' "$base/?mirage_rate_smoke_peer_recovery=$nonce")
[[ "$code" == 200 ]]
grep -Fq 'Protected demo service' "$body"
echo 'PASS per-peer limiter recovers after its configured rate interval'
echo 'PASS rate-limit smoke test is restoring the prior local policy'
