#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
[[ $# -ge 2 && $# -le 3 ]] || { echo 'Usage: bash scripts/test-local-candidate.sh <trusted review package> <trusted reproducible build proof> [reads|writes|peers|continuity]' >&2; exit 2; }
profile=${3:-reads}
case "$profile" in
  reads|continuity) transition_partner=root ;;
  writes|peers) transition_partner=submit ;;
  *) echo 'Expected the reads, writes, peers, or continuity profile' >&2; exit 2 ;;
esac
bundle=$(realpath -e -- "$1")
proof=$(realpath -e -- "$2")
for path in scripts/test-local-candidate.sh scripts/lib/review-snapshot.sh scripts/lib/running-images.sh; do
  cmp -s -- "$path" "$bundle/source/$path" || {
    echo "Candidate runner differs from the supplied snapshot: $path" >&2
    exit 1
  }
done
source scripts/lib/review-snapshot.sh
source scripts/lib/running-images.sh
mirage_verify_review_snapshot "$bundle"
(cd "$proof" && sha256sum --quiet -c SHA256SUMS)
manifest=$(sha256sum "$bundle/SOURCE-SHA256SUMS")
source_hash=${manifest%% *}
grep -Fxq "source_manifest_sha256=$source_hash" "$proof/scope.txt"
for service in sentinel backend; do
  id=$(<"$proof/$service-1.id")
  [[ "$id" =~ ^sha256:[a-f0-9]{64}$ && "$id" == "$(<"$proof/$service-2.id")" ]]
  [[ "$(docker image inspect --format '{{.Id}}' "$id")" == "$id" ]]
done
sentinel_image=$(<"$proof/sentinel-1.id")
backend_image=$(<"$proof/backend-1.id")

umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/mirage-candidate-smoke.XXXXXXXX")
cp -a -- "$bundle/source" "$out/source"
nonce=$(basename "$out" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')
project="mirage-review-$nonce"
project_is_empty() {
  local containers networks
  containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project") || return 1
  networks=$(docker network ls -q --filter "label=com.docker.compose.project=$project") || return 1
  [[ -z "$containers" && -z "$networks" ]]
}
project_is_empty

# All subsequent Compose commands use only this disposable project and its
# environment. Discard caller policy overrides before creating the candidate.
for var in "${!MIRAGE_@}"; do unset "$var"; done
unset COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE COMPOSE_PROFILES
export COMPOSE_PROJECT_NAME="$project"
export COMPOSE_FILE="$out/source/compose.yaml:$out/candidate.yaml"
export COMPOSE_ENV_FILES="$out/source/.env"
python3 - "$out" "$source_hash" "$sentinel_image" "$backend_image" <<'PY'
import secrets
import sys
from pathlib import Path

root, manifest, sentinel, backend = sys.argv[1:]
root = Path(root)
values = {
    "MIRAGE_PORT": "0",
    "MIRAGE_SHADOW": "true",
    "MIRAGE_ENFORCE": "false",
    "MIRAGE_OUTAGE_POLICY": "fail_closed",
    "MIRAGE_EDGE_RATE_DRY_RUN": "on",
    "MIRAGE_BUILD_ID": manifest,
}
for key in ("MIRAGE_GATEWAY_TOKEN", "MIRAGE_INGRESS_TOKEN", "MIRAGE_LABYRINTH_TOKEN", "MIRAGE_HMAC_KEY"):
    values[key] = secrets.token_hex(32)
with (root / "source" / ".env").open("x") as env:
    env.writelines(f"{key}={value}\n" for key, value in values.items())
with (root / "candidate.yaml").open("x") as override:
    override.write(f"""services:
  sentinel:
    build: !reset null
    image: {sentinel}
    pull_policy: never
  backend:
    build: !reset null
    image: {backend}
    pull_policy: never
""")
PY

cd "$out/source"
replacement_observer_pid=
paused_sentinel=
cleanup() {
  local result=$? client clients network networks capacity_label="mirage.capacity.project=$project"
  local -a peer_files=(capacity-peers.txt capacity-two-peer-summary.jsonl
    capacity-below-peer-a.jsonl capacity-below-peer-b.jsonl
    capacity-over-peer-a.jsonl capacity-over-peer-b.jsonl
    capacity-recovery-peer-a.jsonl capacity-recovery-peer-b.jsonl)
  trap - EXIT INT TERM
  if [[ -n "$replacement_observer_pid" ]]; then
    kill -TERM "$replacement_observer_pid" 2>/dev/null || true
    wait "$replacement_observer_pid" || result=1
  fi
  if [[ -n "$paused_sentinel" && "$(docker inspect --format '{{.State.Paused}}' "$paused_sentinel")" == true ]]; then
    docker unpause "$paused_sentinel" >/dev/null || result=1
  fi
  for file in "$out/.pool-receipt" "$out/.transition-receipts" "$out/.retry-state"; do
    [[ ! -e "$file" ]] || unlink "$file" || result=1
  done
  if [[ "$transition_partner" == submit ]]; then
    if clients=$(docker ps -aq --filter "label=$capacity_label"); then
      while IFS= read -r client; do
        [[ -z "$client" ]] || docker rm -f "$client" >/dev/null || result=1
      done <<<"$clients"
    else
      result=1
    fi
  fi
  if docker compose down --timeout 8 > "$out/cleanup.txt" 2>&1 && project_is_empty; then
    unlink .env || result=1
    for file in .mirage-smoke-state/{original.env,original.mode,original.scope}; do
      [[ ! -e "$file" ]] || unlink "$file" || result=1
    done
  else
    echo "Cleanup failed for isolated candidate project $project; private state retained in $out." >&2
    result=1
  fi
  if [[ "$transition_partner" == submit ]]; then
    if networks=$(docker network ls -q --filter "label=$capacity_label"); then
      while IFS= read -r network; do
        [[ -z "$network" ]] || docker network rm "$network" >/dev/null || result=1
      done <<<"$networks"
    else
      result=1
    fi
    clients=$(docker ps -aq --filter "label=$capacity_label") || result=1
    networks=$(docker network ls -q --filter "label=$capacity_label") || result=1
    [[ -z "$clients" && -z "$networks" ]] || result=1
  fi
  [[ ! -e "$out/.capacity-peer" ]] || unlink "$out/.capacity-peer" || result=1
  if [[ "$result" -eq 0 ]]; then
    (
      cd "$out"
      if [[ "$profile" == peers ]]; then
        sha256sum candidate.yaml scope.txt before.txt after.txt integration.txt cleanup.txt \
          pool-members-after.txt capacity-images.txt "${peer_files[@]}" > SHA256SUMS || exit 1
        sha256sum --quiet -c SHA256SUMS
        exit
      fi
      if [[ "$profile" == continuity ]]; then
        sha256sum candidate.yaml scope.txt before.txt after.txt integration.txt cleanup.txt \
          continuity-before-degraded.txt continuity-degraded.txt continuity-paused.txt continuity-paused.audit.txt \
          continuity-unavailable.txt continuity-unavailable.audit.txt > SHA256SUMS || exit 1
        sha256sum --quiet -c SHA256SUMS
        exit
      fi
      sha256sum candidate.yaml scope.txt before.txt rate-on.txt rate-off.txt rate-off-replicas.txt \
        pool-restored.txt pool-gateway.txt pool-members-*.txt pool-overlap.txt pool-replaced.txt pool-ingress.txt \
        pool-transition-*.txt pool-workers-*.txt pool-drain.conf pool-restored-dns.txt \
        after.txt integration.txt cleanup.txt > SHA256SUMS || exit 1
      if [[ "$transition_partner" == submit ]]; then
        sha256sum pool-retry-attempts.txt pool-retry-audit.txt capacity-images.txt capacity-results.jsonl capacity-audit.jsonl \
          "${peer_files[@]}" >> SHA256SUMS || exit 1
      fi
      sha256sum --quiet -c SHA256SUMS
    ) || result=1
  fi
  if [[ "$result" -ne 0 ]]; then
    echo "Incomplete candidate evidence: $out" >&2
  else
    printf '%s\n' "$out"
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker compose config --format json | python3 -c '
import json, sys
def require(condition, message):
    if not condition:
        sys.exit(message)

config = json.load(sys.stdin)
project, sentinel, backend = sys.argv[1:]
services = config["services"]
require(config["name"] == project, "Unexpected candidate project name")
require(set(services) == {"backend", "edge", "gateway", "labyrinth", "sentinel"}, "Unexpected candidate services")
for service, image in (("sentinel", sentinel), ("backend", backend)):
    require(services[service]["image"] == image and not services[service].get("build"), "Candidate image is not fixed")
require(all(not service.get("container_name") for service in services.values()), "Unexpected fixed candidate container name")
require(all(not n.get("external") for n in config["networks"].values()), "Unexpected external candidate network")
for name, service in services.items():
    ports = service.get("ports", [])
    if name == "edge":
        require(len(ports) == 1 and ports[0].get("host_ip") == "127.0.0.1" and ports[0].get("published") == "0",
                "Candidate edge requires a Docker-assigned loopback port")
    else:
        require(not ports, "Unexpected published port on a private candidate service")
' "$project" "$sentinel_image" "$backend_image"

printf 'scope=isolated local candidate\nsource_manifest_sha256=%s\nproject=%s\nprofile=%s\n' \
  "$source_hash" "$project" "$profile" >"$out/scope.txt"
verify_ids() {
  local record=$1 replicas=${2:-1} service observed expected metrics
  mirage_running_images "$replicas" >"$record" || return 1
  [[ "$(awk '$1 == "sentinel" {print $3}' "$record" | sort -u)" == "$sentinel_image" ]] || return 1
  [[ "$(awk '$1 == "backend" {print $3}' "$record")" == "$backend_image" ]] || return 1
  for service in edge gateway labyrinth; do
    observed=$(awk -v s="$service" '$1 == s {print $3}' "$record")
    expected=$(awk -v s="$service" '$1 == s {print $3}' "$bundle/images/services.txt")
    [[ "$observed" == "$expected" ]] || return 1
  done
  metrics=$(docker compose exec -T gateway sh -ceu 'wget -q -O - --header="X-Mirage-Gateway-Key: $MIRAGE_GATEWAY_TOKEN" http://sentinel:8080/metrics') || return 1
  grep -Fq "mirage_sentinel_policy_info{build_id=\"$source_hash\"," <<< "$metrics"
}

replay_rate_phase() {
  local phase=$1 replicas=${2:-1} binding record="rate-$1"
  local -a services=(sentinel edge) replay_args=()
  if [[ "$replicas" == 2 ]]; then
    services+=(gateway)
    replay_args+=(2)
    record+=-replicas
  fi
  # Keep the receipt store and private networks. Recreate the gateway when
  # changing pool size so the measured phase starts with fresh DNS state.
  MIRAGE_EDGE_RATE_DRY_RUN="$phase" MIRAGE_EDGE_GLOBAL_RATE_RPS=3 MIRAGE_EDGE_GLOBAL_BURST=2 \
    MIRAGE_RATE_LIMIT=2 MIRAGE_RATE_WINDOW_SECONDS=10 \
    docker compose up -d --no-deps --force-recreate --no-build --pull never --wait --wait-timeout 45 --scale "sentinel=$replicas" "${services[@]}"
  verify_ids "$out/$record.txt" "$replicas"
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  # Warm the gateway's Sentinel resolution after recreation. Allow the small
  # edge budget to drain before the measured requests.
  curl --noproxy '*' -fsS --retry 3 --retry-delay 2 --max-time 5 "http://$binding/" >/dev/null
  sleep 2
  MIRAGE_REPLAY_EXPECTED_BUILD="$source_hash" python3 scripts/rate-journey-replay.py "http://$binding" "$phase" "${replay_args[@]}"
}

rehearse_pool_loss() {
  local binding base containers id label gateway gateway_before gateway_after receipt="$out/.pool-receipt"
  local -a peers
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  base="http://$binding"
  containers=$(docker compose ps --status running -q sentinel | sort)
  mapfile -t peers <<<"$containers"
  [[ "${#peers[@]}" == 2 && "${peers[0]}" != "${peers[1]}" ]]
  for id in "${peers[@]}"; do
    [[ "$id" =~ ^[0-9a-f]{64}$ ]]
    label=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}} {{index .Config.Labels "com.docker.compose.service"}}' "$id")
    [[ "$label" == "$project sentinel" ]]
  done
  gateway=$(awk '$1 == "gateway" { print $2 }' "$out/rate-off-replicas.txt")
  gateway_before=$(docker inspect --format '{{.State.StartedAt}} {{.RestartCount}}' "$gateway")

  sleep 2
  python3 scripts/continuity-journey.py "$base" save-receipt "$receipt"
  docker stop --time 2 "${peers[0]}" >/dev/null
  python3 scripts/continuity-journey.py "$base" observe-pool survivor
  docker stop --time 2 "${peers[1]}" >/dev/null
  python3 scripts/continuity-journey.py "$base" observe-pool unavailable
  docker start "${peers[@]}" >/dev/null
  python3 scripts/continuity-journey.py "$base" observe-pool restarted
  verify_ids "$out/pool-restored.txt" 2
  diff -u <(sort "$out/rate-off-replicas.txt") <(sort "$out/pool-restored.txt")
  gateway_after=$(docker inspect --format '{{.State.StartedAt}} {{.RestartCount}}' "$gateway")
  printf 'container=%s\nbefore=%s\nafter=%s\n' "$gateway" "$gateway_before" "$gateway_after" >"$out/pool-gateway.txt"
  [[ "$gateway_before" == "$gateway_after" ]]
  for id in "${peers[@]}"; do
    [[ "$(docker inspect --format '{{.State.Health.Status}}' "$id")" == healthy ]]
  done
  python3 scripts/continuity-journey.py "$base" verify-references "$receipt"
  sleep 2
  MIRAGE_REPLAY_EXPECTED_BUILD="$source_hash" python3 scripts/rate-journey-replay.py "$base" off 2
  echo 'PASS pool loss failed closed and both Sentinels resumed serving without a gateway restart'
}

pool_endpoints() {
  local containers
  local -a members
  containers=$(docker compose ps --status running -q sentinel)
  [[ -n "$containers" ]]
  mapfile -t members <<<"$containers"
  docker inspect --format '{{.Id}} {{with index .NetworkSettings.Networks "'"$project"'_sentinel_control"}}{{.IPAddress}}{{end}}' \
    "${members[@]}" | sort
}

mark_pool_transition() {
  python3 -c 'import sys,time; print(sys.argv[1], time.monotonic_ns())' "$1" >>"$out/pool-transition-events.txt"
}

gateway_workers() {
  docker exec "$1" ps -o pid,args |
    awk '$2 == "nginx:" && $3 == "worker" && $4 == "process" { print $1 }' | LC_ALL=C sort
}

reload_gateway_pool() {
  local gateway=$1 config=$2 evidence=$3 before live remaining
  before=$(gateway_workers "$gateway")
  [[ "$(wc -l <<<"$before")" == 2 && -n "$before" ]]
  docker exec -i "$gateway" sh -ceu '
    pool=/etc/nginx/conf.d/sentinel-pool.conf
    temporary=$(mktemp "$pool.XXXXXX")
    trap "rm -f \"$temporary\"" EXIT
    cp "$pool" "$pool.previous"
    cat >"$temporary"
    mv "$temporary" "$pool"
    if ! nginx -t || ! nginx -s reload; then
      mv "$pool.previous" "$pool"
      exit 1
    fi
  ' <"$config"
  for _ in {1..75}; do
    live=$(gateway_workers "$gateway") || break
    remaining=$(LC_ALL=C comm -12 - <(printf '%s\n' "$live") <<<"$before") || break
    if [[ "$(wc -l <<<"$live")" == 2 && -z "$remaining" ]]; then
      printf 'before\n%s\nafter\n%s\n' "$before" "$live" >"$evidence"
      docker exec "$gateway" rm /etc/nginx/conf.d/sentinel-pool.conf.previous
      return 0
    fi
    sleep 0.2
  done
  echo 'Gateway worker turnover stalled; restoring the previous pool before teardown' >&2
  docker exec "$gateway" sh -ceu '
    pool=/etc/nginx/conf.d/sentinel-pool.conf
    mv "$pool.previous" "$pool"
    nginx -t
    nginx -s reload
  ' || echo 'Gateway did not accept its previous pool' >&2
  return 1
}

rehearse_pool_replacement() {
  local binding base retired gateway ingress_start ingress_end
  local -a ingress_ids
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  base="http://$binding"
  pool_endpoints >"$out/pool-members-before.txt"
  retired=$(awk 'NR == 1 { print $1 }' "$out/pool-members-before.txt")
  [[ "$retired" =~ ^[0-9a-f]{64}$ ]]
  mapfile -t ingress_ids < <(awk '$1 == "edge" || $1 == "gateway" { print $2 }' "$out/pool-restored.txt")
  [[ "${#ingress_ids[@]}" == 2 ]]
  gateway=$(awk '$1 == "gateway" { print $2 }' "$out/pool-restored.txt")
  ingress_start=$(docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' "${ingress_ids[@]}")
  sleep 2
  if [[ "$transition_partner" == submit ]]; then
    python3 scripts/continuity-journey.py "$base" begin-lost-retry "$out/.retry-state"
    sleep 1
  fi
  python3 scripts/continuity-journey.py "$base" observe-replacement "$out/.pool-receipt" "$transition_partner" >"$out/pool-transition-samples.txt" &
  replacement_observer_pid=$!
  for _ in {1..50}; do
    if [[ -f "$out/pool-transition-samples.txt" && "$(wc -l <"$out/pool-transition-samples.txt")" -gt 0 ]]; then
      break
    fi
    kill -0 "$replacement_observer_pid" 2>/dev/null || break
    sleep 0.1
  done
  # Require both requests in the first batch before changing membership.
  python3 - "$out/pool-transition-samples.txt" "$transition_partner" <<'PY'
import json
import sys

with open(sys.argv[1]) as samples:
    batch, pair = json.loads(samples.readline())
if (batch != 1 or len(pair) != 2 or {sample[4] for sample in pair} != {sys.argv[2], "synthetic_api"}
        or any(sample[2] != "ok" or sample[3] == "-" for sample in pair)):
    sys.exit("Replacement observer did not start with both journeys healthy")
PY

  # Start the new Sentinel while both old addresses are allocated. This
  # models a rolling replacement and avoids relying on the IP allocator.
  mark_pool_transition scale_start
  MIRAGE_RATE_LIMIT=2 MIRAGE_RATE_WINDOW_SECONDS=10 \
    docker compose up -d --no-deps --no-recreate --no-build --pull never --wait --wait-timeout 45 --scale sentinel=3 sentinel
  mark_pool_transition scale_end
  pool_endpoints >"$out/pool-members-overlap.txt"
  verify_ids "$out/pool-overlap.txt" 3
  python3 - "$out" "$retired" <<'PY'
import ipaddress
import re
import sys
from pathlib import Path

root, retired = Path(sys.argv[1]), sys.argv[2]


def inventory(phase, count):
    items = [line.split() for line in (root / f"pool-members-{phase}.txt").read_text().splitlines()]
    members = dict(items)
    addresses = {ipaddress.IPv4Address(value) for value in members.values()}
    if (len(items) != count or len(members) != count or len(addresses) != count
            or not all(re.fullmatch(r"[0-9a-f]{64}", key) for key in members)
            or not all(address.is_private and not (address.is_loopback or address.is_link_local or address.is_unspecified)
                       for address in addresses)):
        sys.exit(f"Invalid Sentinel endpoint inventory during {phase}")
    return members


before = inventory("before", 2)
overlap = inventory("overlap", 3)
if not before.items() <= overlap.items() or retired not in before:
    sys.exit("Existing Sentinel membership changed while adding the replacement")
replacement, = overlap.keys() - before.keys()
print(f"Validated planned replacement of Sentinel {retired} at {before[retired]} with {replacement} at {overlap[replacement]}")
(root / "pool-drain.conf").write_text("".join(f"server {address}:8080;\n"
    for key, address in overlap.items() if key != retired))
PY
  MIRAGE_REPLAY_EXPECTED_BUILD="$source_hash" python3 scripts/rate-journey-replay.py verify-overlap "$out/pool-members-overlap.txt"
  mark_pool_transition drain_start
  reload_gateway_pool "$gateway" "$out/pool-drain.conf" "$out/pool-workers-drain.txt"
  if ! python3 scripts/rate-journey-replay.py verify-drain "$out" "$retired" "$transition_partner"; then
    reload_gateway_pool "$gateway" deploy/nginx/sentinel-pool.conf.template "$out/pool-workers-rollback.txt"
    return 1
  fi
  mark_pool_transition drain_end
  mark_pool_transition retire_start
  docker stop --time 2 "$retired" >/dev/null
  # Keep the stopped endpoint in place for one observation interval before
  # removing it. This captures the retirement stage even on a fast Docker host.
  sleep 1
  docker rm "$retired" >/dev/null
  mark_pool_transition retire_end
  pool_endpoints >"$out/pool-members-after.txt"
  diff -u <(awk -v retired="$retired" '$1 != retired' "$out/pool-members-overlap.txt") "$out/pool-members-after.txt"
  mark_pool_transition restore_start
  docker exec "$gateway" nslookup -type=A sentinel 127.0.0.11 |
    awk '$1 == "Address:" && $2 !~ /:/ {print $2}' | sort >"$out/pool-restored-dns.txt"
  diff -u <(awk '{print $2}' "$out/pool-members-after.txt" | sort) "$out/pool-restored-dns.txt"
  reload_gateway_pool "$gateway" deploy/nginx/sentinel-pool.conf.template "$out/pool-workers-restore.txt"
  sleep 1
  mark_pool_transition restore_end
  sleep 15
  kill -TERM "$replacement_observer_pid"
  wait "$replacement_observer_pid"
  replacement_observer_pid=
  docker logs --tail 512 "$gateway" 2>/dev/null |
    python3 scripts/continuity-journey.py verify-replacement "$out" "$transition_partner"
  verify_ids "$out/pool-replaced.txt" 2
  diff -u <(awk '$1 != "sentinel"' "$out/pool-restored.txt") <(awk '$1 != "sentinel"' "$out/pool-replaced.txt")
  python3 scripts/continuity-journey.py "$base" verify-references "$out/.pool-receipt"
  if [[ "$transition_partner" == submit ]]; then
    python3 scripts/continuity-journey.py "$base" verify-transition-receipts "$out"
    unlink "$out/.transition-receipts"
    python3 scripts/continuity-journey.py "$base" recover-lost-retry "$out/.retry-state" >"$out/pool-retry-attempts.txt"
    docker logs --tail 512 "$gateway" 2>/dev/null |
      python3 scripts/continuity-journey.py verify-retry-audit "$out"
    unlink "$out/.retry-state"
  fi
  unlink "$out/.pool-receipt"
  sleep 2
  MIRAGE_REPLAY_EXPECTED_BUILD="$source_hash" MIRAGE_REPLAY_EXPECTED_MEMBERS="$out/pool-members-after.txt" \
    python3 scripts/rate-journey-replay.py "$base" off 2
  ingress_end=$(docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' "${ingress_ids[@]}")
  printf 'before\n%s\nafter\n%s\n' "$ingress_start" "$ingress_end" >"$out/pool-ingress.txt"
  [[ "$ingress_start" == "$ingress_end" ]]
  echo 'PASS planned Sentinel drain and DNS restoration completed under the same edge budget without restarting ingress'
}

rehearse_two_clients() {
  local edge image platform phase start client label address result first_pid second_pid capacity_network
  local -A peers
  edge=$(awk '$1 == "edge" { print $2 }' "$out/capacity-images.txt")
  image=$(awk '$1 == "edge" { print $3 }' "$out/capacity-images.txt")
  [[ "$edge" =~ ^[0-9a-f]{64}$ && "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
  platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')
  [[ "$platform" =~ ^linux/[a-z0-9]+$ ]]
  GOOS=linux GOARCH="${platform#linux/}" CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local \
    go build -trimpath -o "$out/.capacity-peer" scripts/capacity-peer.go
  chmod 755 "$out/.capacity-peer"
  capacity_network=$(docker network create --internal --label "mirage.capacity.project=$project" "$project-capacity")
  [[ "$(docker network inspect --format '{{.Internal}} {{index .Labels "mirage.capacity.project"}}' "$capacity_network")" == "true $project" ]]
  docker network connect --alias edge "$capacity_network" "$edge"
  for label in a b; do
    client=$(docker run -d --pull never --network "$capacity_network" --label "mirage.capacity.project=$project" \
      --read-only --user 65534:65534 --cap-drop ALL --security-opt no-new-privileges \
      --pids-limit 32 --memory 32m --cpus 0.25 \
      --mount "type=bind,source=$out/.capacity-peer,target=/mirage-capacity-peer,readonly" \
      --entrypoint /bin/sh "$image" -ceu 'sleep 120')
    [[ "$client" =~ ^[0-9a-f]{64}$ ]]
    peers[$label]=$client
    address=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' "$client")
    [[ "$address" =~ ^[0-9.]+$ ]]
    printf '%s %s %s\n' "$label" "$client" "$address" >>"$out/capacity-peers.txt"
  done
  for phase in below over recovery; do
    sleep 1
    start=$(python3 -c 'import time; print(time.time_ns() // 1_000_000 + 1200)')
    docker exec "${peers[a]}" /mirage-capacity-peer "$phase" a "$start" >"$out/capacity-$phase-peer-a.jsonl" &
    first_pid=$!
    docker exec "${peers[b]}" /mirage-capacity-peer "$phase" b "$start" >"$out/capacity-$phase-peer-b.jsonl" &
    second_pid=$!
    result=0
    wait "$first_pid" || result=1
    wait "$second_pid" || result=1
    [[ "$result" -eq 0 ]]
  done
  python3 scripts/rate-journey-replay.py capacity-peers "$out"
}

rehearse_capacity() {
  local binding
  MIRAGE_EDGE_RATE_DRY_RUN=off MIRAGE_EDGE_GLOBAL_RATE_RPS=12 MIRAGE_EDGE_GLOBAL_BURST=4 \
    docker compose up -d --no-deps --force-recreate --no-build --pull never --wait --wait-timeout 45 edge
  verify_ids "$out/capacity-images.txt" 2
  diff -u <(awk '$1 != "edge"' "$out/pool-replaced.txt" | sort) \
    <(awk '$1 != "edge"' "$out/capacity-images.txt" | sort)
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  python3 scripts/rate-journey-replay.py capacity "http://$binding" "$out"
  rehearse_two_clients
}

require_private_rejection() {
  local source=$1 target=$2 path=$3 kind=$4 response
  # Use one process in the source container, including under the decoy PID cap.
  response=$(docker compose exec -T "$source" nc -w 3 "$target" 8080 \
    < <(printf 'GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' "$path"))
  printf '%s\n' "$response" | head -n 1 | tr -d '\r' | grep -Eq '^HTTP/1\.[01] 403( |$)'
  printf 'PASS private access boundary %s returned 403\n' "$kind"
}

rehearse_outage_parity() {
  local binding sentinel receipt="$out/.pool-receipt"
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  require_private_rejection gateway backend / origin_without_gateway_credential
  require_private_rejection gateway sentinel /metrics metrics_without_gateway_credential
  require_private_rejection labyrinth gateway / core_from_labyrinth
  python3 scripts/continuity-journey.py "http://$binding" save-receipt "$receipt"

  sentinel=$(awk '$1 == "sentinel" {print $2}' "$out/before.txt")
  [[ "$sentinel" =~ ^[0-9a-f]{64}$ ]]
  paused_sentinel=$sentinel
  docker pause "$sentinel" >/dev/null
  [[ "$(docker inspect --format '{{.State.Paused}}' "$sentinel")" == true ]]
  python3 scripts/continuity-journey.py "http://$binding" verify-outage-policy fail_closed | tee "$out/continuity-paused.txt"
  docker compose logs --no-color --no-log-prefix --tail 256 gateway 2>/dev/null |
    python3 scripts/continuity-journey.py verify-outage-audit "$out/continuity-paused.txt"
  docker unpause "$sentinel" >/dev/null
  paused_sentinel=
  verify_ids "$out/continuity-before-degraded.txt"
  diff -u "$out/before.txt" "$out/continuity-before-degraded.txt"
  python3 scripts/continuity-journey.py "http://$binding" verify-references "$receipt"

  MIRAGE_OUTAGE_POLICY=degraded docker compose up -d --no-deps --force-recreate --no-build --pull never \
    --wait --wait-timeout 45 gateway edge
  verify_ids "$out/continuity-degraded.txt"
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  python3 scripts/continuity-journey.py "http://$binding" verify-references "$receipt"
  docker stop --time 2 "$sentinel" >/dev/null
  python3 scripts/continuity-journey.py "http://$binding" verify-outage-policy degraded | tee "$out/continuity-unavailable.txt"
  docker compose logs --no-color --no-log-prefix --tail 256 gateway 2>/dev/null |
    python3 scripts/continuity-journey.py verify-outage-audit "$out/continuity-unavailable.txt"
  docker compose start --wait --wait-timeout 45 sentinel
  docker compose up -d --no-deps --force-recreate --no-build --pull never --wait --wait-timeout 45 gateway edge
  bash scripts/verify-local-posture.sh
  binding=$(docker compose port edge 8080)
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]]
  python3 scripts/continuity-journey.py "http://$binding" verify-references "$receipt"
  unlink "$receipt"
  verify_ids "$out/after.txt"
  diff -u <(awk '$1 == "backend" || $1 == "labyrinth" || $1 == "sentinel"' "$out/before.txt") \
    <(awk '$1 == "backend" || $1 == "labyrinth" || $1 == "sentinel"' "$out/after.txt")
}

docker compose up -d --no-build --pull never --wait --wait-timeout 45 >"$out/integration.txt" 2>&1
verify_ids "$out/before.txt"
if [[ "$profile" == continuity ]]; then
  rehearse_outage_parity >>"$out/integration.txt" 2>&1
  echo 'PASS tested exact candidate images through isolated private boundaries and outage posture recovery' >&2
  exit 0
fi
if [[ "$profile" == peers ]]; then
  MIRAGE_EDGE_RATE_DRY_RUN=off MIRAGE_EDGE_GLOBAL_RATE_RPS=12 MIRAGE_EDGE_GLOBAL_BURST=4 \
    MIRAGE_RATE_LIMIT=2 MIRAGE_RATE_WINDOW_SECONDS=10 \
    docker compose up -d --no-deps --force-recreate --no-build --pull never --wait --wait-timeout 45 \
    --scale sentinel=2 sentinel gateway edge >>"$out/integration.txt" 2>&1
  verify_ids "$out/capacity-images.txt" 2
  pool_endpoints >"$out/pool-members-after.txt"
  rehearse_two_clients >>"$out/integration.txt" 2>&1
  verify_ids "$out/after.txt" 2
  diff -u <(sort "$out/capacity-images.txt") <(sort "$out/after.txt")
  echo 'PASS tested exact candidate images through isolated two-client calibration' >&2
  exit 0
fi
bash scripts/policy-rollback-smoke.sh >>"$out/integration.txt" 2>&1
replay_rate_phase on >>"$out/integration.txt" 2>&1
replay_rate_phase off >>"$out/integration.txt" 2>&1
replay_rate_phase off 2 >>"$out/integration.txt" 2>&1
rehearse_pool_loss >>"$out/integration.txt" 2>&1
rehearse_pool_replacement >>"$out/integration.txt" 2>&1
if [[ "$transition_partner" == submit ]]; then
  rehearse_capacity >>"$out/integration.txt" 2>&1
fi
docker compose up -d --no-deps --force-recreate --no-build --pull never --wait --wait-timeout 45 --scale sentinel=1 sentinel gateway edge >>"$out/integration.txt" 2>&1
bash scripts/verify-local-posture.sh >>"$out/integration.txt" 2>&1
verify_ids "$out/after.txt"
echo 'PASS tested exact candidate images through isolated rollback, Labyrinth, rate calibration, and pool recovery' >&2
