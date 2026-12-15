#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/running-images.sh

fail() { printf 'Local posture check failed: %s\n' "$1" >&2; exit 1; }

[[ $# -eq 0 ]] || fail 'run without arguments against the local Compose demo'
[[ -f .env && "$(stat -c '%a' .env)" == 600 ]] || fail 'expected a mode-0600 .env'
docker compose config --quiet
before=$(mirage_running_images)

port=''
while read -r service container _; do
  network_mode=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$container")
  [[ "$network_mode" != host ]] || fail "$service uses host networking"
  bindings=$(docker inspect --format '{{range $target, $bindings := .NetworkSettings.Ports}}{{range $bindings}}{{printf "%s %s %s\n" $target .HostIp .HostPort}}{{end}}{{end}}' "$container")
  if [[ "$service" == edge ]]; then
    [[ "$bindings" =~ ^8080/tcp\ 127\.0\.0\.1\ ([0-9]{1,5})$ ]] ||
      fail 'edge must publish exactly one TCP binding on IPv4 loopback'
    port=${BASH_REMATCH[1]}
    (( 10#$port >= 1 && 10#$port <= 65535 )) || fail 'edge port out of range'
  else
    [[ -z "$bindings" ]] || fail "$service has a published port"
  fi
  if [[ "$service" == sentinel ]]; then
    [[ "$(docker inspect --format '{{.State.Health.Status}}' "$container")" == healthy ]] ||
      fail 'Sentinel is unhealthy'
  fi
done <<< "$before"

labyrinth=$(awk '$1 == "labyrinth" {print $2}' <<< "$before")
gateway=$(awk '$1 == "gateway" {print $2}' <<< "$before")
decoy_network=$(docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$labyrinth")
[[ "$decoy_network" =~ ^[a-zA-Z0-9_.-]+$ ]] || fail 'Labyrinth must join exactly one network'
[[ "$(docker network inspect --format '{{.Internal}} {{index .Labels "com.docker.compose.network"}}' "$decoy_network")" == "true deception_origin" ]] ||
  fail 'Labyrinth network is not the internal deception network'
decoy_members=$(docker network inspect --format '{{range $id, $_ := .Containers}}{{println $id}}{{end}}' "$decoy_network" | awk 'NF' | LC_ALL=C sort)
expected_members=$(printf '%s\n' "$labyrinth" "$gateway" | LC_ALL=C sort)
[[ "$decoy_members" == "$expected_members" ]] || fail 'unexpected member of the Labyrinth network'
docker compose exec -T labyrinth sh -ceu '
  awk "NR > 1 && \$2 == \"00000000\" { exit 1 }" /proc/net/route
  if [ -r /proc/net/ipv6_route ]; then
    awk "\$1 == \"00000000000000000000000000000000\" && \$2 == \"00\" && \$10 != \"lo\" { exit 1 }" /proc/net/ipv6_route
  fi
' || fail 'Labyrinth has a non-loopback default route or route metadata could not be read'
docker compose exec -T labyrinth sh -ceu '[ -n "${MIRAGE_LABYRINTH_TOKEN:-}" ] && [ -z "${MIRAGE_GATEWAY_TOKEN+x}${MIRAGE_INGRESS_TOKEN+x}${MIRAGE_HMAC_KEY+x}" ]' ||
  fail 'Labyrinth credential environment is not isolated'
docker compose exec -T gateway sh -ceu '
  page=$(wget -T 3 -q -O - --header="X-Mirage-Gateway-Key: $MIRAGE_LABYRINTH_TOKEN" http://labyrinth:8080/)
  printf "%s\n" "$page" | grep -Fq "Internal service directory"
  if rejected=$(wget -T 3 -S -O /dev/null --header="X-Mirage-Gateway-Key: $MIRAGE_GATEWAY_TOKEN" http://labyrinth:8080/ 2>&1); then
    exit 1
  fi
  printf "%s\n" "$rejected" | grep -Eq "HTTP/1\\.[01] 403( |$)"
' || fail 'Labyrinth did not accept its own credential and reject the protected-side credential'
printf '%s\n' 'PASS Labyrinth internal network, route metadata, and separate credential'

docker compose exec -T edge nginx -t >/dev/null
docker compose exec -T gateway nginx -t >/dev/null
docker compose exec -T edge grep -Fqx 'limit_req_dry_run on;' /etc/nginx/conf.d/rate-policy.conf ||
  fail 'edge request limiting is not in dry-run'
docker compose exec -T gateway grep -Fqx 'include /etc/nginx/outage/fail_closed.conf;' /etc/nginx/conf.d/outage-policy.conf ||
  fail 'gateway outage policy is not fail-closed'

base="http://127.0.0.1:$port"
response=$(curl --noproxy '*' -fsSi --max-time 5 "$base/")
response=${response//$'\r'/}
grep -Eq '^HTTP/1\.[01] 200( |$)' <<< "$response" || fail 'protected route did not return HTTP 200'
grep -Fq 'Protected demo service' <<< "$response" || fail 'protected origin content is absent'
grep -Eiq '^X-Mirage-Request-ID: [A-Za-z0-9._-]{1,128}$' <<< "$response" || fail 'edge request ID is absent'
code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 5 "$base/metrics")
[[ "$code" == 404 ]] || fail 'public metrics path did not return the expected origin 404'

metrics=$(docker compose exec -T gateway sh -ceu 'wget -q -O - --header="X-Mirage-Gateway-Key: $MIRAGE_GATEWAY_TOKEN" http://sentinel:8080/metrics')
for decision in allow deceive deny; do
  grep -Eq "^mirage_sentinel_policy_decisions_total\{mode=\"shadow\",decision=\"allow\",would_decide=\"$decision\"\} [0-9]+$" <<< "$metrics" ||
    fail 'Sentinel did not expose the expected shadow policy series'
done
[[ "$(mirage_running_images)" == "$before" ]] || fail 'Compose containers changed during inspection'
printf 'PASS local restored posture on %s (loopback, shadow, edge dry-run, fail-closed)\n' "$base"
