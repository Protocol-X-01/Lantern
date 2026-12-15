#!/usr/bin/env bash

# Print the running container and image configuration ID for every service.
# Never inspect environment variables, mounts, or other container metadata.
mirage_running_images() {
  local sentinel_replicas=${1:-1} service expected containers container image running
  local -a ids
  for service in backend edge gateway labyrinth sentinel; do
    expected=1
    [[ "$service" != sentinel ]] || expected=$sentinel_replicas
    containers=$(docker compose ps --status running -q "$service") || return 1
    [[ -n "$containers" ]] || return 1
    mapfile -t ids <<<"$containers"
    if [[ "${#ids[@]}" != "$expected" ]]; then
      echo "Expected $expected running Compose containers for $service" >&2
      return 1
    fi
    for container in "${ids[@]}"; do
      [[ "$container" =~ ^[0-9a-f]{64}$ ]] || return 1
      read -r image running < <(docker inspect --format '{{.Image}} {{.State.Running}}' "$container") || return 1
      if [[ ! "$image" =~ ^sha256:[0-9a-f]{64}$ || "$running" != true ]]; then
        echo "Could not establish a running image ID for $service" >&2
        return 1
      fi
      printf '%s %s %s\n' "$service" "$container" "$image"
    done
  done
}
