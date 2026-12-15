#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/running-images.sh

if [[ $# -ne 1 || ! "$1" =~ ^[a-z][a-z0-9-]{0,31}$ ]]; then
  echo "Usage: bash scripts/ci-proof-record.sh <suite-name>" >&2
  exit 2
fi

head=$(git rev-parse --verify HEAD 2>/dev/null || printf uncommitted)
worktree=$(git status --porcelain)
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  if [[ "$head" != "${GITHUB_SHA:-}" || ! "$head" =~ ^[0-9a-f]{40}$ ||
        -n "$worktree" || ! "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ ||
        ! "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]; then
    echo "Expected a clean CI checkout at GITHUB_SHA with a valid run and attempt" >&2
    exit 1
  fi
fi

images=$(mirage_running_images)
printf 'suite=%s\nsource_commit=%s\n' "$1" "$head"
if [[ -n "$worktree" ]]; then
  printf '%s\n' 'worktree=dirty'
else
  printf '%s\n' 'worktree=clean'
fi
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  printf 'github_run_id=%s\ngithub_run_attempt=%s\n' "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
fi
printf '%s\n' 'scope=running stack after suite restoration'
printf 'captured_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker version --format 'docker_server={{.Server.Version}}'
compose_version=$(docker compose version --short)
printf 'compose_version=%s\n' "$compose_version"
printf '%s\n' '[deployment_input_sha256]'
# Hash templates from the checkout without rendering or collecting the local .env.
git ls-files -z --cached --others --exclude-standard -- compose.yaml Dockerfile Dockerfile.demo deploy/ decoy/ |
  LC_ALL=C sort -zu | xargs -0 -r sha256sum --
printf '%s\n' '[service container_id image_config_id]' "$images"
