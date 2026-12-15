#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/running-images.sh
source scripts/lib/smoke-state.sh
source scripts/lib/review-snapshot.sh
[[ $# -eq 1 ]] || { echo 'Usage: bash scripts/verify-local-binaries.sh <trusted local review package>' >&2; exit 2; }
bundle=$(realpath -e -- "$1")
source="$bundle/source"

mirage_verify_review_snapshot "$bundle"
mirage_smoke_acquire
trap mirage_smoke_release EXIT
[[ ! -e "$MIRAGE_SMOKE_BACKUP" && ! -e "$MIRAGE_SMOKE_MODE" && ! -e "$MIRAGE_SMOKE_SCOPE" ]] ||
  { echo 'Complete pending recovery before verifying binaries.' >&2; exit 1; }
before=$(mirage_running_images)
umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/mirage-binary-proof.XXXXXXXX")
trap 'result=$?; if [[ "$result" -ne 0 ]]; then echo "Incomplete binary proof: $out" >&2; fi; mirage_smoke_release || exit 1' EXIT
manifest=$(sha256sum "$bundle/SOURCE-SHA256SUMS")
printf 'source_manifest_sha256=%s\n' "${manifest%% *}" >"$out/scope.txt"
printf '%s\n' 'scope=rebuilt executable content versus running container file' >>"$out/scope.txt"
docker buildx version >>"$out/scope.txt"
printf '%s\n' 'service container_id image_config_id platform rebuilt_sha256 observed_sha256' >"$out/binaries.txt"

while read -r service container image; do
  case "$service" in
    backend) binary=demo-service; dockerfile=Dockerfile.demo ;;
    sentinel) binary=sentinel; dockerfile=Dockerfile ;;
    *) continue ;;
  esac
  recorded_image=$(awk -v service="$service" '$1 == service {print $3}' "$bundle/images/services.txt")
  [[ "$recorded_image" == "$image" ]] || { echo "$service image differs from the review capture." >&2; exit 1; }
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}' "$image")
  docker buildx build --builder default --progress plain --platform "$platform" --network none --no-cache --pull=false \
    --output "type=local,dest=$out/$service" -f "$source/$dockerfile" "$source" >"$out/$service-build.txt" 2>&1
  [[ -s "$out/$service/$binary" && ! -L "$out/$service/$binary" ]]
  rebuilt=$(sha256sum "$out/$service/$binary")
  observed=$(docker cp "$container:/$binary" - | tar -xOf - -- "$binary" | sha256sum)
  printf '%s %s %s %s %s %s\n' "$service" "$container" "$image" "$platform" "${rebuilt%% *}" "${observed%% *}" >>"$out/binaries.txt"
  [[ "${rebuilt%% *}" == "${observed%% *}" ]] || { echo "$service executable did not match." >&2; exit 1; }
  printf 'PASS %s rebuilt executable matches the running container file\n' "$service" >&2
done <<< "$before"

mirage_verify_review_snapshot "$bundle"
[[ "$(mirage_running_images)" == "$before" ]] || { echo 'Running Compose services changed during verification.' >&2; exit 1; }
(
  cd "$out"
  sha256sum scope.txt binaries.txt backend-build.txt sentinel-build.txt backend/demo-service sentinel/sentinel >SHA256SUMS
  sha256sum --quiet -c SHA256SUMS
)
printf '%s\n' "$out"
