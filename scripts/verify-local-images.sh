#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/running-images.sh
source scripts/lib/smoke-state.sh
source scripts/lib/review-snapshot.sh
[[ $# -eq 1 ]] || { echo 'Usage: bash scripts/verify-local-images.sh <trusted local review package>' >&2; exit 2; }
bundle=$(realpath -e -- "$1")
source="$bundle/source"
mirage_verify_review_snapshot "$bundle"
mirage_smoke_acquire
trap mirage_smoke_release EXIT
[[ ! -e "$MIRAGE_SMOKE_BACKUP" && ! -e "$MIRAGE_SMOKE_MODE" && ! -e "$MIRAGE_SMOKE_SCOPE" ]] ||
  { echo 'Complete pending recovery before verifying images.' >&2; exit 1; }
before=$(mirage_running_images)
umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/mirage-layer-proof.XXXXXXXX")
trap 'result=$?; if [[ "$result" -ne 0 ]]; then echo "Incomplete image proof: $out" >&2; fi; mirage_smoke_release || exit 1' EXIT
manifest=$(sha256sum "$bundle/SOURCE-SHA256SUMS")
printf 'source_manifest_sha256=%s\n' "${manifest%% *}" >"$out/scope.txt"
printf '%s\n' 'scope=local immutable Docker image layers and startup config' >>"$out/scope.txt"
docker buildx version >>"$out/scope.txt"

while read -r service container image; do
  case "$service" in
    backend) binary=demo-service; dockerfile=Dockerfile.demo ;;
    sentinel) binary=sentinel; dockerfile=Dockerfile ;;
    *) continue ;;
  esac
  recorded_image=$(awk -v service="$service" '$1 == service {print $3}' "$bundle/images/services.txt")
  [[ "$recorded_image" == "$image" ]] || { echo "$service image differs from the review capture." >&2; exit 1; }
  platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}' "$image")
  # The default Docker driver imports its result as an untagged local image.
  docker buildx build --builder default --progress plain --platform "$platform" --network none --no-cache --pull=false \
    --iidfile "$out/$service-rebuilt.id" -f "$source/$dockerfile" "$source" >"$out/$service-build.txt" 2>&1
  rebuilt=$(<"$out/$service-rebuilt.id")
  [[ "$rebuilt" =~ ^sha256:[0-9a-f]{64}$ ]]
  docker image save -o "$out/$service-observed.tar" "$image"
  docker image save -o "$out/$service-rebuilt.tar" "$rebuilt"
  python3 scripts/compare-local-image-archives.py "$out/$service-observed.tar" "$image" \
    "$out/$service-rebuilt.tar" "$rebuilt" "$binary" >"$out/$service-comparison.json"
  printf 'PASS %s base layers, startup config and executable metadata match\n' "$service" >&2
done <<< "$before"

mirage_verify_review_snapshot "$bundle"
[[ "$(mirage_running_images)" == "$before" ]] || { echo 'Running Compose services changed during verification.' >&2; exit 1; }
(
  cd "$out"
  sha256sum scope.txt ./*.id ./*.json ./*.tar ./*-build.txt >SHA256SUMS
  sha256sum --quiet -c SHA256SUMS
)
printf '%s\n' "$out"
