#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/review-snapshot.sh
source scripts/lib/running-images.sh
source scripts/lib/smoke-state.sh
[[ $# -eq 1 ]] || { echo 'Usage: bash scripts/verify-reproducible-builds.sh <trusted local review package>' >&2; exit 2; }
bundle=$(realpath -e -- "$1")
mirage_verify_review_snapshot "$bundle"
mirage_smoke_acquire
trap mirage_smoke_release EXIT
[[ ! -e "$MIRAGE_SMOKE_BACKUP" && ! -e "$MIRAGE_SMOKE_MODE" && ! -e "$MIRAGE_SMOKE_SCOPE" ]] ||
  { echo 'Complete pending recovery before building the candidate.' >&2; exit 1; }
before=$(mirage_running_images)
platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')
[[ "$platform" =~ ^linux/[a-z0-9_]+$ ]]

umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/mirage-reproducible-build.XXXXXXXX")
trap 'result=$?; if [[ "$result" -ne 0 ]]; then echo "Incomplete reproducible build proof: $out" >&2; fi; mirage_smoke_release || exit 1' EXIT
manifest=$(sha256sum "$bundle/SOURCE-SHA256SUMS")
printf 'source_manifest_sha256=%s\nplatform=%s\nsource_date_epoch=0\n' "${manifest%% *}" "$platform" >"$out/scope.txt"
printf '%s\n' 'scope=two untagged no-cache builds per application image using the same local builder' >>"$out/scope.txt"
docker buildx version >>"$out/scope.txt"
printf '%s\n' 'service first_image_config_id second_image_config_id' >"$out/results.txt"

for service in sentinel backend; do
  case "$service" in
    sentinel) dockerfile=Dockerfile; binary=sentinel ;;
    backend) dockerfile=Dockerfile.demo; binary=demo-service ;;
  esac
  for attempt in 1 2; do
    docker buildx build --builder default --progress plain --platform "$platform" --network none \
      --no-cache --pull=false --build-arg SOURCE_DATE_EPOCH=0 --iidfile "$out/$service-$attempt.id" \
      -f "$bundle/source/$dockerfile" "$bundle/source" >"$out/$service-$attempt.log" 2>&1
  done
  first=$(<"$out/$service-1.id")
  second=$(<"$out/$service-2.id")
  [[ "$first" =~ ^sha256:[0-9a-f]{64}$ && "$second" =~ ^sha256:[0-9a-f]{64}$ ]]
  printf '%s %s %s\n' "$service" "$first" "$second" >>"$out/results.txt"
  [[ "$first" == "$second" ]] || { echo "$service rebuilt with different image config IDs" >&2; exit 1; }
  created=$(docker image inspect --format '{{.Created}}' "$first")
  [[ "$created" == 1970-01-01T00:00:00Z ]] || { echo "$service image creation time was not normalized" >&2; exit 1; }
  docker image save -o "$out/$service.tar" "$first"
  PYTHONDONTWRITEBYTECODE=1 python3 - "$out/$service.tar" "$first" "$binary" <<'PY'
from importlib import util
import sys

spec = util.spec_from_file_location("image_archive", "scripts/compare-local-image-archives.py")
archive = util.module_from_spec(spec)
spec.loader.exec_module(archive)
_, layer = archive.validate_archive(sys.argv[1], sys.argv[2])
_, mtime = archive.app_file(layer, sys.argv[3])
if mtime != 0:
    sys.exit("Application executable timestamp was not normalized")
PY
  printf 'PASS %s local image ID reproduced across independent no-cache builds\n' "$service" >&2
done

mirage_verify_review_snapshot "$bundle"
[[ "$(mirage_running_images)" == "$before" ]] || { echo 'Running Compose services changed during verification.' >&2; exit 1; }
(
  cd "$out"
  sha256sum scope.txt results.txt ./*.id ./*.log ./*.tar >SHA256SUMS
  sha256sum --quiet -c SHA256SUMS
)
printf '%s\n' "$out"
