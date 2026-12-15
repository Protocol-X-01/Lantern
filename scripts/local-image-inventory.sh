#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ $# -ne 0 ]]; then
  echo "Usage: bash scripts/local-image-inventory.sh" >&2
  exit 2
fi
for tool in docker git syft sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 2; }
done

source scripts/lib/running-images.sh
before=$(mirage_running_images)
umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/mirage-image-inventory.XXXXXXXX")
trap 'echo "Image inventory incomplete: $out" >&2' ERR
printf '%s\n' 'service container_id image_config_id' "$before" > "$out/services.txt"
printf '%s\n' 'check-for-app-update: false' > "$out/scanner.yaml"
{
  printf 'captured_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'checkout_head=%s\n' "$(git rev-parse --verify HEAD 2>/dev/null || printf uncommitted)"
  if [[ -n "$(git status --porcelain)" ]]; then
    printf 'checkout_dirty=yes\n'
  else
    printf 'checkout_dirty=no\n'
  fi
  printf 'scope=local running images only; no source or build attestation\n'
  docker version --format 'docker_server={{.Server.Version}}'
  scanner_digest=$(sha256sum "$(command -v syft)")
  printf 'scanner_sha256=%s\n' "${scanner_digest%% *}"
  syft version
} > "$out/capture.txt"

while read -r image; do
  SYFT_CHECK_FOR_APP_UPDATE=false syft scan --config "$out/scanner.yaml" "docker:$image" \
    --source-name mirage-local-image --source-version "$image" \
    -q -o "spdx-json=$out/${image#sha256:}.spdx.json"
  test -s "$out/${image#sha256:}.spdx.json"
done < <(printf '%s\n' "$before" | awk '{print $3}' | sort -u)

if [[ "$(mirage_running_images)" != "$before" ]]; then
  echo "Compose containers changed during capture. Discard incomplete inventory: $out" >&2
  exit 1
fi
(
  cd "$out"
  sha256sum capture.txt services.txt scanner.yaml ./*.spdx.json > SHA256SUMS
  sha256sum -c SHA256SUMS >&2
)
printf '%s\n' "$out"
