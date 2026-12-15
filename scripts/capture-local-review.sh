#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd -P)
source scripts/lib/running-images.sh
source scripts/lib/smoke-state.sh

[[ $# -eq 0 ]] || { echo 'Usage: bash scripts/capture-local-review.sh' >&2; exit 2; }
for tool in docker git go python3 syft gitleaks sha256sum; do
  command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 2; }
done
mirage_smoke_acquire
trap mirage_smoke_release EXIT
if [[ -e "$MIRAGE_SMOKE_BACKUP" || -e "$MIRAGE_SMOKE_MODE" || -e "$MIRAGE_SMOKE_SCOPE" ]]; then
  echo 'Complete pending smoke recovery before capturing review evidence.' >&2
  exit 1
fi

source_paths() {
  git ls-files -z --cached --others --exclude-standard -- \
    .dockerignore .env.example .gitattributes .github/ .gitignore .gitleaks.toml \
    CONTRIBUTING.md Dockerfile Dockerfile.demo LICENSE README.md SECURITY.md \
    cmd/ compose.yaml decoy/ deploy/ docs/ go.mod go.sum internal/ scripts/ |
    LC_ALL=C sort -zu
}

umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/mirage-local-review.XXXXXXXX")
trap 'result=$?; if [[ "$result" -ne 0 ]]; then echo "Incomplete local review capture: $out" >&2; fi; mirage_smoke_release || exit 1' EXIT
mkdir "$out/source"
source_paths > "$out/source-files.nul"
[[ -s "$out/source-files.nul" ]]
while IFS= read -r -d '' file; do
  [[ "$file" =~ ^[A-Za-z0-9._/-]+$ && -f "$file" && ! -L "$file" &&
     "$(realpath -e -- "$file")" == "$root/$file" ]] || {
    echo "Refused non-regular or unsafe source path: $file" >&2
    exit 1
  }
  case "$file" in
    .env.example) ;;
    .env*|*/.env*) echo "Refused local environment file: $file" >&2; exit 1 ;;
  esac
  cp -p --parents -- "$file" "$out/source/"
done < "$out/source-files.nul"
(
  cd "$out/source"
  xargs -0 -r sha256sum -- < ../source-files.nul
) > "$out/SOURCE-SHA256SUMS"

before=$(mirage_running_images)
{
  printf '%s\n' 'scope=local source snapshot and observed running Compose images' \
    'source_build_attestation=absent' 'external_review=unverified'
  printf 'captured_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'source_manifest_sha256=%s\n' "$(sha256sum "$out/SOURCE-SHA256SUMS" | cut -d ' ' -f 1)"
} > "$out/scope.txt"

gitleaks detect --no-git --redact --config "$out/source/.gitleaks.toml" \
  --source "$out/source" > "$out/secret-scan.txt" 2>&1
(
  cd "$out/source"
  export GOWORK=off GOTOOLCHAIN=local GOPROXY=off PYTHONDONTWRITEBYTECODE=1
  go version
  go mod verify
  go test -race ./...
  go vet ./...
  for script in scripts/*.sh scripts/lib/*.sh; do bash -n "$script"; done
  sh -n deploy/nginx/05-validate-secrets.sh
  python3 scripts/continuity-journey-test.py
  bash scripts/smoke-state-test.sh
) > "$out/static-checks.txt" 2>&1
bash scripts/verify-local-posture.sh > "$out/restored-posture.txt" 2>&1
bash scripts/ci-proof-record.sh local-review > "$out/runtime-proof.txt"
inventory=$(TMPDIR="$out" bash scripts/local-image-inventory.sh)
mv -- "$inventory" "$out/images"

source_paths | cmp - "$out/source-files.nul"
sha256sum --quiet -c "$out/SOURCE-SHA256SUMS"
[[ "$(mirage_running_images)" == "$before" ]] || {
  echo 'Running Compose services changed during review capture.' >&2
  exit 1
}
(
  cd "$out"
  find . -type f ! -path './SHA256SUMS' -print0 | LC_ALL=C sort -z |
    xargs -0 -r sha256sum -- > SHA256SUMS
  sha256sum --quiet -c SHA256SUMS
)
printf '%s\n' "$out"
