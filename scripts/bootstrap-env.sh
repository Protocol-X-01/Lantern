#!/usr/bin/env bash
set -euo pipefail

# Generate a private .env from .env.example with four independent 256-bit secrets.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXAMPLE_FILE="$ROOT_DIR/.env.example"
TARGET_FILE="${MIRAGE_ENV_FILE:-$ROOT_DIR/.env}"
FORCE=0

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -h|--help)
      echo "Usage: $0 [--force]"
      echo "Creates .env from .env.example with random 32-byte hex credentials."
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "$EXAMPLE_FILE" ]]; then
  echo "Missing $EXAMPLE_FILE" >&2
  exit 1
fi

if [[ -e "$TARGET_FILE" && "$FORCE" -ne 1 ]]; then
  echo "$TARGET_FILE already exists (pass --force to overwrite)." >&2
  exit 1
fi

command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }

umask 077
tmp_file="$(mktemp "${TARGET_FILE}.tmp.XXXXXX")"
trap 'rm -f "$tmp_file"' EXIT

hmac_key="$(openssl rand -hex 32)"
gateway_tok="$(openssl rand -hex 32)"
ingress_tok="$(openssl rand -hex 32)"
labyrinth_tok="$(openssl rand -hex 32)"

sed   -e "s/replace-with-at-least-32-random-characters/${hmac_key}/"   -e "s/replace-with-a-separate-random-gateway-credential-of-at-least-32-characters/${gateway_tok}/"   -e "s/replace-with-a-separate-random-ingress-credential-of-at-least-32-characters/${ingress_tok}/"   -e "s/replace-with-a-separate-random-labyrinth-credential-of-at-least-32-characters/${labyrinth_tok}/"   "$EXAMPLE_FILE" >"$tmp_file"

chmod 600 "$tmp_file"
mv "$tmp_file" "$TARGET_FILE"
echo "Created $TARGET_FILE with 4 independent 256-bit credentials (mode 600)."
