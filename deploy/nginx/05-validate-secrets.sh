#!/bin/sh
set -eu

for name in ${MIRAGE_REQUIRED_SECRETS:-}; do
  value=$(printenv "$name" 2>/dev/null || true)
  case "$value" in
    ""|replace-with-*)
      echo "MIRAGE startup refused: $name is unset or still uses an example placeholder." >&2
      exit 1
      ;;
  esac
  case "$value" in
    *[!A-Za-z0-9_-]*)
      echo "MIRAGE startup refused: $name must use only ASCII letters, digits, underscores, or hyphens." >&2
      exit 1
      ;;
  esac
  if [ "${#value}" -lt 32 ]; then
    echo "MIRAGE startup refused: $name must contain at least 32 characters." >&2
    exit 1
  fi
done

if [ "${MIRAGE_VALIDATE_OUTAGE_POLICY:-}" = "true" ]; then
  # This process holds all three credentials. Keep trust boundaries distinct
  # even if an operator accidentally copies a value between settings.
  # NGINX map string keys ignore case.
  fold_credential() { printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'; }
  labyrinth_credential=$(fold_credential "$MIRAGE_LABYRINTH_TOKEN")
  gateway_credential=$(fold_credential "$MIRAGE_GATEWAY_TOKEN")
  ingress_credential=$(fold_credential "$MIRAGE_INGRESS_TOKEN")
  if [ "$labyrinth_credential" = "$gateway_credential" ] ||
     [ "$labyrinth_credential" = "$ingress_credential" ] ||
     [ "$gateway_credential" = "$ingress_credential" ]; then
    echo "MIRAGE startup refused: gateway, ingress, and Labyrinth credentials must be distinct." >&2
    exit 1
  fi
  unset labyrinth_credential gateway_credential ingress_credential
  case "${MIRAGE_OUTAGE_POLICY:-}" in
    fail_closed|degraded) ;;
    *)
      echo "MIRAGE startup refused: MIRAGE_OUTAGE_POLICY must be fail_closed or degraded." >&2
      exit 1
      ;;
  esac
fi

# The edge templates render these values into NGINX directives. Treat them as
# configuration syntax, not free-form strings, so a malformed environment
# cannot inject an additional directive or silently weaken a rate policy.
validate_positive_integer() {
  name=$1
  maximum=$2
  value=$(printenv "$name" 2>/dev/null || true)
  case "$value" in
    ""|0|0*|*[!0-9]*)
      echo "MIRAGE startup refused: $name must be a canonical positive integer." >&2
      exit 1
      ;;
  esac
  if [ "${#value}" -gt "${#maximum}" ] || { [ "${#value}" -eq "${#maximum}" ] && [ "$value" -gt "$maximum" ]; }; then
    echo "MIRAGE startup refused: $name exceeds its supported local maximum." >&2
    exit 1
  fi
}

if [ "${MIRAGE_VALIDATE_RATE_POLICY:-}" = "true" ]; then
  case "${MIRAGE_EDGE_RATE_DRY_RUN:-}" in
    on|off) ;;
    *)
      echo "MIRAGE startup refused: MIRAGE_EDGE_RATE_DRY_RUN must be on or off." >&2
      exit 1
      ;;
  esac
  validate_positive_integer MIRAGE_EDGE_GLOBAL_RATE_RPS 100000
  validate_positive_integer MIRAGE_EDGE_CLIENT_RATE_RPS 100000
  validate_positive_integer MIRAGE_EDGE_GLOBAL_BURST 1000000
  validate_positive_integer MIRAGE_EDGE_CLIENT_BURST 1000000
  validate_positive_integer MIRAGE_EDGE_GLOBAL_CONN_LIMIT 1024
fi
