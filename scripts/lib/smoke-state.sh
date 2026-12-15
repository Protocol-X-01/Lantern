#!/usr/bin/env bash
# Shared local state guard for smoke suites that temporarily rewrite .env.

MIRAGE_SMOKE_STATE_DIR=.mirage-smoke-state
MIRAGE_SMOKE_BACKUP="$MIRAGE_SMOKE_STATE_DIR/original.env"
MIRAGE_SMOKE_MODE="$MIRAGE_SMOKE_STATE_DIR/original.mode"
MIRAGE_SMOKE_SCOPE="$MIRAGE_SMOKE_STATE_DIR/original.scope"
MIRAGE_SMOKE_LOCK_DIR="$MIRAGE_SMOKE_STATE_DIR/lock"
MIRAGE_SMOKE_LOCK_OWNER="$MIRAGE_SMOKE_LOCK_DIR/owner.pid"

mirage_smoke_acquire() {
  local owner current_owner
  owner=${BASHPID:-$$}
  mkdir -p "$MIRAGE_SMOKE_STATE_DIR" || return 1
  chmod 700 "$MIRAGE_SMOKE_STATE_DIR" || return 1

  # Migrate an unlocked file left by the earlier flock-based guard. If another
  # older suite still holds it, do not remove the file or run concurrently.
  if [[ -f "$MIRAGE_SMOKE_LOCK_DIR" ]]; then
    if ! command -v flock >/dev/null 2>&1 || ! flock -n "$MIRAGE_SMOKE_LOCK_DIR" true; then
      echo 'Another MIRAGE smoke suite is already changing the local policy; wait for it to finish.' >&2
      return 2
    fi
    unlink "$MIRAGE_SMOKE_LOCK_DIR" || return 1
  fi

  if mkdir "$MIRAGE_SMOKE_LOCK_DIR" 2>/dev/null; then
    printf '%s\n' "$owner" >"$MIRAGE_SMOKE_LOCK_OWNER" || { rmdir "$MIRAGE_SMOKE_LOCK_DIR"; return 1; }
    chmod 700 "$MIRAGE_SMOKE_LOCK_DIR" || return 1
    chmod 600 "$MIRAGE_SMOKE_LOCK_OWNER" || return 1
    return 0
  fi

  if [[ ! -d "$MIRAGE_SMOKE_LOCK_DIR" || ! -f "$MIRAGE_SMOKE_LOCK_OWNER" ]]; then
    echo 'MIRAGE smoke lock state is incomplete; inspect .mirage-smoke-state before running another suite.' >&2
    return 1
  fi
  current_owner=$(<"$MIRAGE_SMOKE_LOCK_OWNER")
  if [[ "$current_owner" =~ ^[1-9][0-9]*$ ]] && ! kill -0 "$current_owner" 2>/dev/null; then
    # A killed shell can leave its lock directory behind. Its child processes
    # cannot retain this ownership marker, so remove only this exact stale lock
    # before allowing the next suite to restore the saved .env snapshot.
    unlink "$MIRAGE_SMOKE_LOCK_OWNER" && rmdir "$MIRAGE_SMOKE_LOCK_DIR" || {
      echo 'Could not clear stale MIRAGE smoke lock state; inspect .mirage-smoke-state.' >&2
      return 1
    }
    echo 'Recovered a stale MIRAGE smoke-suite lock before starting this run.' >&2
    mirage_smoke_acquire
    return $?
  fi

  if [[ "$current_owner" =~ ^[1-9][0-9]*$ ]]; then
    echo 'Another MIRAGE smoke suite is already changing the local policy; wait for it to finish.' >&2
    return 2
  fi
  echo 'MIRAGE smoke lock owner state is invalid; inspect .mirage-smoke-state before running another suite.' >&2
  return 1
}

mirage_smoke_release() {
  local owner
  [[ -e "$MIRAGE_SMOKE_LOCK_DIR" ]] || return 0
  if [[ ! -d "$MIRAGE_SMOKE_LOCK_DIR" || ! -f "$MIRAGE_SMOKE_LOCK_OWNER" ]]; then
    return 1
  fi
  owner=$(<"$MIRAGE_SMOKE_LOCK_OWNER")
  [[ "$owner" == "${BASHPID:-$$}" ]] || return 1
  unlink "$MIRAGE_SMOKE_LOCK_OWNER" && rmdir "$MIRAGE_SMOKE_LOCK_DIR"
}

mirage_smoke_recover_interrupted() {
  if [[ ! -e "$MIRAGE_SMOKE_BACKUP" && ! -e "$MIRAGE_SMOKE_MODE" && ! -e "$MIRAGE_SMOKE_SCOPE" ]]; then
    return 0
  fi
  if [[ ! -f "$MIRAGE_SMOKE_BACKUP" || ! -f "$MIRAGE_SMOKE_MODE" ]]; then
    echo 'MIRAGE smoke recovery state is incomplete; inspect .mirage-smoke-state before running another suite.' >&2
    return 1
  fi
  if [[ $# -ne 1 ]]; then
    echo 'MIRAGE smoke recovery requires a runtime verification callback.' >&2
    return 1
  fi
  local original_mode scope=stack
  if [[ -e "$MIRAGE_SMOKE_SCOPE" ]]; then
    scope=$(<"$MIRAGE_SMOKE_SCOPE")
    [[ "$scope" == sentinel ]] || {
      echo 'MIRAGE smoke recovery state has an invalid scope.' >&2
      return 1
    }
  fi
  original_mode=$(<"$MIRAGE_SMOKE_MODE")
  case "$original_mode" in
    [0-7][0-7][0-7]) ;;
    *)
      echo 'MIRAGE smoke recovery state has an invalid saved file mode.' >&2
      return 1
      ;;
  esac
  if ! cp -p "$MIRAGE_SMOKE_BACKUP" .env || ! chmod "$original_mode" .env; then
    echo 'MIRAGE smoke recovery could not restore the interrupted local policy.' >&2
    return 1
  fi
  if ! "$1" "$scope"; then
    echo 'MIRAGE smoke recovery restored .env but the stack did not recover; saved state retained.' >&2
    return 1
  fi
  if ! mirage_smoke_clear; then
    echo 'MIRAGE smoke recovery restored .env but could not clear its saved state.' >&2
    return 1
  fi
  echo 'Verified recovery of the interrupted MIRAGE smoke suite before starting this run.' >&2
}

mirage_smoke_recover_stack() {
  local binding response scope=$1
  [[ "$scope" == sentinel || "$scope" == stack ]] || return 1
  docker compose config --quiet || return 1
  if [[ "$scope" == sentinel ]]; then
    docker compose up -d --no-deps --force-recreate --wait --wait-timeout 45 sentinel || return 1
  else
    docker compose up -d --force-recreate --wait --wait-timeout 45 sentinel backend labyrinth gateway edge || return 1
  fi
  docker compose exec -T gateway nginx -t || return 1
  docker compose exec -T edge nginx -t || return 1
  binding=$(docker compose port edge 8080) || return 1
  [[ "$binding" =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]] || return 1
  response=$(curl --noproxy '*' -fsS --retry 2 --retry-delay 5 --max-time 5 "http://$binding/") || return 1
  grep -Fq 'Protected demo service' <<< "$response"
}

mirage_smoke_snapshot() {
  local scope=${1:-stack}
  [[ "$scope" == stack || "$scope" == sentinel ]] || return 1
  if [[ -e "$MIRAGE_SMOKE_BACKUP" || -e "$MIRAGE_SMOKE_MODE" || -e "$MIRAGE_SMOKE_SCOPE" ]]; then
    echo 'MIRAGE smoke recovery state already exists; recovery must complete before a new suite starts.' >&2
    return 1
  fi
  if ! cp -p .env "$MIRAGE_SMOKE_BACKUP"; then
    echo 'MIRAGE smoke suite could not snapshot the local policy.' >&2
    return 1
  fi
  if ! stat -c '%a' .env >"$MIRAGE_SMOKE_MODE"; then
    echo 'MIRAGE smoke suite could not record the local policy mode.' >&2
    return 1
  fi
  chmod 600 "$MIRAGE_SMOKE_BACKUP" "$MIRAGE_SMOKE_MODE" || return 1
  if [[ "$scope" == sentinel ]]; then
    ( umask 077; printf '%s\n' "$scope" >"$MIRAGE_SMOKE_SCOPE" )
  fi
}

mirage_smoke_clear() {
  if [[ -e "$MIRAGE_SMOKE_BACKUP" ]] && ! unlink "$MIRAGE_SMOKE_BACKUP"; then
    return 1
  fi
  if [[ -e "$MIRAGE_SMOKE_MODE" ]] && ! unlink "$MIRAGE_SMOKE_MODE"; then
    return 1
  fi
  if [[ -e "$MIRAGE_SMOKE_SCOPE" ]] && ! unlink "$MIRAGE_SMOKE_SCOPE"; then
    return 1
  fi
}
