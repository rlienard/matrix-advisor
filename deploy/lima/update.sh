#!/usr/bin/env bash
# Continuous deployment of the demo inside the Lima VM (pull-based, nothing to configure on GitHub).
#
# Run every 2 minutes by a systemd user timer (installed by lima-demo.sh, or `update.sh --install`):
# when origin/main has a new commit whose GitHub checks all passed, fast-forward the checkout,
# rebuild the stack and wait for /healthz. A commit whose CI or deployment failed is skipped until
# the next commit. The VM only makes outbound requests (git fetch + the public GitHub API).
#
#   update.sh              deploy origin/main if it is new and green (what the timer runs)
#   update.sh --force      deploy origin/main now, without waiting for CI
#   update.sh --reset      same as --force, and delete the volumes first (proposals, audit, admin password)
#   update.sh --install    install and start the systemd timer
#
# Settings specific to this VM (e.g. extra_hosts for a lab ISE without DNS) go in an optional Compose
# file outside the checkout, applied last: ~/.config/matrix-advisor/compose.local.yml
#
# GitHub allows 60 anonymous API requests per hour and per public address, shared with everyone behind
# it (VPN, office). An optional read-only token in ~/.config/matrix-advisor/github-token avoids that limit.
#
# Logs: journalctl --user -u matrix-advisor-update -f
set -euo pipefail

REPO_DIR=$(cd "$(dirname "$0")/../.." && pwd)
STATE_DIR=${XDG_STATE_HOME:-$HOME/.local/state}/matrix-advisor
CONFIG_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/matrix-advisor
LOCAL_COMPOSE=$CONFIG_DIR/compose.local.yml
TOKEN_FILE=$CONFIG_DIR/github-token
UNIT=matrix-advisor-update
HEALTH_URL=${HEALTH_URL:-http://127.0.0.1:8080/healthz}
COMPOSE=(docker compose -f docker-compose.yml -f deploy/lima/docker-compose.lima.yml)
[ ! -f "$LOCAL_COMPOSE" ] || COMPOSE+=(-f "$LOCAL_COMPOSE")
COMPOSE+=(--profile demo)
export MA_CONFIG_TEMPLATE=/app/deploy/config.lima.yaml

log() { echo "[$(date -u +%FT%TZ)] $*"; }

# GitHub "owner/repo" from the origin URL (https or ssh form).
github_repo() {
  git remote get-url origin | sed -E 's#^(https://|git@)github\.com[:/]##; s#\.git$##'
}

# One API request: prints the HTTP status, writes the headers and the body to $2 and $3. The token ($4,
# may be empty) goes through a file descriptor: on the command line, other users could read it.
api_request() {
  curl -sS --max-time 20 -H "Accept: application/vnd.github+json" -D "$2" -o "$3" -w '%{http_code}' \
    --config <([ -z "$4" ] || printf 'header = "Authorization: Bearer %s"\n' "$4") "$1"
}

header() { # value of header $1 in file $2
  tr -d '\r' <"$2" | sed -n "s/^$1: *//Ip" | tail -1
}

# Prints the body of an API answer. On failure, logs the reason (on stderr) and returns 1.
api_get() {
  local tmp=$1 url="https://api.github.com/$2" token="" status reset
  if [ -f "$TOKEN_FILE" ]; then
    token=$(tr -d '[:space:]' <"$TOKEN_FILE")
    [[ $token =~ ^[A-Za-z0-9_]+$ ]] || { log "$TOKEN_FILE does not hold a token, ignoring it" >&2; token=""; }
  fi
  status=$(api_request "$url" "$tmp/headers" "$tmp/body" "$token") ||
    { log "GitHub API unreachable, retrying later" >&2; return 1; }
  if [ "$status" = 401 ] && [ -n "$token" ]; then
    log "GitHub refused the token in $TOKEN_FILE (expired or revoked?), trying without it" >&2
    status=$(api_request "$url" "$tmp/headers" "$tmp/body" "") ||
      { log "GitHub API unreachable, retrying later" >&2; return 1; }
    token=""
  fi
  case "$status" in
    200) cat "$tmp/body"; return 0 ;;
    403|429)
      if [ "$(header x-ratelimit-remaining "$tmp/headers")" = 0 ]; then
        reset=$(header x-ratelimit-reset "$tmp/headers")
        log "GitHub API rate limit reached ($(header x-ratelimit-limit "$tmp/headers") requests per hour)," \
          "retrying until it resets at $(date -d "@$reset" +%H:%M 2>/dev/null || echo "an unknown time")." \
          "$([ -n "$token" ] || echo "A token in $TOKEN_FILE raises it (see README).")" >&2
        return 1
      fi ;;
  esac
  log "GitHub API answered HTTP $status, retrying later" >&2
  return 1
}

# Aggregated state of the GitHub check runs of a commit: success, pending, failure or none.
ci_state() {
  local tmp body
  tmp=$(mktemp -d)
  body=$(api_get "$tmp" "repos/$(github_repo)/commits/$1/check-runs?per_page=100") || { rm -rf "$tmp"; return 1; }
  rm -rf "$tmp"
  python3 -c '
import json, sys
runs = json.load(sys.stdin)["check_runs"]
if not runs:
    print("none")
elif any(r["status"] != "completed" for r in runs):
    print("pending")
elif all(r["conclusion"] in ("success", "neutral", "skipped") for r in runs):
    print("success")
else:
    print("failure")
' <<<"$body"
}

wait_healthy() {
  for _ in $(seq 60); do
    curl -fsS --max-time 3 "$HEALTH_URL" >/dev/null 2>&1 && return 0
    sleep 3
  done
  return 1
}

# Called from an `if`, where set -e is off: every step checks its own status.
deploy() {
  local target=$1 reset=$2
  log "deploying $(git log -1 --format='%h %s' "$target")"
  git merge -q --ff-only "$target" || { log "FAILED: cannot fast-forward the checkout"; return 1; }
  if [ "$reset" = 1 ]; then
    log "deleting volumes (--reset)"
    "${COMPOSE[@]}" down -v || return 1
  fi
  "${COMPOSE[@]}" up -d --build --remove-orphans || { log "FAILED: docker compose up"; return 1; }
  if ! wait_healthy; then
    "${COMPOSE[@]}" logs --tail 50 matrix-advisor || true
    log "FAILED: $HEALTH_URL did not answer after the rebuild"
    return 1
  fi
  docker image prune -f >/dev/null || true
  log "deployed $(git rev-parse --short HEAD), healthy"
}

install_timer() {
  local dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user env=""
  mkdir -p "$dir"
  # Lima's docker template runs rootless Docker: point the service at the user's daemon.
  [ -S "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/docker.sock" ] && env="Environment=DOCKER_HOST=unix://%t/docker.sock"
  cat >"$dir/$UNIT.service" <<EOF
[Unit]
Description=Matrix Advisor: deploy origin/main when CI is green
After=docker.service network-online.target

[Service]
Type=oneshot
$env
ExecStart=$REPO_DIR/deploy/lima/update.sh
TimeoutStartSec=30min
EOF
  cat >"$dir/$UNIT.timer" <<EOF
[Unit]
Description=Matrix Advisor: check origin/main every 2 minutes

[Timer]
OnBootSec=1min
OnUnitInactiveSec=2min

[Install]
WantedBy=timers.target
EOF
  # User services must keep running without an open session (limactl shell exits).
  loginctl show-user "$USER" -p Linger 2>/dev/null | grep -q yes || sudo loginctl enable-linger "$USER"
  systemctl --user daemon-reload
  systemctl --user enable --now "$UNIT.timer"
  log "timer installed; logs: journalctl --user -u $UNIT -f"
}

main() {
  local mode=${1:-auto}
  cd "$REPO_DIR"
  case "$mode" in
    --install) install_timer; return ;;
    auto|--force|--reset) ;;
    *) echo "usage: $0 [--force|--reset|--install]" >&2; return 2 ;;
  esac

  mkdir -p "$STATE_DIR"
  exec 9>"$STATE_DIR/lock"
  if [ "$mode" = auto ]; then
    flock -n 9 || { log "another update is running"; return 0; }
  else
    flock 9
  fi

  git fetch -q origin main
  local target deployed skipped state
  target=$(git rev-parse origin/main)

  if [ "$mode" = auto ]; then
    deployed=$(cat "$STATE_DIR/deployed" 2>/dev/null || true)
    skipped=$(cat "$STATE_DIR/skipped" 2>/dev/null || true)
    if [ "$target" = "$deployed" ] || [ "$target" = "$skipped" ]; then
      return 0
    fi
    state=$(ci_state "$target") || return 0  # the reason is logged
    case "$state" in
      success) ;;
      pending|none) log "waiting for CI on ${target:0:7}"; return 0 ;;
      *) log "CI failed on ${target:0:7}, not deploying"; echo "$target" >"$STATE_DIR/skipped"; return 0 ;;
    esac
  fi

  if deploy "$target" "$([ "$mode" = --reset ] && echo 1 || echo 0)"; then
    echo "$target" >"$STATE_DIR/deployed"
  else
    echo "$target" >"$STATE_DIR/skipped"
    return 1
  fi
}

# The checkout replaces this file while it runs: bash has read the whole of main() before calling it.
main "$@"; exit
