#!/bin/sh
# Build Daru and deploy it to the root, localhost-only service used for Wi-Fi
# analysis (the systemd unit that runs /usr/local/bin/daru as root).
#
# Why this exists: that service runs the binary from /usr/local/bin, so a plain
# "go build" into ~/.local/bin is not what the running service executes. This
# builds once, installs to both /usr/local/bin (for the root service) and
# ~/.local/bin (for a normal-user run), fixes the SELinux label, and restarts
# the service.
#
# Run it from the repo:  sh scripts/deploy-root.sh
# It asks for your password once (to install as root and restart the service).
set -eu

say()  { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_DIR"

GO=$(command -v go || echo /usr/local/go/bin/go)
[ -x "$GO" ] || { warn "Go not found. Install Go or add it to PATH."; exit 1; }

SERVICE="${DARU_SERVICE:-daru.service}"
SYSTEM_BIN="${DARU_SYSTEM_BIN:-/usr/local/bin/daru}"
USER_BIN="$HOME/.local/bin/daru"

VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
say "Building daru $VERSION"
CGO_ENABLED=0 "$GO" build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$REPO_DIR/daru" ./cmd/daru

say "Installing to $USER_BIN"
install -D -m 0755 "$REPO_DIR/daru" "$USER_BIN"

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

say "Installing to $SYSTEM_BIN and restarting $SERVICE (needs your password)"
$SUDO install -m 0755 "$REPO_DIR/daru" "$SYSTEM_BIN"
command -v restorecon >/dev/null 2>&1 && $SUDO restorecon -F "$SYSTEM_BIN" 2>/dev/null || true

if $SUDO systemctl cat "$SERVICE" >/dev/null 2>&1; then
  $SUDO systemctl restart "$SERVICE"
  sleep 2
  state=$($SUDO systemctl is-active "$SERVICE" 2>/dev/null || true)
  say "$SERVICE is now: $state"
  [ "$state" = "active" ] || { warn "Service is not active; check: sudo journalctl -u $SERVICE -n 30"; exit 1; }
else
  warn "$SERVICE not found. Binary is deployed; start Daru however you run it."
fi

rm -f "$REPO_DIR/daru"
say "Done. Deployed daru $VERSION to $SYSTEM_BIN and $USER_BIN."
