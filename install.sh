#!/usr/bin/env bash
# Daru installer for Linux, macOS, Raspberry Pi, and Android (Termux).
#
# On Linux it sets up everything, one step after another, without root:
# Go (if missing), Daru, its ClickHouse database, Daru as a service that
# starts with the computer, then the components Daru controls from its
# Control center page: Node.js, the God's Eye View globe, the Hermes and
# OpenClaw AI agents, and the Ollama, llama.cpp and vLLM model servers.
# Last, if you allow it, the parts that need your password: the security
# scanners and the Suricata network monitor. Anything skipped or failed can
# be installed later from Daru, Control center.
#
# Go downloads are verified against the official SHA-256 checksums published
# at https://go.dev/dl/ for Go 1.27.4 before anything is extracted. A
# checksum mismatch fails the install.
#
# Usage:
#   ./install.sh                 set up everything
#   sudo ./install.sh --all      everything, run as root (every tool works)
#   ./install.sh --all           scanners, Wi-Fi tools and monitor, no prompts
#   ./install.sh --minimal       only Daru and its database
#   ./install.sh --with-vllm     install vLLM even without an NVIDIA GPU
#   ./install.sh --no-vllm       skip vLLM (it is skipped anyway without a GPU)
#   ./install.sh --no-ai         skip the agents and model servers
#   ./install.sh --no-root       never ask for your password
#   ./install.sh --with-tools    install the scanners without asking
#   ./install.sh --with-wifi     install the Wi-Fi tools (Fedora) without asking
#   ./install.sh --no-clickhouse skip the database step
#   ./install.sh --help
set -euo pipefail

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX_BIN="${DARU_BIN_DIR:-}"
WITH_CLICKHOUSE=1
WITH_TOOLS=0
WITH_WIFI=0
MINIMAL=0
WITH_VLLM=auto
WITH_AI=1
WITH_ROOT=1
GO_MIN_MAJOR=1
GO_MIN_MINOR=27

say() { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --no-clickhouse) WITH_CLICKHOUSE=0 ;;
    --with-tools) WITH_TOOLS=1 ;;
    --with-wifi) WITH_WIFI=1 ;;
    --all) WITH_TOOLS=1; WITH_WIFI=1 ;;
    --with-vllm) WITH_VLLM=1 ;;
    --minimal) MINIMAL=1 ;;
    --no-vllm) WITH_VLLM=0 ;;
    --no-ai) WITH_AI=0 ;;
    --no-root) WITH_ROOT=0 ;;
    -h|--help)
      sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "unknown option: $arg (see --help)" ;;
  esac
done

# --- detect platform ---------------------------------------------------------
detect_platform() {
  OS=$(uname -s 2>/dev/null || echo unknown)
  ARCH=$(uname -m 2>/dev/null || echo unknown)
  IS_TERMUX=0
  if [ -n "${PREFIX:-}" ] && printf '%s' "$PREFIX" | grep -q com.termux; then
    IS_TERMUX=1
  fi
  case "$OS" in
    Linux)  GOOS=linux ;;
    Darwin) GOOS=darwin ;;
    *) warn "unrecognized OS '$OS'; assuming linux" ; GOOS=linux ;;
  esac
  case "$ARCH" in
    x86_64|amd64) GOARCH=amd64; GOARCH_DL=amd64 ;;
    aarch64|arm64) GOARCH=arm64; GOARCH_DL=arm64 ;;
    armv7l|armv6l) GOARCH=arm; GOARCH_DL=armv6l ;;
    i386|i686) GOARCH=386; GOARCH_DL=386 ;;
    *) warn "unrecognized arch '$ARCH'; assuming amd64" ; GOARCH=amd64; GOARCH_DL=amd64 ;;
  esac
  if [ "$IS_TERMUX" = 1 ]; then
    PLATFORM="Android (Termux)"
  elif [ "$GOOS" = linux ] && [ "$GOARCH" = arm64 ] && [ -f /proc/device-tree/model ] && grep -qi raspberry /proc/device-tree/model 2>/dev/null; then
    PLATFORM="Raspberry Pi"
  else
    PLATFORM="$OS/$GOARCH"
  fi
}

pick_bin_dir() {
  if [ -n "$PREFIX_BIN" ]; then echo "$PREFIX_BIN"; return; fi
  if [ "$IS_TERMUX" = 1 ] && [ -n "${PREFIX:-}" ]; then echo "$PREFIX/bin"; return; fi
  if [ -w /usr/local/bin ] 2>/dev/null; then echo /usr/local/bin; return; fi
  echo "$HOME/.local/bin"
}

# --- Go toolchain ------------------------------------------------------------
# find_go echoes a usable go path, searching PATH and common install dirs
# (a non-login shell may not have Go on PATH even when it is installed).
find_go() {
  if command -v go >/dev/null 2>&1; then command -v go; return; fi
  for p in /usr/local/go/bin/go /usr/lib/go/bin/go /snap/bin/go \
           "$HOME/.daru/go/bin/go" "$HOME/go/bin/go" /opt/go/bin/go; do
    [ -x "$p" ] && { echo "$p"; return; }
  done
}

have_recent_go() {
  gp=$(find_go); [ -n "$gp" ] || return 1
  v=$("$gp" version 2>/dev/null | awk '{print $3}' | sed 's/go//')
  maj=$(echo "$v" | cut -d. -f1); min=$(echo "$v" | cut -d. -f2)
  if [ "${maj:-0}" -gt "$GO_MIN_MAJOR" ] || { [ "${maj:-0}" -eq "$GO_MIN_MAJOR" ] && [ "${min:-0}" -ge "$GO_MIN_MINOR" ]; }; then
    GO="$gp"; return 0
  fi
  return 1
}

# Official SHA-256 checksums for Go 1.27.4, from https://go.dev/dl/.
# If Go is bumped, update GOVER and every checksum here, plus go.mod,
# Dockerfile, CI, install.ps1, and the README badge.
go_sha256() {
  case "$1" in
    linux-amd64) echo 7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;;
    linux-arm64) echo 3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;;
    linux-armv6l) echo e50964c41c6e187375387939e2f380de7250eba44e2259dfeb75c540d9d585c3 ;;
    linux-386) echo 6ecb45737d2315acb0dbbc97ea8e13e7c19d4c796abe8d68907c40bce6f50bf7 ;;
    darwin-amd64) echo 2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43 ;;
    darwin-arm64) echo 91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4 ;;
    *) return 1 ;;
  esac
}

verify_sha256() {
  # verify_sha256 <file> <expected-sha256>: fail closed on any mismatch.
  local file="$1" want="$2" got=""
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$file" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    got=$(shasum -a 256 "$file" | awk '{print $1}')
  else
    die "need sha256sum or shasum to verify the Go download"
  fi
  [ "$got" = "$want" ] || die "Go download checksum mismatch: got $got, expected $want. Aborting."
}

install_go() {
  say "Go $GO_MIN_MAJOR.$GO_MIN_MINOR+ not found; installing it"
  if [ "$IS_TERMUX" = 1 ]; then
    pkg install -y golang && return 0
  fi
  if command -v brew >/dev/null 2>&1; then brew install go && return 0; fi
  if command -v apt-get >/dev/null 2>&1; then
    warn "Distro Go may be old; downloading the official toolchain instead"
  fi
  GOVER=1.27.4
  url="https://go.dev/dl/go${GOVER}.${GOOS}-${GOARCH_DL}.tar.gz"
  want=$(go_sha256 "${GOOS}-${GOARCH_DL}") || die "no pinned SHA-256 for Go on ${GOOS}-${GOARCH_DL}"
  dest="$HOME/.daru/go"
  say "Downloading $url"
  mkdir -p "$HOME/.daru"
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$url" -o "$tmp"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$tmp" "$url"
  else die "need curl or wget to download Go"; fi
  verify_sha256 "$tmp" "$want"
  say "Go download checksum verified"
  rm -rf "$dest"; mkdir -p "$dest"
  tar -C "$dest" --strip-components=1 -xzf "$tmp"
  rm -f "$tmp"
  trap - EXIT
  GO="$dest/bin/go"
}

# --- ClickHouse --------------------------------------------------------------
# Poll the HTTP interface until it answers, so a port or startup problem is
# reported here rather than as a silent wait loop when Daru starts.
wait_for_clickhouse() {
  ping_cmd=""
  local url="${CH_URL:-http://127.0.0.1:8123}"
  if command -v curl >/dev/null 2>&1; then
    ping_cmd="curl -fsS -m 2 $url/ping"
  elif command -v wget >/dev/null 2>&1; then
    ping_cmd="wget -q -T 2 -O - $url/ping"
  fi
  [ -z "$ping_cmd" ] && return 0
  i=0
  while [ "$i" -lt 30 ]; do
    if eval "$ping_cmd" >/dev/null 2>&1; then
      say "ClickHouse is reachable at $url"
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  die "ClickHouse did not become reachable at $url. Check 'docker compose -f deploy/docker-compose.yml logs clickhouse' and that its port is published."
}

setup_clickhouse() {
  CH_URL="${DARU_CLICKHOUSE_URL:-http://127.0.0.1:8123}"
  if curl -fsS -m 3 "$CH_URL/ping" >/dev/null 2>&1; then
    say "ClickHouse already answers at $CH_URL; using it"
    return
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    say "Starting ClickHouse with Docker"
    # The compose file needs all three passwords even to start only the
    # database: the schema user ("daru"), the least-privilege app user
    # ("daru_app", created by deploy/clickhouse-init on the first start) and
    # the Daru admin (used only by the daru service, which is not started).
    local admin_pass app_pass
    admin_pass="${DARU_CLICKHOUSE_ADMIN_PASSWORD:-$CH_PASS}"
    if [ "${DARU_CLICKHOUSE_USER:-}" = daru_app ]; then app_pass="$CH_PASS"; else app_pass=$(rand_secret); fi
    if ( cd "$REPO_DIR/deploy" && \
         CLICKHOUSE_PASSWORD="$admin_pass" CLICKHOUSE_APP_PASSWORD="$app_pass" DARU_ADMIN_PASSWORD="$ADMIN_PASS" \
         docker compose up -d clickhouse ); then
      wait_for_clickhouse
    else
      die "Could not start ClickHouse via Docker; set DARU_CLICKHOUSE_URL to an existing instance"
    fi
    # Run Daru as the least-privilege user when the container created it, and
    # keep the schema user for migrations only. On a data volume from an
    # older install the app user does not exist; Daru then keeps using the
    # schema user, which still works.
    if [ "${DARU_CLICKHOUSE_USER:-daru}" != daru_app ]; then
      local i=0
      while [ "$i" -lt 20 ]; do
        if curl -fsS -m 3 -u "daru_app:$app_pass" "$CH_URL/" --data-binary "SELECT 1" >/dev/null 2>&1; then
          set_env DARU_CLICKHOUSE_USER daru_app
          set_env DARU_CLICKHOUSE_PASSWORD "$app_pass"
          set_env DARU_CLICKHOUSE_ADMIN_USER daru
          set_env DARU_CLICKHOUSE_ADMIN_PASSWORD "$admin_pass"
          say "Daru will use the least-privilege database user daru_app"
          break
        fi
        i=$((i + 1)); sleep 1
      done
      [ "$i" -lt 20 ] || warn "The database's least-privilege user was not found (older data volume); Daru keeps using the schema user"
    fi
    return
  fi
  if [ "$IS_TERMUX" = 1 ]; then
    warn "ClickHouse does not run on Android. Point Daru at a ClickHouse on another machine:"
    warn "  export DARU_CLICKHOUSE_URL=http://<host>:8123"
    return
  fi
  if has_user_systemd; then
    say "Installing ClickHouse in your home folder (no root needed)"
    CH_PASSWORD="$CH_PASS" bash "$COMPONENTS/clickhouse.sh" install
    return
  fi
  warn "Install ClickHouse with its official installer (review it first):"
  warn "  curl https://clickhouse.com/ | sh"
  warn "Then start it, or set DARU_CLICKHOUSE_URL to an existing instance."
}

COMPONENTS="$REPO_DIR/internal/control/components"

# set_env KEY VALUE: set one line of ~/.daru/daru.env, replacing it if present.
set_env() {
  local f="$ENV_FILE" tmp
  tmp=$(mktemp "$f.XXXXXX")
  grep -v "^$1=" "$f" >"$tmp" 2>/dev/null || true
  printf '%s=%s\n' "$1" "$2" >>"$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$f"
}

IS_ROOT=0
[ "$(id -u 2>/dev/null || echo 1)" = 0 ] && IS_ROOT=1

# as_root CMD...: run a command with administrator rights (directly when the
# installer already runs as root).
as_root() {
  if [ "$IS_ROOT" = 1 ]; then "$@"; else sudo "$@"; fi
}

# pkg_install PKG...: install packages with whatever package manager there is.
pkg_install() {
  if [ "$IS_TERMUX" = 1 ]; then pkg install -y "$@"
  elif command -v apt-get >/dev/null 2>&1; then as_root apt-get update -qq && as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then as_root dnf install -y -q "$@"
  elif command -v pacman >/dev/null 2>&1; then as_root pacman -S --noconfirm --needed "$@"
  elif command -v zypper >/dev/null 2>&1; then as_root zypper -n install "$@"
  elif command -v brew >/dev/null 2>&1; then brew install "$@"
  else return 1; fi
}

# ensure_prereqs installs the few basics the installer and Daru's component
# scripts need, so a fresh machine does not fail halfway.
ensure_prereqs() {
  local missing=""
  local need="curl git openssl tar gzip python3"
  # Linux Node.js downloads are .tar.xz (macOS tar unpacks them without it).
  [ "$(uname -s)" = Linux ] && need="$need xz"
  for c in $need; do
    command -v "$c" >/dev/null 2>&1 || missing="$missing $c"
  done
  [ -n "$missing" ] || return 0
  say "Installing what the installer needs:$missing"
  if [ "$IS_ROOT" = 1 ] || [ "$IS_TERMUX" = 1 ] || command -v brew >/dev/null 2>&1 || \
     { [ "$WITH_ROOT" = 1 ] && command -v sudo >/dev/null 2>&1; }; then
    # The xz command is packaged as xz-utils on Debian and Ubuntu.
    local pkgs="$missing"
    command -v apt-get >/dev/null 2>&1 && pkgs=$(printf '%s' "$missing" | sed 's/ xz\b/ xz-utils/')
    # shellcheck disable=SC2086
    pkg_install $pkgs || true
  fi
  for c in $missing; do
    command -v "$c" >/dev/null 2>&1 || die "$c is required. Install it with your package manager and run ./install.sh again."
  done
}

# When the installer runs as root (sudo ./install.sh), Daru and its components
# run as root's own user services. Root has no login session, so start its
# service manager (lingering) and point systemctl --user at it. Everything
# then lives under /root, never in the home folder of whoever ran sudo.
setup_root_session() {
  [ "$IS_ROOT" = 1 ] && [ "$(uname -s)" = Linux ] && command -v systemctl >/dev/null 2>&1 || return 0
  [ "$IS_TERMUX" = 1 ] && return 0
  export HOME=/root USER=root
  command -v loginctl >/dev/null 2>&1 && loginctl enable-linger root 2>/dev/null || true
  export XDG_RUNTIME_DIR=/run/user/0
  export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/0/bus"
  local i=0
  while [ "$i" -lt 15 ] && [ ! -S /run/user/0/bus ]; do sleep 1; i=$((i + 1)); done
  systemctl --user show-environment >/dev/null 2>&1 && say "Running as root: Daru and its parts run as root's services, listening on this computer only" \
    || warn "Could not reach root's service manager; Daru will not be set up as a service"
}

# verify_install waits for Daru to answer and says plainly whether it works.
verify_install() {
  has_user_systemd || return 0
  local listen port i=0
  listen=$(sed -n 's/^DARU_LISTEN=//p' "$ENV_FILE" | tail -1)
  port="${listen##*:}"; port="${port:-8088}"
  CHECK_URL="http://127.0.0.1:$port"
  while [ "$i" -lt 60 ]; do
    if curl -fsS -m 2 "$CHECK_URL/ready" >/dev/null 2>&1; then
      say "Daru is up and its database answers ($CHECK_URL)"
      VERIFIED=1
      return 0
    fi
    sleep 1; i=$((i + 1))
  done
  VERIFIED=0
  warn "Daru did not answer on $CHECK_URL within a minute. See what it says with:"
  warn "  journalctl --user -u daru -n 50"
  if command -v ss >/dev/null 2>&1 && ss -Hltnp "sport = :$port" 2>/dev/null | grep -qv daru; then
    warn "Something else is listening on port $port. Set DARU_LISTEN=127.0.0.1:<free port> in $ENV_FILE and run: systemctl --user restart daru"
  fi
}

# want_vllm decides whether to install vLLM: it is several GB and built for
# NVIDIA GPUs; on a processor alone it is far slower than Ollama or llama.cpp
# and slows the whole computer while it starts.
want_vllm() {
  case "$WITH_VLLM" in
    1) return 0 ;;
    0) return 1 ;;
  esac
  if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi -L >/dev/null 2>&1; then return 0; fi
  say "No NVIDIA GPU found: skipping vLLM (use Ollama or llama.cpp; install vLLM later from Control center or with --with-vllm)"
  return 1
}

has_user_systemd() {
  [ "$(uname -s)" = Linux ] && command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

# component NAME: install one component, carrying on if it fails.
FAILED=""
component() {
  say "Installing $1"
  if ! bash "$COMPONENTS/$1.sh" install; then
    warn "$1 could not be installed now; install it later from Daru, Control center"
    FAILED="$FAILED $1"
  fi
}

# Offline location database for the connection map (DB-IP City Lite, CC BY 4.0).
setup_geoip() {
  local dest="$HOME/.daru/geoip/dbip-city-lite.mmdb"
  [ -f "$dest" ] && return
  mkdir -p "$(dirname "$dest")"
  for m in "$(date +%Y-%m)" "$(date -d 'last month' +%Y-%m 2>/dev/null || date -v-1m +%Y-%m)"; do
    if curl -fsSL "https://download.db-ip.com/free/dbip-city-lite-$m.mmdb.gz" -o "$dest.gz"; then
      gunzip -f "$dest.gz" && say "Location database installed" && return
    fi
  done
  warn "Could not download the location database; the connection map stays empty until Daru fetches it"
}

setup_service() {
  local unit="$HOME/.config/systemd/user/daru.service"
  mkdir -p "$(dirname "$unit")"
  cat >"$unit" <<UNIT
[Unit]
Description=Daru log analytics and SIEM
After=network-online.target

[Service]
Type=simple
WorkingDirectory=%h/.daru
EnvironmentFile=%h/.daru/daru.env
Environment=PATH=%h/.local/bin:%h/bin:%h/go/bin:/usr/local/bin:/usr/bin:/usr/sbin
ExecStart=$BIN_DIR/daru serve
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT
  systemctl --user daemon-reload
  systemctl --user enable daru.service >/dev/null 2>&1
  systemctl --user restart daru.service
  say "Daru runs as a service and starts when you sign in"
  # Without lingering, user services stop when you sign out.
  if command -v loginctl >/dev/null 2>&1 && [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != yes ]; then
    loginctl enable-linger "$USER" 2>/dev/null || warn "To keep Daru running after you sign out: sudo loginctl enable-linger $USER"
  fi
}

# The parts that need administrator rights, asked for once.
setup_root_parts() {
  [ "$WITH_ROOT" = 1 ] || return 0
  # The tool scripts call sudo for their package installs, also as root.
  command -v sudo >/dev/null 2>&1 || { warn "sudo is not installed; skipping the scanners and the network monitor"; return 0; }
  if [ "$WITH_TOOLS" != 1 ]; then
    [ -t 0 ] || return 0
    printf '\nInstall the security scanners and the network monitor? They need your password once. [Y/n] '
    read -r ans || ans=n
    case "$ans" in n* | N*) return 0 ;; esac
  fi
  [ "$IS_ROOT" = 1 ] || sudo -n true 2>/dev/null || sudo -v || { warn "No administrator rights; skipping. Install them later from Daru, Control center."; return 0; }
  RECON_ASSUME_YES=1 PATH="$(dirname "$GO"):$PATH" bash "$COMPONENTS/install-recon-tools.sh" || FAILED="$FAILED scanners"
  if [ "$(uname -s)" = Linux ] && command -v dnf >/dev/null 2>&1; then
    as_root env DARU_USER="$(id -un)" bash "$COMPONENTS/setup-suricata.sh" || FAILED="$FAILED network-monitor"
    if [ "$WITH_WIFI" != 1 ] && [ -t 0 ]; then
      printf '\nAlso install the Wi-Fi analysis tools (aircrack-ng, hcxdumptool, kismet and more)? [y/N] '
      read -r ans || ans=n
      case "$ans" in y* | Y*) WITH_WIFI=1 ;; esac
    fi
    if [ "$WITH_WIFI" = 1 ]; then
      as_root env WIFI_ASSUME_YES=1 sh "$REPO_DIR/scripts/install-wifi-tools.sh" || FAILED="$FAILED wifi-tools"
      # Give the new radio tools their capabilities too (not needed as root).
      [ "$IS_ROOT" = 1 ] || sh "$COMPONENTS/grant-capabilities.sh" || true
    fi
  else
    warn "The network monitor and Wi-Fi tool scripts support Fedora/RHEL; install Suricata yourself on this system"
  fi
}

# --- run ---------------------------------------------------------------------
main() {
  detect_platform
  setup_root_session
  ensure_prereqs
  say "Platform: $PLATFORM  (GOOS=$GOOS GOARCH=$GOARCH)"

  GO="go"
  if have_recent_go; then
    say "Using $("$GO" version)"
  else
    install_go
    say "Using $("$GO" version)"
  fi

  say "Building Daru"
  ( cd "$REPO_DIR" && CGO_ENABLED=0 "$GO" build -trimpath -ldflags "-s -w" -o daru ./cmd/daru )

  BIN_DIR=$(pick_bin_dir)
  mkdir -p "$BIN_DIR"
  # Install atomically: copy to a temp name, then rename over the target. A
  # plain cp onto a running binary fails with "Text file busy"; rename does
  # not, because the running process keeps the old inode.
  tmpbin="$BIN_DIR/.daru.new.$$"
  cp "$REPO_DIR/daru" "$tmpbin"
  chmod +x "$tmpbin"
  mv -f "$tmpbin" "$BIN_DIR/daru"
  say "Installed daru to $BIN_DIR/daru"
  case ":$PATH:" in *":$BIN_DIR:"*) : ;; *) warn "Add $BIN_DIR to your PATH" ;; esac

  # Generate credentials on first install.
  ENV_FILE="$HOME/.daru/daru.env"
  if [ ! -f "$ENV_FILE" ]; then
    mkdir -p "$HOME/.daru"
    CH_PASS=$(rand_secret); ADMIN_PASS=$(rand_secret)
    cat > "$ENV_FILE" <<EOF
DARU_CLICKHOUSE_URL=http://127.0.0.1:8123
DARU_CLICKHOUSE_DB=daru
DARU_CLICKHOUSE_USER=daru
DARU_CLICKHOUSE_PASSWORD=$CH_PASS
DARU_ADMIN_USER=admin
DARU_ADMIN_PASSWORD=$ADMIN_PASS
DARU_LISTEN=127.0.0.1:8088
EOF
    chmod 600 "$ENV_FILE"
    say "Wrote config and generated credentials to $ENV_FILE"
  else
    say "Using existing config at $ENV_FILE"
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    CH_PASS="${DARU_CLICKHOUSE_PASSWORD:-}"; ADMIN_PASS="${DARU_ADMIN_PASSWORD:-}"
    # Verify the stored credentials instead of silently reusing a broken or
    # default one from an earlier install.
    [ -n "$CH_PASS" ] || die "stored ClickHouse password is empty in $ENV_FILE; delete the file and re-run to generate new credentials"
    [ -n "$ADMIN_PASS" ] || die "stored admin password is empty in $ENV_FILE; delete the file and re-run to generate new credentials"
    [ "$CH_PASS" != "change-me-clickhouse" ] || die "stored ClickHouse password is still the old default in $ENV_FILE; rotate it before running Daru"
    [ "$ADMIN_PASS" != "change-me-admin" ] || die "stored admin password is still the old default in $ENV_FILE; rotate it before running Daru"
  fi

  if [ "$WITH_CLICKHOUSE" = 1 ]; then setup_clickhouse; fi

  if has_user_systemd; then
    setup_geoip
    setup_service
    if [ "$MINIMAL" = 0 ]; then
      component node
      component worldview
      if [ "$WITH_AI" = 1 ]; then
        component hermes
        component openclaw
        component ollama
        component llamacpp
        if want_vllm; then component vllm; fi
      fi
    fi
    setup_root_parts
    systemctl --user restart daru.service
    verify_install
  else
    warn "No systemd user session: start Daru yourself (below). The components need Linux with systemd."
  fi

  if [ "${VERIFIED:-1}" = 0 ]; then
    printf '\n\033[33mDaru is installed but did not start yet.\033[0m See the hints above.\n\n'
  else
    printf '\n\033[32mDaru is installed.\033[0m\n\n'
  fi
  printf '  Open:       %s\n' "${CHECK_URL:-http://localhost:8088}"
  printf '  Sign in:    %s / %s   (change it on the Account page)\n' "${DARU_ADMIN_USER:-admin}" "$ADMIN_PASS"
  printf '  Control:    everything else is in Daru, Control center: install, update,\n'
  printf '              start and stop components, download models, change settings.\n'
  has_user_systemd || printf '  Start it:   set -a; . "%s"; set +a; daru serve\n' "$ENV_FILE"
  if [ "$IS_ROOT" = 1 ] && has_user_systemd; then
    printf '  Manage:     sudo XDG_RUNTIME_DIR=/run/user/0 systemctl --user status daru\n'
  elif has_user_systemd; then
    printf '  Manage:     systemctl --user status daru   (logs: journalctl --user -u daru)\n'
  fi
  [ "$IS_ROOT" = 1 ] && printf '  Note:       Daru runs as root. Keep it on this computer only (DARU_LISTEN=127.0.0.1:...).\n'
  if [ -n "$FAILED" ]; then printf '\n  Not installed now (retry from Control center):%s\n' "$FAILED"; fi
  echo
}

rand_secret() {
  # Cryptographic randomness only. Fail instead of falling back to a weak
  # time-based secret.
  command -v openssl >/dev/null 2>&1 || die "openssl is required to generate credentials"
  openssl rand -hex 16
}

main "$@"
