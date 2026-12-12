#!/usr/bin/env bash
# Shared helpers for Daru's component scripts. Every component script takes
# one action: install, uninstall, status, version or latest (the newest
# version available, empty when it cannot be told). Components install into
# the user's home folder (no root) and run as systemd user services that the
# Daru control center starts, stops and configures.
set -euo pipefail

OPT="$HOME/.local/opt"
BIN="$HOME/.local/bin"
UNITS="$HOME/.config/systemd/user"
SVC_ENV="$HOME/.daru/services"
MODELS="$HOME/.daru/models"
mkdir -p "$OPT" "$BIN" "$UNITS" "$SVC_ENV" "$MODELS"
chmod 700 "$SVC_ENV"

say() { printf '==> %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die() { printf '[x] %s\n' "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

arch() {
  case "$(uname -m)" in
    x86_64 | amd64) echo amd64 ;;
    aarch64 | arm64) echo arm64 ;;
    *) die "unsupported CPU type $(uname -m)" ;;
  esac
}

# gh_asset REPO REGEX [TAG]: print the download URL of the first release
# file whose name matches REGEX (newest release first when TAG is empty).
gh_asset() {
  local repo=$1 re=$2 tag=${3:-}
  local api="https://api.github.com/repos/$repo/releases?per_page=15"
  [ -n "$tag" ] && api="https://api.github.com/repos/$repo/releases/tags/$tag"
  curl -fsSL -m 60 "$api" | python3 -I -c '
import json, re, sys
d = json.load(sys.stdin)
for rel in (d if isinstance(d, list) else [d]):
    for a in rel.get("assets", []):
        if re.search(sys.argv[1], a["name"]):
            print(a["browser_download_url"]); sys.exit(0)
sys.exit(1)' "$re"
}

# gh_latest REPO: the newest release's tag, without a leading v.
gh_latest() {
  curl -fsSL -m 20 "https://api.github.com/repos/$1/releases/latest" | python3 -I -c '
import json, sys
print(json.load(sys.stdin).get("tag_name", "").lstrip("v"))'
}

# fetch URL FILE: download with retries and a visible progress line.
fetch() {
  say "Downloading $1"
  curl -fL --retry 3 --retry-delay 3 -o "$2" --progress-bar "$1"
}

# write_unit NAME DESCRIPTION EXECSTART [EXTRA_LINES]: a user service that
# reads its settings from ~/.daru/services/NAME.env.
write_unit() {
  local name=$1 desc=$2 exec=$3 extra=${4:-}
  cat >"$UNITS/daru-$name.service" <<EOF
[Unit]
Description=$desc (managed by Daru)
After=network-online.target

[Service]
Type=simple
EnvironmentFile=-%h/.daru/services/$name.env
ExecStart=$exec
Restart=on-failure
RestartSec=5
$extra

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload 2>/dev/null || true
}

# env_default NAME KEY VALUE: set a setting only if it is not set yet, so a
# reinstall keeps what the person chose in Daru.
# free_port START: print START, or the next port after it that nothing is
# listening on, so a component never collides with a service already running
# here (8080 and 8000 are popular).
free_port() {
  local p=$1 i=0
  while [ "$i" -lt 50 ]; do
    if have ss; then
      ss -Hltn "sport = :$p" 2>/dev/null | grep -q . || { echo "$p"; return; }
    elif ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
      echo "$p"; return
    fi
    p=$((p + 1)); i=$((i + 1))
  done
  echo "$1"
}

env_default() {
  local f="$SVC_ENV/$1.env"
  touch "$f"
  chmod 600 "$f"
  grep -q "^$2=" "$f" || printf '%s=%s\n' "$2" "$3" >>"$f"
}

remove_unit() {
  systemctl --user disable --now "daru-$1.service" 2>/dev/null || true
  rm -f "$UNITS/daru-$1.service"
  systemctl --user daemon-reload 2>/dev/null || true
}

unit_status() {
  local u="daru-$1.service"
  printf 'active=%s\nenabled=%s\n' "$(systemctl --user is-active "$u" 2>/dev/null || true)" "$(systemctl --user is-enabled "$u" 2>/dev/null || true)"
}

has_nvidia() { have nvidia-smi && nvidia-smi -L >/dev/null 2>&1; }
has_vulkan_gpu() { have vulkaninfo && vulkaninfo --summary 2>/dev/null | grep -qiE 'PHYSICAL_DEVICE_TYPE_(DISCRETE|INTEGRATED)_GPU'; }
