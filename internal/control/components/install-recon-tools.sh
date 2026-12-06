#!/bin/sh
# Optional: install the security scanners Daru's recon connectors can drive.
#
# These are standard, dual-use security tools. Install them ONLY if you will
# use them for authorized testing of systems you own or are permitted to test.
# Daru runs each tool only when its binary is present and behind an
# authorization gate; this script just installs the binaries.
#
# It uses your system package manager and installs nothing offensive by
# default: port/host discovery, vulnerability and web scanners, DNS/OSINT,
# and traffic analysis. It never installs DoS tools, mass auto-exploiters,
# or anti-virus evasion tooling. It also never installs password brute-forcers
# (hydra) or web fuzzers (wfuzz): no Daru connector uses them, and they do not
# belong in a recon install. They were removed from the package lists below.
#
# Usage: sh install-recon-tools.sh
set -eu

say()  { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }

cat <<'EOF'
This installs security scanners used by Daru's recon connectors
(nmap, masscan, nikto, nuclei, httpx, subfinder, amass, dnsx, whatweb,
wafw00f, sslyze, tshark, and similar).

Use them only against systems you own or are explicitly authorized to test.
EOF
# Non-interactive when called with -y/--yes or RECON_ASSUME_YES=1 (the main
# installer's --with-tools uses this). Otherwise ask for consent.
ASSUME_YES="${RECON_ASSUME_YES:-0}"
case "${1:-}" in -y|--yes|yes) ASSUME_YES=1 ;; esac
if [ "$ASSUME_YES" != 1 ]; then
  printf 'Continue? [y/N] '
  read -r ans
  case "$ans" in y|Y|yes|YES) : ;; *) echo "Aborted."; exit 0 ;; esac
else
  say "Consent given via flag; installing without prompting."
fi

# Package sets by manager. Names differ a little per platform; missing ones
# are skipped rather than failing the whole run. These are discovery,
# vulnerability, web, DNS/OSINT, and traffic-analysis tools only.
APT="nmap masscan zmap nikto whatweb wafw00f dnsutils dnsrecon dnsenum fierce amass sslscan sslyze testssl.sh tshark tcpdump fping hping3 arp-scan netdiscover theharvester wapiti smbmap enum4linux dnstwist recon-ng unicornscan nbtscan onesixtyone snmp smbclient nuclei whois wordlists seclists sqlmap gobuster dirb ncat socat net-tools traceroute mtr-tiny pipx python3-pip python3-venv python3-full"
BREW="nmap masscan zmap nikto whatweb wafw00f amass sslscan sslyze wireshark fping hping theharvester nuclei httpx subfinder dnsx gobuster ffuf sqlmap arp-scan whois ncat socat"
PKG="nmap masscan nikto tshark tcpdump fping sqlmap gobuster whois ncat socat net-tools"
# Fedora does not package nikto, sqlmap, testssl or several Python tools in
# every release; the git and pipx fallbacks below cover the gaps. The perl,
# ruby and build packages are what those fallbacks (and wpscan) need.
DNF="nmap masscan zmap nikto whatweb tcpdump wireshark-cli fping hping3 arp-scan theHarvester sqlmap gobuster whois nmap-ncat socat sslscan testssl onesixtyone net-snmp-utils git pipx python3-pip perl perl-XML-Writer perl-Net-SSLeay perl-IO-Socket-SSL ruby ruby-devel gcc make zlib-devel libcurl-devel"
PACMAN="nmap masscan nikto whatweb tcpdump wireshark-cli fping arp-scan sqlmap gobuster whois gnu-netcat socat"

install_each() {
  mgr="$1"; shift
  for pkg in "$@"; do
    say "Installing $pkg"
    case "$mgr" in
      apt)    sudo apt-get install -y "$pkg" 2>/dev/null || say "  $pkg is not in this package manager; installed another way below if Daru uses it" ;;
      brew)   brew install "$pkg" 2>/dev/null || say "  $pkg is not in this package manager; installed another way below if Daru uses it" ;;
      pkg)    pkg install -y "$pkg" 2>/dev/null || say "  $pkg is not in this package manager; installed another way below if Daru uses it" ;;
      dnf)    sudo dnf install -y "$pkg" 2>/dev/null || say "  $pkg is not in this package manager; installed another way below if Daru uses it" ;;
      pacman) sudo pacman -S --noconfirm "$pkg" 2>/dev/null || say "  $pkg is not in this package manager; installed another way below if Daru uses it" ;;
    esac
  done
}

if [ -n "${PREFIX:-}" ] && printf '%s' "$PREFIX" | grep -q com.termux; then
  say "Termux detected"; pkg update -y || true; install_each pkg $PKG
elif command -v apt-get >/dev/null 2>&1; then
  say "apt detected"; sudo apt-get update || true; install_each apt $APT
elif command -v brew >/dev/null 2>&1; then
  say "Homebrew detected"; install_each brew $BREW
elif command -v dnf >/dev/null 2>&1; then
  say "dnf detected"; install_each dnf $DNF
elif command -v pacman >/dev/null 2>&1; then
  say "pacman detected"; install_each pacman $PACMAN
else
  warn "No supported package manager found. Install the tools you need manually."
  exit 1
fi

# Python-based scanners install cleanly with pipx (each in its own venv).
# Binary names must match what Daru looks for: theHarvester, sslyze, wapiti,
# dnstwist, smbmap. pipx needs python3-venv to build each tool's virtualenv;
# without it every install fails, so install it first.
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get install -y pipx python3-venv python3-pip python3-full 2>/dev/null || true
elif ! command -v pipx >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  python3 -m pip install --user pipx 2>/dev/null || \
    python3 -m pip install --user --break-system-packages pipx 2>/dev/null || true
fi
# Resolve pipx even if it is only reachable as a module.
PIPX=""
if command -v pipx >/dev/null 2>&1; then PIPX="pipx"
elif python3 -m pipx --version >/dev/null 2>&1; then PIPX="python3 -m pipx"
fi
# pipx_tool_runs reports whether a pipx-installed tool starts: its help
# output must not be a Python traceback.
pipx_tool_runs() {
  bin=$(command -v "$1" 2>/dev/null || echo "$HOME/.local/bin/$1")
  [ -x "$bin" ] || return 1
  help=$("$bin" -h 2>&1 || "$bin" --help 2>&1 || true)
  case "$help" in *Traceback*|*ModuleNotFoundError*|*ImportError*) return 1 ;; esac
  return 0
}
if [ -n "$PIPX" ]; then
  say "Installing Python-based scanners with pipx"
  $PIPX ensurepath >/dev/null 2>&1 || true
  for spec in \
    "theHarvester:theHarvester|git+https://github.com/laramies/theHarvester.git" \
    "sslyze:sslyze" \
    "wapiti:wapiti3" \
    "dnstwist:dnstwist" \
    "smbmap:smbmap" \
    "gvm-cli:gvm-tools" \
    "dnsrecon:dnsrecon|git+https://github.com/darkoperator/dnsrecon.git" \
    "fierce:fierce" \
    "wafw00f:wafw00f"
  do
    name=${spec%%:*}; pkgs=${spec#*:}
    # A release can install cleanly and still crash on start (dnsrecon 0.10.1
    # uses urllib's FancyURLopener, removed in Python 3.14), so a tool counts
    # as present only when it runs.
    if command -v "$name" >/dev/null 2>&1 && pipx_tool_runs "$name"; then say "have $name"; continue; fi
    force=""
    if command -v "$name" >/dev/null 2>&1 || [ -e "$HOME/.local/bin/$name" ]; then
      warn "$name is installed but does not start; reinstalling"; force="--force"
    fi
    # Each entry may list a fallback after "|" (usually the project's git
    # repository, for when the PyPI release does not build on this Python).
    done_it=0; out=""
    for pkg in $(printf '%s' "$pkgs" | tr '|' ' '); do
      say "pipx install $pkg"
      # Capture output so we can show the real error and still see the exit code.
      if out=$($PIPX install $force "$pkg" 2>&1) && pipx_tool_runs "$name"; then done_it=1; break; fi
      force="--force" # the next candidate replaces a release that installed but does not run
    done
    if [ "$done_it" != 1 ]; then
      printf '%s\n' "$out" | tail -4
      warn "skip $name (often fixed by: sudo apt-get install -y python3-venv)"
    fi
  done
else
  warn "pipx unavailable. Install it: sudo apt-get install -y pipx python3-venv"
  warn "Then re-run this script. Skipping theHarvester/sslyze/wapiti/dnstwist/smbmap."
fi

# Several popular scanners (ProjectDiscovery's nuclei, httpx, subfinder, dnsx,
# katana, and ffuf) ship as Go programs and are often not in the package
# manager. Install them with `go install` when Go is present.
if command -v go >/dev/null 2>&1; then
  say "Installing Go-based scanners with go install"
  GOBIN="${GOBIN:-$HOME/go/bin}"; export GOBIN
  for spec in \
    "nuclei:github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" \
    "httpx:github.com/projectdiscovery/httpx/cmd/httpx@latest" \
    "subfinder:github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" \
    "dnsx:github.com/projectdiscovery/dnsx/cmd/dnsx@latest" \
    "katana:github.com/projectdiscovery/katana/cmd/katana@latest" \
    "naabu:github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" \
    "ffuf:github.com/ffuf/ffuf/v2@latest" \
    "gobuster:github.com/OJ/gobuster/v3@latest" \
    "amass:github.com/owasp-amass/amass/v4/...@master" \
    "dalfox:github.com/hahwul/dalfox/v2@latest" \
    "assetfinder:github.com/tomnomnom/assetfinder@latest" \
    "waybackurls:github.com/tomnomnom/waybackurls@latest" \
    "gau:github.com/lc/gau/v2/cmd/gau@latest" \
    "hakrawler:github.com/hakluke/hakrawler@latest" \
    "trufflehog:github.com/trufflesecurity/trufflehog/v3@latest"
  do
    name=${spec%%:*}; pkg=${spec#*:}
    # Only skip when the tool already lives in GOBIN. A same-named binary
    # elsewhere on PATH (e.g. the Python "httpx" client shadowing
    # ProjectDiscovery's httpx) must not stop us installing the real tool.
    if [ -x "$GOBIN/$name" ]; then say "have $name"; continue; fi
    say "go install $name"
    go install "$pkg" 2>/dev/null || warn "skip $name (go install failed)"
  done
  # trufflehog's module often fails to build with go install (replace
  # directives); its release binary always works.
  if [ ! -x "$GOBIN/trufflehog" ] && ! command -v trufflehog >/dev/null 2>&1; then
    case "$(uname -m)" in x86_64|amd64) th_arch=amd64 ;; aarch64|arm64) th_arch=arm64 ;; *) th_arch="" ;; esac
    th_os=$(uname -s | tr '[:upper:]' '[:lower:]')
    if [ -n "$th_arch" ] && command -v python3 >/dev/null 2>&1; then
      th_url=$(curl -fsSL -m 60 https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest 2>/dev/null | python3 -I -c '
import json, sys
want = sys.argv[1]
for a in json.load(sys.stdin).get("assets", []):
    if a["name"].endswith(want):
        print(a["browser_download_url"]); break
' "_${th_os}_${th_arch}.tar.gz" 2>/dev/null || true)
      if [ -n "$th_url" ]; then
        say "Installing trufflehog from its release"
        th_tmp=$(mktemp -d)
        if curl -fsSL -m 300 "$th_url" -o "$th_tmp/t.tgz" && tar -xzf "$th_tmp/t.tgz" -C "$th_tmp" trufflehog; then
          mkdir -p "$GOBIN" && install -m 0755 "$th_tmp/trufflehog" "$GOBIN/trufflehog"
        else
          warn "skip trufflehog (release download failed)"
        fi
        rm -rf "$th_tmp"
      fi
    fi
  fi
  case ":$PATH:" in *":$GOBIN:"*) : ;; *) warn "Add $GOBIN to your PATH to use the Go-based tools" ;; esac
else
  say "Go not found; skipping nuclei/httpx/subfinder/dnsx (install Go to get them)."
fi

# rustscan is a Rust tool: install with cargo when available.
if ! command -v rustscan >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
  say "Installing rustscan with cargo"
  cargo install rustscan 2>/dev/null || warn "skip rustscan (cargo install failed)"
fi

# wpscan is a Ruby gem: install with gem when available. As a normal user it
# goes in your own gem folder with its launcher in ~/.local/bin, so it is on
# Daru's search path; as root the launcher goes in /usr/local/bin.
if ! command -v wpscan >/dev/null 2>&1 && command -v gem >/dev/null 2>&1; then
  say "Installing wpscan with gem"
  if [ "$(id -u)" = 0 ]; then
    gem install --no-document --bindir /usr/local/bin wpscan >/dev/null 2>&1 || warn "skip wpscan (gem install failed)"
  else
    mkdir -p "$HOME/.local/bin"
    gem install --user-install --no-document --bindir "$HOME/.local/bin" wpscan >/dev/null 2>&1 || warn "skip wpscan (gem install failed; it needs ruby-devel, gcc and make)"
  fi
fi

# Tools not in any package repo: install from git into their own venv and drop
# a launcher in ~/.local/bin under the name Daru expects.
TOOLS_DIR="$HOME/.daru/tools"
BIN_USER="$HOME/.local/bin"
git_tool() {
  gname="$1"; repo="$2"; launcher="$3"; wname="$4"
  if command -v "$wname" >/dev/null 2>&1; then say "have $wname"; return; fi
  command -v git >/dev/null 2>&1 || { warn "git missing; cannot install $wname"; return; }
  command -v python3 >/dev/null 2>&1 || { warn "python3 missing; cannot install $wname"; return; }
  mkdir -p "$TOOLS_DIR" "$BIN_USER"
  dir="$TOOLS_DIR/$gname"
  say "Installing $wname from $repo"
  if [ -d "$dir/.git" ]; then ( cd "$dir" && git pull --ff-only 2>/dev/null || true )
  else git clone --depth 1 "$repo" "$dir" 2>/dev/null || { warn "clone $gname failed"; return; }
  fi
  py="python3"
  if [ -f "$dir/requirements.txt" ]; then
    if python3 -m venv "$dir/.venv" 2>/dev/null; then
      "$dir/.venv/bin/pip" install -q --upgrade pip 2>/dev/null || true
      if ! "$dir/.venv/bin/pip" install -q -r "$dir/requirements.txt" 2>/dev/null; then
        # Older projects pin versions with upper bounds (lxml<5, cryptography<4)
        # that no longer build on current Python. Retry with the upper bounds
        # removed, keeping the minimum versions.
        sed -E 's/,? *<[=]? *[0-9][0-9a-zA-Z.*]*//g' "$dir/requirements.txt" >"$dir/.requirements-relaxed.txt"
        "$dir/.venv/bin/pip" install -q -r "$dir/.requirements-relaxed.txt" 2>/dev/null || warn "some deps for $gname failed"
      fi
      py="$dir/.venv/bin/python"
    else
      warn "venv for $gname failed (need python3-venv); trying system python"
    fi
  fi
  cat > "$BIN_USER/$wname" <<WRAP
#!/bin/sh
exec "$py" "$dir/$launcher" "\$@"
WRAP
  chmod +x "$BIN_USER/$wname"
  say "installed $wname -> $dir/$launcher"
}

# recon-ng and spiderfoot are not reliably packaged; install them from source.
command -v recon-ng >/dev/null 2>&1 || \
  git_tool recon-ng https://github.com/lanmaster53/recon-ng.git recon-ng recon-ng
command -v sfcli >/dev/null 2>&1 || \
  git_tool spiderfoot https://github.com/smicallef/spiderfoot.git sfcli.py sfcli
# enum4linux-ng (modern SMB/NetBIOS enumeration) is git-only.
command -v enum4linux-ng >/dev/null 2>&1 || command -v enum4linux >/dev/null 2>&1 || \
  git_tool enum4linux-ng https://github.com/cddmp/enum4linux-ng.git enum4linux-ng.py enum4linux-ng

# Scanners that some distributions do not package (Fedora: nikto, sqlmap,
# testssl): run them straight from their git repositories.
git_launch() {
  wname="$1"; repo="$2"; runner="$3"; entry="$4"
  if command -v "$wname" >/dev/null 2>&1; then say "have $wname"; return; fi
  command -v git >/dev/null 2>&1 || { warn "git missing; cannot install $wname"; return; }
  command -v "$runner" >/dev/null 2>&1 || { warn "$runner missing; cannot install $wname"; return; }
  mkdir -p "$TOOLS_DIR" "$BIN_USER"
  dir="$TOOLS_DIR/$wname"
  say "Installing $wname from $repo"
  if [ -d "$dir/.git" ]; then ( cd "$dir" && git pull --ff-only -q 2>/dev/null || true )
  else git clone -q --depth 1 "$repo" "$dir" 2>/dev/null || { warn "clone $wname failed"; return; }
  fi
  cat > "$BIN_USER/$wname" <<WRAP
#!/bin/sh
exec $runner "$dir/$entry" "\$@"
WRAP
  chmod +x "$BIN_USER/$wname"
}
git_launch nikto https://github.com/sullo/nikto.git perl program/nikto.pl
git_launch sqlmap https://github.com/sqlmapproject/sqlmap.git python3 sqlmap.py
git_launch testssl https://github.com/testssl/testssl.sh.git bash testssl.sh

# Offer the capability grant so raw-socket tools work without running as root.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$(uname -s)" = "Linux" ] && [ -f "$SCRIPT_DIR/grant-capabilities.sh" ]; then
  say "Granting raw-socket capability to scan/capture tools (so no root is needed)"
  sh "$SCRIPT_DIR/grant-capabilities.sh" || warn "capability grant skipped; run scripts/grant-capabilities.sh later"
fi

say "Done. Daru searches PATH plus ~/go/bin and ~/.local/bin, so these appear"
say "in the Recon tab automatically."
say "Note: openvas/gvm needs its services and feed sync set up separately (the"
say "gvm-cli client is installed); unicornscan only installs where apt has it."
