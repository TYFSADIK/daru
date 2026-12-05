#!/bin/sh
# Install the Wi-Fi analysis tools Daru's Wi-Fi section can drive.
#
# These are standard, dual-use wireless tools. Install them ONLY if you will
# use them for authorized testing of networks you own or are permitted to test.
# Daru runs each tool only when its binary is present, confines active tools to
# networks you confirm you own, and records every run in the audit log.
#
# Fedora only (dnf). Run as root:  sudo sh scripts/install-wifi-tools.sh
# The Wi-Fi section's "Show install command" button prints the same steps,
# generated from the live catalog for whatever is still missing.
set -eu

say()  { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }

if [ "$(id -u)" != "0" ]; then
  warn "Run this as root: sudo sh scripts/install-wifi-tools.sh"
  exit 1
fi

if [ "${WIFI_ASSUME_YES:-0}" != "1" ] && [ "${1:-}" != "-y" ] && [ "${1:-}" != "--yes" ]; then
  cat <<'EOF'
This installs wireless testing tools: the Aircrack-ng suite, hcxdumptool,
hcxtools, Kismet, Wireshark CLI, horst, wavemon, Reaver/Wash, Bully, Pixiewps,
MDK4, Wifiphisher, EAPHammer, hostapd-wpe, Hashcat, John, coWPAtty, Crunch,
Wifite2, Airgeddon, Fern, Bettercap and macchanger.

Use them only against networks you own or are explicitly authorized to test.
EOF
  printf 'Continue? [y/N] '
  read -r ans
  case "$ans" in y|Y|yes|YES) ;; *) echo "Aborted."; exit 0 ;; esac
fi

FED=$(rpm -E %fedora)
say "Enabling repositories (dnf-plugins-core, RPM Fusion free)"
dnf install -y dnf-plugins-core || true
dnf install -y "https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-${FED}.noarch.rpm" || true

say "Installing tools from the Fedora repositories"
dnf install -y aircrack-ng hcxdumptool hcxtools kismet wireshark-cli wavemon \
  hashcat john cowpatty bettercap macchanger || true

say "Enabling COPR repositories for tools not in the main repos"
for c in securedisk/bully securedisk/pixiewps securedisk/mdk4 \
         securedisk/hostapd-wpe securedisk/cowpatty securedisk/crunch; do
  dnf copr enable -y "$c" || true
done

say "Installing RPM Fusion and COPR tools"
dnf install -y horst reaver bully pixiewps mdk4 hostapd-wpe crunch || true

say "Installing Python-based tools"
python3 -m pip install --break-system-packages wifite wifiphisher 2>/dev/null \
  || pipx install wifite 2>/dev/null \
  || warn "Install wifite/wifiphisher by hand if pip failed"

say "Cloning framework tools to /opt/wifi"
mkdir -p /opt/wifi/bin
clone() { # url dir launcher binary
  git clone --depth 1 "$1" "/opt/wifi/$2" || true
  ln -sf "/opt/wifi/$2/$3" "/opt/wifi/bin/$4" 2>/dev/null || true
}
clone https://github.com/s0lst1c3/eaphammer.git eaphammer eaphammer eaphammer
clone https://github.com/v1s1t0r1sh3r3/airgeddon.git airgeddon airgeddon.sh airgeddon
clone https://github.com/savio-code/fern-wifi-cracker.git fern fern-wifi-cracker fern-wifi-cracker
chmod -R a+rx /opt/wifi/bin 2>/dev/null || true
warn "airgeddon, eaphammer and fern may need their own setup from each project README."

say "Done. Reconnect the USB adapter if a tool reports it is busy."
echo "Open Daru -> Wi-Fi analysis -> Tools to confirm each one shows as installed."
