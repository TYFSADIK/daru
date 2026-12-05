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

# wash ships inside the reaver package; pixiewps, cowpatty, aircrack-ng and the
# crackers are all in the Fedora repositories.
say "Installing tools from the Fedora repositories"
dnf install -y --skip-unavailable aircrack-ng hcxtools kismet wireshark-cli \
  wavemon hashcat john cowpatty macchanger reaver pixiewps || true

# These are not packaged by Fedora or RPM Fusion; this COPR has current
# Fedora builds of them.
say "Enabling the caiobruno/fedora-packages COPR"
dnf copr enable -y caiobruno/fedora-packages || true
say "Installing COPR tools (hcxdumptool, bettercap, mdk4, bully, crunch, hostapd-wpe, wifite, airgeddon)"
dnf install -y --skip-unavailable hcxdumptool bettercap mdk4 bully crunch \
  hostapd-wpe wifite airgeddon || true

say "Installing Python-based tools (wifiphisher)"
python3 -m pip install --break-system-packages wifiphisher 2>/dev/null \
  || pipx install wifiphisher 2>/dev/null \
  || warn "Install wifiphisher by hand if pip failed"

say "Building horst from source (not packaged)"
dnf install -y --skip-unavailable gcc make libnl3-devel ncurses-devel git || true
if [ ! -x /opt/wifi/bin/horst ]; then
  rm -rf /opt/wifi/horst
  mkdir -p /opt/wifi/bin
  if git clone --depth 1 https://github.com/br101/horst.git /opt/wifi/horst; then
    if make -C /opt/wifi/horst >/dev/null 2>&1 && [ -x /opt/wifi/horst/horst ]; then
      ln -sf /opt/wifi/horst/horst /opt/wifi/bin/horst
    else
      warn "horst did not build; install it by hand if you need it."
    fi
  fi
fi

say "Cloning framework tools to /opt/wifi (eaphammer, fern)"
mkdir -p /opt/wifi/bin
clone() { # url dir launcher binary
  [ -d "/opt/wifi/$2" ] || git clone --depth 1 "$1" "/opt/wifi/$2" || true
  ln -sf "/opt/wifi/$2/$3" "/opt/wifi/bin/$4" 2>/dev/null || true
}
clone https://github.com/s0lst1c3/eaphammer.git eaphammer eaphammer eaphammer
clone https://github.com/savio-code/fern-wifi-cracker.git fern fern-wifi-cracker fern-wifi-cracker
chmod -R a+rx /opt/wifi/bin 2>/dev/null || true
warn "eaphammer and fern may need their own setup from each project README."

say "Done. Reconnect the USB adapter if a tool reports it is busy."
echo "Open Daru -> Wi-Fi analysis -> Tools to confirm each one shows as installed."
