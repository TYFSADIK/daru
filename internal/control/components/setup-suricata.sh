#!/usr/bin/env bash
# One-time setup of the Suricata network monitor for Daru (Fedora / RHEL).
#
#   sudo bash scripts/setup-suricata.sh [interface]
#
# It installs Suricata, downloads the free Emerging Threats Open rules, keeps
# them updated daily, starts the monitor on the network card used for the
# internet (or the one given), and lets the Daru user read eve.json through
# a file ACL, so Daru itself never needs root. Run it again at any time; it
# is safe to repeat.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

# The account that runs Daru and must read eve.json. With sudo it is the
# person who ran sudo; DARU_USER overrides it. When Daru itself runs as root
# (sudo ./install.sh), root reads the log anyway and no file ACL is needed.
DARU_USER="${DARU_USER:-${SUDO_USER:-root}}"
if ! id "$DARU_USER" >/dev/null 2>&1; then
  echo "No such account: $DARU_USER. Set DARU_USER to the account that runs Daru." >&2
  exit 1
fi

# Minimal installs (containers, cloud images) may lack the ip command.
if ! command -v ip >/dev/null 2>&1 && command -v dnf >/dev/null 2>&1; then
  dnf install -y -q iproute
fi
IFACE="${1:-$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')}"
if [[ -z "$IFACE" ]] || ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "Could not find the network card. Pass it, for example: sudo bash $0 wlp0s20f3" >&2
  exit 1
fi
echo "==> Network card: $IFACE"

echo "==> Installing Suricata"
if command -v dnf >/dev/null; then
  dnf install -y suricata
else
  echo "This script supports dnf (Fedora/RHEL). Install suricata with your package manager and re-run." >&2
  exit 1
fi

echo "==> Telling Suricata which card to watch"
SYSCONF=/etc/sysconfig/suricata
if [[ -f "$SYSCONF" ]]; then
  cp -n "$SYSCONF" "$SYSCONF.daru-backup" || true
  if grep -q '^OPTIONS=' "$SYSCONF"; then
    sed -i "s|^OPTIONS=.*|OPTIONS=\"-i $IFACE --user suricata \"|" "$SYSCONF"
  else
    echo "OPTIONS=\"-i $IFACE --user suricata \"" >>"$SYSCONF"
  fi
fi

CONF=/etc/suricata/suricata.yaml
cp -n "$CONF" "$CONF.daru-backup" || true
# Use the rules suricata-update writes, and make sure eve.json is on.
sed -i 's|^default-rule-path:.*|default-rule-path: /var/lib/suricata/rules|' "$CONF"
if ! grep -q '^ *- suricata.rules' "$CONF"; then
  sed -i '/^rule-files:/a\  - suricata.rules' "$CONF"
fi
# The card name in the first af-packet entry (eth0 by default, or the card a
# previous run set).
sed -i "/^af-packet:/,/^[^ #]/{0,/^  - interface: [^d]/s/^  - interface: [^ ]*/  - interface: $IFACE/}" "$CONF"
# Suricata keeps its compiled rule cache here; without it every start
# recompiles the rules and logs a warning.
if id suricata >/dev/null 2>&1; then
  mkdir -p /var/lib/suricata/cache/sgh
  chown -R suricata:suricata /var/lib/suricata/cache
fi

echo "==> Following the network card if its name changes"
# USB adapters get a new name when they move to another port, and Suricata
# then fails to start because the card it was told to watch is gone. Before
# each start, point it at the card that carries the default route.
mkdir -p /usr/local/libexec /etc/systemd/system/suricata.service.d
cat >/usr/local/libexec/daru-suricata-iface <<'EOF'
#!/bin/bash
# Installed by Daru's setup-suricata.sh. Runs before Suricata starts.
SYSCONF=/etc/sysconfig/suricata
CONF=/etc/suricata/suricata.yaml
[ -f "$SYSCONF" ] || exit 0
cur=$(sed -n 's/^OPTIONS=.*-i \([^ "]*\).*/\1/p' "$SYSCONF")
want=$(ip -4 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
if [ -z "$want" ]; then
  # No default route yet: keep the configured card while it exists,
  # otherwise take the first physical card that is up.
  if [ -n "$cur" ] && [ -e "/sys/class/net/$cur" ]; then exit 0; fi
  for d in /sys/class/net/*; do
    [ -e "$d/device" ] && [ "$(cat "$d/operstate" 2>/dev/null)" = up ] && { want=${d##*/}; break; }
  done
fi
if [ -z "$want" ] || [ "$want" = "$cur" ]; then exit 0; fi
sed -i "s|^OPTIONS=.*|OPTIONS=\"-i $want --user suricata \"|" "$SYSCONF"
if [ -n "$cur" ] && [ -f "$CONF" ]; then
  sed -i "s/^  - interface: $cur\$/  - interface: $want/" "$CONF"
fi
echo "Suricata now watches $want (was ${cur:-none})"
EOF
chmod 755 /usr/local/libexec/daru-suricata-iface
cat >/etc/systemd/system/suricata.service.d/daru-iface.conf <<'EOF'
# Installed by Daru's setup-suricata.sh.
[Service]
ExecStartPre=/usr/local/libexec/daru-suricata-iface
# If the card disappears while running, try again; the line above then
# picks the card's new name.
Restart=on-failure
RestartSec=30
EOF

echo "==> Downloading the Emerging Threats Open rules"
suricata-update --no-test || suricata-update

echo "==> Checking the configuration"
suricata -T -c "$CONF" -i "$IFACE" >/dev/null

# The test above runs as root and can leave root-owned log files behind.
# Suricata drops to the suricata user when it starts, and then cannot open
# them: the monitor runs but writes nothing. Hand them back.
if id suricata >/dev/null 2>&1; then
  mkdir -p /var/log/suricata
  chown suricata:suricata /var/log/suricata
  find /var/log/suricata -maxdepth 1 -type f -exec chown suricata:suricata {} + 2>/dev/null || true
fi

# On Wi-Fi the driver hands Suricata frames it cannot decode, and the
# "Ethertype unknown" decoder rule fires hundreds of times an hour, burying
# real alerts. Turn that one rule off for wireless cards.
if [[ -d "/sys/class/net/$IFACE/wireless" ]]; then
  touch /etc/suricata/disable.conf
  grep -qx '2200121' /etc/suricata/disable.conf || echo '2200121' >>/etc/suricata/disable.conf
  suricata-update --no-test -q || true
fi

echo "==> Daily rule updates"
cat >/etc/systemd/system/suricata-update.service <<'EOF'
[Unit]
Description=Update Suricata rules (Emerging Threats Open)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/suricata-update --no-test
ExecStartPost=/usr/bin/systemctl try-reload-or-restart suricata.service
EOF
cat >/etc/systemd/system/suricata-update.timer <<'EOF'
[Unit]
Description=Daily Suricata rule update

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

echo "==> Starting the monitor"
systemctl daemon-reload
systemctl enable suricata.service
# Restart (not just start) so a re-run picks up a changed card or rule set.
systemctl restart suricata.service
systemctl enable --now suricata-update.timer

LOGDIR=/var/log/suricata
mkdir -p "$LOGDIR"
for _ in $(seq 1 20); do [[ -f "$LOGDIR/eve.json" ]] && break; sleep 1; done
if [[ "$DARU_USER" != "root" ]]; then
  echo "==> Letting $DARU_USER read the monitor's log"
  command -v setfacl >/dev/null || dnf install -y acl
  setfacl -m "u:$DARU_USER:rx" "$LOGDIR"
  setfacl -d -m "u:$DARU_USER:r" "$LOGDIR"
  [[ -f "$LOGDIR/eve.json" ]] && setfacl -m "u:$DARU_USER:r" "$LOGDIR/eve.json"
fi
# Rotation recreates eve.json; the default ACL above covers new files, and
# this keeps it readable even if a rotation tool resets permissions.
cat >/etc/logrotate.d/suricata-daru <<EOF
$LOGDIR/eve.json {
    daily
    rotate 7
    missingok
    compress
    delaycompress
    sharedscripts
    postrotate
        /bin/kill -HUP \$(cat /var/run/suricata.pid 2>/dev/null) 2>/dev/null || true
        setfacl -m u:$DARU_USER:r $LOGDIR/eve.json 2>/dev/null || true
    endscript
}
EOF
# The package ships its own rule for these files; keep only ours for eve.json.
if [[ -f /etc/logrotate.d/suricata ]] && grep -q 'eve.json\|\*.json\|\*.log' /etc/logrotate.d/suricata; then
  sed -i 's|/var/log/suricata/\*.log /var/log/suricata/\*.json|/var/log/suricata/*.log|' /etc/logrotate.d/suricata || true
fi

echo
systemctl --no-pager --lines=0 status suricata.service | head -5
echo
echo "Done. Suricata is watching $IFACE. Daru reads $LOGDIR/eve.json within 30 seconds:"
echo "open Daru, Admin, Network monitor."
