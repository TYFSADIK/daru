#!/usr/bin/env bash
# God's Eye View: the live 3D globe on Daru's World view page.
. "$(dirname "$0")/lib.sh"
DIR="${GEV_DIR:-$HOME/gods-eye-view}"
NODE="$OPT/node/bin"
case "${1:-status}" in
install)
  [ -x "$NODE/node" ] || bash "$(dirname "$0")/node.sh" install
  have git || die "git is needed (Fedora: sudo dnf install git; Debian/Ubuntu: sudo apt install git)"
  if [ -d "$DIR/.git" ]; then
    say "Updating $DIR"
    # Take Daru's additions out first so the update applies cleanly.
    git -C "$DIR" checkout -- src/app/embed.js 2>/dev/null || true
    rm -f "$DIR/src/app/daruOverlays.js"
    git -C "$DIR" pull --ff-only
  else git clone --depth 1 https://github.com/bilawalsidhu/gods-eye-view.git "$DIR"; fi
  # Daru's additions: map labels, roads and styles, and the camera reports
  # the World view page shows details from.
  say "Adding Daru's map layers"
  cp "$(dirname "$0")/worldview-daru.js" "$DIR/src/app/daruOverlays.js"
  embed="$DIR/src/app/embed.js"
  if ! grep -q "installDaruOverlays" "$embed"; then
    sed -i "0,/^import /s||import { installDaruOverlays } from './daruOverlays.js';\nimport |" "$embed"
    sed -i "s|^  windowRef.addEventListener('message', onMessage);\$|&\n  installDaruOverlays({ viewer, windowRef, peer });|" "$embed"
  fi
  grep -q "installDaruOverlays({" "$embed" || say "Warning: the globe changed upstream; map labels and place details are not available"
  # npm ci replaces node_modules: a globe still running from the old copy
  # would answer its module requests with 504 until restarted.
  systemctl --user stop daru-worldview.service 2>/dev/null || true
  say "Installing its packages (a few minutes)"
  (cd "$DIR" && PATH="$NODE:$PATH" npm ci --no-audit --no-fund)
  env_default worldview HOST 127.0.0.1
  env_default worldview PORT 4173
  env_default worldview GEV_EMBED_FRAME_ANCESTORS "http://127.0.0.1:8088 http://localhost:8088"
  # The old unit name from before the control center.
  systemctl --user disable --now gods-eye-view.service 2>/dev/null || true
  rm -f "$UNITS/gods-eye-view.service"
  write_unit worldview "God's Eye View globe" "/bin/sh -c 'exec \"$NODE/npm\" run dev -- --host \"\$HOST\" --port \"\$PORT\" --strictPort'" "WorkingDirectory=$DIR
Environment=PATH=$NODE:/usr/local/bin:/usr/bin"
  systemctl --user enable daru-worldview.service
  systemctl --user restart daru-worldview.service
  say "God's Eye View is running on 127.0.0.1:4173"
  ;;
uninstall) remove_unit worldview; rm -rf "$DIR"; say "God's Eye View removed" ;;
version)
  [ -f "$DIR/package.json" ] || exit 0
  v=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DIR/package.json")
  h=$(git -C "$DIR" rev-parse --short=7 HEAD 2>/dev/null)
  echo "$v${h:+ ($h)}"
  ;;
latest) git ls-remote https://github.com/bilawalsidhu/gods-eye-view.git HEAD 2>/dev/null | cut -c1-7 ;;
status)
  [ -f "$DIR/package.json" ] && [ -d "$DIR/node_modules" ] && echo installed=yes || echo installed=no
  unit_status worldview
  ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
