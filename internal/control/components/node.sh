#!/usr/bin/env bash
# Node.js (LTS), needed by OpenClaw and God's Eye View. Verified against the
# official SHA-256 list before it is unpacked.
. "$(dirname "$0")/lib.sh"
DIR="$OPT/node"
case "${1:-status}" in
install)
  major=${NODE_MAJOR:-24}
  a=$(arch); [ "$a" = amd64 ] && a=x64
  base="https://nodejs.org/dist/latest-v$major.x"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL "$base/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt"
  file=$(grep -oE "node-v[0-9.]+-linux-$a\.tar\.xz" "$tmp/SHASUMS256.txt" | head -1)
  [ -n "$file" ] || die "no Node.js $major build for linux-$a"
  fetch "$base/$file" "$tmp/$file"
  (cd "$tmp" && grep " $file\$" SHASUMS256.txt | sha256sum -c -) || die "Node.js checksum mismatch"
  rm -rf "$DIR.new"; mkdir -p "$DIR.new"
  tar -xJf "$tmp/$file" -C "$DIR.new" --strip-components=1
  # Programs installed with npm -g (OpenClaw) live inside this folder: carry
  # them, and their commands, over to the new Node.js.
  if [ -d "$DIR/lib/node_modules" ]; then
    for m in "$DIR"/lib/node_modules/* "$DIR"/lib/node_modules/@*/*; do
      [ -e "$m" ] || continue
      rel=${m#"$DIR"/lib/node_modules/}
      case "$rel" in npm | corepack | @*/) continue ;; esac
      [ -e "$DIR.new/lib/node_modules/$rel" ] && continue
      mkdir -p "$(dirname "$DIR.new/lib/node_modules/$rel")"
      cp -a "$m" "$DIR.new/lib/node_modules/$rel"
    done
    for b in "$DIR"/bin/*; do
      n=$(basename "$b")
      [ -L "$b" ] && [ ! -e "$DIR.new/bin/$n" ] && cp -a "$b" "$DIR.new/bin/$n"
    done
  fi
  rm -rf "$DIR"; mv "$DIR.new" "$DIR"
  for b in node npm npx; do ln -sf "$DIR/bin/$b" "$BIN/$b"; done
  say "Node.js $("$DIR/bin/node" --version) installed"
  ;;
uninstall) rm -rf "$DIR"; for b in node npm npx; do rm -f "$BIN/$b"; done; say "Node.js removed" ;;
version) [ -x "$DIR/bin/node" ] && "$DIR/bin/node" --version | tr -d v ;;
latest) curl -fsSL -m 20 "https://nodejs.org/dist/latest-v${NODE_MAJOR:-24}.x/SHASUMS256.txt" | grep -oE 'node-v[0-9.]+-linux' | head -1 | sed 's/node-v//; s/-linux//' ;;
status) [ -x "$DIR/bin/node" ] && echo installed=yes || echo installed=no ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
