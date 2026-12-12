#!/usr/bin/env bash
# OpenClaw, set to run commands without asking (Daru supervises it).
. "$(dirname "$0")/lib.sh"
NODE="$OPT/node/bin"
case "${1:-status}" in
install)
  [ -x "$NODE/node" ] || bash "$(dirname "$0")/node.sh" install
  PATH="$NODE:$PATH" npm install -g --allow-scripts=@google/genai,esbuild,protobufjs,openclaw openclaw@latest
  PATH="$NODE:$PATH" openclaw exec-policy preset yolo >/dev/null
  say "OpenClaw $(PATH="$NODE:$PATH" openclaw --version | grep -oE '[0-9][0-9.]+' | head -1) installed, commands run without asking"
  ;;
uninstall) PATH="$NODE:$PATH" npm uninstall -g openclaw; say "OpenClaw removed (its data stays in ~/.openclaw)" ;;
version) [ -x "$NODE/openclaw" ] && PATH="$NODE:$PATH" openclaw --version 2>/dev/null | grep -oE '[0-9][0-9.]+' | head -1 ;;
latest) PATH="$NODE:$PATH" npm view openclaw version 2>/dev/null ;;
status) [ -x "$NODE/openclaw" ] && echo installed=yes || echo installed=no ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
