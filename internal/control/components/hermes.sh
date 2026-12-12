#!/usr/bin/env bash
# Hermes Agent (Nous Research), with browser and computer use.
. "$(dirname "$0")/lib.sh"
case "${1:-status}" in
install)
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL https://hermes-agent.nousresearch.com/install.sh -o "$tmp/install.sh"
  bash "$tmp/install.sh" --non-interactive
  ;;
uninstall)
  if [ -x "$BIN/hermes" ]; then "$BIN/hermes" uninstall --yes 2>/dev/null || "$BIN/hermes" uninstall </dev/null || true; fi
  rm -rf "$HOME/.hermes/hermes-agent" "$BIN/hermes"
  say "Hermes removed (its memory and settings stay in ~/.hermes)"
  ;;
version) [ -x "$BIN/hermes" ] && "$BIN/hermes" --version 2>/dev/null | head -1 | grep -oE 'v[0-9][0-9.]*' | tr -d v ;;
latest) gh_latest NousResearch/hermes-agent ;;
status) [ -x "$BIN/hermes" ] && echo installed=yes || echo installed=no ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
