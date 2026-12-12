#!/usr/bin/env bash
# Ollama: runs open models locally with one command per model.
. "$(dirname "$0")/lib.sh"
DIR="$OPT/ollama"
case "${1:-status}" in
install)
  have zstd || die "zstd is needed to unpack Ollama (Fedora: sudo dnf install zstd; Debian/Ubuntu: sudo apt install zstd)"
  a=$(arch)
  url=$(gh_asset ollama/ollama "^ollama-linux-$a\.tar\.zst$") || die "could not find the Ollama download"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  fetch "$url" "$tmp/ollama.tar.zst"
  say "Unpacking"
  rm -rf "$DIR.new"; mkdir -p "$DIR.new"
  tar --zstd -xf "$tmp/ollama.tar.zst" -C "$DIR.new"
  systemctl --user stop daru-ollama.service 2>/dev/null || true
  rm -rf "$DIR"; mv "$DIR.new" "$DIR"
  ln -sf "$DIR/bin/ollama" "$BIN/ollama"
  env_default ollama OLLAMA_HOST 127.0.0.1:11434
  env_default ollama OLLAMA_MODELS "$HOME/.ollama/models"
  env_default ollama OLLAMA_KEEP_ALIVE 10m
  env_default ollama OLLAMA_CONTEXT_LENGTH 16384
  env_default ollama OLLAMA_VULKAN 0
  write_unit ollama "Ollama local models" "$DIR/bin/ollama serve"
  systemctl --user enable --now daru-ollama.service
  say "Ollama $("$DIR/bin/ollama" --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1) is running on 127.0.0.1:11434"
  ;;
uninstall)
  remove_unit ollama
  rm -rf "$DIR" "$BIN/ollama"
  say "Ollama removed (downloaded models stay in ~/.ollama/models)"
  ;;
version) [ -x "$DIR/bin/ollama" ] && "$DIR/bin/ollama" --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1 ;;
latest) gh_latest ollama/ollama ;;
status)
  [ -x "$DIR/bin/ollama" ] && echo installed=yes || echo installed=no
  unit_status ollama
  ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
