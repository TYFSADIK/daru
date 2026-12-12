#!/usr/bin/env bash
# llama.cpp server: runs GGUF model files, on the CPU or a GPU.
. "$(dirname "$0")/lib.sh"
DIR="$OPT/llama.cpp"
case "${1:-status}" in
install)
  [ "$(arch)" = amd64 ] || [ "$(arch)" = arm64 ] || die "unsupported CPU"
  variant=${LLAMA_VARIANT:-}
  if [ -z "$variant" ]; then
    if [ "$(arch)" = arm64 ]; then variant=arm64
    elif has_nvidia; then variant=cuda-12.8-x64
    elif has_vulkan_gpu; then variant=vulkan-x64
    else variant=x64; fi
  fi
  say "Build: $variant"
  url=$(gh_asset ggml-org/llama.cpp "^llama-b[0-9]+-bin-ubuntu-$variant\.tar\.gz$") || die "could not find the llama.cpp download"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  fetch "$url" "$tmp/llama.tar.gz"
  rm -rf "$DIR.new"; mkdir -p "$DIR.new"
  tar -xzf "$tmp/llama.tar.gz" -C "$DIR.new"
  # The archive holds one top folder; flatten it.
  inner=$(find "$DIR.new" -name llama-server -type f -printf '%h\n' | head -1)
  [ -n "$inner" ] || die "llama-server is missing from the download"
  systemctl --user stop daru-llamacpp.service 2>/dev/null || true
  rm -rf "$DIR"; mv "$inner" "$DIR"; rm -rf "$DIR.new"
  echo "$variant" >"$DIR/.variant"
  for b in llama-server llama-cli; do [ -x "$DIR/$b" ] && ln -sf "$DIR/$b" "$BIN/$b"; done
  env_default llamacpp LLAMA_ARG_HOST 127.0.0.1
  env_default llamacpp LLAMA_ARG_PORT "$(free_port 8080)"
  env_default llamacpp LLAMA_ARG_CTX_SIZE 16384
  env_default llamacpp LLAMA_ARG_N_GPU_LAYERS 99
  env_default llamacpp LLAMA_ARG_JINJA 1
  env_default llamacpp LLAMA_ARG_MODELS_DIR "$MODELS"
  env_default llamacpp LLAMA_ARG_MODELS_MAX 1
  write_unit llamacpp "llama.cpp server" "$DIR/llama-server" "Environment=LD_LIBRARY_PATH=$DIR"
  say "llama.cpp ($variant) installed. Put GGUF models in $MODELS or download them in Daru, then start it there."
  ;;
uninstall)
  remove_unit llamacpp
  rm -rf "$DIR" "$BIN/llama-server" "$BIN/llama-cli"
  say "llama.cpp removed (model files stay in $MODELS)"
  ;;
version) [ -x "$DIR/llama-server" ] && LD_LIBRARY_PATH="$DIR" "$DIR/llama-server" --version 2>&1 | grep -o 'version: [0-9]*[^ ]*' | head -1 | cut -d' ' -f2 ;;
latest) gh_latest ggml-org/llama.cpp ;;
status)
  [ -x "$DIR/llama-server" ] && echo installed=yes || echo installed=no
  unit_status llamacpp
  ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
