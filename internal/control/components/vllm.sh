#!/usr/bin/env bash
# vLLM: a fast model server. Uses the NVIDIA GPU when CUDA works, otherwise
# its CPU build (much slower; good for small models and testing).
. "$(dirname "$0")/lib.sh"
DIR="$OPT/vllm"
case "${1:-status}" in
install)
  have uv || { say "Installing uv (Python package manager)"; curl -LsSf https://astral.sh/uv/install.sh | sh; export PATH="$HOME/.local/bin:$PATH"; }
  py=${VLLM_PYTHON:-3.12}
  systemctl --user stop daru-vllm.service 2>/dev/null || true
  rm -rf "$DIR"
  uv venv --python "$py" "$DIR"
  if has_nvidia && [ "${VLLM_CPU:-0}" != 1 ]; then
    say "NVIDIA GPU found: installing the CUDA build"
    VIRTUAL_ENV="$DIR" uv pip install --python "$DIR/bin/python" vllm
    echo cuda >"$DIR/.variant"
  else
    say "No usable NVIDIA GPU: installing the CPU build"
    [ "$(arch)" = amd64 ] || [ "$(arch)" = arm64 ] || die "unsupported CPU"
    m=x86_64; [ "$(arch)" = arm64 ] && m=aarch64
    url=$(gh_asset vllm-project/vllm "^vllm-.*\+cpu-cp38-abi3-manylinux_[0-9_]+_$m\.whl$") || die "could not find the vLLM CPU build"
    VIRTUAL_ENV="$DIR" uv pip install --python "$DIR/bin/python" "$url" --extra-index-url https://download.pytorch.org/whl/cpu --index-strategy unsafe-best-match
    echo cpu >"$DIR/.variant"
  fi
  ln -sf "$DIR/bin/vllm" "$BIN/vllm"
  env_default vllm VLLM_MODEL Qwen/Qwen3-0.6B
  env_default vllm VLLM_HOST 127.0.0.1
  env_default vllm VLLM_PORT "$(free_port 8000)"
  env_default vllm VLLM_MAX_MODEL_LEN 8192
  env_default vllm VLLM_CPU_KVCACHE_SPACE 4
  env_default vllm VLLM_EXTRA_ARGS "--enable-auto-tool-choice --tool-call-parser hermes"
  env_default vllm HF_HOME "$HOME/.cache/huggingface"
  write_unit vllm "vLLM model server" "/bin/sh -c 'exec \"$DIR/bin/vllm\" serve \"\$VLLM_MODEL\" --host \"\$VLLM_HOST\" --port \"\$VLLM_PORT\" --max-model-len \"\$VLLM_MAX_MODEL_LEN\" \$VLLM_EXTRA_ARGS'" "TimeoutStartSec=900"
  say "vLLM ($(cat "$DIR/.variant")) installed. Pick a model in Daru and start it there."
  ;;
uninstall)
  remove_unit vllm
  rm -rf "$DIR" "$BIN/vllm"
  say "vLLM removed (downloaded models stay in ~/.cache/huggingface)"
  ;;
version) [ -x "$DIR/bin/python" ] && "$DIR/bin/python" -c 'import importlib.metadata as m; print(m.version("vllm"))' 2>/dev/null ;;
latest) curl -fsSL -m 20 https://pypi.org/pypi/vllm/json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["info"]["version"])' ;;
status)
  [ -x "$DIR/bin/vllm" ] && echo installed=yes || echo installed=no
  unit_status vllm
  ;;
*) die "usage: $0 install|uninstall|status|version|latest" ;;
esac
