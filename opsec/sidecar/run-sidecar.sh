#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SIDECAR_HOME="${AITS_ORACLE_SIDECAR_HOME:-$HOME/.aits/oracle-sidecar}"
VENV_DIR="$SIDECAR_HOME/.venv"

if ! command -v uv >/dev/null 2>&1; then
  echo "error: uv is required but not found in PATH" >&2
  exit 1
fi

mkdir -p -m 700 "$SIDECAR_HOME"

if [ ! -x "$VENV_DIR/bin/python3" ]; then
  uv venv "$VENV_DIR"
fi

if ! "$VENV_DIR/bin/python3" -c "import onnxruntime, tokenizers, numpy" >/dev/null 2>&1; then
  uv pip install --python "$VENV_DIR/bin/python3" onnxruntime tokenizers numpy
fi

exec "$VENV_DIR/bin/python3" "$SCRIPT_DIR/server.py" "$@"
