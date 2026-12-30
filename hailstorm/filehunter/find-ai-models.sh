#!/usr/bin/env sh
# Find every AI model file (GGUF, safetensors, PyTorch, ONNX ...) under the given
# folders (default: your home folder) and report duplicates.
#   ./find-ai-models.sh /mnt/data ~/Downloads --collect ~/Models --fix-extensions
cd "$(dirname "$0")" && exec python3 hunt.py --types ai --min-size 1M "$@"
