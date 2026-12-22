#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if ! command -v python3 >/dev/null; then
  echo 'Pré-requisito: Python 3. No Mint, instale com sudo apt-get install python3 e retome.' >&2
  exit 2
fi
exec python3 "$SCRIPT_DIR/mint_client.py" "$@"
