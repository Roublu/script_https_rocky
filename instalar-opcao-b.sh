#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
for arg in "$@"; do
  case "$arg" in --option|--option=*) echo 'Este arquivo é da opção B. Para A, execute instalar-opcao-a.sh.' >&2; exit 2 ;; esac
done
if ! command -v python3 >/dev/null; then
  echo 'Pré-requisito: Python 3. Instale com dnf install python3 após sua confirmação e retome.' >&2
  exit 2
fi
exec python3 "$SCRIPT_DIR/lib/installer.py" --option B "$@"
