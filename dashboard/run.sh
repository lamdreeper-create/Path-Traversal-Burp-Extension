#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ ! -x "$SCRIPT_DIR/.venv/bin/uvicorn" ]]; then
  echo "[!] Không tìm thấy .venv/bin/uvicorn. Hãy chạy: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

echo "[*] Khởi chạy PT Assistant Dashboard tại http://127.0.0.1:8787 ..."
exec "$SCRIPT_DIR/.venv/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8787
