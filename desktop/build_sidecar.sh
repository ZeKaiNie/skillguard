#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
OUT="$ROOT/desktop/src-tauri/binaries"
NAME="skillguard-backend-${TARGET}"

mkdir -p "$OUT"
uv run --with pyinstaller pyinstaller \
  --clean \
  --onefile \
  --name skillguard-backend \
  --paths "$ROOT/backend" \
  "$ROOT/desktop/sidecar_entry.py"
cp "$ROOT/dist/skillguard-backend" "$OUT/$NAME"
rm -rf "$ROOT/build" "$ROOT/dist" "$ROOT/skillguard-backend.spec"
chmod +x "$OUT/$NAME"
echo "sidecar: $OUT/$NAME"
