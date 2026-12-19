#!/usr/bin/env bash
# Build Linux release wheels for fast-gmssld.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== 1. Cleaning Python __pycache__ ==="
rm -rf "$ROOT/python/fast_gmssld/__pycache__"

echo "=== 2. Building Linux wheels via maturin ==="
mkdir -p "$ROOT/dist"
ARGS=(build --release --out "$ROOT/dist")
for ver in "${@:-3.10 3.11 3.12 3.13 3.14 3.14t 3.15 3.15t}"; do
    if py="$(uv python find "$ver" 2>/dev/null)"; then
        echo "  Found Python $ver -> $py"
        ARGS+=(-i "$py")
    fi
done

maturin "${ARGS[@]}"
ls -lh "$ROOT/dist"/*.whl
