#!/bin/sh
# Ambil ikcp.c/ikcp.h matang dari skywind3000/kcp cabang v1 (stabil).
# Bukan ARQ tulis sendiri. File hasil unduhan tidak di-commit.
set -eu
DIR="$(dirname "$0")/../third_party/kcp"
mkdir -p "$DIR"
BASE="https://raw.githubusercontent.com/skywind3000/kcp/v1"
for f in ikcp.c ikcp.h LICENSE; do
  if [ ! -s "$DIR/$f" ]; then
    curl -fsSL "$BASE/$f" -o "$DIR/$f.tmp"
    mv "$DIR/$f.tmp" "$DIR/$f"
  fi
done
grep -q "ikcp_create" "$DIR/ikcp.h"
grep -q "ikcp_input" "$DIR/ikcp.c"
echo "ikcp siap di $DIR"
