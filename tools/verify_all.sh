#!/usr/bin/env bash
# Differential verification (whole-function and per-site) of an unflattened libi.so.
# usage: LIBI=path/to/libi.so tools/verify_all.sh <patched.so> <outdir>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${LIBI:?set LIBI to the original arm64-v8a libi.so}"
so=$1; od=$2; mkdir -p "$od"
for f in 90cc0 9387c e8840 11b5ac 14eae8 14f7b0 157868 158148 161728 16acf8 170c54 17bc58 1a2114 1e1fac; do
  python3 "$here/verify_unfl.py" --local "$LIBI" "$so" "$f" --seeds 6 --maxn 6000 > "$od/$f.txt" 2>&1 &
  python3 "$here/verify_unfl.py" "$LIBI" "$so" "$f" --seeds 8 --maxn 60000 > "$od/full_$f.txt" 2>&1 &
done
wait
