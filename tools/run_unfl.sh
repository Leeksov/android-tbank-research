#!/usr/bin/env bash
# Unflatten the 14 CFF functions of the T-Bank 8.9.1 libi.so.
# usage: LIBI=path/to/libi.so tools/run_unfl.sh <out.so> <log> [start:end ...]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${LIBI:?set LIBI to the original arm64-v8a libi.so}"
F=(90cc0:93228 9387c:94c9c e8840:eab78 11b5ac:11bad4 14eae8:14ee58 14f7b0:152738 157868:157b00
   158148:158e7c 161728:167a2c 16acf8:16aff0 170c54:174098 17bc58:17c5d0 1a2114:1a2374 1e1fac:1e2410)
out=$1; log=$2; shift 2
[ $# -gt 0 ] && F=("$@")
python3 "$here/ollvm_unflatten.py" "$LIBI" "$out" "$log" "${F[@]}"
