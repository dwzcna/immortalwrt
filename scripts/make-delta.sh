#!/bin/sh
# make-delta.sh <base.itb> <target.itb> <output.delta>
# Generates an XR1710G delta upgrade file:
#   key=value header lines + "---" + bsdiff payload
set -e
BASE="$1"
TARGET="$2"
OUT="$3"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$BASE" "$TARGET" "$TMP/payload.bsdiff" <<'PYEOF'
import sys, bsdiff4
bsdiff4.file_diff(sys.argv[1], sys.argv[2], sys.argv[3])
PYEOF

base_len=$(wc -c < "$BASE")
base_sha256=$(sha256sum "$BASE" | cut -d' ' -f1)
target_sha256=$(sha256sum "$TARGET" | cut -d' ' -f1)

{
	echo "base_len=$base_len"
	echo "base_sha256=$base_sha256"
	echo "target_sha256=$target_sha256"
	echo "---"
	cat "$TMP/payload.bsdiff"
} > "$OUT"

echo "delta written: $OUT ($(wc -c < "$OUT") bytes)"
