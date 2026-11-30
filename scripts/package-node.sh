#!/usr/bin/env sh
# Packages a built xcr-node as the node-only download that validators install:
#   xcr-node-linux-<arch>.tar.gz          xcr-node, LICENSE-MIT, LICENSE-APACHE
#   xcr-node-linux-<arch>.tar.gz.sha256   "<sha256>  xcr-node-linux-<arch>.tar.gz"
#
# Usage: scripts/package-node.sh <path/to/xcr-node> <arch> <out-dir>
# The release workflow and the CI redeploy test both use it, so CI checks what releases ship.
set -eu

BIN="$1"
ARCH="$2"
OUT="$3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="xcr-node-linux-$ARCH.tar.gz"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
install -m 755 "$BIN" "$STAGE/xcr-node"
cp "$ROOT/LICENSE-MIT" "$ROOT/LICENSE-APACHE" "$STAGE/"

mkdir -p "$OUT"
tar -czf "$OUT/$NAME" -C "$STAGE" xcr-node LICENSE-MIT LICENSE-APACHE
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
echo "$OUT/$NAME ($("$STAGE/xcr-node" --version))"
