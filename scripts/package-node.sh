#!/usr/bin/env sh
## ============================================================================================== ##
##                          ..::-----::..                                                         ##
##                    ..::--=============--::..                     CREDITS (XCR)                 ##
##              ..::--=========================--::..               ----------------------------- ##
##        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  ##
##  ..::--==================-------------==================--::..                                 ##
## :==================-------------------------==================:  INTEGRITY                     ##
## :==============---------------------------------==============:  INNOVATION                    ##
## :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           ##
## :=========--------###---------------------###--------=========:                                ##
## :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      ##
## :=========--------#####-----------------#####--------=========:  Apache-2.0                    ##
## :=================#####=================#####=================:  Copyright (c) 2026 Credits    ##
## :---------======###############################======---------:                                ##
## :---------======###############################======---------:  ----------------------------- ##
## :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci ##
## :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy ##
##  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe ##
##  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs ##
##  :----------=============######+######=============----------:   xgdo xgfu                     ##
##   :----------=============###########=============----------:    ----------------------------- ##
##    :----------=============#########=============----------:                                   ##
##     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  ##
##      :-----------============#####============-----------:                                     ##
##        :-----------===========###===========-----------:                                       ##
##         :------------==========#==========------------:                                        ##
##           :-------------===============-------------:                                          ##
##             ::---------------=====---------------::                                            ##
##                ::-------------------------------::                                             ##
##                   ::-------------------------::                                                ##
##                       :::---------------:::                                                    ##
##                            :::::::::::                                                         ##
## ============================================================================================== ##

# Packages a built xcr-node as the node-only download that validators install:
#   xcr-node-linux-<arch>.tar.gz          xcr-node, LICENSE
#   xcr-node-linux-<arch>.tar.gz.sha256   "<sha256>  xcr-node-linux-<arch>.tar.gz"
#
# Usage: scripts/package-node.sh <path/to/xcr-node> <arch> <out-dir>
# The CI redeploy test uses it to check an archive laid out as releases ship it. Releases make
# theirs in contrib/repro/build-inside.sh, packed the same deterministic way: name order, the
# commit's time, root owner, fixed modes and gzip -n (docs/REPRODUCIBLE_BUILDS.md).
set -eu

BIN="$1"
ARCH="$2"
OUT="$3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="xcr-node-linux-$ARCH.tar.gz"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
install -m 755 "$BIN" "$STAGE/xcr-node"
install -m 644 "$ROOT/LICENSE" "$STAGE/LICENSE"
MTIME="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)}"

mkdir -p "$OUT"
tar --sort=name --mtime="@$MTIME" --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' \
    --format=gnu -C "$STAGE" -cf - LICENSE xcr-node | gzip -9 -n > "$OUT/$NAME"
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
echo "$OUT/$NAME ($("$STAGE/xcr-node" --version))"
