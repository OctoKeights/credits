#!/bin/sh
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

# Rebuilds xcr-core's release binaries in the locked environment and prints their SHA-256 list.
# This is what an independent builder runs (docs/REPRODUCIBLE_BUILDS.md):
#
#   git clone https://github.com/xcr-org/xcr-core && cd xcr-core
#   git checkout v0.5.6                       # the release tag to check
#   contrib/repro/build.sh v0.5.6             # results in ./repro-v0.5.6/dist
#   contrib/repro/attest.sh repro-v0.5.6/dist/SHA256SUMS --key ~/.ssh/id_ed25519 --name <you>
#
# Options:
#   [<tag or commit>]     what to build (default HEAD). The build environment and scripts come
#                         from your working tree, so check the tag out first.
#   --out <dir>           where to put the results (default ./repro-<ref>)
#   --targets "<list>"    a subset of "linux-x86_64 linux-aarch64 windows-x86_64"
#   --jobs <n>            limit parallel compile jobs (the result is the same either way)
#
# Needs Docker or Podman (XCR_CONTAINER=podman to choose), about 15 GB of disk space, and an
# x86-64 machine (or emulation). Network access is used only to build the image.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF=HEAD
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --targets) XCR_TARGETS="$2"; export XCR_TARGETS; shift 2 ;;
        --jobs) XCR_JOBS="$2"; export XCR_JOBS; shift 2 ;;
        -h|--help) sed -n '36,52p' "$0"; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) REF="$1"; shift ;;
    esac
done

ENGINE="${XCR_CONTAINER:-}"
if [ -z "$ENGINE" ]; then
    if command -v docker >/dev/null 2>&1; then ENGINE=docker
    elif command -v podman >/dev/null 2>&1; then ENGINE=podman
    else echo "error: install Docker or Podman" >&2; exit 1
    fi
fi

git -C "$ROOT" rev-parse -q --verify "$REF^{commit}" >/dev/null ||
    { echo "error: $REF is not a commit in $ROOT" >&2; exit 1; }
# The environment must be the one the release was built in.
if ! git -C "$ROOT" diff --quiet "$REF" -- contrib/repro; then
    echo "error: contrib/repro in your working tree differs from $REF's. Run: git checkout $REF" >&2
    exit 1
fi

[ -n "$OUT" ] || OUT="$PWD/repro-$(printf '%s' "$REF" | tr -c 'A-Za-z0-9._-' '_')"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

# The image is named after the Dockerfile's hash, so a changed environment is never confused
# with an old one.
IMAGE="xcr-core-repro:$(sha256sum "$ROOT/contrib/repro/Dockerfile" | cut -c1-16)"
echo "==> Preparing the build environment ($IMAGE)"
"$ENGINE" build -t "$IMAGE" -f "$ROOT/contrib/repro/Dockerfile" "$ROOT/contrib/repro"

echo "==> Building $REF"
"$ENGINE" run --rm --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e XCR_REF="$REF" -e XCR_TARGETS="${XCR_TARGETS:-}" -e XCR_JOBS="${XCR_JOBS:-}" \
    -e XCR_BUILD_DIR="${XCR_BUILD_DIR:-}" \
    -v "$ROOT:/xcr:ro" -v "$OUT:/out" \
    "$IMAGE" sh /xcr/contrib/repro/build-inside.sh

echo "==> $OUT/dist/SHA256SUMS"
