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

# Checks that independent builders reproduced a release, and that the files the release
# publishes are the ones they built (docs/REPRODUCIBLE_BUILDS.md). The release keyholders run it
# (scripts/publish-node-release.sh does) before they sign anything:
#
#   contrib/repro/check-builds.sh <tag> [--min <n>] [--release-files <dir>]
#                                 [--attestations <dir>] [--signers <file>] [--write <file>]
#
# 1. Reads every <tag>/<builder>/SHA256SUMS and .sig from the `build-attestations` branch (or
#    from --attestations <dir>, laid out the same way) and checks each signature with ssh-keygen
#    against contrib/repro/builders/allowed_signers (or --signers). A builder not listed there,
#    or a bad signature, doesn't count.
# 2. Requires at least --min builders (default 3, docs/GOVERNANCE.md §7) with valid signatures,
#    and that all of them signed the same SHA256SUMS. Any disagreement stops everything: it
#    means someone got different bytes from the same source, and that has to be understood first.
# 3. With --release-files <dir> (the release's downloaded files), checks each one against the
#    agreed list: the Linux archives byte for byte, and every Windows executable after its
#    Authenticode signature is removed (strip-authenticode.py). All four archives must be there.
#
# Exits 0 only if everything matched. --write saves the agreed SHA256SUMS.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TAG=""; MIN=3; FILES=""; ATT=""; SIGNERS="$HERE/builders/allowed_signers"; WRITE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --min) MIN="$2"; shift 2 ;;
        --release-files) FILES="$2"; shift 2 ;;
        --attestations) ATT="$2"; shift 2 ;;
        --signers) SIGNERS="$2"; shift 2 ;;
        --write) WRITE="$2"; shift 2 ;;
        -h|--help) sed -n '36,54p' "$0"; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) TAG="$1"; shift ;;
    esac
done
[ -n "$TAG" ] || { echo "usage: $0 <tag> [--min <n>] [--release-files <dir>]" >&2; exit 2; }
case "$MIN" in ''|*[!0-9]*|0) echo "error: --min must be a whole number of at least 1" >&2; exit 2 ;; esac

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -z "$ATT" ]; then
    git -C "$ROOT" fetch -q origin build-attestations ||
        die "can't fetch the build-attestations branch of origin"
    mkdir -p "$WORK/att"
    git -C "$ROOT" archive FETCH_HEAD "$TAG" 2>/dev/null | tar -xf - -C "$WORK/att" ||
        die "no builder has published a build of $TAG yet"
    ATT="$WORK/att"
fi
[ -d "$ATT/$TAG" ] || die "no builder has published a build of $TAG yet ($ATT/$TAG is missing)"
[ -s "$SIGNERS" ] || die "$SIGNERS lists no builders"

# 1 and 2. Valid signatures, and one agreed list.
agreed=""; count=0; disagree=""
for dir in "$ATT/$TAG"/*/; do
    name="$(basename "$dir")"
    sums="$dir/SHA256SUMS"
    if [ ! -s "$sums" ] || [ ! -s "$sums.sig" ]; then
        echo "    $name: no SHA256SUMS with a signature; not counted"
        continue
    fi
    if ! ssh-keygen -Y verify -f "$SIGNERS" -I "$name" -n xcr-build -s "$sums.sig" < "$sums" >/dev/null 2>&1; then
        echo "    $name: signature not valid for a listed builder; not counted"
        continue
    fi
    h="$(sha "$sums")"
    echo "    $name: valid signature on SHA256SUMS $h"
    if [ -z "$agreed" ]; then
        agreed="$h"; cp "$sums" "$WORK/SHA256SUMS"
    elif [ "$h" != "$agreed" ]; then
        disagree="$disagree $name"
    fi
    count=$((count + 1))
done
if [ -n "$disagree" ]; then
    echo "Builders got different results:" >&2
    for dir in "$ATT/$TAG"/*/; do
        [ -s "$dir/SHA256SUMS" ] && diff "$WORK/SHA256SUMS" "$dir/SHA256SUMS" >&2 || true
    done
    die "the builds of $TAG don't agree (${disagree# }); find out why before signing anything"
fi
[ "$count" -ge "$MIN" ] || die "$count valid build(s) of $TAG; at least $MIN are needed"
say "$count builders agree on SHA256SUMS $agreed"
[ -z "$WRITE" ] || cp "$WORK/SHA256SUMS" "$WRITE"

[ -n "$FILES" ] || exit 0

# 3. The release's files are the reproduced ones.
expected() { awk -v p="$1" '$2 == p { print $1 }' "$WORK/SHA256SUMS"; }
check() { # <file> <path in SHA256SUMS> <plain|strip>
    want="$(expected "$2")"
    [ -n "$want" ] || die "SHA256SUMS lists no $2"
    if [ "$3" = strip ]; then
        got="$(python3 -I "$HERE/strip-authenticode.py" "$1" | cut -d' ' -f1)"
    else
        got="$(sha "$1")"
    fi
    [ "$got" = "$want" ] || die "$(basename "$1") is not the reproduced build ($2): $got, builders got $want"
    echo "    $(basename "$1") = $2"
}
for arch in x86_64 aarch64; do
    f="$FILES/xcr-node-linux-$arch.tar.gz"
    [ -f "$f" ] || die "the updated version has no xcr-node-linux-$arch.tar.gz"
    check "$f" "xcr-node-linux-$arch.tar.gz" plain
    f="$FILES/xcr-release-verify-linux-$arch"
    [ ! -f "$f" ] || check "$f" "linux-$arch/xcr-release-verify" plain
done
f="$FILES/credits-$TAG-linux-x86_64.tar.gz"
[ -f "$f" ] || die "the updated version has no credits-$TAG-linux-x86_64.tar.gz"
check "$f" "credits-$TAG-linux-x86_64.tar.gz" plain
f="$FILES/credits-$TAG-windows-x86_64.tar.gz"
[ -f "$f" ] || die "the updated version has no credits-$TAG-windows-x86_64.tar.gz"
mkdir -p "$WORK/win"
tar -xzf "$f" -C "$WORK/win"
for exe in xcr-node.exe xcr-cli.exe; do
    [ -f "$WORK/win/credits-$TAG-windows-x86_64/$exe" ] || die "the Windows archive has no $exe"
    check "$WORK/win/credits-$TAG-windows-x86_64/$exe" "windows-x86_64/$exe" strip
done
f="$FILES/xcr-release-verify-windows-x86_64.exe"
[ ! -f "$f" ] || check "$f" "windows-x86_64/xcr-release-verify.exe" strip
say "Every release file of $TAG is the reproduced build"
