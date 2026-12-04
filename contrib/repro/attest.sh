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

# Signs the SHA256SUMS of your reproducible build of a release, as one of its independent
# builders (docs/REPRODUCIBLE_BUILDS.md):
#
#   contrib/repro/attest.sh <dist/SHA256SUMS> --tag <tag> --key <ssh private key> --name <name>
#
# It signs with ssh-keygen (OpenSSH 8.1 or later, on every Linux, macOS and Windows 10+), in the
# namespace "xcr-build", so the signature can't be passed off as anything else. Then it prints
# what to add to the `build-attestations` branch of xcr-org/xcr-core:
#
#   <tag>/<name>/SHA256SUMS
#   <tag>/<name>/SHA256SUMS.sig
#
# and, the first time, the line that lists your key in contrib/repro/builders/allowed_signers.
# Any SSH key works (ed25519 is a good choice); keep it for every release you build.
set -eu

SUMS=""; TAG=""; KEY=""; NAME=""
while [ $# -gt 0 ]; do
    case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        --key) KEY="$2"; shift 2 ;;
        --name) NAME="$2"; shift 2 ;;
        -h|--help) sed -n '36,49p' "$0"; exit 0 ;;
        -*) echo "error: unknown option $1" >&2; exit 2 ;;
        *) SUMS="$1"; shift ;;
    esac
done
[ -n "$SUMS" ] && [ -n "$TAG" ] && [ -n "$KEY" ] && [ -n "$NAME" ] ||
    { echo "usage: $0 <SHA256SUMS> --tag <tag> --key <ssh private key> --name <name>" >&2; exit 2; }
case "$NAME" in *[!A-Za-z0-9._-]*|.*) echo "error: --name may use letters, digits, '.', '_' and '-'" >&2; exit 2 ;; esac
[ -s "$SUMS" ] || { echo "error: $SUMS is missing or empty" >&2; exit 1; }
# Only lines of the form "<64 hex>  <path>".
if grep -qvE '^[0-9a-f]{64}  [A-Za-z0-9._/-]+$' "$SUMS"; then
    echo "error: $SUMS is not a SHA256SUMS made by contrib/repro/build-inside.sh" >&2
    exit 1
fi

rm -f "$SUMS.sig"
ssh-keygen -Y sign -f "$KEY" -n xcr-build "$SUMS"

# Check the signature at once against the public half of the key.
pub="$(ssh-keygen -y -f "$KEY")"
signers="$(mktemp)"
trap 'rm -f "$signers"' EXIT
printf '%s namespaces="xcr-build" %s\n' "$NAME" "$pub" > "$signers"
ssh-keygen -Y verify -f "$signers" -I "$NAME" -n xcr-build -s "$SUMS.sig" < "$SUMS" >/dev/null

cat <<MSG

Signed $SUMS ($(wc -l < "$SUMS" | tr -d ' ') files).

Publish it: open a pull request to the build-attestations branch of xcr-org/xcr-core that adds
    $TAG/$NAME/SHA256SUMS
    $TAG/$NAME/SHA256SUMS.sig
for example:
    git fetch origin build-attestations && git switch build-attestations
    mkdir -p $TAG/$NAME && cp $SUMS $SUMS.sig $TAG/$NAME/
    git add $TAG/$NAME && git commit -m "$TAG: build by $NAME"

The first time, ask for this line to be added to contrib/repro/builders/allowed_signers:
    $(cat "$signers")
MSG
