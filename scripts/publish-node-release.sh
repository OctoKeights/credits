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

# Signs and publishes the archive manifest of a node and CLI release of xcr-core. Run it on the
# machine that holds the release keys, after .github/workflows/release.yml has published the
# release's archives:
#
#   scripts/publish-node-release.sh <tag> --policy <xcrmsig1_...> --wallet <authentication-key wallet>
#   scripts/publish-node-release.sh <tag> --policy <xcrmsig1_...> --manifest <file> \
#       --authorisation-keys <line,line,line>
#   (each also takes --min-builders <n> on testnet; a Mainnet updated version never takes fewer than three)
#
# An updated version, once the release key exists:
# 1. This script checks that at least three independent builders reproduced the files. It stops
#    if they did not (contrib/repro/check-builds.sh).
# 2. With --policy and --wallet, it approves the manifest with the pinned authentication key and
#    stops. Send that file to three keyholders.
# 3. Each keyholder approves it with their authentication key (`xcr-cli release-cosign`) and
#    sends back one line.
# 4. Run this script again with --authorisation-keys and those three lines. It puts them on the
#    manifest, checks it, and publishes.
#
# --signed <manifest> still publishes a manifest that was combined already. Without --policy the
# wallet signs the manifest alone, which Mainnet refuses.
#
# The channel is `testnet` for a tag that contains "testnet", `mainnet` otherwise.
# Needs: gh (signed in, with write access to xcr-org/xcr-core), git, sha256sum, ssh-keygen,
# python3, and xcr-cli (on PATH, or named in XCR_CLI). Run it from a clone of xcr-core's main.
set -eu

REPO="xcr-org/xcr-core"
XCR_CLI="${XCR_CLI:-xcr-cli}"

[ $# -ge 1 ] || { sed -n '40,43p' "$0" >&2; exit 2; }
TAG="$1"
shift
case "$TAG" in *testnet*) CHANNEL=testnet ;; *) CHANNEL=mainnet ;; esac
WALLET="release.wallet"
POLICY=""
SIGNED=""
MANIFEST_IN=""
AUTHORISATION_KEYS=""
MIN_BUILDERS=3
while [ $# -gt 0 ]; do
    case "$1" in
        --channel) CHANNEL="$2"; shift 2 ;;
        --wallet) WALLET="$2"; shift 2 ;;
        --policy) POLICY="$2"; shift 2 ;;
        --signed) SIGNED="$2"; shift 2 ;;
        --manifest) MANIFEST_IN="$2"; shift 2 ;;
        --authorisation-keys) AUTHORISATION_KEYS="$2"; shift 2 ;;
        --min-builders) MIN_BUILDERS="$2"; shift 2 ;;
        *) echo "error: unknown option $1" >&2; exit 2 ;;
    esac
done

say() { printf '==> %s\n' "$*"; }

case "$MIN_BUILDERS" in ''|*[!0-9]*|0) echo "error: --min-builders must be at least 1" >&2; exit 2 ;; esac
if [ "$CHANNEL" = mainnet ] && [ "$MIN_BUILDERS" -lt 3 ]; then
    echo "error: a Mainnet updated version needs at least three independent builders (docs/GOVERNANCE.md §7)" >&2
    exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. The archives, as release.yml published them.
say "Downloading the archives of $TAG"
gh release download "$TAG" --repo "$REPO" --dir "$WORK" \
    --pattern "credits-$TAG-*.tar.gz" --pattern "credits-$TAG-*.tar.gz.sha256" \
    --pattern "xcr-node-linux-*.tar.gz" --pattern "xcr-node-linux-*.tar.gz.sha256" \
    --pattern "xcr-release-verify-*"
set --
for target in linux-x86_64 windows-x86_64 node-linux-x86_64 node-linux-aarch64; do
    case "$target" in
        node-*) name="xcr-node-${target#node-}.tar.gz" ;;
        *) name="credits-$TAG-$target.tar.gz" ;;
    esac
    [ -f "$WORK/$name" ] || { echo "error: the updated version has no $name" >&2; exit 1; }
    (cd "$WORK" && sha256sum -c --quiet "$name.sha256") ||
        { echo "error: $name doesn't match its .sha256 file" >&2; exit 1; }
    set -- "$@" --archive "$target" "$WORK/$name"
done

# The archives are the ones independent builders reproduced; nothing is signed otherwise.
say "Checking that independent builders reproduced $TAG"
sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --min "$MIN_BUILDERS" --release-files "$WORK"

# 2. Approve with the authentication key, or put three keyholders' authorisation keys on and publish.
MANIFEST="$WORK/credits-archives.manifest"
authentication_key() {
    "$XCR_CLI" release-authority | sed -n 's/^Authentication key *: //p'
}
if [ -n "$AUTHORISATION_KEYS" ]; then
    [ -n "$POLICY" ] || { echo "error: --authorisation-keys needs --policy <xcrmsig1_...>" >&2; exit 2; }
    [ -n "$MANIFEST_IN" ] || { echo "error: --authorisation-keys needs --manifest <file>" >&2; exit 2; }
    [ -z "$SIGNED" ] || { echo "error: pass the manifest with --manifest" >&2; exit 2; }
    CLASSICAL="$(authentication_key)"
    [ -n "$CLASSICAL" ] || { echo "error: xcr-cli release-authority printed no authentication key" >&2; exit 1; }
    say "Putting the keyholders' authorisation keys on the manifest"
    "$XCR_CLI" release-combine --policy "$POLICY" --pubkey "$CLASSICAL" \
        --signatures "$AUTHORISATION_KEYS" --manifest "$MANIFEST_IN"
    cp "$MANIFEST_IN" "$MANIFEST"
elif [ -n "$SIGNED" ]; then
    cp "$SIGNED" "$MANIFEST"
elif [ -n "$POLICY" ]; then
    out="credits-archives-$TAG.manifest"
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        --policy "$POLICY" "$@" --out "$out"
    CLASSICAL="$(authentication_key)"
    say "Wrote $out. Your authentication key is on it. Next:"
    echo "    1. Send $out to three keyholders."
    echo "    2. Each one, on their own offline machine:"
    echo "       xcr-cli release-cosign --wallet <their wallet> --policy $POLICY --pubkey $CLASSICAL --manifest $out"
    echo "    3. Each sends you the line starting Authorisation key."
    echo "    4. Publish with those three lines:"
    echo "       $0 $TAG --policy $POLICY --manifest $out --authorisation-keys <line,line,line>"
    exit 0
else
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        "$@" --out "$MANIFEST" >/dev/null
fi

# 3. Check it as an installer will: signed by the official authority, every archive.
grep -qx "tag=$TAG" "$MANIFEST" || { echo "error: the manifest is not for $TAG" >&2; exit 1; }
grep -qx "channel=$CHANNEL" "$MANIFEST" || { echo "error: the manifest is not for channel $CHANNEL" >&2; exit 1; }
while [ $# -gt 0 ]; do
    "$XCR_CLI" release-verify "$MANIFEST" "$3" --target "$2"
    shift 3
done

# 4. Publish: on the release, then as the channel's newest release.
say "Attaching credits-archives.manifest to $TAG"
gh release upload "$TAG" --repo "$REPO" "$MANIFEST" --clobber

say "Publishing it as $CHANNEL.manifest on the release-channels branch"
git clone --quiet --depth 1 --branch release-channels "https://github.com/$REPO.git" "$WORK/channels"
cp "$MANIFEST" "$WORK/channels/$CHANNEL.manifest"
git -C "$WORK/channels" add "$CHANNEL.manifest"
git -C "$WORK/channels" commit --quiet -m "$CHANNEL: $TAG"
git -C "$WORK/channels" push --quiet origin release-channels
say "Done: $TAG is the newest updated version on $CHANNEL."
