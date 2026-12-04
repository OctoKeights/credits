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
#   scripts/publish-node-release.sh <tag> [--channel testnet|mainnet] [--wallet <release wallet>]
#   scripts/publish-node-release.sh <tag> --policy <xcrmsig1_...> [--wallet <classical wallet>]
#   scripts/publish-node-release.sh <tag> --signed <credits-archives.manifest>
#   (each also takes --min-builders <n> on testnet; see step 1)
#
# 1. Downloads the release's archives (gh release download) and checks each against the .sha256
#    file next to it. Then checks that independent builders reproduced them
#    (contrib/repro/check-builds.sh, docs/REPRODUCIBLE_BUILDS.md): at least three builders listed
#    in contrib/repro/builders/allowed_signers signed the same SHA256SUMS on the
#    build-attestations branch, the Linux archives are byte-for-byte what they built, and the
#    Windows executables are too once their Authenticode signature is removed. Nothing is signed
#    otherwise. A testnet release may ask for fewer builders with --min-builders; a Mainnet
#    release never takes fewer than three (docs/GOVERNANCE.md §7).
# 2. Signs credits-archives.manifest (XCR_ARCHIVES_V1) over them with `xcr-cli
#    release-archives-sign`: each archive's name and SHA-256, the tag and the channel.
#    - As the single release signer (no --policy), the manifest is finished at once.
#    - For a k-of-n policy (--policy), the wallet adds only the classical signature. The script
#      writes the manifest and stops: k members run `xcr-cli release-cosign` on it, someone runs
#      `xcr-cli release-combine`, and then `--signed <manifest>` continues from step 3.
# 3. Checks the signed manifest and every archive with `xcr-cli release-verify` under the release
#    authority compiled into xcr-cli. So the xcr-cli you run must be a build with the real key
#    pinned (`xcr-cli release-authority` prints it).
# 4. Attaches the manifest to the release, then commits it as <channel>.manifest to the
#    `release-channels` branch, where the install scripts look for a channel's newest release.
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
MIN_BUILDERS=3
while [ $# -gt 0 ]; do
    case "$1" in
        --channel) CHANNEL="$2"; shift 2 ;;
        --wallet) WALLET="$2"; shift 2 ;;
        --policy) POLICY="$2"; shift 2 ;;
        --signed) SIGNED="$2"; shift 2 ;;
        --min-builders) MIN_BUILDERS="$2"; shift 2 ;;
        *) echo "error: unknown option $1" >&2; exit 2 ;;
    esac
done

say() { printf '==> %s\n' "$*"; }

case "$MIN_BUILDERS" in ''|*[!0-9]*|0) echo "error: --min-builders must be at least 1" >&2; exit 2 ;; esac
if [ "$CHANNEL" = mainnet ] && [ "$MIN_BUILDERS" -lt 3 ]; then
    echo "error: a Mainnet release needs at least three independent builders (docs/GOVERNANCE.md §7)" >&2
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
    [ -f "$WORK/$name" ] || { echo "error: the release has no $name" >&2; exit 1; }
    (cd "$WORK" && sha256sum -c --quiet "$name.sha256") ||
        { echo "error: $name doesn't match its .sha256 file" >&2; exit 1; }
    set -- "$@" --archive "$target" "$WORK/$name"
done

# The archives are the ones independent builders reproduced; nothing is signed otherwise.
say "Checking that independent builders reproduced $TAG"
sh "$(dirname "$0")/../contrib/repro/check-builds.sh" "$TAG" --min "$MIN_BUILDERS" --release-files "$WORK"

# 2. Sign, or take the manifest the policy's members finished.
MANIFEST="$WORK/credits-archives.manifest"
if [ -n "$SIGNED" ]; then
    cp "$SIGNED" "$MANIFEST"
elif [ -n "$POLICY" ]; then
    out="credits-archives-$TAG.manifest"
    "$XCR_CLI" release-archives-sign --wallet "$WALLET" --tag "$TAG" --channel "$CHANNEL" \
        --policy "$POLICY" "$@" --out "$out"
    say "Wrote $out with the classical signature. Next:"
    echo "    each of k members:  xcr-cli release-cosign --wallet <member wallet> --policy $POLICY --manifest $out"
    echo "    then:               xcr-cli release-combine --policy $POLICY --signatures <share,share,...> --manifest $out"
    echo "    then:               $0 $TAG --signed $out"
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
say "Done: $TAG is the newest release on $CHANNEL."
