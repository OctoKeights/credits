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

# Checks scripts/install.sh end to end against a release made here, the way a user runs it, in
# both of its modes:
#   - as it ships while the release authority key is not pinned: it warns and checks the
#     archive against the .sha256 file next to it;
#   - with a release authority and a verifier pinned (a copy of the script with a test key):
#     it installs a release whose archive manifest that key signed, and refuses a changed
#     archive, a manifest signed by another key, a manifest for another channel or release,
#     and a verifier that isn't the pinned one. Nothing is installed when it refuses.
#
# Usage: scripts/test-install-scripts.sh <dir holding xcr-node, xcr-cli and xcr-release-verify>
# CI runs it (.github/workflows/ci.yml); it needs no network.
set -eu

BIN="$(cd "$1" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TAG="v0.0.1-testnet"
STAGE="credits-$TAG-linux-x86_64"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

# A release of the two binaries, laid out as release.yml publishes it.
REL="$WORK/release"
mkdir -p "$REL" "$WORK/$STAGE"
cp "$BIN/xcr-node" "$BIN/xcr-cli" "$WORK/$STAGE/"
tar -czf "$REL/$STAGE.tar.gz" -C "$WORK" "$STAGE"
(cd "$REL" && sha256sum "$STAGE.tar.gz" > "$STAGE.tar.gz.sha256")

# A test release authority, and the archive manifest it signs.
keys() {
    "$BIN/xcr-cli" release-keygen --wallet "$1" </dev/null >"$1.keys"
    sed -n 's/^Release Signing PubKey : //p' "$1.keys" >"$1.classical"
    sed -n 's/^Quantum-Safe Key       : //p' "$1.keys" >"$1.authority"
}
keys "$WORK/release.wallet"
keys "$WORK/other.wallet"
sign() { # wallet channel out
    "$BIN/xcr-cli" release-archives-sign --wallet "$1" --tag "$TAG" --channel "$2" \
        --archive linux-x86_64 "$REL/$STAGE.tar.gz" --out "$3" >/dev/null
}
sign "$WORK/release.wallet" testnet "$REL/credits-archives.manifest"

# install.sh with the test authority and the verifier pinned.
pinned_script() { # verifier-sha256 out
    sed -e "s/^RELEASE_CLASSICAL_KEY=.*/RELEASE_CLASSICAL_KEY=\"$(cat "$WORK/release.wallet.classical")\"/" \
        -e "s/^RELEASE_AUTHORITY_KEY=.*/RELEASE_AUTHORITY_KEY=\"$(cat "$WORK/release.wallet.authority")\"/" \
        -e "s/^VERIFIER_TAG=.*/VERIFIER_TAG=\"test\"/" \
        -e "s/^VERIFIER_SHA256=.*/VERIFIER_SHA256=\"$1\"/" \
        "$ROOT/scripts/install.sh" >"$2"
}
VERIFIER_SHA="$(sha256sum "$BIN/xcr-release-verify" | cut -d' ' -f1)"
pinned_script "$VERIFIER_SHA" "$WORK/install-pinned.sh"
grep -q "^RELEASE_AUTHORITY_KEY=\"$(cat "$WORK/release.wallet.authority")\"" "$WORK/install-pinned.sh" ||
    fail "could not pin the test authority in a copy of install.sh"

# Runs a copy of install.sh against release directory $2 into a fresh install folder; extra
# settings follow as NAME=value.
run() { # script release-dir [NAME=value...]
    script="$1"
    rel="$2"
    shift 2
    rm -rf "$WORK/installed"
    env XCR_RELEASE_URL="file://$rel" XCR_VERIFIER_URL="file://$BIN/xcr-release-verify" \
        XCR_INSTALL_DIR="$WORK/installed" "$@" sh "$script" >"$WORK/out.txt" 2>&1
}
installed() { [ -x "$WORK/installed/xcr-node" ] && [ -x "$WORK/installed/xcr-cli" ]; }
nothing_installed() { [ ! -e "$WORK/installed/xcr-node" ]; }

# 1. As shipped (key not pinned): a warning, and the .sha256 check.
run "$ROOT/scripts/install.sh" "$REL" XCR_VERSION="$TAG" || { cat "$WORK/out.txt"; fail "unpinned install"; }
grep -q "WARNING: the Credits release authority key is not pinned yet" "$WORK/out.txt" || fail "no warning before the key is pinned"
installed || fail "unpinned install installed nothing"
pass "before the key is pinned: installs with a warning and the SHA-256 check"

cp -r "$REL" "$WORK/bad-sum"
echo garbage >>"$WORK/bad-sum/$STAGE.tar.gz"
if run "$ROOT/scripts/install.sh" "$WORK/bad-sum" XCR_VERSION="$TAG"; then fail "unpinned install took a corrupt archive"; fi
nothing_installed || fail "a corrupt archive was installed"
pass "before the key is pinned: a corrupt archive is refused"

# Mainnet fails closed: without a pinned key there is no verified signature, so nothing installs.
unsigned_mainnet_refused() { # what release-dir [NAME=value...]
    what="$1"
    shift
    if run "$ROOT/scripts/install.sh" "$@"; then cat "$WORK/out.txt"; fail "unpinned install took $what"; fi
    grep -q "is a Mainnet release, and Mainnet is installed only with a verified release" "$WORK/out.txt" ||
        { cat "$WORK/out.txt"; fail "$what: refused, but not as unsigned Mainnet"; }
    nothing_installed || fail "installed $what without a signature"
    pass "before the key is pinned: refused $what"
}
unsigned_mainnet_refused "the mainnet channel" "$REL" XCR_CHANNEL=mainnet
unsigned_mainnet_refused "a Mainnet tag" "$REL" XCR_VERSION=v1.0.0
cp -r "$REL" "$WORK/mainnet-newest"
sed -i 's/^tag=.*/tag=v1.0.0/' "$WORK/mainnet-newest/credits-archives.manifest"
unsigned_mainnet_refused "a channel whose newest release is a Mainnet tag" "$WORK/mainnet-newest"

# 2. Pinned: the signed manifest decides.
run "$WORK/install-pinned.sh" "$REL" || { cat "$WORK/out.txt"; fail "pinned install of a signed release"; }
grep -q "Verified: signed by the release authority" "$WORK/out.txt" || fail "pinned install didn't say it verified"
if grep -q WARNING "$WORK/out.txt"; then fail "pinned install warned"; fi
installed || fail "pinned install installed nothing"
cmp -s "$WORK/installed/xcr-node" "$BIN/xcr-node" || fail "installed a different xcr-node"
pass "pinned: a signed release installs from the channel manifest"

run "$WORK/install-pinned.sh" "$REL" XCR_VERSION="$TAG" || fail "pinned install by tag"
pass "pinned: a signed release installs by tag"

refused() { # what reason script release-dir [NAME=value...]
    what="$1"
    reason="$2"
    shift 2
    if run "$@"; then cat "$WORK/out.txt"; fail "accepted $what"; fi
    grep -q -- "$reason" "$WORK/out.txt" || { cat "$WORK/out.txt"; fail "$what: refused, but not for: $reason"; }
    nothing_installed || fail "installed something from $what"
    pass "pinned: refused $what"
}

cp -r "$REL" "$WORK/tampered"
echo garbage >>"$WORK/tampered/$STAGE.tar.gz"
(cd "$WORK/tampered" && sha256sum "$STAGE.tar.gz" >"$STAGE.tar.gz.sha256")
refused "a changed archive, even with a matching .sha256" "does not match the SHA-256 in the signed manifest" "$WORK/install-pinned.sh" "$WORK/tampered"

cp -r "$REL" "$WORK/forged"
sign "$WORK/other.wallet" testnet "$WORK/forged/credits-archives.manifest"
refused "a manifest signed by another key" "not signed by the release authority" "$WORK/install-pinned.sh" "$WORK/forged"

cp -r "$REL" "$WORK/edited"
sed -i 's/^tag=.*/tag=v9.9.9-testnet/' "$WORK/edited/credits-archives.manifest"
refused "an edited manifest" "not signed by the release authority" "$WORK/install-pinned.sh" "$WORK/edited"

refused "a manifest for another channel" "for another channel" "$WORK/install-pinned.sh" "$REL" XCR_CHANNEL=mainnet
refused "a manifest for another release" "for another release" "$WORK/install-pinned.sh" "$REL" XCR_VERSION=v0.0.2-testnet

cp -r "$REL" "$WORK/no-manifest"
rm "$WORK/no-manifest/credits-archives.manifest"
refused "a release with no signed manifest" "credits-archives.manifest" "$WORK/install-pinned.sh" "$WORK/no-manifest"

pinned_script "$(printf '%064d' 0)" "$WORK/install-wrong-verifier.sh"
refused "a verifier that isn't the pinned one" "SHA-256 pinned in this installer" "$WORK/install-wrong-verifier.sh" "$REL"

pinned_script "" "$WORK/install-no-verifier.sh"
refused "to run with the key pinned but no verifier pinned" "not the xcr-release-verify program" "$WORK/install-no-verifier.sh" "$REL"

echo "All install.sh checks passed."
