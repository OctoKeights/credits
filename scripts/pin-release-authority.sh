#!/usr/bin/env bash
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

# Pins the release authority that the key ceremony made, and the verifier program, in every file
# that carries a copy (docs/KEY_CEREMONY.md, "After the ceremony"). Run it on a normal computer,
# in a checkout of xcr-core (on Windows, in Git Bash), with the public USB stick plugged in.
#
#   scripts/pin-release-authority.sh keys <classical key, 64 hex> <authority key, 66 hex>
#                                    [--desktop <xcr-desktop checkout>]
#   scripts/pin-release-authority.sh verifier <xcr-core release tag> [--desktop <xcr-desktop checkout>]
#
# keys      writes the two keys into
#             crates/xcr-release/src/release_authority.rs  OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
#                                                          OFFICIAL_RELEASE_AUTHORITY_KEY_HEX
#             scripts/install.sh, scripts/redeploy-testnet-node.sh
#                                                          RELEASE_CLASSICAL_KEY, RELEASE_AUTHORITY_KEY
#             scripts/install.ps1                          $ReleaseClassicalKey, $ReleaseAuthorityKey
#           and, with --desktop, the same two in scripts/install-desktop.sh and .ps1 there.
#           The authority key must be a k-of-n release policy: 05 followed by its commitment.
# verifier  downloads xcr-release-verify for Linux x86-64, Linux ARM64 and Windows from the
#           GitHub release <tag> of xcr-org/xcr-core, checks each file's build-provenance
#           attestation (built by that repository's release workflow from that tag), and writes
#           the tag and each file's SHA-256 into
#             scripts/install.sh            VERIFIER_TAG, VERIFIER_SHA256
#             scripts/redeploy-testnet-node.sh
#                                           VERIFIER_TAG, VERIFIER_SHA256_X86_64, VERIFIER_SHA256_AARCH64
#             scripts/install.ps1           $VerifierTag, $VerifierSha256
#           and, with --desktop, VERIFIER_TAG / VERIFIER_SHA256 and $VerifierTag / $VerifierSha256
#           in install-desktop.sh and .ps1 there. Needs gh, signed in.
#
# It changes files only; review them with `git diff`, then commit and push as the document says.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="xcr-org/xcr-core"

usage() { sed -n '/^#   scripts\/pin-release-authority.sh keys/,/^#$/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
fail() { echo "error: $*" >&2; exit 1; }

[ $# -ge 2 ] || usage
MODE="$1"
shift

DESKTOP=""
ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --desktop) [ $# -ge 2 ] || usage; DESKTOP="$(cd "$2" && pwd)"; shift 2 ;;
        *) ARGS+=("$1"); shift ;;
    esac
done
if [ -n "$DESKTOP" ] && [ ! -f "$DESKTOP/scripts/install-desktop.sh" ]; then
    fail "$DESKTOP is not a checkout of xcr-desktop"
fi

# Replaces the quoted value on the line of $file that starts with $prefix (a basic regex), and
# checks that exactly one line now carries the new value.
set_value() { # file prefix value
    local file="$1" prefix="$2" value="$3"
    [ "$(grep -c "^$prefix\"" "$file")" = 1 ] || fail "$file has no single line starting $prefix"
    sed -i.bak "s|^\\($prefix\\)\"[^\"]*\"|\\1\"$value\"|" "$file" && rm -f "$file.bak"
    grep -q "^$prefix\"$value\"" "$file" || fail "could not set $prefix in $file"
    echo "  $file: $(printf '%s' "$prefix" | sed 's/[\\*]//g; s/  */ /g')\"$value\""
}

# The Rust constant: the quoted value is on the line after `pub const <name>: &str =`.
set_constant() { # file name value
    local file="$1" name="$2" value="$3"
    [ "$(grep -c "^pub const $name: &str =\$" "$file")" = 1 ] || fail "$file has no constant $name"
    sed -i.bak "/^pub const $name: &str =\$/{n;s|\"[^\"]*\"|\"$value\"|;}" "$file" && rm -f "$file.bak"
    grep -A1 "^pub const $name: &str =\$" "$file" | grep -q "\"$value\"" || fail "could not set $name"
    echo "  $file: $name = \"$value\""
}

case "$MODE" in
    keys)
        [ ${#ARGS[@]} = 2 ] || usage
        CLASSICAL="${ARGS[0]}"
        AUTHORITY="${ARGS[1]}"
        printf '%s' "$CLASSICAL" | grep -Eq '^[0-9a-f]{64}$' || fail "the classical key must be 64 lowercase hex characters"
        printf '%s' "$AUTHORITY" | grep -Eq '^05[0-9a-f]{64}$' ||
            fail "the authority key must be 05 and 64 lowercase hex characters: the k-of-n policy key that release-policy printed"
        printf '%s' "$AUTHORITY" | grep -Eq '^050{64}$' && fail "that is the all-zero placeholder, not a policy key"
        echo "Pinning the release authority:"
        set_constant "$ROOT/crates/xcr-release/src/release_authority.rs" OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX "$CLASSICAL"
        set_constant "$ROOT/crates/xcr-release/src/release_authority.rs" OFFICIAL_RELEASE_AUTHORITY_KEY_HEX "$AUTHORITY"
        for f in "$ROOT/scripts/install.sh" "$ROOT/scripts/redeploy-testnet-node.sh"; do
            set_value "$f" "RELEASE_CLASSICAL_KEY=" "$CLASSICAL"
            set_value "$f" "RELEASE_AUTHORITY_KEY=" "$AUTHORITY"
        done
        set_value "$ROOT/scripts/install.ps1" '\$ReleaseClassicalKey = ' "$CLASSICAL"
        set_value "$ROOT/scripts/install.ps1" '\$ReleaseAuthorityKey = ' "$AUTHORITY"
        if [ -n "$DESKTOP" ]; then
            set_value "$DESKTOP/scripts/install-desktop.sh" "RELEASE_CLASSICAL_KEY=" "$CLASSICAL"
            set_value "$DESKTOP/scripts/install-desktop.sh" "RELEASE_AUTHORITY_KEY=" "$AUTHORITY"
            set_value "$DESKTOP/scripts/install-desktop.ps1" '\$ReleaseClassicalKey = ' "$CLASSICAL"
            set_value "$DESKTOP/scripts/install-desktop.ps1" '\$ReleaseAuthorityKey = ' "$AUTHORITY"
        fi
        ;;
    verifier)
        [ ${#ARGS[@]} = 1 ] || usage
        TAG="${ARGS[0]}"
        printf '%s' "$TAG" | grep -Eq '^[A-Za-z0-9._-]+$' || fail "'$TAG' is not a release tag"
        command -v gh >/dev/null 2>&1 || fail "needs the GitHub CLI (gh), signed in"
        WORK="$(mktemp -d)"
        trap 'rm -rf "$WORK"' EXIT
        echo "Downloading xcr-release-verify from $REPO release $TAG..."
        gh release download "$TAG" --repo "$REPO" --dir "$WORK" --pattern 'xcr-release-verify-*'
        declare -A SHA
        for file in xcr-release-verify-linux-x86_64 xcr-release-verify-linux-aarch64 xcr-release-verify-windows-x86_64.exe; do
            [ -f "$WORK/$file" ] || fail "release $TAG has no $file"
            gh attestation verify "$WORK/$file" --repo "$REPO" \
                --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref "refs/tags/$TAG" >/dev/null ||
                fail "$file has no build-provenance attestation from $REPO's release workflow for $TAG"
            if command -v sha256sum >/dev/null 2>&1; then
                SHA[$file]="$(sha256sum "$WORK/$file" | cut -d' ' -f1)"
            else
                SHA[$file]="$(shasum -a 256 "$WORK/$file" | cut -d' ' -f1)"
            fi
            echo "  $file  attested, sha256 ${SHA[$file]}"
        done
        LINUX="${SHA[xcr-release-verify-linux-x86_64]}"
        ARM="${SHA[xcr-release-verify-linux-aarch64]}"
        WIN="${SHA[xcr-release-verify-windows-x86_64.exe]}"
        echo "Pinning the verifier:"
        set_value "$ROOT/scripts/install.sh" "VERIFIER_TAG=" "$TAG"
        set_value "$ROOT/scripts/install.sh" "VERIFIER_SHA256=" "$LINUX"
        set_value "$ROOT/scripts/redeploy-testnet-node.sh" "VERIFIER_TAG=" "$TAG"
        set_value "$ROOT/scripts/redeploy-testnet-node.sh" "VERIFIER_SHA256_X86_64=" "$LINUX"
        set_value "$ROOT/scripts/redeploy-testnet-node.sh" "VERIFIER_SHA256_AARCH64=" "$ARM"
        set_value "$ROOT/scripts/install.ps1" '\$VerifierTag *= ' "$TAG"
        set_value "$ROOT/scripts/install.ps1" '\$VerifierSha256 = ' "$WIN"
        if [ -n "$DESKTOP" ]; then
            set_value "$DESKTOP/scripts/install-desktop.sh" "VERIFIER_TAG=" "$TAG"
            set_value "$DESKTOP/scripts/install-desktop.sh" "VERIFIER_SHA256=" "$LINUX"
            set_value "$DESKTOP/scripts/install-desktop.ps1" '\$VerifierTag = ' "$TAG"
            set_value "$DESKTOP/scripts/install-desktop.ps1" '\$VerifierSha256 = ' "$WIN"
        fi
        ;;
    *) usage ;;
esac
echo "Done. Review with: git diff (in each repository changed above)"
