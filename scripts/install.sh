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

# Credits (∀ / XCR) — Zero-Dependency Binary Installer (Linux x86-64; Windows uses install.ps1)
# Usage: take the copy of this script from an updated version's tag, read it, then run it (README.md):
#   curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/xcr-org/xcr-core/<tag>/scripts/install.sh
#   XCR_VERSION=<tag> sh install.sh
#
# Installs xcr-node and xcr-cli from an updated version of xcr-core: the newest updated version on a channel
# (XCR_CHANNEL, default testnet), or the updated version named in XCR_VERSION (a tag).
#
# What it checks. Each updated version has a signed archive manifest (XCR_ARCHIVES_V1): every archive's
# name and SHA-256, the tag and the channel, approved with the authentication key and the release key.
# The newest updated version on a channel is the manifest on the
# `release-channels` branch, so this script never asks GitHub which updated version is "latest". The
# manifest is checked by xcr-release-verify, a small program this script downloads and checks
# against the SHA-256 pinned below, with the authentication key and the release key pinned below. A manifest or archive
# that fails is refused and nothing is installed.
#
# Until the release key is pinned there is no authorisation key to check. For a testnet
# updated version the script then says so and checks the archive only against the .sha256 file published
# next to it, which catches a damaged download but not a forged updated version. A Mainnet updated version
# (XCR_CHANNEL=mainnet, or a tag without "testnet" in it, the rule release.yml uses) is never
# installed that way: without the authentication key and the release key the script stops with exit status 1.
#
# Settings: XCR_VERSION (a tag), XCR_CHANNEL (testnet or mainnet), XCR_INSTALL_DIR.
# For tests: XCR_RELEASE_URL, a directory URL (file:// works) holding the release files and its
# credits-archives.manifest, and XCR_VERIFIER_URL, the verifier's URL. Neither can make an
# unsigned archive pass: the verifier is checked against its pinned SHA-256 either way.
set -eu

REPO="xcr-org/xcr-core"
TAG="${XCR_VERSION:-}"
CHANNEL="${XCR_CHANNEL:-testnet}"
INSTALL_DIR="${XCR_INSTALL_DIR:-$HOME/.local/bin}"

# The release authority (crates/xcr-release/src/release_authority.rs; a test keeps these equal).
RELEASE_CLASSICAL_KEY="595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9"
RELEASE_AUTHORITY_KEY="040000000000000000000000000000000000000000000000000000000000000000"
# xcr-release-verify for this machine: the release it is downloaded from and its SHA-256
# (docs/RELEASE_AND_OPERATIONS.md, "Signed release archives").
VERIFIER_TAG=""
VERIFIER_SHA256=""

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64|Linux-amd64)
    TARGET_LABEL="linux-x86_64"
    ;;
  Darwin-*)
    echo "Prebuilt Credits binaries for macOS are coming soon. Until then, build from source:" >&2
    echo "  git clone https://github.com/xcr-org/xcr-core && cd xcr-core && cargo build --release" >&2
    exit 1
    ;;
  *)
    echo "error: unsupported platform ${OS}-${ARCH} (build from source with: cargo build --release)" >&2
    exit 1
    ;;
esac

# A tag, channel or file name is letters, digits, '.', '_' and '-' only.
plain() {
  case "$1" in
    "" | [.-]* | *[!A-Za-z0-9._-]*) return 1 ;;
    *) return 0 ;;
  esac
}
plain "$CHANNEL" || { echo "error: XCR_CHANNEL '$CHANNEL' is not a channel name" >&2; exit 2; }
if [ -n "$TAG" ] && ! plain "$TAG"; then
  echo "error: XCR_VERSION '$TAG' is not a tag" >&2
  exit 2
fi

fetch() {
  case "$1" in
    file://*) cp "${1#file://}" "$2" ;;
    *) curl --proto '=https' --tlsv1.2 -fsSL "$1" -o "$2" ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    echo "error: neither sha256sum nor shasum found to verify the download" >&2
    exit 1
  fi
}

release_base() { printf '%s\n' "${XCR_RELEASE_URL:-https://github.com/${REPO}/releases/download/$1}"; }

# The signed archive manifest: the tag's, or the channel's newest.
manifest_url() {
  if [ -n "${XCR_RELEASE_URL:-}" ]; then
    printf '%s\n' "$XCR_RELEASE_URL/credits-archives.manifest"
  elif [ -n "$TAG" ]; then
    printf '%s\n' "https://github.com/${REPO}/releases/download/${TAG}/credits-archives.manifest"
  else
    printf '%s\n' "https://raw.githubusercontent.com/${REPO}/release-channels/${CHANNEL}.manifest"
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

case "${RELEASE_AUTHORITY_KEY#0[45]}" in
  *[!0]*) PINNED=1 ;;
  *) PINNED=0 ;;
esac

if [ "$PINNED" = 1 ]; then
  if [ -z "$VERIFIER_TAG" ] || [ -z "$VERIFIER_SHA256" ]; then
    echo "error: this installer pins the authentication key and the release key but not the xcr-release-verify program," >&2
    echo "       so it can't check an updated version. Nothing was installed. Build from source, or use a newer" >&2
    echo "       install.sh (from a later tag: https://github.com/${REPO}/releases)." >&2
    exit 1
  fi
  VERIFIER="${TMP_DIR}/xcr-release-verify"
  echo "==> Downloading the release verifier (xcr-release-verify, ${VERIFIER_TAG})..."
  fetch "${XCR_VERIFIER_URL:-https://github.com/${REPO}/releases/download/${VERIFIER_TAG}/xcr-release-verify-${TARGET_LABEL}}" "$VERIFIER"
  if [ "$(sha256_of "$VERIFIER")" != "$VERIFIER_SHA256" ]; then
    echo "error: the downloaded xcr-release-verify doesn't match the SHA-256 pinned in this installer; nothing was installed" >&2
    exit 1
  fi
  chmod 0700 "$VERIFIER"

  echo "==> Downloading the signed archive manifest ($( [ -n "$TAG" ] && echo "updated version $TAG" || echo "channel $CHANNEL"))..."
  fetch "$(manifest_url)" "${TMP_DIR}/manifest"
  # Checked with the tag asked for, or else the channel asked for.
  if [ -n "$TAG" ]; then set -- --tag "$TAG"; else set -- --channel "$CHANNEL"; fi
  if ! LISTING="$("$VERIFIER" "${TMP_DIR}/manifest" --target "$TARGET_LABEL" "$@" \
      --pubkey "$RELEASE_CLASSICAL_KEY" --authority "$RELEASE_AUTHORITY_KEY")"; then
    echo "error: the archive manifest was refused (see above); nothing was installed" >&2
    exit 1
  fi
  RESOLVED_TAG="$(printf '%s\n' "$LISTING" | sed -n 's/^tag=//p')"
  ARCHIVE="$(printf '%s\n' "$LISTING" | sed -n 's/^file=//p')"
  plain "$RESOLVED_TAG" && plain "$ARCHIVE" || { echo "error: unexpected verifier output" >&2; exit 1; }

  echo "==> Downloading ${ARCHIVE}..."
  fetch "$(release_base "$RESOLVED_TAG")/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
  echo "==> Checking it against the signed manifest..."
  # A Mainnet updated version must be signed by a k-of-n release policy, never a single key.
  MAINNET_RELEASE=0
  case "$RESOLVED_TAG" in *testnet*) ;; *) MAINNET_RELEASE=1 ;; esac
  if [ "$CHANNEL" = mainnet ]; then MAINNET_RELEASE=1; fi
  if [ "$MAINNET_RELEASE" = 1 ]; then set -- "$@" --mainnet; fi
  if ! "$VERIFIER" "${TMP_DIR}/manifest" --target "$TARGET_LABEL" "$@" --archive "${TMP_DIR}/${ARCHIVE}" \
      --pubkey "$RELEASE_CLASSICAL_KEY" --authority "$RELEASE_AUTHORITY_KEY" >/dev/null; then
    echo "error: ${ARCHIVE} doesn't match the signed manifest; nothing was installed" >&2
    exit 1
  fi
  echo "==> Verified: the authentication key and the release key match."
else
  # Mainnet fails closed: no pinned key means no verified signature, so nothing is installed.
  refuse_unsigned_mainnet() {
    echo "error: $1 is a Mainnet updated version, and Mainnet installs one only when the authentication" >&2
    echo "       key and the release key both match. This installer doesn't pin the release key yet," >&2
    echo "       so it can't check one. Nothing was installed. Use the install.sh of a later tag, or build from source." >&2
    exit 1
  }
  if [ "$CHANNEL" = mainnet ]; then refuse_unsigned_mainnet "channel mainnet"; fi
  case "$TAG" in "" | *testnet*) ;; *) refuse_unsigned_mainnet "updated version $TAG" ;; esac
  echo "WARNING: the Credits release key is not pinned yet, so this installer can't check" >&2
  echo "WARNING: an updated version. The archive is checked only against the SHA-256 file published" >&2
  echo "WARNING: next to it: that catches a damaged download, not a forged updated version. Testnet only:" >&2
  echo "WARNING: a Mainnet updated version is refused until the key is pinned." >&2
  RESOLVED_TAG="$TAG"
  if [ -z "$RESOLVED_TAG" ] && fetch "$(manifest_url)" "${TMP_DIR}/manifest" 2>/dev/null; then
    RESOLVED_TAG="$(sed -n 's/^tag=//p' "${TMP_DIR}/manifest" | head -n1)"
  fi
  if [ -z "$RESOLVED_TAG" ]; then
    # GitHub's "latest" skips pre-releases, which every testnet release is: ask for the newest
    # release of any kind instead.
    fetch "https://api.github.com/repos/${REPO}/releases?per_page=1" "${TMP_DIR}/releases.json" 2>/dev/null || true
    RESOLVED_TAG="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "${TMP_DIR}/releases.json" 2>/dev/null | head -n1)"
  fi
  plain "$RESOLVED_TAG" || { echo "error: couldn't find an updated version to install; set XCR_VERSION to a tag" >&2; exit 1; }
  case "$RESOLVED_TAG" in *testnet*) ;; *) refuse_unsigned_mainnet "release $RESOLVED_TAG" ;; esac
  ARCHIVE="credits-${RESOLVED_TAG}-${TARGET_LABEL}.tar.gz"
  BASE_URL="$(release_base "$RESOLVED_TAG")"
  echo "==> Downloading ${ARCHIVE} and its SHA-256 checksum (updated version ${RESOLVED_TAG})..."
  fetch "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
  fetch "${BASE_URL}/${ARCHIVE}.sha256" "${TMP_DIR}/${ARCHIVE}.sha256"
  EXPECTED="$(cut -d' ' -f1 "${TMP_DIR}/${ARCHIVE}.sha256")"
  if [ "$(sha256_of "${TMP_DIR}/${ARCHIVE}")" != "$EXPECTED" ]; then
    echo "error: ${ARCHIVE} doesn't match its published SHA-256 checksum; nothing was installed" >&2
    exit 1
  fi
  echo "==> SHA-256 checksum matches (not a signature)."
fi
STAGE="${ARCHIVE%.tar.gz}"

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
if [ ! -f "${TMP_DIR}/${STAGE}/xcr-node" ]; then
  echo "error: ${ARCHIVE} has no ${STAGE}/xcr-node; nothing was installed" >&2
  exit 1
fi
for bin in xcr-node xcr-cli; do
  if [ -f "${TMP_DIR}/${STAGE}/${bin}" ]; then
    install -m 0755 "${TMP_DIR}/${STAGE}/${bin}" "${INSTALL_DIR}/${bin}"
  fi
done

echo ""
echo "=========================================================================="
echo "  Credits (∀ / XCR) ${RESOLVED_TAG} installed to ${INSTALL_DIR}"
echo "=========================================================================="
echo "  1. Ensure ${INSTALL_DIR} is on your PATH:"
echo "     export PATH=\"${INSTALL_DIR}:\$PATH\""
echo ""
echo "  2. Join the Live Global Public Testnet (earns solo PoNC rewards every 60s):"
echo "     xcr-node peer --testnet --bind 0.0.0.0:9501 --data-dir ./my-testnet-node"
echo ""
echo "  3. Pre-join the 2027-01-01T00:00:00Z Mainnet Live Standby Mesh:"
echo "     xcr-node peer --mainnet --bind 0.0.0.0:9500 --data-dir ./my-mainnet-node"
echo "=========================================================================="
