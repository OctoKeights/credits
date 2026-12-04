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
# Usage: curl -fsSL https://raw.githubusercontent.com/xcr-org/xcr-core/main/scripts/install.sh | sh
#
# Installs xcr-node and xcr-cli from a GitHub release: the latest, or the one named in
# XCR_VERSION (a release tag). The archive is checked against the SHA-256 file published in the
# same release. That catches a damaged download. It is not a signature: whoever can change the
# release can change both files.
set -eu

REPO="xcr-org/xcr-core"
TAG="${XCR_VERSION:-latest}"
INSTALL_DIR="${XCR_INSTALL_DIR:-$HOME/.local/bin}"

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

if [ "$TAG" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
  LATEST_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  RESOLVED_TAG="${LATEST_URL##*/}"
  if [ -z "$RESOLVED_TAG" ] || [ "$RESOLVED_TAG" = "releases" ]; then
    RESOLVED_TAG="latest"
  fi
else
  RESOLVED_TAG="$TAG"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

STAGE="credits-${RESOLVED_TAG}-${TARGET_LABEL}"
ARCHIVE="${STAGE}.tar.gz"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Downloading ${ARCHIVE} and SHA-256 checksum from GitHub Releases..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMP_DIR}/${ARCHIVE}.sha256"

echo "==> Verifying cryptographic SHA-256 checksum..."
(
  cd "$TMP_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${ARCHIVE}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "${ARCHIVE}.sha256"
  else
    echo "error: neither sha256sum nor shasum found to verify release archive" >&2
    exit 1
  fi
)

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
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
