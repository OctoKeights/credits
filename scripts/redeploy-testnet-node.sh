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

# Updates a public testnet validator and restarts it the way it runs now.
#
# Run on the server, as the user that owns the node. Take the copy of this script from a release
# tag, read it, then run it (README.md):
#   curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/xcr-org/xcr-core/<tag>/scripts/redeploy-testnet-node.sh
#   XCR_RELEASE=<tag> sh redeploy-testnet-node.sh
#
# What it does:
#   1. Finds the validator listening on $XCR_PORT (default 9501), whatever its binary is called
#      (older installs run `/usr/local/bin/credit-node`), and remembers its arguments, working
#      directory and, if it runs under systemd, its unit.
#   2. Gets the new xcr-node. By default it downloads the prebuilt one from the newest updated version
#      on the channel (a few MB; no source or Rust needed), checks it (see below), and keeps it in
#      ~/xcr-releases/<version>/. It won't replace a node that is newer than the updated version, and
#      leaves a node alone that already runs that build. If there's no prebuilt node for this
#      machine, or it won't run here, it builds from source in $XCR_SRC (default ~/credits).
#   3. Backs up the node's data directory to ~/xcr-backups/ before touching anything. The
#      backups hold the node's identity and miner wallet, so only their owner can read them.
#   4. Restarts the node: `systemctl restart <unit>` if it has one, otherwise the same command
#      line in the same directory, in the background, logging to ~/xcr-node.log.
#
# If no node is running it installs one and starts it, from the home directory, with the
# arguments in $XCR_NODE_ARGS (default: `peer --testnet --bind 0.0.0.0:$XCR_PORT --data-dir
# ~/testnet-peer`).
#
# Run as root on a machine with systemd, it also writes /etc/systemd/system/xcr-node.service
# (Restart=always), copies the node to /usr/local/bin/xcr-node, and starts or restarts the node
# as that service from then on.
#
# What the download check proves. Each updated version has a signed archive manifest (XCR_ARCHIVES_V1):
# every archive's name and SHA-256, the tag and the channel, approved with the authentication key and the release key (a
# classical and a quantum-safe signature). The newest updated version on a channel is the manifest on
# the `release-channels` branch, so this script never asks GitHub which updated version is "latest". The
# manifest and the archive are checked by xcr-release-verify, a small program this script
# downloads and checks against the SHA-256 pinned below, with the authentication key and the release key pinned below. A
# manifest or archive that fails is refused, and nothing is changed.
#
# Until the release key is pinned there is no authorisation key to check. For a testnet
# updated version the script then says so and checks the archive only against the .sha256 file published
# next to it, which catches a damaged download but not a forged updated version. A Mainnet node is never
# updated that way: when the channel is mainnet, the release tag has no "testnet" in it (the rule
# release.yml uses), or the node runs or is to start with --mainnet / --network mainnet, the script
# stops with exit status 1 unless it verified a signature. It doesn't fall back to building from
# source for a Mainnet node either; ask for that with XCR_INSTALL=source.
#
# Settings (environment variables):
#   XCR_INSTALL=release|source   prebuilt download (default) or build from $XCR_BRANCH
#   XCR_RELEASE=<tag>            the updated version to download, e.g. v0.4.2-testnet; by default (or
#                                `latest`) the newest updated version on XCR_CHANNEL
#   XCR_CHANNEL=testnet|mainnet  the channel whose newest release to install (default testnet)
#   XCR_FORCE=1                  install and restart even if the node runs the same or newer build
#   XCR_RESET=1                  for a practice-network restart: after the backup, move the data
#                                directory aside so the node starts the new run from epoch 0
#                                (a node refuses a data directory from an earlier run)
#   XCR_NODE_ARGS                the arguments a first start gives the node (see above); a node
#                                that is already running keeps the arguments it runs with
#   XCR_PORT, XCR_SRC, XCR_REPO, XCR_BRANCH, XCR_RELEASES_DIR
# For tests: XCR_RELEASE_URL, a directory URL (file:// works) holding the release files and its
# credits-archives.manifest, and XCR_VERIFIER_URL, the verifier's URL. Neither can make an
# unsigned archive pass: the verifier is checked against its pinned SHA-256 either way.
set -eu

GITHUB="xcr-org/xcr-core"
SRC="${XCR_SRC:-$HOME/credits}"
REPO="${XCR_REPO:-https://github.com/$GITHUB.git}"
BRANCH="${XCR_BRANCH:-main}"
INSTALL="${XCR_INSTALL:-release}"
RELEASE="${XCR_RELEASE:-latest}"
[ "$RELEASE" != latest ] || RELEASE=""
CHANNEL="${XCR_CHANNEL:-testnet}"
RELEASES_DIR="${XCR_RELEASES_DIR:-$HOME/xcr-releases}"
FORCE="${XCR_FORCE:-0}"
RESET="${XCR_RESET:-0}"
# A restart always restarts the node, even onto the build it already runs.
if [ "$RESET" = 1 ]; then
    FORCE=1
fi

# The release authority (crates/xcr-release/src/release_authority.rs; a test keeps these equal).
RELEASE_CLASSICAL_KEY="595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9"
RELEASE_AUTHORITY_KEY="040000000000000000000000000000000000000000000000000000000000000000"
# xcr-release-verify for this machine: the release it is downloaded from and its SHA-256 for
# each architecture (docs/RELEASE_AND_OPERATIONS.md, "Signed release archives").
VERIFIER_TAG=""
VERIFIER_SHA256_X86_64=""
VERIFIER_SHA256_AARCH64=""

say() { printf '==> %s\n' "$*"; }

# A tag, channel or file name is letters, digits, '.', '_' and '-' only.
plain() {
    case "$1" in
        "" | [.-]* | *[!A-Za-z0-9._-]*) return 1 ;;
        *) return 0 ;;
    esac
}
plain "$CHANNEL" || { echo "error: XCR_CHANNEL '$CHANNEL' is not a channel name" >&2; exit 2; }
if [ -n "$RELEASE" ] && ! plain "$RELEASE"; then
    echo "error: XCR_RELEASE '$RELEASE' is not a tag" >&2
    exit 2
fi
case "${RELEASE_AUTHORITY_KEY#0[45]}" in
    *[!0]*) PINNED=1 ;;
    *) PINNED=0 ;;
esac

# Where the files of release $1 are.
release_base() { printf '%s\n' "${XCR_RELEASE_URL:-https://github.com/$GITHUB/releases/download/$1}"; }

# The signed archive manifest: the tag's, or the channel's newest.
manifest_url() {
    if [ -n "${XCR_RELEASE_URL:-}" ]; then
        printf '%s\n' "$XCR_RELEASE_URL/credits-archives.manifest"
    elif [ -n "$RELEASE" ]; then
        printf '%s\n' "https://github.com/$GITHUB/releases/download/$RELEASE/credits-archives.manifest"
    else
        printf '%s\n' "https://raw.githubusercontent.com/$GITHUB/release-channels/$CHANNEL.manifest"
    fi
}

# Downloads $1 to $2.
fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    else
        wget -q -O "$2" "$1"
    fi
}

# Prints "<major>.<minor>.<build>.<sha>" for an xcr-node binary, or nothing.
version_of() {
    [ -x "$1" ] || return 0
    timeout 10 "$1" --version 2>/dev/null |
        sed -n 's/^xcr-node \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9a-f]\{7,\}\)$/\1/p' || true
}

# 1. The running node, if any.
PORT="${XCR_PORT:-9501}"
# By port, not name: older installs run `credit-node`, and a name pattern can match this script.
node_pid() { ss -Hulpn "sport = :$PORT" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -n1; }
PID="$(node_pid || true)"
ARGS=""
ARGV=""
CWD="$HOME"
UNIT=""
OLD_BIN=""
OLD_VERSION=""
if [ -n "$PID" ]; then
    ARGS="$(tr '\0' ' ' < "/proc/$PID/cmdline" | cut -d' ' -f2- | sed 's/ *$//')"
    # The same arguments one per line, as the node got them (an argument may hold a space).
    ARGV="$(tr '\0' '\n' < "/proc/$PID/cmdline" | tail -n +2)"
    CWD="$(readlink "/proc/$PID/cwd")"
    OLD_BIN="$(readlink "/proc/$PID/exe" || true)"
    OLD_VERSION="$(version_of "/proc/$PID/exe")"
    UNIT="$(systemctl status "$PID" 2>/dev/null | sed -n 's/^● \([^ ]*\.service\).*/\1/p' | head -n1 || true)"
    # Only a unit that launches the node itself: a node started by hand inside some other
    # service (a CI runner, a tmux under a user service) must not restart that service.
    if [ -n "$UNIT" ] && ! systemctl show -p ExecStart --value "$UNIT" 2>/dev/null |
        grep -q -F "/$(basename "$OLD_BIN")"; then
        UNIT=""
    fi
    say "Running node: pid $PID${OLD_VERSION:+, version $OLD_VERSION}, args: $ARGS, dir: $CWD${UNIT:+, unit: $UNIT}"
else
    say "No xcr-node is running."
fi

# A Mainnet node gets only an updated version whose signature was verified (see the top of this script).
MAINNET=0
[ "$CHANNEL" != mainnet ] || MAINNET=1
case "$RELEASE" in "" | *testnet*) ;; *) MAINNET=1 ;; esac
case " ${ARGS:-${XCR_NODE_ARGS:-}} " in
    *" --mainnet "* | *" --network mainnet "* | *" --network=mainnet "*) MAINNET=1 ;;
esac
refuse_unsigned_mainnet() {
    echo "error: $1 is Mainnet, and a Mainnet node is installed or updated only when the authentication" >&2
    echo "       key and the release key both match. This script doesn't pin the release key yet, so it can't check one." >&2
    echo "       Nothing was changed. Use the script of a later tag, or XCR_INSTALL=source." >&2
    exit 1
}

# 2. The new binary: prebuilt from a release, or built from source.
NEW_BIN=""
NEW_VERSION=""

# Checks the download of release archive $1 (target $2) in $3 and sets NAME and TAG to the
# archive's file name and release. With the release authority pinned: against the signed archive
# manifest, with the pinned verifier. Before that: against the .sha256 file next to it.
download_release_archive() {
    target="$1"
    arch_label="$2"
    dir="$3"
    if [ "$PINNED" = 1 ]; then
        case "$arch_label" in
            x86_64) want="$VERIFIER_SHA256_X86_64" ;;
            *) want="$VERIFIER_SHA256_AARCH64" ;;
        esac
        if [ -z "$VERIFIER_TAG" ] || [ -z "$want" ]; then
            echo "error: this script pins the release authority but not the xcr-release-verify program for $arch_label," >&2
            echo "       so it can't check an updated version; nothing was changed. Use XCR_INSTALL=source, or a newer script." >&2
            exit 1
        fi
        verifier="$dir/xcr-release-verify"
        if ! fetch "${XCR_VERIFIER_URL:-https://github.com/$GITHUB/releases/download/$VERIFIER_TAG/xcr-release-verify-linux-$arch_label}" "$verifier"; then
            say "Couldn't download the release verifier."
            return 1
        fi
        if [ "$(sha256sum "$verifier" | cut -d' ' -f1)" != "$want" ]; then
            echo "error: the downloaded xcr-release-verify doesn't match the SHA-256 pinned in this script; nothing was changed" >&2
            exit 1
        fi
        chmod 700 "$verifier"
        if ! fetch "$(manifest_url)" "$dir/manifest"; then
            say "Couldn't download the signed archive manifest."
            return 1
        fi
        if [ -n "$RELEASE" ]; then set -- --tag "$RELEASE"; else set -- --channel "$CHANNEL"; fi
        set -- "$@" --target "$target" --pubkey "$RELEASE_CLASSICAL_KEY" --authority "$RELEASE_AUTHORITY_KEY"
        if ! listing="$("$verifier" "$dir/manifest" "$@")"; then
            echo "error: the archive manifest was refused (see above); nothing was changed" >&2
            exit 1
        fi
        TAG="$(printf '%s\n' "$listing" | sed -n 's/^tag=//p')"
        NAME="$(printf '%s\n' "$listing" | sed -n 's/^file=//p')"
        plain "$TAG" && plain "$NAME" || { echo "error: unexpected verifier output" >&2; exit 1; }
        say "Downloading $NAME (release $TAG)"
        if ! fetch "$(release_base "$TAG")/$NAME" "$dir/$NAME"; then
            say "Couldn't download $NAME."
            return 1
        fi
        # A Mainnet node or release must be signed by a k-of-n release policy, never a single key.
        MAINNET_RELEASE=0
        case "$TAG" in *testnet*) ;; *) MAINNET_RELEASE=1 ;; esac
        if [ "$MAINNET" = 1 ]; then MAINNET_RELEASE=1; fi
        if [ "$MAINNET_RELEASE" = 1 ]; then set -- "$@" --mainnet; fi
        if ! "$verifier" "$dir/manifest" "$@" --archive "$dir/$NAME" >/dev/null; then
            echo "error: $NAME doesn't match the signed manifest; nothing was changed" >&2
            exit 1
        fi
        CHECKED="signature verified"
        return 0
    fi
    if [ "$MAINNET" = 1 ]; then refuse_unsigned_mainnet "this node or release"; fi
    echo "WARNING: the Credits release key is not pinned yet, so this script can't check an" >&2
    echo "WARNING: updated version. The download is checked only against the SHA-256 file published" >&2
    echo "WARNING: next to it: that catches a damaged download, not a forged updated version. Testnet only:" >&2
    echo "WARNING: a Mainnet node or updated version is refused until the key is pinned." >&2
    TAG="$RELEASE"
    if [ -z "$TAG" ] && fetch "$(manifest_url)" "$dir/manifest" 2>/dev/null; then
        TAG="$(sed -n 's/^tag=//p' "$dir/manifest" | head -n1)"
    fi
    if [ -z "$TAG" ] && [ -z "${XCR_RELEASE_URL:-}" ]; then
        # GitHub's "latest" skips pre-releases, which every testnet release is: ask for the
        # newest release of any kind instead.
        fetch "https://api.github.com/repos/$GITHUB/releases?per_page=1" "$dir/releases.json" 2>/dev/null || true
        TAG="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$dir/releases.json" 2>/dev/null | head -n1)"
    fi
    # A test directory of release files needs no tag.
    if [ -z "$TAG" ] && [ -n "${XCR_RELEASE_URL:-}" ]; then
        TAG="local"
    fi
    if ! plain "$TAG"; then
        say "Couldn't find an updated version to install (set XCR_RELEASE to a tag)."
        return 1
    fi
    case "$TAG" in
        *testnet*) ;;
        # A directory of release files made by a test has no tag.
        local) [ -n "${XCR_RELEASE_URL:-}" ] || refuse_unsigned_mainnet "release $TAG" ;;
        *) refuse_unsigned_mainnet "release $TAG" ;;
    esac
    NAME="xcr-node-linux-$arch_label.tar.gz"
    say "Downloading $NAME (release $TAG)"
    if ! fetch "$(release_base "$TAG")/$NAME" "$dir/$NAME" || ! fetch "$(release_base "$TAG")/$NAME.sha256" "$dir/$NAME.sha256"; then
        say "Couldn't download $NAME."
        return 1
    fi
    if [ "$(sha256sum "$dir/$NAME" | cut -d' ' -f1)" != "$(cut -d' ' -f1 "$dir/$NAME.sha256")" ]; then
        echo "error: $NAME doesn't match its published SHA-256 checksum; nothing was changed" >&2
        exit 1
    fi
    CHECKED="checksum verified, not signed"
}

install_release() {
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) say "There's no prebuilt xcr-node for $(uname -m)."; return 1 ;;
    esac
    mkdir -p "$RELEASES_DIR"
    tmp="$(mktemp -d "$RELEASES_DIR/.stage-XXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    if ! download_release_archive "node-linux-$arch" "$arch" "$tmp"; then
        rm -rf "$tmp"
        return 1
    fi
    tar -xzf "$tmp/$NAME" -C "$tmp" xcr-node
    chmod +x "$tmp/xcr-node"
    ver="$(version_of "$tmp/xcr-node")"
    if [ -z "$ver" ]; then
        say "The prebuilt xcr-node doesn't run on this system (its C library may be too old)."
        rm -rf "$tmp"
        return 1
    fi
    mkdir -p "$RELEASES_DIR/$ver"
    install -m 755 "$tmp/xcr-node" "$RELEASES_DIR/$ver/xcr-node"
    rm -rf "$tmp"
    trap - EXIT
    NEW_BIN="$RELEASES_DIR/$ver/xcr-node"
    NEW_VERSION="$ver"
    say "Got xcr-node $ver ($CHECKED): $NEW_BIN"
}

build_from_source() {
    command -v cargo >/dev/null 2>&1 || . "$HOME/.cargo/env" 2>/dev/null || true
    command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found (install Rust from https://rustup.rs)" >&2; exit 1; }
    if [ -d "$SRC/.git" ]; then
        # Checkouts made before the move to xcr-org still name an old home that only GitHub's
        # redirect keeps working; point them at the real one. Any other remote is left alone.
        case "$(git -C "$SRC" remote get-url origin 2>/dev/null || true)" in
            *github.com/OctoKeights/credits* | *github.com/OctoKeights/xcr-credits* | \
            *github.com/stkeights/credits*)
                say "Pointing $SRC at $REPO"
                git -C "$SRC" remote set-url origin "$REPO"
                ;;
        esac
        say "Updating $SRC to origin/$BRANCH"
        git -C "$SRC" fetch --quiet origin "$BRANCH"
        git -C "$SRC" checkout --quiet "$BRANCH"
        git -C "$SRC" reset --quiet --hard "origin/$BRANCH"
    else
        say "Cloning $REPO into $SRC"
        git clone --quiet --branch "$BRANCH" "$REPO" "$SRC"
    fi
    say "Building xcr-node at $(git -C "$SRC" rev-parse --short HEAD) (this takes a few minutes)"
    cargo build --release --quiet --manifest-path "$SRC/Cargo.toml" -p xcr-node
    NEW_BIN="$SRC/target/release/xcr-node"
    NEW_VERSION="$(version_of "$NEW_BIN")"
}

case "$INSTALL" in
    release)
        if ! install_release; then
            if [ "$MAINNET" = 1 ]; then
                echo "error: no verified release to install on this Mainnet node; nothing was changed." >&2
                echo "       To build it from source instead, run again with XCR_INSTALL=source." >&2
                exit 1
            fi
            say "Building from source instead."
            build_from_source
        fi
        ;;
    source) build_from_source ;;
    *) echo "error: XCR_INSTALL must be release or source, not '$INSTALL'" >&2; exit 2 ;;
esac

install_systemd_unit() {
    bin_path="$1"
    run_args="$2"
    work_dir="$3"
    if [ "$(id -u)" = 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
        unit_file="/etc/systemd/system/xcr-node.service"
        target_bin="/usr/local/bin/xcr-node"
        if [ "$bin_path" != "$target_bin" ]; then
            install -m 755 "$bin_path" "$target_bin.new" && mv -f "$target_bin.new" "$target_bin"
        fi
        cat > "$unit_file" <<EOF
[Unit]
Description=Credits (XCR) Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$work_dir
ExecStart=$target_bin $run_args
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable xcr-node.service >/dev/null 2>&1 || true
        UNIT="xcr-node.service"
        OLD_BIN="$target_bin"
        NEW_BIN="$target_bin"
        return 0
    fi
    return 1
}

# The data directory named by `--data-dir <dir>` or `--data-dir=<dir>` among the arguments on
# stdin (one per line), made absolute against the directory $1. The arguments are walked one by
# one, so a value is taken whole and only from that option; the last one wins, as in xcr-node.
data_dir_of() {
    dir=""
    want=0
    while IFS= read -r a; do
        if [ "$want" = 1 ]; then
            dir="$a"
            want=0
            continue
        fi
        case "$a" in
            --data-dir) want=1 ;;
            --data-dir=*) dir="${a#--data-dir=}" ;;
        esac
    done
    [ -n "$dir" ] || return 0
    case "$dir" in /*) ;; *) dir="$1/$dir" ;; esac
    printf '%s\n' "$dir"
}

# The arguments of the string $1 one per line, split the way the node is started with them
# (on spaces, with no file name expansion).
args_lines() {
    (
        set -f
        # shellcheck disable=SC2086 # the arguments are meant to split
        printf '%s\n' $1
    )
}

# With XCR_RESET=1: the data directory goes aside and a fresh one starts the new run. The
# node's identity and miner.wallet carry over, so the validator keeps its name and the operator
# their wallet file; the chain stays behind. The node must not be running.
reset_data() {
    [ "$RESET" = 1 ] || return 0
    aside="$DATA-earlier-run-$(date +%Y%m%d-%H%M%S)"
    say "Moving $DATA aside to $aside; the node starts the new run from epoch 0"
    mv "$DATA" "$aside"
    (umask 077 && mkdir -p "$DATA")
    for f in node_identity.bin miner.wallet; do
        if [ -f "$aside/$f" ]; then
            cp -p "$aside/$f" "$DATA/$f"
        fi
    done
}

# Waits up to 30 seconds for a node to listen on the port.
wait_for_node() {
    i=0; while [ -z "$(node_pid)" ] && [ $i -lt 30 ]; do sleep 1; i=$((i + 1)); done
}

# No node is running: start one, from the home directory.
if [ -z "$PID" ]; then
    START_ARGS="${XCR_NODE_ARGS:-peer --testnet --bind 0.0.0.0:$PORT --data-dir $HOME/testnet-peer}"
    DATA="$(args_lines "$START_ARGS" | data_dir_of "$HOME")"
    if [ -n "$DATA" ] && [ -d "$DATA" ]; then
        reset_data
    fi
    if install_systemd_unit "$NEW_BIN" "$START_ARGS" "$HOME"; then
        say "Created and starting systemd service $UNIT (Restart=always)"
        systemctl restart "$UNIT"
        wait_for_node
        if [ -n "$(node_pid)" ]; then
            say "Node is running under systemd ($UNIT${NEW_VERSION:+, $NEW_VERSION})."
            exit 0
        fi
        echo "error: node didn't start; check journalctl -u $UNIT" >&2
        exit 1
    fi
    say "Starting node in $HOME: $NEW_BIN $START_ARGS (log: $HOME/xcr-node.log)"
    cd "$HOME"
    # shellcheck disable=SC2086 # the arguments are meant to split
    nohup "$NEW_BIN" $START_ARGS >> "$HOME/xcr-node.log" 2>&1 &
    wait_for_node
    if [ -n "$(node_pid)" ]; then
        say "Node is running${NEW_VERSION:+ ($NEW_VERSION)}."
        exit 0
    fi
    echo "error: node didn't start; check $HOME/xcr-node.log" >&2
    exit 1
fi

# Same build: nothing to do. Older build: don't go backwards. A node too old to report its
# version predates every release that ships a prebuilt node, so it is always upgraded.
if [ "$FORCE" != 1 ] && [ -n "$OLD_VERSION" ] && [ -n "$NEW_VERSION" ]; then
    if [ "$OLD_VERSION" = "$NEW_VERSION" ]; then
        say "The node already runs $NEW_VERSION; leaving it alone (XCR_FORCE=1 restarts it anyway)."
        exit 0
    fi
    if [ "$INSTALL" = release ]; then
        old_sha="${OLD_VERSION##*.}"
        new_sha="${NEW_VERSION##*.}"
        cmp="$(mktemp)"
        if fetch "https://api.github.com/repos/$GITHUB/compare/$old_sha...$new_sha" "$cmp" 2>/dev/null; then
            behind="$(sed -n 's/.*"behind_by": *\([0-9][0-9]*\).*/\1/p' "$cmp" | head -n1)"
        else
            behind=""
        fi
        rm -f "$cmp"
        if [ "${behind:-unknown}" != 0 ]; then
            if [ -n "$behind" ]; then
                why="it lacks $behind commit(s) the running node has"
            else
                why="GitHub couldn't confirm it is newer"
            fi
            echo "error: not replacing the running node ($OLD_VERSION) with the release ($NEW_VERSION): $why." >&2
            echo "       Use XCR_INSTALL=source to build $BRANCH, or XCR_FORCE=1 to install the release anyway." >&2
            exit 1
        fi
    fi
fi

# 3. Back up the data directory named on the command line.
DATA="$(printf '%s\n' "$ARGV" | data_dir_of "$CWD")"
if [ -n "$DATA" ]; then
    BACKUP="$HOME/xcr-backups/$(basename "$DATA")-$(date +%Y%m%d-%H%M%S).tar.gz"
    say "Backing up $DATA to $BACKUP"
    # The backup holds the node's identity and miner wallet: only its owner may read it, and the
    # folder of backups too (also one an earlier version of this script left readable).
    (
        umask 077
        mkdir -p "$HOME/xcr-backups"
        chmod 700 "$HOME/xcr-backups"
        chmod 600 "$HOME"/xcr-backups/*.tar.gz 2>/dev/null || true
        tar czf "$BACKUP" -C "$(dirname "$DATA")" "$(basename "$DATA")"
    )
elif [ "$RESET" = 1 ]; then
    echo "error: XCR_RESET=1, but the node's command line names no --data-dir; nothing was changed" >&2
    exit 1
fi

# 4. Restart.
if [ -n "$UNIT" ]; then
    if [ -n "$OLD_BIN" ] && [ "$OLD_BIN" != "$NEW_BIN" ]; then
        say "Installing the new binary over $OLD_BIN (old one kept as $OLD_BIN.prev)"
        cp "$OLD_BIN" "$OLD_BIN.prev"
        install -m 755 "$NEW_BIN" "$OLD_BIN.new" && mv -f "$OLD_BIN.new" "$OLD_BIN"
    fi
    if [ "$RESET" = 1 ]; then
        say "Stopping $UNIT"
        systemctl stop "$UNIT"
        reset_data
        say "Starting $UNIT"
        systemctl start "$UNIT"
    else
        say "Restarting $UNIT"
        systemctl restart "$UNIT"
    fi
else
    say "Stopping pid $PID"
    kill "$PID"
    i=0; while kill -0 "$PID" 2>/dev/null && [ $i -lt 30 ]; do sleep 1; i=$((i + 1)); done
    kill -0 "$PID" 2>/dev/null && kill -9 "$PID"
    reset_data
    if install_systemd_unit "$NEW_BIN" "$ARGS" "$CWD"; then
        say "Migrated running node to systemd service $UNIT (Restart=always)"
        systemctl restart "$UNIT"
    else
        say "Starting ${NEW_VERSION:-the new build} in $CWD (log: $HOME/xcr-node.log)"
        cd "$CWD"
        # shellcheck disable=SC2086 # the saved arguments are meant to split
        nohup "$NEW_BIN" $ARGS >> "$HOME/xcr-node.log" 2>&1 &
    fi
fi

sleep 5
if [ -n "$(node_pid)" ]; then
    say "Node is running again${NEW_VERSION:+ ($NEW_VERSION)}."
else
    echo "error: the node didn't come back; check ${UNIT:+journalctl -u $UNIT or }$HOME/xcr-node.log" >&2
    exit 1
fi
