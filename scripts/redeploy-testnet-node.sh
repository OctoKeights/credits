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
# Run on the server, as the user that owns the node:
#   curl -fsSL https://raw.githubusercontent.com/xcr-org/xcr-core/main/scripts/redeploy-testnet-node.sh | sh
#
# What it does:
#   1. Finds the validator listening on $XCR_PORT (default 9501), whatever its binary is called
#      (older installs run `/usr/local/bin/credit-node`), and remembers its arguments, working
#      directory and, if it runs under systemd, its unit.
#   2. Gets the new xcr-node. By default it downloads the prebuilt one from the latest GitHub
#      release (a few MB; no source or Rust needed), checks its SHA-256, and keeps it in
#      ~/xcr-releases/<version>/. It won't replace a node that is newer than the release, and
#      leaves a node alone that already runs that build. If there's no prebuilt node for this
#      machine, or it won't run here, it builds from source in $XCR_SRC (default ~/credits).
#   3. Backs up the node's data directory to ~/xcr-backups/ before touching anything.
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
# What the download check proves: the archive matches the SHA-256 file published next to it in
# the same GitHub release. That catches a damaged download. It is not a signature: whoever can
# change the release can change both files.
#
# Settings (environment variables):
#   XCR_INSTALL=release|source   prebuilt download (default) or build from $XCR_BRANCH
#   XCR_RELEASE=latest|<tag>     which release to download, e.g. v0.4.2-testnet
#   XCR_FORCE=1                  install and restart even if the node runs the same or newer build
#   XCR_RESET=1                  for a practice-network restart: after the backup, move the data
#                                directory aside so the node starts the new run from epoch 0
#                                (a node refuses a data directory from an earlier run)
#   XCR_NODE_ARGS                the arguments a first start gives the node (see above); a node
#                                that is already running keeps the arguments it runs with
#   XCR_PORT, XCR_SRC, XCR_REPO, XCR_BRANCH, XCR_RELEASES_DIR
set -eu

GITHUB="xcr-org/xcr-core"
SRC="${XCR_SRC:-$HOME/credits}"
REPO="${XCR_REPO:-https://github.com/$GITHUB.git}"
BRANCH="${XCR_BRANCH:-main}"
INSTALL="${XCR_INSTALL:-release}"
RELEASE="${XCR_RELEASE:-latest}"
RELEASES_DIR="${XCR_RELEASES_DIR:-$HOME/xcr-releases}"
FORCE="${XCR_FORCE:-0}"
RESET="${XCR_RESET:-0}"
# A restart always restarts the node, even onto the build it already runs.
if [ "$RESET" = 1 ]; then
    FORCE=1
fi
if [ "$RELEASE" = latest ]; then
    BASE="https://github.com/$GITHUB/releases/latest/download"
else
    BASE="https://github.com/$GITHUB/releases/download/$RELEASE"
fi
# A directory URL holding the release files instead (file:// works); CI tests use it.
BASE="${XCR_RELEASE_URL:-$BASE}"

say() { printf '==> %s\n' "$*"; }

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
CWD="$HOME"
UNIT=""
OLD_BIN=""
OLD_VERSION=""
if [ -n "$PID" ]; then
    ARGS="$(tr '\0' ' ' < "/proc/$PID/cmdline" | cut -d' ' -f2- | sed 's/ *$//')"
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

# 2. The new binary: prebuilt from a release, or built from source.
NEW_BIN=""
NEW_VERSION=""

install_release() {
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) say "There's no prebuilt xcr-node for $(uname -m)."; return 1 ;;
    esac
    name="xcr-node-linux-$arch.tar.gz"
    mkdir -p "$RELEASES_DIR"
    tmp="$(mktemp -d "$RELEASES_DIR/.stage-XXXXXX")"
    say "Downloading $name ($RELEASE release)"
    if ! fetch "$BASE/$name" "$tmp/$name" || ! fetch "$BASE/$name.sha256" "$tmp/$name.sha256"; then
        say "Couldn't download $name."
        rm -rf "$tmp"
        return 1
    fi
    if ! (cd "$tmp" && sha256sum -c "$name.sha256" >/dev/null 2>&1); then
        rm -rf "$tmp"
        echo "error: $name doesn't match its published SHA-256 checksum; nothing was changed" >&2
        exit 1
    fi
    tar -xzf "$tmp/$name" -C "$tmp" xcr-node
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
    NEW_BIN="$RELEASES_DIR/$ver/xcr-node"
    NEW_VERSION="$ver"
    say "Got xcr-node $ver (checksum verified): $NEW_BIN"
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

# The data directory named in the arguments $1, made absolute against the directory $2.
data_dir_of() {
    dir="$(printf '%s\n' "$1" | sed -n 's/.*--data-dir[ =]\([^ ]*\).*/\1/p')"
    [ -n "$dir" ] || return 0
    case "$dir" in /*) ;; *) dir="$2/$dir" ;; esac
    printf '%s\n' "$dir"
}

# With XCR_RESET=1: the data directory goes aside and a fresh one starts the new run. The
# node's identity and miner.wallet carry over, so the validator keeps its name and the operator
# their wallet file; the chain stays behind. The node must not be running.
reset_data() {
    [ "$RESET" = 1 ] || return 0
    aside="$DATA-earlier-run-$(date +%Y%m%d-%H%M%S)"
    say "Moving $DATA aside to $aside; the node starts the new run from epoch 0"
    mv "$DATA" "$aside"
    mkdir -p "$DATA"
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
    DATA="$(data_dir_of "$START_ARGS" "$HOME")"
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
DATA="$(data_dir_of "$ARGS" "$CWD")"
if [ -n "$DATA" ]; then
    mkdir -p "$HOME/xcr-backups"
    BACKUP="$HOME/xcr-backups/$(basename "$DATA")-$(date +%Y%m%d-%H%M%S).tar.gz"
    say "Backing up $DATA to $BACKUP"
    tar czf "$BACKUP" -C "$(dirname "$DATA")" "$(basename "$DATA")"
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
