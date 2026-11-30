#!/usr/bin/env sh
# Rebuilds a public testnet validator from current `main` and restarts it the way it runs now.
#
# Run on the server, as the user that owns the node:
#   curl -fsSL https://raw.githubusercontent.com/xcr-org/xcr-credits/main/scripts/redeploy-testnet-node.sh | sh
#
# What it does:
#   1. Finds the validator listening on $XCR_PORT (default 9501), whatever its binary is called
#      (older installs run `/usr/local/bin/credit-node`), and remembers its arguments, working
#      directory and, if it
#      runs under systemd, its unit.
#   2. Updates (or clones) the source in $XCR_SRC (default ~/credits) and builds `xcr-node`.
#   3. Backs up the node's data directory to ~/xcr-backups/ before touching anything.
#   4. Restarts the node: `systemctl restart <unit>` if it has one, otherwise the same command
#      line in the same directory, in the background, logging to ~/xcr-node.log.
#
# If no node is running it builds, then prints the command to start one.
set -eu

SRC="${XCR_SRC:-$HOME/credits}"
REPO="${XCR_REPO:-https://github.com/xcr-org/xcr-credits.git}"
BRANCH="${XCR_BRANCH:-main}"

say() { printf '==> %s\n' "$*"; }

# 1. The running node, if any.
PORT="${XCR_PORT:-9501}"
# By port, not name: older installs run `credit-node`, and a name pattern can match this script.
node_pid() { ss -Hulpn "sport = :$PORT" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -n1; }
PID="$(node_pid || true)"
ARGS=""
CWD="$HOME"
UNIT=""
if [ -n "$PID" ]; then
    ARGS="$(tr '\0' ' ' < "/proc/$PID/cmdline" | cut -d' ' -f2- | sed 's/ *$//')"
    CWD="$(readlink "/proc/$PID/cwd")"
    UNIT="$(systemctl status "$PID" 2>/dev/null | sed -n 's/^● \([^ ]*\.service\).*/\1/p' | head -n1 || true)"
    say "Running node: pid $PID, args: $ARGS, dir: $CWD${UNIT:+, unit: $UNIT}"
else
    say "No xcr-node is running."
fi

# 2. Source and build.
command -v cargo >/dev/null 2>&1 || . "$HOME/.cargo/env" 2>/dev/null || true
command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found (install Rust from https://rustup.rs)" >&2; exit 1; }
if [ -d "$SRC/.git" ]; then
    # Checkouts made before the move to xcr-org still name an old home that only GitHub's
    # redirect keeps working; point them at the real one. Any other remote is left alone.
    case "$(git -C "$SRC" remote get-url origin 2>/dev/null || true)" in
        *github.com/haruki-morimoto/credits* | *github.com/OctoKeights/credits* | \
        *github.com/OctoKeights/xcr-credits* | *github.com/stkeights/credits*)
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

if [ -z "$PID" ]; then
    say "Built $NEW_BIN. Start it with:"
    echo "    $NEW_BIN peer --testnet --bind 0.0.0.0:9501 --data-dir \$HOME/testnet-peer"
    exit 0
fi

# 3. Back up the data directory named on the command line.
DATA="$(printf '%s\n' "$ARGS" | sed -n 's/.*--data-dir[ =]\([^ ]*\).*/\1/p')"
if [ -n "$DATA" ]; then
    case "$DATA" in /*) ;; *) DATA="$CWD/$DATA" ;; esac
    mkdir -p "$HOME/xcr-backups"
    BACKUP="$HOME/xcr-backups/$(basename "$DATA")-$(date +%Y%m%d-%H%M%S).tar.gz"
    say "Backing up $DATA to $BACKUP"
    tar czf "$BACKUP" -C "$(dirname "$DATA")" "$(basename "$DATA")"
fi

# 4. Restart.
OLD_BIN="$(readlink "/proc/$PID/exe" || true)"
if [ -n "$UNIT" ]; then
    if [ -n "$OLD_BIN" ] && [ "$OLD_BIN" != "$NEW_BIN" ]; then
        say "Installing the new binary over $OLD_BIN (old one kept as $OLD_BIN.prev)"
        cp "$OLD_BIN" "$OLD_BIN.prev"
        install -m 755 "$NEW_BIN" "$OLD_BIN.new" && mv -f "$OLD_BIN.new" "$OLD_BIN"
    fi
    say "Restarting $UNIT"
    systemctl restart "$UNIT"
else
    say "Stopping pid $PID"
    kill "$PID"
    i=0; while kill -0 "$PID" 2>/dev/null && [ $i -lt 30 ]; do sleep 1; i=$((i + 1)); done
    kill -0 "$PID" 2>/dev/null && kill -9 "$PID"
    say "Starting the new build in $CWD (log: $HOME/xcr-node.log)"
    cd "$CWD"
    # shellcheck disable=SC2086 # the saved arguments are meant to split
    nohup "$NEW_BIN" $ARGS >> "$HOME/xcr-node.log" 2>&1 &
fi

sleep 5
if [ -n "$(node_pid)" ]; then
    say "Node is running again."
else
    echo "error: the node didn't come back; check ${UNIT:+journalctl -u $UNIT or }$HOME/xcr-node.log" >&2
    exit 1
fi
