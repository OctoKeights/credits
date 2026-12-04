#!/usr/bin/env python3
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

"""
Optional Mainnet Genesis Header-Chain Courier (`2027-01-01T00:00:00Z`).

A Mainnet `xcr-node` fetches and verifies its own genesis proof from public Bitcoin peers
(`:8333`). This script is only a second way to deliver the same proof, for a node that cannot
reach Bitcoin peers: it reads headers from a public Esplora API and hands them to the node with
`xcr-cli unlock-genesis-headers --headers-file`.

It is a courier, not a judge. The node checks every header itself against the Bitcoin checkpoint
compiled into the release: the unbroken chain from that checkpoint, Bitcoin's real difficulty on
every header, the lowest-height block dated at or after genesis, and six blocks on top of it. A
wrong or dishonest API can only make the node refuse; it cannot choose the Epoch 0 seed.

What it does:

- Sleeps until Friday, 1 January 2027 at 00:00:00 UTC (`Unix 1798761600`).
- Reads the Bitcoin headers above the checkpoint height, one API at a time, checking that each
  header names the one before it as its parent.
- Finds the lowest height whose block time is at or after genesis and waits until that block has
  `CONFIRMATIONS` (6) blocks on top of it.
- Writes every header from `checkpoint + 1` to `crossing + 6` to a file and submits it.

Settings (environment):

- `XCR_BTC_CHECKPOINT_HEIGHT` (required): height of the checkpoint pinned in the release, as
  printed by `xcr-node genesis-status`.
- `XCR_BTC_CHECKPOINT_HASH` (optional): its block hash, to catch a wrong height early.
- `XCR_MAINNET_RPC`, `XCR_CLI_BIN`, `XCR_GENESIS_HEADERS_FILE`: where the node listens, the CLI
  binary, and the node's `genesis_headers.bin`.
- `XCR_ADMIN_COOKIE`: read by `xcr-cli` itself, the node's `admin.cookie` path.
"""

import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

MAINNET_GENESIS_UNIX = 1_798_761_600  # 2027-01-01T00:00:00Z
CONFIRMATIONS = 6  # fixed by the protocol (GENESIS_CROSSING_CONFIRMATIONS)
MAX_HEADERS = 576  # fixed by the protocol (MAX_GENESIS_CHAIN_HEADERS)
NODE_ADDR = os.environ.get("XCR_MAINNET_RPC", "127.0.0.1:9500")
CLI_BIN = os.environ.get("XCR_CLI_BIN", "/usr/local/bin/xcr-cli")
HEADERS_DONE_FILE = os.environ.get(
    "XCR_GENESIS_HEADERS_FILE", "/var/lib/credit-mainnet/genesis_headers.bin"
)
CHECKPOINT_HEIGHT = os.environ.get("XCR_BTC_CHECKPOINT_HEIGHT", "")
CHECKPOINT_HASH = os.environ.get("XCR_BTC_CHECKPOINT_HASH", "").strip().lower()

ESPLORA_BASES = [
    ("mempool.space", "https://mempool.space/api"),
    ("blockstream.info", "https://blockstream.info/api"),
    ("mempool.emzy.de", "https://mempool.emzy.de/api"),
]


def fetch_text(url: str) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": "Credits-Genesis-Watcher/0.6"}
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8").strip()


def block_hash_hex(raw_80: bytes) -> str:
    """The block hash as explorers show it."""
    return hashlib.sha256(hashlib.sha256(raw_80).digest()).digest()[::-1].hex()


def header_time(raw_80: bytes) -> int:
    return struct.unpack("<I", raw_80[68:72])[0]


def fetch_header(base_url: str, height: int) -> bytes:
    block_hash = fetch_text(f"{base_url}/block-height/{height}").lower()
    raw = bytes.fromhex(fetch_text(f"{base_url}/block/{block_hash}/header"))
    if len(raw) != 80 or block_hash_hex(raw) != block_hash:
        raise ValueError(f"header at height {height} does not match its hash")
    return raw


def build_chain(base_url: str, checkpoint_height: int, chain: list):
    """
    Extends `chain` (the headers above the checkpoint read so far) and returns the proof bytes
    once the crossing block is buried, or `None` while it is not. A header that does not link to
    the one before it means the API moved to another branch: the chain is read again from the
    checkpoint.
    """
    tip_height = int(fetch_text(f"{base_url}/blocks/tip/height"))
    if not chain:
        checkpoint_hash = fetch_text(f"{base_url}/block-height/{checkpoint_height}").lower()
        if CHECKPOINT_HASH and checkpoint_hash != CHECKPOINT_HASH:
            raise ValueError(
                f"block {checkpoint_height} is {checkpoint_hash}, not the pinned checkpoint"
            )
        chain.append(bytes.fromhex(fetch_text(f"{base_url}/block/{checkpoint_hash}/header")))
    # `chain[0]` is the checkpoint itself; `chain[i]` is the block at `checkpoint_height + i`.
    while checkpoint_height + len(chain) <= tip_height and len(chain) <= MAX_HEADERS:
        raw = fetch_header(base_url, checkpoint_height + len(chain))
        parent_internal = hashlib.sha256(hashlib.sha256(chain[-1]).digest()).digest()
        if raw[4:36] != parent_internal:
            del chain[:]
            raise ValueError("chain changed under the watcher; reading it again")
        chain.append(raw)
        crossing = next(
            (i for i in range(1, len(chain)) if header_time(chain[i]) >= MAINNET_GENESIS_UNIX),
            None,
        )
        if crossing is not None and len(chain) - 1 >= crossing + CONFIRMATIONS:
            proof = chain[1 : crossing + CONFIRMATIONS + 1]
            return checkpoint_height + crossing, block_hash_hex(chain[crossing]), b"".join(proof)
    if len(chain) > MAX_HEADERS:
        raise ValueError(
            f"no buried crossing block within {MAX_HEADERS} headers of the checkpoint"
        )
    return None


def main() -> int:
    if not CHECKPOINT_HEIGHT.isdigit():
        print(
            "[WATCHER] set XCR_BTC_CHECKPOINT_HEIGHT to the checkpoint height printed by "
            "`xcr-node genesis-status`",
            file=sys.stderr,
        )
        return 2
    checkpoint_height = int(CHECKPOINT_HEIGHT)
    print(
        f"[WATCHER] Credits Mainnet Genesis Watcher armed for 2027-01-01T00:00:00Z "
        f"({MAINNET_GENESIS_UNIX}); Bitcoin checkpoint height {checkpoint_height}, "
        f"{CONFIRMATIONS} confirmations -> {NODE_ADDR}",
        flush=True,
    )
    chains = {name: [] for name, _ in ESPLORA_BASES}
    last_log = 0.0
    while True:
        if os.path.exists(HEADERS_DONE_FILE):
            size = os.path.getsize(HEADERS_DONE_FILE)
            if size % 80 == 0 and size >= 80 * (CONFIRMATIONS + 1):
                print(
                    f"[WATCHER] {HEADERS_DONE_FILE} ({size // 80} headers) is in place: the node "
                    "has verified its genesis proof. Exiting.",
                    flush=True,
                )
                return 0

        now = int(time.time())
        if now < MAINNET_GENESIS_UNIX:
            rem = MAINNET_GENESIS_UNIX - now
            if time.time() - last_log >= 3600 or last_log == 0.0:
                days = rem // 86400
                hours = (rem % 86400) // 3600
                print(
                    f"[WATCHER] Standby countdown: {days}d {hours}h ({rem}s) until 2027-01-01T00:00:00Z",
                    flush=True,
                )
                last_log = time.time()
            sleep_secs = 60 if rem > 120 else (2 if rem > 5 else 1)
            time.sleep(sleep_secs)
            continue

        hit = None
        for name, base_url in ESPLORA_BASES:
            try:
                hit = build_chain(base_url, checkpoint_height, chains[name])
            except Exception as exc:
                print(f"[WATCHER] {name}: {exc}", flush=True)
            if hit:
                break
        if hit is None:
            print(
                f"[WATCHER] 2027-01-01T00:00:00Z reached; waiting for the first block of 2027 "
                f"to have {CONFIRMATIONS} confirmations (about an hour)...",
                flush=True,
            )
            time.sleep(30)
            continue

        height, block_hash, proof = hit
        print(
            f"[WATCHER] BTC #{height} = {block_hash} is buried; submitting {len(proof) // 80} headers",
            flush=True,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".hex", delete=False) as tmp:
            tmp.write(proof.hex())
            proof_path = tmp.name
        cmd = [
            CLI_BIN,
            "unlock-genesis-headers",
            "--node",
            NODE_ADDR,
            "--headers-file",
            proof_path,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        os.unlink(proof_path)
        print(proc.stdout, flush=True)
        # The CLI exits 0 only when the node reports Epoch 0 unlocked on this block.
        if proc.returncode == 0:
            print("[WATCHER] Mainnet Epoch 0 is unlocked.", flush=True)
            return 0
        print(
            f"[WATCHER] the node did not accept the chain; retry in 30s: {proc.stderr}",
            flush=True,
        )
        time.sleep(30)


if __name__ == "__main__":
    sys.exit(main())
