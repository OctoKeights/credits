#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""
Autonomous Fair-Launch Mainnet Genesis Proof Watcher (`2027-01-01T00:00:00Z`).

- Sleeps with 0% CPU until Friday, 1 January 2027 at 00:00:00 UTC (`Unix 1798761600`).
- Queries 3 independent Esplora Bitcoin APIs (`mempool.space`, `blockstream.info`,
  `mempool.emzy.de`) to locate the canonical FIRST Bitcoin block at height `h` with
  `child.timestamp >= 1798761600` and `parent.timestamp < 1798761600`, waiting for
  `XCR_MIN_BTC_CONFIRMATIONS` (default 2) confirmations so 1-block orphan races cannot split Epoch 0.
- Fetches the raw 80-byte (`160`-hex) Bitcoin headers for both `parent` (`h - 1`) and
  `child` (`h`), verifies double-SHA-256 PoW linkage locally with Python `hashlib`,
  and invokes `xcr-cli unlock-genesis-headers` so the node stores `genesis_headers.bin`
  and gossips `AnnounceGenesisProof` across the global Mainnet mesh.
"""

import hashlib
import json
import os
import struct
import subprocess
import sys
import time
import urllib.request

MAINNET_GENESIS_UNIX = 1_798_761_600  # 2027-01-01T00:00:00Z
MIN_CONFIRMATIONS = max(1, int(os.environ.get("XCR_MIN_BTC_CONFIRMATIONS", "2")))
NODE_ADDR = os.environ.get("XCR_MAINNET_RPC", "127.0.0.1:9500")
CLI_BIN = os.environ.get("XCR_CLI_BIN", "/usr/local/bin/xcr-cli")
HEADERS_DONE_FILE = os.environ.get(
    "XCR_GENESIS_HEADERS_FILE", "/var/lib/credit-mainnet/genesis_headers.bin"
)

ESPLORA_BASES = [
    ("mempool.space", "https://mempool.space/api"),
    ("blockstream.info", "https://blockstream.info/api"),
    ("mempool.emzy.de", "https://mempool.emzy.de/api"),
]


def fetch_text(url: str) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": "Credits-Genesis-Watcher/0.5"}
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read().decode("utf-8").strip()


def fetch_json(url: str):
    return json.loads(fetch_text(url))


def sha256d_hex_le(raw_80: bytes) -> str:
    d = hashlib.sha256(hashlib.sha256(raw_80).digest()).digest()
    return d[::-1].hex()


def verify_header_pair(parent_hex: str, child_hex: str):
    if len(parent_hex) != 160 or len(child_hex) != 160:
        return None
    p_raw = bytes.fromhex(parent_hex)
    c_raw = bytes.fromhex(child_hex)
    p_hash_internal = hashlib.sha256(hashlib.sha256(p_raw).digest()).digest()
    if c_raw[4:36] != p_hash_internal:
        return None
    p_time = struct.unpack("<I", p_raw[68:72])[0]
    c_time = struct.unpack("<I", c_raw[68:72])[0]
    if not (p_time < MAINNET_GENESIS_UNIX <= c_time):
        return None
    return sha256d_hex_le(c_raw)


def query_esplora_genesis_headers(base_url: str):
    blocks = fetch_json(f"{base_url}/blocks")
    if not isinstance(blocks, list) or len(blocks) < 2:
        return None
    tip_height = max(int(b["height"]) for b in blocks if "height" in b)
    by_height = {int(b["height"]): b for b in blocks if "height" in b and "id" in b}

    # Walk pages back if tip has already advanced >10 blocks past midnight:
    cursor = min(by_height.keys())
    while cursor > 0 and by_height[cursor].get("timestamp", 0) >= MAINNET_GENESIS_UNIX:
        older = fetch_json(f"{base_url}/blocks/{cursor - 1}")
        if not older:
            break
        for b in older:
            by_height[int(b["height"])] = b
        cursor = min(int(b["height"]) for b in older)

    candidates = [
        b
        for b in by_height.values()
        if int(b.get("timestamp", 0)) >= MAINNET_GENESIS_UNIX
        and int(b["height"]) - 1 in by_height
        and int(by_height[int(b["height"]) - 1].get("timestamp", MAINNET_GENESIS_UNIX))
        < MAINNET_GENESIS_UNIX
    ]
    if not candidates:
        return None
    earliest = min(candidates, key=lambda b: int(b["height"]))
    h = int(earliest["height"])
    confs = (tip_height - h) + 1
    if confs < MIN_CONFIRMATIONS:
        return None

    parent_hash = str(by_height[h - 1]["id"]).strip().lower()
    child_hash = str(earliest["id"]).strip().lower()
    parent_hdr = fetch_text(f"{base_url}/block/{parent_hash}/header").lower()
    child_hdr = fetch_text(f"{base_url}/block/{child_hash}/header").lower()
    if verify_header_pair(parent_hdr, child_hdr) != child_hash:
        return None
    return (h, child_hash, parent_hdr, child_hdr)


def find_quorum_genesis_proof():
    votes = {}
    for name, base_url in ESPLORA_BASES:
        try:
            res = query_esplora_genesis_headers(base_url)
            if res:
                votes.setdefault(res, []).append(name)
        except Exception as exc:
            print(f"[WATCHER] {name} check: {exc}", flush=True)

    for key, sources in votes.items():
        if len(sources) >= 2:
            height, child_hash, parent_hdr, child_hdr = key
            return height, child_hash, parent_hdr, child_hdr, sources
    return None


def main() -> int:
    print(
        f"[WATCHER] Credits Mainnet Genesis Watcher armed for 2027-01-01T00:00:00Z "
        f"({MAINNET_GENESIS_UNIX}, min_confs={MIN_CONFIRMATIONS}) -> {NODE_ADDR}",
        flush=True,
    )
    last_log = 0.0
    while True:
        if os.path.exists(HEADERS_DONE_FILE) and os.path.getsize(HEADERS_DONE_FILE) == 160:
            print(
                f"[WATCHER] {HEADERS_DONE_FILE} (160B) already verified — Mainnet Epoch 0 is unlocked! Exiting.",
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

        hit = find_quorum_genesis_proof()
        if hit is None:
            print(
                f"[WATCHER] 2027-01-01T00:00:00Z reached — awaiting >=2 APIs with {MIN_CONFIRMATIONS} confs...",
                flush=True,
            )
            time.sleep(10)
            continue

        height, block_hash, parent_hdr, child_hdr, sources = hit
        print(
            f"[WATCHER] QUORUM CONFIRMED ({', '.join(sources)}): BTC #{height} = {block_hash}",
            flush=True,
        )
        proc = subprocess.run(
            [
                CLI_BIN,
                "unlock-genesis-headers",
                "--node",
                NODE_ADDR,
                "--parent-header",
                parent_hdr,
                "--child-header",
                child_hdr,
            ],
            capture_output=True,
            text=True,
        )
        print(proc.stdout, flush=True)
        if proc.returncode == 0:
            print(
                "[WATCHER] Mainnet Epoch 0 UNLOCKED with 160B Bitcoin PoW proof & gossiped!",
                flush=True,
            )
            return 0
        print(f"[WATCHER] unlock-genesis-headers retry in 5s: {proc.stderr}", flush=True)
        time.sleep(5)


if __name__ == "__main__":
    sys.exit(main())
