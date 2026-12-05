<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Quantum readiness

**Status:** items 1–16 are done in code. Desktop and node update manifests (`DesktopUpdateManifest` V3, `NodeReleaseManifest`) require a hybrid Schnorr + ML-DSA-65 signature alongside the pinned classical key; the hybrid release key is not yet pinned (item 15). The quantum-safe pool (item 14) and the `clean_origin` STARK proofs are live in the code and pass cheating-prover tests; on Mainnet the pool takes deposits only after an external audit (`shielded_pool_deposits`); `xcr-stark` has not had an external audit. · **Last updated:** 4 December 2026 · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

This document records how quantum computing affects Credits (`XCR`), what we found when we
checked the claims against the code, and the decisions we made, including *why* each one was
made this way for now. Update it whenever any item below changes status.

**In brief.** From launch, every account, validator vote, multisig account, network connection
and stealth address combines classical cryptography with NIST's post-quantum standards
(ML-DSA-65 and ML-KEM-768), so breaking one of them needs both a quantum computer and a break of
the new standards. The shielded pool uses hash-based STARKs; the original RingCT pool, which
was not quantum-safe, was removed before genesis (1 December 2026). Desktop and node update
manifests require a hybrid Schnorr + ML-DSA-65 signature alongside the pinned classical release
key; pinning the hybrid release key is the remaining operator step. Account keys cannot be
rotated yet: rotation is built and dormant until a signalled upgrade (§8, item 9). Nothing here has been externally audited yet.

**Where to look:** the inventory of every component (§2), bugs found along the way (§3), the
decisions and their reasons (§5), sizes (§7), accepted limitations (§8), and the status and
write-up of every work item (§9).

---

## 1. Threat model

| Quantum algorithm | What it breaks | Effect on Credits |
|---|---|---|
| **Shor's algorithm** | Elliptic-curve discrete log (ECDLP) | Breaks all Curve25519 and X25519 cryptography: signatures, key exchange, stealth addresses, Pedersen binding and Bulletproofs (and FROST and the original RingCT pool, both since removed). Given a public key, an attacker can compute the private key. |
| **Grover's algorithm** | Brute-force search (quadratic speedup) | SHA-256 and 256-bit symmetric keys keep about 128-bit security. **No change needed.** |

**Harvest now, decrypt later.** An adversary can record data today and break it once quantum
hardware exists. For Credits, the main long-term exposure is **stealth-address data stored
permanently on-chain**. Recorded network traffic matters less, because gossiped transactions
become public anyway. What leaks from traffic is mostly metadata, such as which IP address sent
which transaction.

---

## 2. Current inventory

| Component | Location | Primitive | Quantum status |
|---|---|---|---|
| Account signatures | `xcr-crypto/src/hybrid.rs` | Hybrid Schnorr + ML-DSA-65 (`HybridSchnorr25519MlDsa65`, enforcing `EdwardsPoint::is_prime_order()` on key bundles); mainnet accepts only hybrid and hybrid-multisig accounts | Quantum-resistant (item 6). The classical `PocketSchnorr25519` and `Ed25519` schemes remain for legacy testnet keys only |
| Vault guardian keys (`WotsPlusMerkle`) | `xcr-crypto`, `xcr-contracts`, `xcr-sdk`, `xcr-node` | WOTS+ / Merkle (hash-based), 1,024 signatures per key; registered on the network by the hybrid account key | Quantum-resistant. Key reuse **fixed** (§3.1); fresh keys for restored wallets (item 12) |
| P2P transport handshake | `xcr-crypto/src/aead.rs` | 4x X25519 plus ML-KEM-768; both peers prove a hybrid (Schnorr + ML-DSA-65) identity over the whole transcript (handshake version 2, §6.4) | Quantum-resistant (item 8) |
| Session encryption | `xcr-crypto/src/chacha20poly1305.rs` | ChaCha20-Poly1305 (RFC 8439) with 256-bit keys | Safe (Grover only: 128-bit post-quantum security) |
| Stealth addresses | `xcr-crypto` | X25519 plus ML-KEM-768, hybrid claim signature (`address/private:`) | Quantum-resistant (item 9). Outputs become linkable once claimed |
| Threshold custody | `xcr-crypto/src/multisig.rs`, `xcr-sdk/src/multisig.rs` | k-of-n multisig of hybrid signatures (FROST removed) | Quantum-resistant (item 10, §6.6) |
| Backup shares | `xcr-sdk/src/shamir.rs` | GF(256) Shamir | Safe (secure against unlimited computing power) |
| Confidential amounts | `xcr-zk` | Pedersen + Bulletproofs | Hiding is safe; **binding and soundness are not** (see §4) |
| Shielded pool & clean-origin proofs | `xcr-stark` (`pool`, `pool_air`, `pool_tx`, `clean_origin`), `xcr-ops/src/pq_pool.rs` | Zero-knowledge STARK over Goldilocks, RPO and SHA-256 commitments, ML-KEM-768 notes, and `clean_origin` non-flagged lineage STARKs | Quantum-resistant by design (item 14). **Not yet externally audited** |
| Hashing, Merkle trees, addresses | everywhere | SHA-256 | Safe |
| SHA-3 / SHAKE (building block for ML-DSA and ML-KEM) | `xcr-crypto/src/keccak.rs` | FIPS 202 Keccak-f[1600] | Safe (Grover only). Passes every NIST CAVP vector (§9, item 4) |
| ML-DSA-65 signatures (for hybrid accounts) | `xcr-crypto/src/ml_dsa.rs` | FIPS 204 module lattices | Quantum-safe. Passes every applicable NIST ACVP vector (§9, item 5). Used by every hybrid account, validator vote and multisig member |
| ML-KEM-768 key exchange | `xcr-crypto/src/ml_kem.rs` | FIPS 203 module lattices | Quantum-safe. Passes every NIST ACVP vector (item 8). Used by the transport, stealth addresses, pool notes and Heartbeat Legacy Split personal notes |
| Desktop & P2P node release signing (`XCR_UPDATE_V1` V3 & `XCR_NODE_RELEASE_V1`) | `xcr-release`, `xcr-node/src/self_update.rs`, `xcr-desktop/src/updater.rs` | V3 Hybrid Schnorr + ML-DSA-65 (and optional `k`-of-`n` `HybridMultisig`) alongside Curve25519 Schnorr + `32 KiB` chunk Merkle trees | Implemented across `xcr-release`, `xcr-node` and `xcr-desktop` (item 15); the hybrid release key (`OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`) is not yet pinned |

---

## 3. Issues found that need fixing regardless of quantum

### 3.1 WOTS+ one-time keys were reused: fixed (2026-11-29)

**The problem.** Each WOTS+ key in the Merkle tree must sign **at most once**. It could sign
many times:
- The tree had only **16 keys**, and `leaf_index = next_leaf % 16` **wrapped around**, so
  the 17th signature reused key 0.
- `next_leaf` was **never saved to disk**. The wallet rebuilds the guardian key from its seed
  each time it loads, so **every vault recovery after a restart signed with key 0**.
- Once a WOTS+ key has signed two different messages, an attacker can combine the two
  signatures to forge new ones using an ordinary computer. No quantum computer is needed.

**The fix** (`xcr-crypto`, `xcr-sdk/src/wots_leaf_store.rs`):
- **Bigger tree.** Height 10, so **1,024** one-time keys per guardian key
  (`WOTS_MAX_SIGNATURES`). Signatures grow from 2,277 to **2,469 bytes**.
- **No wrap-around.** Once every leaf is used, signing returns `Exhausted` instead of
  reusing leaf 0.
- **Reserve before signing.** `Keypair::sign_one_time` asks a durable `OneTimeLeafStore` for
  the next leaf **before** computing any signature. The production store, `FileLeafStore`,
  writes the incremented counter to a temporary file, flushes it with `fsync`, and renames it
  over the old file. A crash at any point can only waste a leaf, never reuse one.
- **No guessing.** A missing counter file is an error, not "start at 0". That's exactly
  what happens after a wallet is restored from its seed on another device, where earlier
  leaves may already be used. New keys must be registered explicitly, and corrupt files are
  errors.
- **Second line of defense.** Each keypair also remembers the highest leaf it has used and
  refuses a store that hands out an older one (`StaleStore`), for example a store that was
  reset or swapped.
- **No unsafe path.** Calling the old stateless `sign()` on a WOTS+ key now panics with a
  clear message instead of silently reusing a leaf. Validators with one-time keys never sign
  per-transaction votes.
- **Fresh keys.** The one-time secrets use new `V2` derivation tags, so no one-time key from
  the old 16-leaf trees (some of which were reused) is ever used again.
- **Tests** cover restarts, clones, stale stores, failing stores, exhaustion at leaf 1,023 →
  1,024, out-of-range leaf indexes, corrupt counter files, and restored wallets.

**Restored wallets:** a wallet restored from its 24 words on a new device has no counter file,
so it still **refuses to sign** with a guardian key made elsewhere rather than risk reuse. Since
item 12 (1 December 2026) it registers a **fresh** guardian key instead, authorized by the
account's hybrid key, and signs with that.

### 3.2 Two scheme names promised more than the code did: fixed (2026-11-29)

| Old name | New name | What it actually is |
|---|---|---|
| `PasskeyP256` | **`PocketSchnorr25519`** | Schnorr over edwards25519 with SHA-256 challenges. It never used NIST P-256, so it can't be held in a FaceID/TouchID secure enclave. |
| `HybridPqMlDsa65` | **`WotsPlusMerkle`** | Hash-based WOTS+/Merkle one-time signatures. It never contained ML-DSA. |

- The numeric wire IDs (`1`, `2`, `3`) didn't change, so addresses and encodings stay the same.
- `SECURITY.md`, `WHITEPAPER.md`, crate docs, and the gateway UI no longer claim hardware
  passkeys, P-256, or ML-DSA.
- **`Ed25519` wasn't renamed** but is now documented accurately: it's Schnorr over the same
  curve with SHA-256, **not RFC 8032 EdDSA**, and isn't interoperable with standard Ed25519
  libraries. It will be replaced by the hybrid scheme before genesis anyway (§6.1).

### 3.3 Validator vote weight counted without a signature check: fixed (2026-11-29)

In `xcr-consensus/src/committee.rs`, `Ed25519` and `PocketSchnorr25519` validators get their weight
counted when a locally held keypair matches the committee entry. **They never sign or verify
anything.** That's acceptable in an in-process simulation, but it isn't real quorum
verification. It gets fixed as part of batched voting (§6.3).

**Fix (item 7):** every counted vote is now a signature that is verified against the committee
entry, in the consensus engine and in the mesh node (whose coordinator also used to count its
own weight unsigned). A regression test shows impostor keys add no weight.

**Found while fixing it, and also fixed:** mesh nodes applied a `FinalityCommit` on the word of
whichever peer sent it. Nothing checked that a quorum had voted, or even that the transaction
was signed by its sender, so any peer that joined the mesh could have broadcast a "finalized"
transfer out of someone else's account. Commits now carry a quorum certificate, and peers
apply one only if it verifies (see item 7).

### 3.4 Secret keys were generated from the clock, not from random numbers: fixed (2026-11-29)

Found 2026-11-29 while preparing ML-DSA key generation. **The project has no source of
cryptographic randomness.** Secrets are derived from the current time instead, for example:

| Where | What | Derived from |
|---|---|---|
| `xcr-desktop/src/backend.rs` (new wallet) | **Wallet master seed** | `SHA-256(time in nanoseconds ‖ process ID)` |
| `xcr-cli/src/main.rs` (`init-wallet`) | **Wallet master seed** | `SHA-256(time in nanoseconds ‖ wallet file path)` |
| `xcr-desktop/src/exchange.rs` (`random_salt16`) | Salts used by the exchange and P2P escrows | time + process ID |
| `xcr-desktop/src/backend.rs` | Drop secrets, shielding entropy | time |
| `xcr-desktop/src/atomic_swap.rs` | HTLC swap preimages | seed material + time |

**Why it matters:**
- The creation time of an on-chain account is roughly public, so an attacker only has to try
  the nanosecond timestamps around it, times about 2^16 process IDs. That's roughly 2^40–2^50
  guesses, which is feasible on ordinary hardware. For each guess they compute the pocket
  address and compare it with registered accounts, **recovering the wallet seed and stealing
  its funds**.
- Drop secrets and swap preimages are guessable the same way.
- Separately, the encrypted keystore uses the **first 16 bytes of the seed itself as its salt**
  and stores that salt in plain text. Anyone holding the wallet file sees half the seed. Combined
  with the clock-based seed, that lets the seed be confirmed offline without the password.

This was a classical (non-quantum) vulnerability and the most urgent item on this list.

**Fix (item 13, commit `a8e508e`):**
- New zero-dependency platform crate `xcr-os-rng` reads the operating system's cryptographic
  generator (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix). Its one `unsafe` FFI call
  is isolated there, the same way `xcr-gpu-sys` isolates its driver calls, so every other
  crate stays `#![forbid(unsafe_code)]`. There is no weaker fallback: if the OS generator
  fails, key generation stops.
- `xcr-crypto` exposes `os_random_fill`, `os_random_32` and `os_random_16`. Every former
  clock-derived secret in the CLI, desktop app, gateway and node now uses them (62 sites):
  wallet and node seeds, Shamir and FROST entropy, HTLC preimages, shielding and gift
  secrets, release keygen, transaction salts and the gateway CSRF token.
- Keystore salts are independent random values. Two similar leaks were also fixed: session-key
  grants and the gateway HTLC lock published half of their secret entropy as a salt.
- P2P handshake ephemeral keys came from a counter that restarts at zero, so they repeated
  after a restart; they now mix in OS randomness.
- The Credits Mobile wallet, added afterwards, uses the same functions.

**Replacing keys made by earlier builds (item 13, 2026-11-30).** Those keys can't be fixed,
only replaced, so the software now recognises them and moves people off them:

- **Version mark.** Every seed made from now on carries a 16-bit mark: `new_master_seed` (in `xcr-secrets`, re-exported by `xcr-sdk`)
  draws from the OS generator until `domain_hash("XCR.SEED.VERSION_MARK.V2", seed)` starts with
  `5e ed`, and `is_current_seed` checks it. The mark is part of the 32 seed bytes, so it
  survives the 24 recovery words, Shamir shares and every file format. A seed without it came
  from an earlier build (an old seed passes by chance once in 65,536). Fixing 16 bits leaves 240
  bits of secret. Every wallet, node identity, miner wallet, gateway wallet and release key is
  now made this way.
- **Wallets.** Credits Desktop and Credits Mobile flag an unmarked wallet, including one
  restored from old words, with a "Move to a new wallet" card: make the new wallet (saved
  encrypted before any money moves, and reused if a move is retried), write down its 24 words,
  review, then move. The money goes privately to the new wallet's own address, and the history
  records it as a transfer between your own wallets, not as income (`KIND_MOVED_OUT` /
  `KIND_MOVED_IN`). The old wallet file is kept beside the new one. Funds in a Safety Vault or
  the private balance must come out first; the card says so. The shared logic is
  `xcr_wallet::cli_move_to_new_wallet_with_seeds`; the CLI has `check-seed` and `move-wallet`.
- **Mainnet gate.** Neither app switches to mainnet with an unmarked wallet, and the desktop
  never starts its mainnet node for one (it checks `seed_check.txt`, written at unlock, because
  the node can start while the wallet is locked).
- **Node identities** made by earlier builds are replaced automatically at startup, and the old
  file is kept as `node_identity.earlier-build.bin`. They hold no money, and committees are
  elected afresh each epoch. **Miner wallets** may hold rewards, so a mainnet node refuses to
  mine into an unmarked `miner.wallet` and says how to move it; other networks warn.
- **Release key.** `xcr-cli release-keygen` refuses an existing unmarked key and makes a marked
  one for a new file.

**Operator steps before mainnet** (code can't do these; all done 2026-11-30):

1. **Release-signing key: replaced 2026-11-30.** The original key (`7c597663533b…`) predated the
   OS-CSPRNG fix. The replacement version-marked key (`5209f3b37291…`) is stored strictly offline
   with an air-gapped 24-word paper backup, and `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX` pins it. The
   handover release, build 117 (`0.4.117.696abc1`), was signed with the old key and published to
   the `desktop-binaries` branch, so installed apps accept it and from then on trust only the new
   key. Every later release is signed with the new key. An app that missed build 117 can't update
   itself again; it needs a fresh download.
2. **Validators: replaced 2026-11-30.** All three seed validators run build 119
   (`0.4.119.00c561c`, the release workflow's Linux build). Each mainnet node mines into a fresh,
   version-marked `miner.wallet` backed up offline with a 24-word recovery phrase (the earlier
   standby wallet held nothing, as mainnet hasn't launched), and every node replaced its own
   transport/validator identity. Practice-network nodes only warn on unmarked wallets, and test
   coins can be moved with `xcr-cli move-wallet`.
3. **Gateway wallet: nothing to do.** The public gateway runs in explorer mode, which holds no
   wallet.

---

## 4. Corrections to the initial assessment

Some initial concerns were overstated and others pointed at the wrong mechanism:

| Initial claim | What's actually true |
|---|---|
| Quantum attackers can see Pedersen-committed amounts | **No.** Pedersen commitments hide amounts perfectly, even against unlimited computing power. What breaks is **binding**: an attacker can open a commitment to a different value and forge range proofs. The real danger is **creating coins from nothing**, not revealing amounts. |
| RingCT anonymity breaks because of the commitments | **It breaks, but through key images and stealth ECDH**, not the commitments. Recovering private keys lets an attacker link spends to ring members. (The RingCT pool has since been removed, §6.7.) |
| Shamir backup is at risk | **No.** GF(256) Shamir is secure against unlimited computing power. |
| Every exposed public key is immediately at risk | **Partly softened.** Addresses are hashes of the public key, so the key stays hidden until its first spend. Stealth outputs are one-time. Reused addresses are exposed. |
| Harvest-now on Noise traffic is a major risk | **Valid but limited.** Gossip mostly carries transactions that end up public. Permanent on-chain stealth data is the bigger harvest target. |
| WOTS+ is already quantum-safe | **Only when keys are never reused.** That wasn't true until the §3.1 fix. |

---

## 5. Decisions

| # | Decision | Date |
|---|---|---|
| D1 | Quantum-safe spending paths from genesis, not a later switchover | 2026-11-29 |
| D2 | Hybrid signatures: Schnorr **and** ML-DSA-65, both required | 2026-11-29 |
| D3 | ML-DSA-65 rather than Falcon-512 or SLH-DSA | 2026-11-29 |
| D4 | Addresses stay a hash of the public key | 2026-11-29 |
| D5 | Keep mainnet genesis at **2027-01-01** (confirmed December 2026 as the official launch, see D5) | 2026-11-29 |
| D6 | Batched validator voting, on condition it only adds benefits | 2026-11-29 |
| D7 | Committees: a weighted lottery of at most 21 miners per epoch | 2026-11-29 |

### D1. Quantum-safe spending from genesis, not a later switchover

**Why:**
- **Before genesis, switching costs nothing.** There are no existing accounts to migrate and no
  public keys exposed on-chain.
- **A later switchover has a problem with no good answer.** Every holder must move funds before
  a cutoff. Coins whose owners are gone or have lost their keys then force a choice: freeze
  them (confiscation in practice), or leave them for a quantum attacker to take. That's
  Bitcoin's "Satoshi coins" dilemma, and starting quantum-safe avoids it.
- NIST's migration guidance (IR 8547) already plans to deprecate elliptic-curve signatures and
  key exchange. A new chain shouldn't add to that migration debt.

### D2. Hybrid signatures: Schnorr (edwards25519) **and** ML-DSA-65, both required

Every spend carries a Schnorr signature over edwards25519 **and** an ML-DSA-65 signature. A transaction is valid
**only if both verify**.

**Why:**
- The project has no external dependencies, so **we write ML-DSA ourselves.** New, self-written
  cryptography is the most likely place for a bug.
- With hybrid, a bug in our ML-DSA code leaves funds with **today's classical security**, not
  none. A future quantum computer breaking the Schnorr half still leaves ML-DSA protecting them. An
  attacker has to break **both**.
- The extra cost is 64 bytes on top of a ~3.3 KB signature, which is negligible.
- This is the same approach being taken across the industry, for example hybrid X25519 +
  ML-KEM key exchange in TLS.

### D3. ML-DSA-65 rather than Falcon-512 or SLH-DSA

| Scheme | Public key | Signature | Why not / why |
|---|---|---|---|
| **ML-DSA-65 (FIPS 204)** | 1,952 B | 3,309 B | **Chosen.** Standardized, integer-only arithmetic, simplest to implement safely, fast verification. |
| Falcon-512 (FN-DSA) | 897 B | ~666 B | Almost fits in one 1.2 KB packet, but needs constant-time floating-point Gaussian sampling, the hardest of these to implement safely from scratch. **Worth revisiting** once a well-tested implementation path exists. |
| SLH-DSA (FIPS 205) | 32–64 B | 7.8–49 KB | Hash-based and very conservative, but signatures are far too large for per-transaction use. |

### D4. Addresses stay a hash of the public key

An address commits to `hash(Schnorr key ‖ ML-DSA key)`. The full ~2 KB key bundle is published
once, on first spend, and kept in chain state. Later transactions carry only signatures.

**Why:** small addresses and QR codes, no key material exposed before first spend, and no need
to resend a 2 KB public key with every transaction.

### D5. Keep mainnet genesis at 2027-01-01

**Confirmed (December 2026).** 1 January 2027 at 00:00 UTC is the official Mainnet launch. The
code holds it as the genesis lock, `MAINNET_GENESIS_UNIX` (2027-01-01T00:00:00Z), before which
Epoch 0 cannot start, with the chain ID `xcr-mainnet-2027`. Mainnet may launch earlier if the
network is ready; the launch release would then move the constant and pin the Bitcoin
checkpoint to match. The split below records what
the original decision required before genesis; all of it is done (§9).

**Consequence: work is split by what genesis actually locks in.**
- **Must land before genesis:** anything that decides **who can spend funds**, meaning items
  4–6 (Keccak, ML-DSA-65, hybrid accounts and addresses). If accounts launch with
  Curve25519-only spending, D1's whole reason ("no later switchover") is lost.
- **Can follow through normal protocol upgrades** (after genesis, compute-signalled deployments;
  see [UPGRADES.md](UPGRADES.md)): validator vote format (§6.3), transport
  handshake (§6.4), stealth output format (§6.5), multisig (§6.6), and the shielded-pool
  turnstile (§6.7). None of these strands user funds behind an old key type:
  - Validator keys rotate each epoch.
  - The transport isn't on-chain state.
  - New stealth and multisig formats can be added alongside the old ones.
- **If items 4–6 aren't ready and fully tested** (passing every NIST test vector), that's
  the moment to revisit the date. Shipping hybrid accounts with untested ML-DSA isn't an
  option, even though hybrid limits the damage.

### D6. Batched validator voting, on condition it only adds benefits

**Condition (from the project owner):** batching must not change what the project is trying to
do, meaning fast single-round-trip settlement, and must only benefit the network.

**Design that meets the condition: adaptive batching.**
- A validator signs **immediately** whenever it's idle. A "batch" of one transaction gives
  exactly today's latency.
- Transactions are grouped into one signed Merkle root **only while more arrive than the
  validator can sign individually**. Then batching *reduces* waiting compared with signing
  each one.
- Each transaction still settles in **one round trip** with a per-transaction inclusion
  proof, and the `<250 ms` target is unchanged.

**What it gains:**
- Quantum-safe validator votes become affordable: about 3.4 KB per batch instead of
  per transaction (with 100 validators, ~330 KB per transaction at 1,000 TPS falls to a
  few MB/s).
- Signature-verification work for votes drops at high load, even for today's Schnorr votes.
- It fixes the missing vote-signature check (§3.3).

**Honest caveat:** under sustained heavy load, a transaction can wait up to one batch window
(target ≤ 50 ms) for the next signature. At that load, per-transaction signing would queue
longer. If measurements on testnet show any added latency at normal load, the batch window is
tuned down or batching is disabled at that load level.

### D7. Committees: a weighted lottery of at most 21 miners per epoch

**Why:** quantum-safe votes are about 3.4 KB and every finality certificate carries a quorum of
them, so the committee must be bounded (21 keeps a certificate in one 64 KiB packet). Signatures
of ML-DSA can't be aggregated, so batching certificates alone can't lift that bound.

**Why a lottery rather than the 21 biggest miners:** the biggest-21 rule would hand finality
permanently to the same large operators and reward consolidation. A lottery weighted by work
lets any miner be drawn, keeps the committee changing so it's hard to target or bribe in
advance, and still favours those doing more work. Rewards stay with every miner.

---

## 6. Component plan

### 6.1 Accounts, Pocket and Vault (**genesis-critical**)
- Hybrid Schnorr + ML-DSA-65 (D2) for all spending, with hash-of-key-bundle addresses (D4).
- **Hardware passkeys:** phone and laptop secure enclaves only support P-256 today, which isn't
  quantum-safe, so the quantum-safe key lives in software. The Pocket's **daily spending limit**
  caps the damage if a software key leaks. The Vault's **24-hour withdrawal delay** and
  emergency cancel still apply.

### 6.2 Vault guardian (WOTS+)
- **Done:** key-reuse fix (§3.1), and guardian key rotation (item 12), so a wallet restored
  from its seed registers a fresh guardian key.
- **Later:** once ML-DSA lands, decide whether the guardian moves to the hybrid scheme or keeps
  the WOTS+ key as an extra, purely hash-based guardian.

### 6.3 Validator consensus votes
- Adaptive batching (D6): sign immediately when idle, batch only under load.
- Includes the missing signature check (§3.3).
- Done (item 7), and **validator keys are hybrid** Schnorr + ML-DSA-65 (2026-11-29).
- **Committee lottery (decided 2026-11-29):** each epoch's committee is at most **21** miners,
  drawn without replacement in proportion to verified work from the epoch seed that every node
  shares. Anyone can be drawn and heavier miners more often; with 21 or fewer miners, all
  serve. The one-third voting-weight cap per machine still applies. Mining rewards are
  unchanged: every miner is still paid. The cap is what keeps a quorum certificate of hybrid
  votes (about 3.4 KB each) inside one 64 KiB transport packet.
- **Key bundles:** votes carry only the 3,375-byte signature. Each node learns validators'
  1,984-byte key bundles from peers (sent right after each handshake and forwarded once) and
  from WAN sync, and attaches them to the committee. A bundle determines its own address, so it
  can't be misattributed; bundles of unknown validators are only kept up to a limit.
- **Minimal certificates:** a commit carries only the heaviest votes needed for the quorum. A
  test checks the worst case (21 equal-weight hybrid members, deepest proofs, a first-spend
  transaction) fits under 64 KiB.

### 6.4 P2P transport
- Hybrid **X25519 + ML-KEM-768 (FIPS 203)** handshake: the session key is derived from **both**
  shared secrets.
- **Why hybrid:** same reasoning as D2. A bug in our self-written ML-KEM can't make the
  transport weaker than today.
- **Cost:** about 1.1–1.2 KB extra per handshake, paid once per connection.
- Done (item 8).
- **Validator identity proven (2026-11-29):** each side signs the handshake with its hybrid
  validator key, so a peer can no longer claim another node's validator address.
- **Handshake version 2: both identities proven over the whole transcript (2026-12-03).**
  Version 1 left three gaps. The initiator signed only its own keys, so a recorded first
  flight could be sent again to any node, from any address, and that node set up a session
  for the claimed validator and counted the sender as authenticated before anything showed
  it was there (it still couldn't read or forge traffic). The flight named a signature
  scheme, so a peer with a classical-only key was accepted. And nothing tied a handshake to
  a network. Version 2 has four flights:

  | # | Direction | Bytes | Carries |
  |---|---|---|---|
  | 1 | initiator to responder | 1,249 | version, network id (chain id and run), fresh X25519 key, fresh ML-KEM-768 key |
  | 2 | responder to initiator | 1,121 | version, fresh X25519 key, ML-KEM-768 ciphertext |
  | 3 | initiator to responder | 5,422 | static X25519 key, hybrid key bundle, Schnorr and ML-DSA-65 signatures over the transcript, key confirmation |
  | 4 | responder to initiator | 5,422 | the same from the responder, over the transcript including flight 3 |

  - **What is signed.** The version, the network id, both sides' fresh X25519 keys, the
    ML-KEM key and ciphertext, and the signer's static key and key bundle. The responder's
    signature also covers the initiator's flight 3. Each signature covers keys the other side
    made up for this handshake alone, so it proves nothing in any other handshake.
  - **Hybrid only, nothing to negotiate.** An identity flight has one exact layout: a
    1,984-byte key bundle, a Schnorr signature and an ML-DSA-65 signature, and both must
    verify. No flight carries a signature scheme or a list of algorithms, so a classical-only
    key can't be put on the wire. The peer's address is computed from the bundle that
    verified; no flight carries it separately. The version-1 packets (tags 1 and 2) are no
    longer parsed, and a flight with any other version byte is dropped.
  - **An attacker who breaks Curve25519** can forge the Schnorr half and compute every X25519
    result, and still can't finish a handshake as another node (no ML-DSA signature) or read
    a session (no ML-KEM secret).
  - **A session only after proof.** The responder keeps a new handshake in a small table
    (`xcr-net/src/handshake.rs`: one per source address, 8 per IP address, 1,024 in all,
    3 seconds each) and gives the peer a session, and a place among authenticated peers,
    only once flight 3 has verified. Flight 3 is accepted once.
  - **Cheap until then.** Flight 1 costs the responder one ML-KEM encapsulation and two X25519
    operations, and its answer is smaller than what it received, so a forged source address
    amplifies nothing. It checks a signature, and signs, only for a flight 3 whose key
    confirmation shows the sender received flight 2. An initiator signs once per handshake.
  - **Node identities don't change.** The validator key was already hybrid and is derived
    from `node_identity.bin` as before.
  - **Wire change:** nodes on version 1 and version 2 can't connect to each other, so a
    network upgrades together.
- **Session encryption is ChaCha20-Poly1305 (2026-11-30).** The session cipher used a
  SHA-256 keystream with a separate SHA-256 MAC, which ran at 73 MB/s and was most of a node's
  main-loop time under load. It is now ChaCha20-Poly1305 (RFC 8439,
  `xcr-crypto/src/chacha20poly1305.rs`), written in safe Rust and checked against the RFC test
  vectors and a big-integer model of Poly1305. It runs about four times faster. With 256-bit
  keys it keeps 128-bit security against Grover's algorithm, so the transport stays
  quantum-safe. Old and new nodes can't talk to each other ([CODE_EFFICIENCY_AND_QUALITY.md](CODE_EFFICIENCY_AND_QUALITY.md)
  §4.1).
- **State gossip is acknowledged (2026-11-30).** Account registrations, contract operations,
  private-pool transactions and stealth announcements were sent once. Hybrid-sized messages
  span many datagrams, so losing any one of them lost the whole message for good. Each copy
  now carries an id. The receiving peer acknowledges it and drops duplicates, and the sender
  re-sends it every 400 ms, sealed afresh each time, up to six attempts (`GossipOutbox`,
  `ReliableGossip`, `GossipAck`). A receive thread also drains the socket as datagrams arrive,
  so bursts no longer overflow the operating system's buffer.

### 6.5 Stealth addresses
- Hybrid **X25519 + ML-KEM-768** for the shared secret, and hybrid **Schnorr + ML-DSA-65** for
  claim signatures.
- **Why this is relatively easy:** claiming already reveals the recipient's long-term spend
  key, so this design doesn't depend on elliptic-curve key tweaking. The quantum-safe versions
  slot in without redesigning the protocol.
- **Cost:** each output's key-exchange data grows from 32 B to about 1,120 B.
- **Existing privacy limitation (not caused by this change):** because claims reveal the long-term
  spend key, an observer can link all of a recipient's outputs **once they're claimed**.
  Outputs are unlinkable only until claimed.
- **Done (item 9, 2026-11-29).**
- **Scanning stays quantum-safe (decision, 2026-11-30).** The one-byte view tag comes from the
  combined X25519 and ML-KEM secret, so a wallet must decapsulate before it can check it. A
  pre-filter from the X25519 half alone would be much cheaper, but a future quantum attacker
  could use it to guess, 1 time in 256, which outputs go to an address they know. We chose not
  to add one. Instead, wallets check outputs on every core (`scan_and_open_many`), which on
  16 cores is 21 µs per output instead of 192 µs. Wallets skip outputs they've already ruled out,
  and node listings are now paged, so no output is missed (§9, item 9).

### 6.6 Threshold custody (FROST): replaced (2026-11-30)
- Replace with **k-of-n multisig** of separate hybrid signatures.
- **Why:** there's no mature quantum-safe threshold signature scheme yet. Threshold ML-DSA is
  still being researched.
- **Cost:** k × ~5.4 KB per spend (each share embeds its key bundle), and the k-of-n policy is visible on-chain (FROST hid it).
- **Shamir backups stay unchanged:** they're already secure against unlimited computing power.
- **Done (item 10, 2026-11-30).**

### 6.7 Shielded pool
- **The original RingCT pool was removed (1 December 2026).** It hid sender and amount with
  Curve25519 MLSAG ring signatures and Pedersen notes, so a quantum computer could both link
  its spends and forge them; only its supply turnstile stopped a break from inflating supply.
  Rather than label it and keep it alongside the replacement until mainnet, it was taken out
  before genesis, with its viewing keys (`xcrview1_`) and payment proofs (`xcrtxproof1_`).
  Its transaction and record tags stay reserved and are never reused ([UPGRADES.md](UPGRADES.md) §8):
  RPC requests 50–52, response 24 and WAL record 18. A node that finds a record of that kind
  stops and says to reset its data folder: the practice network restarted without it, as run 3,
  so a node also refuses a data folder from run 2. (`PRACTICE_NETWORK_RUN` is now 5, after two
  later restarts for consensus changes.)
- **The shielded pool is a hash-based STARK pool (item 14).**
  - **Notes:** a note is a hash commitment `H(value, owner key, randomness)` over the Goldilocks
    field, using an algebraic hash built for STARK circuits (Rescue-Prime, stage 3). Notes sit
    in an append-only Merkle tree of that hash. Spending reveals only a nullifier
    `H(note, nullifier key; position)` and never the note itself.
  - **Spend proof:** one STARK shows, in zero knowledge, that every spent note is in the tree,
    that the spender knows its keys, that nullifiers are computed correctly, that every value
    is in range, and that inputs = outputs + public amount + fee. No elliptic curves anywhere,
    so the privacy and the soundness both survive a quantum computer.
  - **Authorization:** the proof itself. It shows knowledge of the wallet's spend secret `ask`
    (a hash preimage) and is bound to a hash of the rest of the transaction through the
    Fiat-Shamir transcript, so it can't be moved to another transaction. This replaced the
    planned separate hybrid signature, which would have published the same public key on
    every spend and linked them. No public key appears at all.
  - **Viewing keys:** each note's value and randomness are encrypted to its recipient with an
    ML-KEM-768 key exchange (as for hybrid stealth outputs, item 9). A **viewing key**, the
    ML-KEM decryption key plus the nullifier key, finds and decrypts every incoming note and
    recognises its own spends, so it can audit balances and history. It **cannot spend**:
    spending needs `ask`, which no viewing key contains. Wallets can export it for an accountant
    or auditor.
  - **Supply turnstile** (as in Zcash): the pool's public balance bounds every withdrawal, so
    even a forged proof can't take out more than went in, and a break can't inflate supply.
- **Stages:**
  1. **STARK proof system (2026-11-30):** `crates/xcr-stark`, see item 14 below.
  2. **Smaller proofs (2026-11-30):** batched Merkle openings and FRI folding by 8. A
     2,048-row proof went from about 122 KB to 54 KB.
  3. **Rescue-Prime hash (2026-11-30):** RPO over Goldilocks and its STARK circuit, checked
     against Polygon Miden's published constants and test vectors.
  4. **Pool circuit (2026-11-30):** keys, notes, the note tree, nullifiers, range checks and
     value balance in one spend proof, plus note encryption and viewing keys.
  5. **Ledger and wallets (2026-11-30):** the pool runs on the ledger (alongside the old one
     until that was removed), with
     shield, private send and unshield transactions, node verification, WAL persistence,
     gossip, CLI wallet commands and viewing-key audits. **`xcr-stark` has not had an
     external audit**, so Mainnet launches with pool deposits closed
     ([ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §3).

### 6.8 Hashing and symmetric encryption
- SHA-256 and 256-bit symmetric keys keep about 128-bit security against Grover, so neither
  needs replacing.
- The P2P session cipher changed for speed, not for quantum safety: it is now ChaCha20-Poly1305
  with 256-bit keys (§6.4). Private-pool wallet scan caches use the same cipher, under a key
  derived from the incoming viewing key.

---

## 7. Size reference

| Item | Today | Hybrid quantum-safe |
|---|---|---|
| Account signature | 64 B | 64 + 3,309 = **3,373 B** (3,375 B encoded; 5,359 B with the key bundle) |
| Account public key | 32 B | 32 + 1,952 = **1,984 B** (published once, on first spend) |
| Simple transfer | fits in 1 packet (< 1.2 KB) | about **3.5 KB** (3 packets) |
| Vault guardian (WOTS+) signature | **2,469 B** (was 2,277 B) | unchanged |
| Stealth output key-exchange data | 32 B | 32 + 1,088 = **1,120 B** |
| Transport handshake (per connection) | 129 B per flight | four flights, about **13.2 KB** in all: 1,249 B and 1,121 B (key exchange), then 5,422 B each way (hybrid identity proof) |
| Validator vote | 65 B per transaction | about 3.4 KB **per batch** (adaptive, D6) |
| k-of-n multisig spend | 65 B (FROST) | policy (2 + 33n B) + k × about 5.4 KB; 2-of-3 is about 10.8 KB, 8-of-8 at most 43,164 B |
| Shielded pool spend (2 in, 2 out) | about 1.1 KB (the removed RingCT pool) | about **53 KB** STARK proof; about 55 KB for the whole transaction |
| Cold-signing reply (`xcrsigned2_`, item 16) | 97 B, one QR code (Schnorr-only) | **5,391 B** with the key bundle: 7,199 characters, shown as 9 QR codes in turn. A 2-of-3 multisig reply is 19 QR codes, an 8-of-8 one at most 73 |
| Offline payment, or relayed payment ([OFFLINE.md](OFFLINE.md)) | — | about **5.5 KB** with the key bundle, so it checks with no network: about 7,400 characters, shown as about 10 QR codes in turn or sent as about 57 text messages |

---

## 8. Known limitations we're accepting for now

1. **No hardware-enclave protection for the quantum-safe key.** Software keys, with Pocket
   limits and Vault delays as backstops (§6.1).
2. ~~**The original RingCT shielded pool isn't quantum-safe.**~~ Resolved by removing it (1
   December 2026, §6.7). The STARK pool that replaces it is quantum-safe by design and awaits an
   external audit (item 14).
3. **k-of-n multisig reveals the custody policy on-chain** (§6.6).
4. **Stealth outputs become linkable once claimed** (§6.5, an existing limitation).
5. **Bandwidth per transaction rises about 25×.** That's the price of D1 + D2.
6. **Self-written ML-DSA, ML-KEM and Keccak.** The risk is offset by the hybrid design and by
   requiring every official NIST test vector to pass.
7. ~~**Restored wallets can't sign guardian authorizations.**~~ Resolved by item 12 (1 December
   2026): a restored wallet registers a fresh guardian key. What remains: a replacement takes
   over **24 hours** after it is registered, and until then the key it replaces stays in force.
   That includes a lost or stolen key. The wait is deliberate: someone who steals the 24 words
   can't swap the guardian without the owner's apps showing it first. A stolen guardian key on
   its own can neither register a replacement nor stop one.
8. **Scanning costs one ML-KEM decapsulation per stealth output or pool note.** This is a
   choice: a cheaper, classical pre-filter would leak a little to a quantum attacker (§6.5).
   Wallets spread the work across cores and skip what they have already scanned.
9. **Account keys cannot be rotated yet.** An account's address commits to one key bundle for
   life (D4) until key rotation is switched on. Rotation is built into every node (the rule in
   `xcr-contracts/src/key_rotation.rs`, the key record in the ledger, committed through
   `PocketState::aux_commitment`, and the requests that run it), dormant until a signalled
   upgrade; it is not available on any network until then
   ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)). Until it is switched on, the remedy for a leaked
   account key is to move funds to a new wallet ([GETTING_STARTED.md](GETTING_STARTED.md)
   §6 says how, and what the move reveals). Guardian keys do rotate (item 12).

---

## 9. Work order and status

| # | Item | Before genesis? | Status |
|---|---|---|---|
| 1 | Fix WOTS+ key reuse, save the counter to disk, grow tree to height 10 (§3.1) | — | Done |
| 2 | Rename `HybridPqMlDsa65` / `PasskeyP256`, correct `SECURITY.md` and `WHITEPAPER.md` (§3.2) | — | Done |
| 3 | Shielded-pool supply turnstile (§6.7) | Recommended | Done (the pool refuses any withdrawal beyond its public balance) |
| 4 | Keccak / SHAKE (FIPS 202), checked against NIST test vectors | **Required** | Done |
| 5 | ML-DSA-65 (FIPS 204), checked against NIST test vectors | **Required** | Done |
| 6 | Hybrid account signatures and hash-of-key-bundle addresses (D2, D4, §6.1) | **Required** | Done (follow-ups listed under item 6) |
| 7 | Adaptive batched validator votes with real signature checks (D6, §6.3, §3.3) | No | Done |
| 8 | ML-KEM-768 (FIPS 203) and hybrid transport handshake (§6.4) | No | Done |
| 9 | Hybrid stealth addresses (§6.5) | No | Done |
| 10 | Replace FROST with k-of-n hybrid multisig (§6.6) | No | Done |
| 11 | ~~Label the shielded pool "not quantum-safe" in the wallet and docs (§6.7)~~ | — | Not needed: the original RingCT pool was removed (2026-12-01) |
| 12 | Guardian key rotation for wallets restored from seed (§3.1, §6.2) | No | Done |
| 13 | Replace timestamp-derived secrets with OS cryptographic randomness, and move people off keys made before (§3.4) | **Required, urgent** | Done in code. Release key and validators’ mainnet wallets replaced on 30 November 2026 (§3.4) |
| 14 | Quantum-safe STARK shielded pool with viewing keys (§6.7) | No | Built (stages 1-5) and live; not yet externally audited, so Mainnet deposits stay closed until an audit signs off |
| 15 | Post-quantum (hybrid) desktop release-signing manifest (`XCR.DESKTOP.UPDATE_MANIFEST.V3`, §2) | No | Required by every updater (`xcr_release::ReleaseAuthority`); the release key must be pinned before the next release |
| 16 | Air-gapped cold signing: hybrid-only `xcrsigned2_` reply carried as QR parts; `xcrsigned1_` retired | No | Done |

**Item 4 (done 2026-11-29):** `xcr-crypto/src/keccak.rs` implements Keccak-f[1600], SHA3-224/256/384/512
and SHAKE128/256 with streaming absorb and squeeze, in safe Rust with no dependencies.
- **Checked against NIST:** `tests/fips202_nist_vectors.rs` runs every official NIST CAVP
  byte-oriented vector, stored unmodified with checksums in `tests/vectors/fips202/`:
  - 860 SHA-3 and 810 SHAKE ShortMsg/LongMsg vectors
  - 2,372 SHAKE VariableOut vectors
  - all 600 Monte Carlo checkpoints (600,000 chained operations)
- **Streaming checked too:** every vector is checked through both the one-shot and streaming
  APIs.
- **Constants independently checked:** round constants and rotation tables are re-derived from
  their FIPS 202 definitions in unit tests, rather than trusted as copied tables.
- **Secrets wiped:** sponge state is zeroed on drop.

**Item 5 (done 2026-11-29):** `xcr-crypto/src/ml_dsa.rs` implements FIPS 204 ML-DSA in safe Rust
with no dependencies: key generation, hedged and deterministic signing, and verification for
all three parameter sets. Credits uses ML-DSA-65; the other two share every code path, so they
add test coverage at no extra risk.
- **Interfaces:** pure ML-DSA with a context string (Algorithms 2/3, what applications use),
  plus the internal (`M'`) and external-`μ` forms.
- **Checked against NIST:** `tests/fips204_nist_vectors.rs` runs the official NIST ACVP vectors,
  stored unmodified with provenance and checksums in `tests/vectors/fips204/`:
  - **75/75** key generation cases (exact key bytes)
  - **270/270** signing cases (exact signature bytes, deterministic and hedged, all three
    interfaces)
  - **135/135** verification cases (27 valid accepted, 108 tampered rejected)
  - HashML-DSA (pre-hashed) cases are skipped and counted, since Credits doesn't use it.
- **Constant-time formulas checked exhaustively:** the branch-free `Decompose` and
  `Power2Round` formulas are compared against the literal FIPS 204 definitions for **every**
  one of the 8,380,417 possible inputs.
- **Side channels:** arithmetic on secrets has no secret-dependent branches, table lookups or
  variable-time division. Secret intermediates are wiped on drop.
- **Speed (release build, this machine):** key generation ~0.26 ms, signing ~0.9 ms,
  verification ~0.22 ms. That's well within the `<250 ms` settlement budget.
- **Caller supplies randomness:** the ML-DSA module takes its random bytes from the caller,
  so it stays testable against fixed NIST inputs. Callers use `os_random_32` (item 13);
  hybrid account signing (item 6) does this automatically.

**Item 6 (done 2026-11-29; open follow-ups listed below):** `xcr-crypto/src/hybrid.rs` adds
`SignatureScheme::HybridSchnorr25519MlDsa65` (wire ID `4`).
- **Both required (D2):** a signature is an edwards25519 Schnorr signature **and** an ML-DSA-65
  signature. Verification returns `true` only if both pass.
- **Hash-of-key-bundle addresses (D4):** the 33-byte on-chain `PublicKey` keeps its existing
  format; for this scheme its 32-byte value is the commitment
  `SHA-256(XCR.HYBRID.KEY_BUNDLE.V1 ‖ 4 ‖ schnorr_pk ‖ ml_dsa_pk)`, and the address is derived
  from it as for every other scheme. The 1,984-byte key bundle travels inside the signature
  when published (`Keypair::sign_publishing_key_bundle`, 5,359 bytes) and is otherwise read
  from chain state (`PublicKey::verify_with_key_bundle`, 3,375-byte signatures).
- **Cross-binding:** both halves sign `commitment ‖ message`, and ML-DSA uses the FIPS 204
  context `XCR.HYBRID.ACCOUNT.V1`. A valid half can't be moved to another bundle or combined
  with a half from a different signature. A bare Schnorr signature tagged as hybrid is
  rejected.
- **Keys from the wallet seed:** both halves are derived deterministically from the wallet's
  seed for the network in use, which comes from the 32-byte master seed (`network_seed`), so
  the 24-word backup restores the hybrid account on every network, with different keys on
  each. ML-DSA signing is hedged with fresh OS randomness.
- **Tests:** `tests/hybrid_signatures.rs` (11 tests) covers sizes, determinism, first-spend and
  later-spend verification, tampering with either half, mixing halves, wrong or lying
  bundles, scheme downgrade, malformed encodings, and that the ML-DSA half verifies as plain
  FIPS 204.
- **Work that followed the crypto layer (all done):**
  1. **Ledger state (done 2026-11-29):** one shared rule, `xcr_crypto::verify_account_spend`,
     used by both the mesh node's fast-path validator and the consensus `FastPathEngine`
     (single-node daemon). A hybrid account with no bundle on record must publish one; the
     node refuses a bare signature with a retryable "key bundle required" error
     (`ConsensusError::HybridKeyBundleRequired` in the daemon). Once its first spend settles,
     the bundle is stored through a new `PublishKeyBundle` WAL record (tag 23) and later
     spends verify against it. The ledger only records a bundle that hashes to the account's
     stored commitment and never replaces one, so the state root is unchanged. Bundles are
     replayed on restart, kept by compaction, and re-recorded by WAN catch-up import for
     accounts that still match. WAN catch-up sync carries them too (see 3).
  2. **Wire formats (done 2026-11-29, `e82f159`):** every contract RPC signature is
     length-prefixed (up to 5,359 bytes), and the offline formats (`xcrcheck1_` checks,
     `xcrchan1_` vouchers, `xcrsigned1_` cold signing, `xcroffer1_` swap offers, session-key
     grants, CredScript witnesses) carry signatures of any supported length. (The cold-signing
     reply has since become `xcrsigned2_`, which carries hybrid signatures only: item 16.) Contract and
     offline signatures use `sign_self_contained`, which embeds the key bundle so they verify
     from the 33-byte public key alone; transfers use `sign_fast_transfer`, which publishes the
     bundle only on the first spend (nonce 0). **This changes the contract RPC wire format:**
     testnet nodes and wallets must upgrade together.
  3. **Transport and sync (done 2026-11-29):** `UdpQuicEndpoint` splits any encoded packet
     larger than 1,200 bytes into `XQF1` fragment datagrams (since 2026-12-04 `XQF2`, which carry a
     return-routability cookie: SECURITY.md §2) and reassembles them before
     decoding, so 3.4–5.4 KB hybrid transactions (and anything up to 64 KB at the time; 128 KiB
     since item 10) no longer depend on IP fragmentation. Small packets are sent exactly as before; retransmission and ACKs work on
     whole packets. Reassembly is bounded (8 incomplete messages per sender, a 5 s
     timeout, and separate pools of 192 for known peers and 64 for unknown senders) and fragments are only trusted after the reassembled
     packet passes its `WireFrame` tag and, for P2P, its AEAD. WAN catch-up sync now carries
     each published key bundle as a `SyncItem::KeyBundle`; the importing peer records those
     that match its accounts. The mesh test sends a bundle-less hybrid spend through a
     late-joining peer, which only succeeds with the synced bundle. **Wire change:** peers
     older than this can't receive fragmented packets, so testnet upgrades together.
  4. **Wallets (done 2026-11-29):** `pocket_keypair` (`xcr-contracts/src/keys.rs`, re-exported
     as `xcr_sdk::wallet_keys`) now derives a
     `HybridSchnorr25519MlDsa65` key (`ACCOUNT_SCHEME`), so the CLI, desktop, gateway, mobile
     wallet and node `miner.wallet` all create hybrid accounts. Mainnet refuses to register or
     accept gossip for accounts of any other scheme. The end-to-end daemon test now sends a
     hybrid first spend, restarts the node from its WAL, and sends a second spend that is
     checked against the replayed bundle.

  **Consequences to know about:**
  - **Every wallet's address changes.** The same seed now yields a different (hybrid)
    address. `legacy_pocket_keypair` keeps the old derivation so testnet funds at old
    addresses can be swept, but no wallet has a sweep button yet.
  - **Offline instruments no longer fit one QR code.** Hybrid checks, vouchers, cold-signed
    transfers and swap offers are about 5.4 KB; they need file transfer or animated QR.
    Cold-signed replies now cross the air gap as nine QR codes shown in turn (item 16,
    2026-12-03).
  - **FROST is gone (item 10, 2026-11-30).** It split the Schnorr-only legacy key, which
    mainnet won't register; k-of-n hybrid multisig replaces it.
  - **Contract signatures always carry the key bundle** (5.4 KB). Using the bundle already in
    chain state would cut that to 3.4 KB; it's an optimization, not a correctness issue.
  - **Open follow-ups:** a wallet "sweep old address" action using `legacy_pocket_keypair`, file
    or animated-QR transfer for the other offline instruments (cold signing has it, item 16),
    contract verification against the stored bundle.

**Item 7 (done 2026-11-29):** `xcr-consensus/src/vote_batch.rs` and the mesh node.
- **Batch votes (D6):** a validator signs one Merkle root over every transaction it is voting
  for at that moment. The tree is domain separated, promotes unpaired nodes instead of
  duplicating them, and commits to its leaf count, so a proof can't be replayed for another
  tree shape. The vote message binds chain id, epoch and root. Each transaction still gets its
  own reply (the batch signature plus an inclusion proof), so settlement stays one round trip.
- **Adaptive:** queued votes are signed as soon as no other datagram is waiting, so an idle
  validator signs a batch of one at once, with today's latency. While requests keep arriving
  they join the batch for at most 20 ms, or until 1,024 transactions. A coordinator checks each
  batch signature once, however many of its transactions arrive (`VerifiedVoteCache`).
- **Quorum certificates:** a finalized transaction travels as a `FinalityCommit` carrying
  the votes that reached the quorum. Peers apply it only if the transaction content matches
  its id, the fee split is the canonical one, and the certificate verifies against that
  epoch's committee (the last four committees are kept for commits re-sent across a rotation).
  Stored and re-sent commits keep their certificates.
- **No unsigned weight:** the coordinator's own vote is queued and signed like everyone
  else's (§3.3), and the consensus engine's settlement now returns a verifiable certificate.
- **Tests:** Merkle proofs for every leaf of every batch size 1-70 and 1,024; proofs that don't
  transfer to other leaves, sizes or roots; certificate rules (distinct members, threshold,
  chain, epoch, corrupted or outsider votes) and encoding; one signature check per batch;
  commits rejected without votes, below quorum, with altered content, altered fees or another
  transaction's certificate; certificates from a recent epoch; a queue of votes signed once.
  The multi-process mesh tests finalize through certificates verified across processes.
- **Wire change:** vote replies and commits have a new format, so testnet upgrades together.
- **Sizes:** with hybrid validator keys a vote is about 3.4-3.7 KB. With the 21-member
  committee cap and minimal certificates, a commit carries at most about 15 votes (about 56 KB),
  which the transport fragments. Proposer-built batch certificates would cut bandwidth further
  under load (a later optimization; it doesn't remove the need for a bounded committee).

**Item 8 (done 2026-11-29):** `xcr-crypto/src/ml_kem.rs` implements FIPS 203 ML-KEM in safe Rust
with no dependencies, for all three parameter sets (Credits uses ML-KEM-768).
- **Checked against NIST:** `tests/fips203_nist_vectors.rs` runs the official ACVP vectors,
  stored unmodified with provenance and checksums in `tests/vectors/fips203/`: **75/75** key
  generations, **75/75** encapsulations (each also round-tripped through decapsulation),
  **30/30** decapsulations including implicit rejection of modified ciphertexts, and **60/60**
  FIPS 203 §7.2/§7.3 key checks. No case is skipped.
- **Side channels:** Barrett reduction and masked subtraction instead of `%` and branches,
  multiply-shift compression instead of division (both compared with the FIPS 203 formulas for
  every input), a constant-time implicit-rejection select, and secret polynomials and keys
  wiped on drop. The subtraction's mask goes through `black_box`: without it LLVM's x86 cmov
  converter compiled it into data-dependent branches in the NTT, and decapsulation time
  depended on the decrypted message (found December 2026 by the `ct_timing` statistical test,
  which CI now runs; [TESTING.md](TESTING.md)).
- **Hybrid handshake:** the initiator sends a fresh ML-KEM-768 encapsulation key in `Init`;
  the responder answers with a ciphertext in `Resp`. (With the validator signatures added
  later, the flights were 6,674 and 6,578 bytes; they were 129 bytes each before item 8.
  Handshake version 2, §6.4, now sends the keys first and the identity proofs after.) The
  ML-KEM secret is mixed with all four X25519 results over the whole transcript, so a session
  key stays secret unless both are broken. Invalid encapsulation keys are refused at parse time
  and tampered ciphertexts fail key confirmation. Flights above one datagram are fragmented by
  the transport.
- **Wire change:** old peers can't complete the new handshake, so testnet upgrades together.

**Item 9 (done 2026-11-29):** stealth addresses are hybrid end to end.
- **Address (`address/private:`):** an X25519 scan key, an ML-KEM-768 scan key (1,184 bytes) and the
  commitment of a hybrid Schnorr + ML-DSA-65 spend key: 1,248 bytes, 2,508 URI characters.
  Legacy stealth URI prefixes are refused. Parsing checks the ML-KEM key (FIPS 203 §7.2).
- **Outputs:** the sender combines an X25519 exchange **and** an ML-KEM-768 encapsulation
  (1,088-byte ciphertext per output) into the output's secret, over the ephemeral key, the
  ciphertext and the spend commitment. The view tag and one-time address both come from that
  combined secret, so even a quantum attacker who breaks X25519 can't test which outputs belong
  to whom. A second, independent key from the same exchange, the memo key, seals the memo
  (ChaCha20-Poly1305, up to 64 bytes plus a 16-byte tag) and seeds the amount's Pedersen
  blinding and Bulletproof. None of these come from the claim witness `kdf`, which the
  recipient publishes when claiming (XCR-07). Memos sealed by the retired SHA-256 keystream
  cipher open only through `open_legacy_stealth_memo_v1`, and nothing writes them any more.
- **Claims:** the recipient signs with the hybrid spend key; the 5,359-byte signature embeds
  its key bundle, so nodes check it against the 32-byte spend commitment. The sender, who knows
  the output secret, still can't claim.
- **Wire and storage:** announcement RPCs, gossip and output listings carry the ciphertext
  (refused unless exactly 1,088 bytes); claims carry the hybrid signature. Nodes store
  announcements in a new `stealth_outputs_v2.bin` with fixed 1,153-byte records, so older files
  are never misread. Handles now hold a full `address/private:` address (the limit was 200
  characters; the WAL now stores its length in two bytes).
- **Tests:** unlinkability, tampering with either half of the key exchange, URI parsing and
  rejection of old or broken addresses, claim binding to pocket and output, forged and
  half-corrupted claims, and wire round trips for every stealth message. The multi-process
  daemon test sends, scans and claims a hybrid stealth payment.
- **Known limits:**
  - **QR codes (fixed 2026-11-30):** the QR encoder now supports every version, 1-40 (up to
    2,953 bytes), with its tables computed from ISO/IEC 18004 and checked against the standard's
    capacity, alignment and version-information tables. A full payment request with a hybrid
    stealth address is a version 37 code (165 x 165 modules). `@handle` requests stay small.
    **Independently verified:** jsQR 1.4.0, an open-source decoder, reads every version 1-40
    (four payloads each, three scales; 483/483) once its own typo for version 23's alignment
    positions (74 for 78) is corrected. A dense version 37 code didn't scan from a phone pointed
    at a screen, so large codes need a smaller payload to be practical (see the open follow-ups).
  - **Short codes (2026-11-30):** wallets publish their stealth address to the nodes'
    content-addressed directory and payment requests name `xcrsid1_<64-hex id>`, where the id is
    a domain-separated hash of the 1,248-byte address. A request is then a version 6 QR code
    (41 x 41) instead of version 37. The payer's wallet fetches the address by id and checks it
    hashes to the code, so a lying node can't redirect a payment; publishing needs no signature
    for the same reason. Nodes gossip published addresses, store them in
    `stealth_directory.bin` (valid ML-KEM keys only, up to 100,000), and on a lookup miss ask
    their peers, so a late-joining node still finds older addresses. The CLI invoice command,
    live gateway and mobile receive screen show short codes, falling back to the full address
    if no node is reachable. Tests cover the resolver's hash check, wire round trips, a daemon
    payment by short code (and refusal of an unpublished one), and a late-joining mesh peer
    fetching an address it never saw gossiped (the test fails if peers don't answer).
    **Limit:** the directory is open, so a flood of valid addresses could fill it; a fee or
    rate limit per publisher would be the next step if that becomes a problem.
    Instruments that carry a whole hybrid signature (checks, vouchers, cold-signed transfers,
    about 5.4 KB) still exceed one QR code; a cold-signed reply is shown as several QR codes in
    turn (item 16).
  - **Listings are paged (fixed 2026-11-30):** nodes used to list only the first 32 unspent
    outputs, so wallets could miss any beyond them. Listings now come 64 at a time
    (`GetStealthOutputsAfter`), about 80 KB a page, and wallets fetch every page
    ([CODE_EFFICIENCY_AND_QUALITY.md](CODE_EFFICIENCY_AND_QUALITY.md) §4.4).
  - **Wire change:** old wallets and nodes can't exchange stealth payments with new ones.

**Item 10 (done 2026-11-30):** FROST is replaced by k-of-n multisig of separate hybrid signatures.
- **Account (`SignatureScheme::HybridMultisig = 5`):** a policy of a threshold k and 1-8
  distinct hybrid (Schnorr + ML-DSA-65) member keys, kept in sorted order so the same set always
  gives the same account. The 33-byte account key holds a domain-separated hash of the policy,
  so the address is a hash of the policy like every other address. Classical-only members are
  refused, so no member can be the weak link.
- **Spending:** each member signs on their own device; nobody holds anyone else's secret and
  there's no dealer. A member signs a hash of the policy commitment and the transaction id, so
  a signature made for one account can't be reused for another account with the same members.
  Each share embeds the member's key bundle (about 5.4 KB), so nodes need no stored state to
  check it. A spend carries the policy and exactly the shares used, in strictly increasing
  member order. It is valid only if there are at least k of them and every one verifies. It goes
  through the same `verify_account_spend` rule as any other account, so nodes needed no new
  spend logic. Mainnet accepts multisig accounts alongside hybrid ones (D1).
- **Wallets:** `xcrmsig1_` shares the policy, and `xcrshare1_` carries one member's signature
  over an `xcrunsigned1_` cold transfer. The CLI has `multisig-create --threshold k --members
  <66-hex keys>`, `multisig-sign --policy --unsigned` and `multisig-combine --policy
  --signatures --unsigned`, which gives the `xcrsigned2_` reply (item 16). The live gateway's card 10 signs as one member. The FROST code, its
  CLI commands and the gateway's `/api/frost/split` are removed.
- **Transport:** a finality commit carries a quorum certificate (about 51 KB) and the
  transaction, so an 8-member spend (up to 43,164 bytes) could exceed 64 KiB. The fragmented
  packet limit is now 128 KiB, and the reassembly memory cap is 8 MiB.
- **Tests:** `xcr-crypto/tests/multisig.rs` covers policy rules, canonical encoding, any k of n
  in any order, too few shares, the same member twice, a share under another member's index,
  out-of-order shares, a weaker policy over the same members, replay across accounts, scheme
  confusion and the largest size. A consensus test spends from a 2-of-3 account and refuses a
  lone member. SDK tests round-trip the URIs and refuse outsiders and shares for other
  transfers. Removing the share-order check makes the tests fail.
- **Known limit:** the policy is public once the account spends (§8, item 3).

**Item 11 (closed 2026-12-01):** the original RingCT pool, which this label was for, was removed
instead of labelled. The code went from every layer: the SDK's `shielded_pool.rs`
(`ShieldedViewingKey`, `RingCtSignature`, `PaymentDisclosureProof`), the node's `ShieldDeposit`,
`ShieldRingTransfer` and `GetShieldedNotes` handlers, the ledger's `shielded_notes` and
`shielded_pool_balance` (and their state-root leaves), the CLI's `view-key`, `shield-deposit`,
`shield-scan`, `shield-transfer` and `tx-proof-verify`, the gateway's `xcr_getShieldedPool`, and
Desktop's private balance. The retired tags are listed in §6.7. Supply still adds up: the STARK
pool's balance is the only pool balance in the locked-contracts total. Removing a transaction
kind and two state-root inputs is a consensus change, so the practice network restarts with it
as run 3.

**Item 12 (done 2026-12-01):** a wallet restored from its 24 words registers a fresh guardian key.
- **Registration (`RegisterGuardianKey`, RPC tag 120; ledger record tag 32):** names the account,
  a generation number, the new key's Merkle root and when it takes over, under
  `XCR.GUARDIAN.REGISTER.V2`. Only the account's own hybrid (Schnorr + ML-DSA-65) key may sign
  it: a guardian (WOTS+) key, a Schnorr-only key or a multisig policy is refused, so **a stolen
  guardian key can't replace the guardian**. Generations only go up by one, so an old
  registration can't be replayed, and a key that was ever registered for the account can't come
  back.
- **When a key is in force:** an account's first key at once; a replacement **24 hours** after
  it is registered (`GUARDIAN_ROTATION_DELAY_SECS`), with the old key in force until then. A
  replacement sent while another one waits supersedes it, and the waiting one never takes
  over. The network keeps the latest key and the one before it, so a verifier needs nothing
  more (`GuardianRecord::key_in_force`, `verify_guardian_authorization`). The receiving node
  checks the start time against its clock (±10 minutes); nodes applying a relayed registration
  compute the same record from its contents alone, so every node reaches the same state root.
- **Fresh keys:** derived from the seed, the generation and 32 bytes of new OS randomness that
  the device keeps (`XCR.GUARDIAN.FRESH_KEY.V1`), so two devices restored from the same words
  never make the same key. The device saves the key's randomness and starts its leaf counter
  **before** sending the registration, so a key the network knows is never one the device has
  forgotten. A registration that got no reply is sent again with the same never-used key.
- **Apps:** Credits Desktop (Savings Vault tab) and Credits Mobile (Settings) show the key's
  state on this device (ready with signatures left, waiting, made on another device, used up)
  and register a fresh one after a review. When a key this device didn't make is waiting to
  take over, both warn that someone may have the 24 words. `GetGuardianKey` (RPC tag 121,
  reply tag 75) reads the record.
- **Tests:** SDK tests of the record rules (first key, replacement delay, superseding,
  generations, reused keys, clock check, signer); node tests where a guardian key and another
  account's key fail to register a replacement and a relaying peer reaches the same state root;
  a real-daemon test (`xcr-cli/tests/family_and_guardian_daemon.rs`) where a restored wallet is
  refused, registers a fresh key, waits, and then signs a recovery that verifies while the old
  key's no longer does.
- **Known limit:** the old key stays in force for 24 hours after a replacement is registered
  (§8, item 7). The original seed-derived guardian key of `CreditWallet` (`XCR.WALLET.PQ_GUARDIAN.V1`)
  was never registered on the network; registered keys are the ones that count from now on.

**Item 14 (stages 1-5 done 2026-11-30):** `crates/xcr-stark` is a zero-dependency STARK prover and
verifier, the base of the quantum-safe shielded pool (§6.7).
- **Construction:** Goldilocks field (`p = 2^64 - 2^32 + 1`) for the trace, its cubic extension
  (192 bits) for every challenge, SHA-256 Merkle commitments, a SHA-256 Fiat-Shamir transcript,
  DEEP-ALI composition and an FRI low-degree test, with proof-of-work grinding.
  Statements are AIRs with transition and boundary constraints and public periodic columns.
- **Zero knowledge:** random rows pad the trace, as many as the values revealed per column.
  The composition chunks carry random masks that cancel in their sum, and a committed random
  polynomial masks the FRI input. This is the standard construction, but it **hasn't been
  formally proven or audited for this code**.
- **Security (proven, XCR-21, 2026-12-04):** the consensus parameters are blowup 32, 36
  queries, 20 grinding bits, FRI folding by 2 then 8, remainder degree 16. They are chosen by
  **proven** soundness, not the conjecture: `src/soundness.rs` computes the DEEP-ALI + FRI
  error in the Johnson (list-decoding) regime, following the ethSTARK documentation (v1.2,
  §5.10, Theorem 2) and the BCIKS20 proximity-gap theorem. With `|F| = p^3 ~ 2^192`,
  `rho = 1/blowup`, padded trace length `n`, domain `|D| = n * blowup`, constraint degree `D`,
  `k = 2` opening points, `s` queries, `g` grinding bits, `w` trace columns, `c` composition
  chunks, folding arities `a_i`, and any `m >= 3` with `alpha = sqrt(rho) * (1 + 1/(2m))` and
  list size `L = m / rho` (coarser than the Johnson list bound, so conservative):

  ```text
  e_ALI    = L / |F|
  e_DEEP   = L * (D * (n + k - 1) + n) / (|F| - |D| - n)
  e_COMMIT = ((2w + c) + sum (a_i - 1)) * (m + 1/2)^7 / (3 * rho^(3/2)) * |D|^2 / |F|
  e_QUERY  = alpha^s * 2^-g
  proven bits = max over m of -log2(e_ALI + e_DEEP + e_COMMIT + e_QUERY)
  ```

  Every statement the node or a wallet verifies has at least **109 proven bits** (89 from the
  queries alone, 20 from grinding; the commitment-phase term sits at about 113 bits):

  | Statement | Proven bits | Query bits (no grinding) |
  |---|---|---|
  | Pool spend, 0-2 inputs x 1-2 outputs | 109.2-109.4 | 89.3-89.5 |
  | Legacy sweep, 1-2 inputs | 109.2-109.3 | 89.3-89.4 |
  | Clean origin, association depth 1-32 | 109.3+ | 89.4+ |
  | Post-quantum solvency | 109.5 | 89.5 |

  The previous set (blowup 16, 27 queries, 20 grinding bits) gave 128 bits under the usual FRI
  conjecture but only **73.7 proven bits**. The conjectured estimate of the new set is
  `36 x 5 + 20 = 200` bits. Tests assert at least 100 proven bits for every pool, legacy-sweep,
  clean-origin and solvency shape (`every_pool_statement_shape_has_100_proven_bits` and
  siblings, `default_parameters_have_100_proven_bits`). Hash collision resistance (SHA-256) is
  a separate assumption and not part of these numbers. Prover and verifier bind the statement,
  public inputs and parameters; parameters are never read from a proof.
- **Proof sizes under the proven parameters:** the largest pool transaction (two inputs, two
  outputs with full 512-byte memos, a hybrid-signed deposit and a withdrawal) went from
  61,253 bytes (proof 52,269) to **81,437 bytes (proof 72,453)**, inside the 100 KiB
  `MAX_POOL_TX_BYTES` / `MAX_PQ_POOL_TX_BYTES` limit and its gossip frame; a test
  (`the_largest_pool_transaction_fits_the_size_limit`) keeps it under 90% of the limit. Proving
  takes about twice as long (twice the evaluation domain): about 0.33 s instead of 0.17 s for
  that transaction in the optimised test build; verifying stays about 2 ms. Proofs made with the
  old parameters do not verify (consensus change; every node and wallet upgrades together).
- **Tests:** field arithmetic against 128-bit integer maths, extension field laws, transforms,
  Merkle paths, honest proofs, encoding round trips, and different proofs from fresh
  randomness. Refused: invalid traces, wrong outputs, other parameters and statements, and
  tampered bytes. A cheating prover running the protocol honestly on a false statement fails
  the out-of-domain check. A cheater that also lies at the out-of-domain point is caught by
  FRI, and that test fails if the FRI checks are switched off.
- **Stage 2, smaller proofs (2026-11-30):** each Merkle tree is opened once for all queries,
  with shared sibling hashes sent only once. FRI folds by 2 first (so its pairs line up with
  the trace openings), then by 8 per committed layer, which cuts the number of layers by
  three. Queries went from 28 to 27 and grinding from 16 to 20 bits, which keeps 128 bits.
  A second fault test makes the first FRI layer low degree so the remainder passes; the
  per-layer fold check catches it, and the test fails with that check switched off.
- **Size and speed (release build, degree-7 constraints):**

  | Trace | Proof | Prove | Verify |
  |---|---|---|---|
  | 2,048 rows x 24 columns | 54 KB (was 122 KB) | 0.48 s | 0.8 ms |
  | 4,096 rows x 24 columns | 62 KB | 0.63 s | 1.2 ms |
  | 8,192 rows x 32 columns | 72 KB | 1.3 s | 1.1 ms |

  About 0.3 s of each proving time is the 20-bit proof of work. Every size fits one 128 KiB
  packet. (Measured with the stage-2 parameters, blowup 16 and 27 queries; see the proven
  parameters above for today's pool sizes.)
- **Stage 3, the RPO hash (2026-11-30):** `src/rpo.rs` is Rescue-Prime Optimized exactly as
  specified and used by Polygon Miden: a 12-element state (rate 8, capacity 4), 7 rounds,
  S-box `x^7` and its inverse, a circulant MDS matrix and the published round constants. It is
  a plain hash with no number-theoretic structure, so a quantum computer only gets Grover-type
  speedups. **Checked against upstream:** the miden-crypto sources and their independent
  Python reference are stored byte for byte in `tests/vectors/rpo/` with checksums. Our
  constants and MDS matrix equal both, and all 19 published digests match. Changing one
  constant makes those tests fail.
- **RPO circuit:** `src/rpo_air.rs` checks one round per trace row (8 rows per permutation) as
  `MDS(sbox(MDS(s) + ARK1)) + ARK2 = next^7`, so the inverse S-box never appears. The first
  statement built on it proves knowledge of a secret hash chain: a secret block, then
  `merge(previous digest, secret sibling)` repeatedly, ending at a public digest. That is the
  shape of a Merkle path. Tests check that the trace computes the reference hash, that honest
  proofs verify only for their digest and length, that no secret value appears anywhere in
  the proof bytes, and that a wrong digest, a broken round or a non-zero capacity can't be
  proven. A 32-step chain (the depth of a tree of 2^32 notes) gives a 43 KB proof, proves in
  about 1 s and verifies in 0.7 ms (release build).
- **Stage 4, the pool (2026-11-30):** `src/pool.rs` (keys, notes, tree, encryption, viewing
  keys) and `src/pool_air.rs` (the spend circuit).
  - **Keys from one seed:** the spend secret `ask`, the nullifier key `nk` and an ML-KEM-768
    key pair. Address = `owner = H(H(ask), H(nk))` plus the ML-KEM encapsulation key. Every
    RPO use has its own domain tag.
  - **Notes:** `cm = H(owner, value, r)` with 192 bits of randomness `r`, in an append-only RPO
    Merkle tree of depth 32. The nullifier `H(cm, nk; position)` includes the leaf position,
    so two equal commitments are two separately spendable notes. When a tree is full the pool
    starts a new one (an era); the position is then global, `era * 2^32 + index`, in the
    nullifier and in clean-set leaves alike, and stays the same as before in era 0
    (`docs/LONG_TERM_SUSTAINABILITY.md` item 17).
  - **Encryption:** each output carries an ML-KEM-768 ciphertext. The value, randomness and a
    memo of up to 512 bytes are encrypted with SHAKE256 and authenticated with a SHA-256 MAC
    bound to the commitment. The recipient recomputes the commitment, so a malformed note is
    ignored.
  - **Viewing keys:** the incoming viewing key (`owner` and the ML-KEM decryption key) finds
    and decrypts notes. The full viewing key adds `nk` and recognises the wallet's own spends.
    Both export to bytes, and neither can spend.
  - **The spend proof** covers 1-2 inputs and 1-2 outputs. It proves knowledge of `ask` and
    `nk` for each input's owner, tree membership under the public root, each nullifier, each
    output commitment with its value below 2^60 (a 60-bit decomposition), and
    `inputs - outputs = value_balance` (public: positive for fees and withdrawals, negative for
    deposits). It is bound to the transaction. Per input it runs 37 RPO permutations
    (`H(ask)`, `H(nk)`, owner, commitment, 32 path steps, nullifier); each output runs one.
    Registers carry the nullifier key, the commitment, the leaf position and the running
    balance between permutations.
  - **Tests:** send, scan, spend with change and a fee, withdraw, and audit with an exported full
    viewing key. Every public field is bound to the proof, the same note can't be spent twice
    in one proof, and no spend key, nullifier key or note randomness appears in the proof
    bytes. **Cheating provers** that skip every witness check are refused when they try to:
    create value, fake the running balance, make an output of 2^60 or more, spend someone
    else's note, spend a note that isn't in the tree, spend a fake note using another leaf's
    path, reuse a note under a second nullifier key, switch `nk` or the commitment partway,
    fake the leaf position, publish an arbitrary nullifier, or publish an output commitment
    that doesn't match. **Each constraint group is shown to matter:** deleting the range
    check, the owner, nullifier or path wiring, or the NK, commitment, position or balance
    register makes its matching attack succeed. The capacity and domain wiring and the
    binary checks on the path and range bits are covered by the honest runs but don't have
    a dedicated attack test yet.
  - **Size and speed (release build):** a 2-in 2-out spend proof is 53 KB, proves in 1.3 s and
    verifies in 1.4 ms. Proving is now about three times faster on 16 cores (see the
    performance entry below), and proofs are byte-for-byte unchanged.
- **Stage 5, ledger, node and wallets (2026-11-30):**
  - **Transaction** (`xcr-stark/src/pool_tx.rs`): one format covers shielding, private
    transfers and unshielding. It carries the statement, each output's encrypted note, a fee,
    an optional public deposit from a Pocket (signed by its hybrid key over the transaction
    id) and an optional withdrawal to a Pocket. `withdrawal + fee - deposit` must equal the
    proven value balance, and the proof's binding covers every other byte. A shield
    transaction is about 53 KB. Deposits use a proof with no inputs.
  - **Network binding (2026-12-04, external audit):** the binding (`XCR.POOL.TX.BINDING.V2`)
    and the transaction id (`XCR.POOL.TX.ID.V2`) are hashed with the network's `ChainDomain`
    (chain id and genesis hash, `chain_domain_hash`). The binding is part of the proof's
    public statement, so it enters the STARK's Fiat-Shamir transcript, and the deposit
    signature covers the id. A pool transaction made for one network, or for an earlier run
    of it, fails its proof and its deposit signature on any other; before, a deposit from a
    Pocket key used on two networks could be replayed on the second. `build_pool_tx`,
    `build_legacy_sweep_pool_tx`, `PoolTx::{binding, statement, legacy_statement, tx_id,
    verify_proof}` take the network; the node passes its own, the wallet `cli_chain()`.
  - **Ledger** (`xcr-storage`): a new `UpsertPqPool` WAL record (tag 24) holds the new notes,
    nullifiers, the new root and the tree frontier, the pool balance, Pocket updates and the
    burned fee. Nullifiers live in the ledger's existing spent set under their own domain key.
    Every past root is kept as a valid anchor. The frontier makes each append `O(depth)`. The
    pool's notes and balance are part of the state root and the locked-supply total. Replay
    and compaction rebuild the pool exactly; the compaction test fails if the pool's
    compaction block is switched off.
  - **Node** (the rules in `xcr-ops/src/pq_pool.rs`, run by `xcr-node/src/pq_pool.rs`): it checks the fee, the anchor, the nullifiers (new
    and distinct), the deposit signature and balance, that the withdrawal Pocket exists, and
    the turnstile. Then it verifies the proof and writes the record.
  - **Pool conservation in every build (E18, 2026-12-04):** the node's check that the new pool
    balance is exactly `old + deposit - withdrawal (or legacy sweep) - fee` was a
    `debug_assert`; it now refuses the transaction in release builds too. The ledger checks
    the same rule on its own (`xcr-state/src/pq_pool_check.rs`) for every `UpsertPqPool`
    record it appends and for every one it reads back from the WAL at start-up:
    `pool_after + Pockets_after + fee_burned <= pool_before + Pockets_before` over the Pockets
    the record updates. A record that would create money is refused on append and stops the
    node on replay, leaving the file untouched. A restatement written by compaction or sync
    (anchored to an already-spent id) may set the pool's state but not move a Pocket or burn.
    Adversarial tests: a valid proof against a note tree the node never had (a forged root
    with a million-credit note) is refused as an unknown root; two different transactions
    spending one note carry the same nullifier and the second is a double spend; an estate
    sweep of two maximum-value notes verifies at `value_balance = 2 * MAX_NOTE_VALUE`, and one
    bit more, or fee moved into the sweep, is refused. Accepted transactions are
    gossiped as contract RPCs. RPCs: `PqPoolTransact` (67), `GetPqPoolNotes` (68, up to 64 notes
    or 96 KiB a page) and `CheckPqNullifiers` (69, up to 64).
  - **Fixed along the way:** peers dropped any gossiped contract RPC over 800 bytes, which
    meant every hybrid-signed contract RPC (3.4-5.4 KB of signature) never reached other
    nodes. The cap is now 101 KiB.
  - **Wallet** (`xcr-wallet/src/pq_wallet.rs`): pool keys derive from the wallet seed, separate
    from its Pocket keys. Scanning downloads every note and rebuilds the tree locally, so the
    node never learns which notes are the wallet's. It checks the rebuilt root against the
    node's, decrypts with the incoming viewing key and asks which nullifiers are spent. CLI:
    `pool-keys` (the `address/shielded:` address and `xcrivk1_` / `xcrfvk1_` viewing keys),
    `pool-shield`, `pool-send --to address/shielded:...`, `pool-unshield --to <Pocket>`,
    `pool-balance`, `pool-audit --viewing-key ...` and `pool-status --to <TX_ID>` (where a
    private payment stands and what it paid this wallet; `pool-send` prints the id). Where the
    pool fast path is on (CONSENSUS_PONC.md §4.3.1), a spend is final when the node answers and
    its notes can be spent after the next seal, so the wallet waits for that seal before
    spending a note it merged, and resends a spend the committee asks to have sent again.
  - **End-to-end test** on a real daemon process: shield, private send with a memo, a refused
    double spend from a stale view, unshield, the pool total equal to the unspent notes,
    audits with a full and an incoming viewing key, a restart, and a spend after the WAL
    replay. With the node's nullifier check disabled, the double spend is accepted and the
    test fails.
  - **Mesh test (2026-11-30)** with four separate OS processes. A shield submitted to one peer,
    a transfer to another and an unshield to a third reach every peer. Every peer refuses a
    double spend, and all agree on the pool and the state root. A fourth peer that joins
    afterwards, seeded only by one peer, catches up on the pool, matches the state root,
    refuses the old double spend, and makes a new spend that reaches the original three.
    It also holds an HTLC, which the late joiner receives too.
  - **Catch-up sync now carries all contract state (fixed 2026-11-30).** It used to carry
    only accounts, nullifiers and key bundles. A late joiner had none of the HTLCs, payment
    channels, vaults, script vaults, the shielded pool, liquidity pools, the order book, polls, held payments or
    restricted keys, so its state root differed from its peers'. Compaction already rebuilt all of that
    as WAL records, so it now comes from one function, `contract_snapshot_records`, that both
    compaction and sync use, and the two can't drift apart. The source peer sends each record
    as a `ContractRecord` sync item (tag 13). The joiner applies them through the normal WAL
    path, anchored to a transaction id it already has. The mesh test fails if the records
    are left out of sync, and also fails with the old 800-byte gossip cap.
  - **Miner reward tallies now sync too (fixed 2026-11-30).** `miner_balances`, each
    validator's lifetime record of epoch rewards, didn't reach late joiners, which kept only
    the epochs settled after they joined. The rewards themselves are paid straight into
    Pockets, which already synced, so no balance was ever wrong, and nothing reads the tally
    except compaction. Sync now sends each tally (`MinerBalance`, tag 14), and the joiner
    records them with a settlement record that mints and burns nothing. They stay outside the
    state root: adding them would change the root for every node, and nothing depends on
    them. The multi-epoch mining mesh test checks that a late joiner's tallies equal its
    peer's, and fails without the fix.
  - **Catch-up sync is consistent under load (fixed 2026-11-30).** The source peer rebuilt
    its snapshot whenever its state changed, which under load meant between almost every page.
    A joiner asking for "item *k* onwards" then got it from a different snapshot, so it could
    miss or repeat accounts. Each snapshot now has an id (`SyncChunkRequest` and
    `SyncChunkResponse` carry it) and stays pinned while joiners page through it, for up to
    30 seconds idle, with at most four kept. A joiner whose snapshot has gone is sent a new
    one from the start and discards what it had. This also stops the source rebuilding the
    whole state on its main loop for every page. A mesh test joins a node while four wallets
    keep paying, and checks it ends on the same state root; it failed 2 of 3 runs before the fix.
  - **Faster proving and hashing (2026-11-30).** Grinding, the 20-bit proof of work, was over
    60% of a spend proof. It now searches on every core in fixed blocks and takes the smallest
    valid nonce, so a proof from a given seed is byte-for-byte what the serial prover made. The
    trace extension, row hashing, constraint evaluation and DEEP step are parallel too
    (`xcr-stark/src/par.rs`). RPO's MDS step now reduces once per row instead of once per
    product, and its inverse S-box uses a fixed addition chain (72 multiplications instead of
    97). A permutation takes 12.3 µs instead of 23 µs, still matching the published vectors.
  - **Pool transactions reach every peer (fixed 2026-11-30).** A pool transaction is about
    50 KB, or 45 datagrams. It was gossiped once, so one lost datagram meant a peer never
    received it. State gossip is now acknowledged and re-sent (§6.4). The mesh test, which had
    begun failing every run, passes 8 out of 8.
  - **A restarted joiner no longer forgets pool spends (fixed 2026-11-30).** Catch-up import
    attached each spent nullifier to a payment record when it rewrote the log. Pool spends
    have no payment record, so nullifiers beyond the number of payments were silently dropped
    from the file. Memory still held them until a restart, after which the joiner would have
    accepted a double spend of those notes. Leftover nullifiers now go in a
    `RecordSpentNullifiers` log record (tag 25). The import then reloads the ledger from the
    file it wrote, so memory and disk always agree, and a storage test checks that 2,100
    nullifiers survive an import and a restart.
  - **Faster wallet scans (2026-11-30).**
    - The wallet's `NoteTree` caches its interior nodes. After the first build, roots and
      paths take microseconds instead of 246 ms each at 10,000 notes.
    - Wallets keep an encrypted scan cache (`<wallet>.poolcache`, ChaCha20-Poly1305 under a key
      from the incoming viewing key) and download only new notes.
    - Note pages hold up to 64 notes or 96 KiB.
    - Trial decryption runs on every core.
  - **Not yet:**
    - An **external audit** of the STARK, the circuit and the pool. Until one signs off,
      Mainnet accepts no deposits into the pool; a signalled rule entry opens them afterwards
      ([ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §3).
    - Mobile, desktop and gateway screens (CLI only so far).
    - Light-wallet scanning: a wallet's first scan downloads every note; later scans download only new ones, from an encrypted scan cache ([CODE_EFFICIENCY_AND_QUALITY.md](CODE_EFFICIENCY_AND_QUALITY.md) §4.3).

**Item 15 (required in code since 2026-12-03; the release key must be pinned before the next release):** quantum-safe release signing for desktop and node updates.
- **What was classical:** Credits Desktop originally verified updates solely against the Curve25519
  Schnorr release key, with no ML-DSA half. The first V3 code made the hybrid signature optional:
  a manifest without it still verified, and the node updater accepted any hybrid key the manifest
  named unless one was pinned.
- **Why it matters:** the public key is published in the source and in every installed app. A
  quantum computer running Shor's algorithm could recover a classical-only private key from it and
  sign a manifest that every Credits Desktop would install. While the hybrid signature was
  optional, that attacker only had to leave it out, or sign with a hybrid key of their own.
  Signed updates are the channel most nodes receive upgrades through, including protocol version
  and required-by-epoch metadata ([UPGRADES.md](UPGRADES.md)).
- **Implemented (`xcr-release/src/release_authority.rs`, `desktop_update.rs`, `node_update.rs`):**
  one `ReleaseAuthority` holds the classical key and one pinned quantum-safe key, either a single
  `HybridSchnorr25519MlDsa65` key or a `k`-of-`n` `HybridMultisig` policy. A desktop or node
  manifest verifies only if its classical signatures are valid **and** it carries a signature
  under that pinned key (`DesktopUpdateManifest::verify`, `NodeReleaseManifest::verify_signatures`).
  There is no call that checks a manifest against the classical key alone, and the key a manifest
  names is only ever compared with the pinned one. The V1 and V2 lines are unchanged, so apps
  installed before this still parse and accept new releases.
- **Private networks:** a node takes another authority from `XCR_RELEASE_AUTHORITY`
  (`<64-hex classical key>:<66-hex quantum-safe key>`). Both halves are required.
- **Remaining operator step:** pin `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` and publish the handover
  release, the same way build 117 rotated the classical key (§3.4). See
  [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md).

**Item 16 (done 2026-12-03):** an air-gapped cold wallet's reply is a hybrid signature and
nothing else, and it crosses the air gap as QR codes (`xcr-sdk/src/cold_sign.rs`).
- **What was wrong:** the reply format `xcrsigned1_` was designed around a 65-byte Schnorr
  signature that fits one QR code. Since item 6 the cold wallet signs with its hybrid key, but
  the format, the SDK and the CLI still took a signature of any scheme: for an account with a
  Schnorr-only key (which test networks still register) a 205-character Schnorr-only reply was
  read, verified and broadcast. And the hybrid reply, 10,793 characters of hex, fitted no QR
  code, so the only practical way across the air gap was the one a Schnorr-only signature has.
- **The reply (`xcrsigned2_`):** url-safe base64 of the transfer id (32 bytes) and the
  account's signature. The signature must be a hybrid Schnorr + ML-DSA-65 signature carrying its
  key bundle (5,359 bytes), or a multisig of such signatures. `SignedColdTransfer` can't be built
  from, or read with, anything else (`ColdSignError::SignatureNotHybrid`), so no other kind of
  signature can reach a watch-only wallet through a reply. This holds on every network: it is a
  property of the format and the types, not a setting.
- **No downgrade:** `xcrsigned1_` is retired. Every place that reads a reply refuses it by name
  (`ColdSignError::RetiredReplyFormat`), whatever it holds, including a valid hybrid signature.
  The watch-only side also refuses to prepare a transfer from, collect a reply for, or attach a
  signature to an account whose key isn't hybrid or hybrid multisig
  (`require_quantum_safe_account`). The cold wallet signs with
  `Keypair::sign_publishing_key_bundle` and has no fallback to a plain signature.
- **Across the air gap:** the reply is split with `text_parts` into parts of at most 800
  characters, each a QR code of about version 20 (`SignedColdTransfer::to_qr_parts`). A
  single-key reply always carries the key bundle, first spend or not, so it is always 5,391
  bytes, 7,199 characters and exactly nine codes; the watch-only device needs no chain state to
  check it, and a node accepts it whether or not the bundle is already stored. A multisig reply
  is 19 codes for 2-of-3 and at most 73 for 8-of-8, within the 250 parts one code may have.
- **Binding to the transfer:** the watch-only device collects the codes with a
  `ColdReplyCollector` made for one prepared transfer and its account key. Codes can be read in
  any order and any number of times. Nothing is returned until all parts are present and join
  into the code their id names (a part of another reply starts the collection over; a changed or
  relabelled part fails the join), the joined reply names this transfer's id, and its signature
  passes `verify_account_spend`, the rule every node applies, with both halves checked against
  the bundle in the signature. A reply's first part starts with the transfer id, so a reply to
  another transfer is refused as soon as that part is read.
- **Multisig:** member shares (`xcrshare1_`) were already full hybrid signatures and policies
  already refused Schnorr-only members (item 10). The combined signature now leaves as an
  `xcrsigned2_` reply like any other.
- **CLI:** `cold-prepare` refuses a watch-only key that isn't hybrid or hybrid multisig.
  `cold-sign` prints the reply and its QR codes. `cold-broadcast --signed` takes the whole reply
  or its `xcrpart1_` parts in any order, separated by spaces, commas or new lines.
  `multisig-combine` prints an `xcrsigned2_` reply.
- **Tests:** `xcr-sdk/src/cold_sign.rs` covers the nine-code round trip in any order with
  repeats, a missing part, a changed character in every part and in each region of a pasted
  reply, parts of two replies swapped (as they are, and relabelled with the other reply's id), a
  reply to another transfer, a Schnorr-only reply in both formats and for both kinds of account,
  a hybrid signature with either half broken or without its bundle, and the exact check a node
  makes for a first and a later spend. `xcr-cli/tests/cold_sign_daemon.rs` runs prepare, sign and
  broadcast against a real node for a first and a second spend, and shows a Schnorr-only account
  and reply refused on a devnet node that registers such accounts.
- **Wire change:** wallets that show or scan the cold-signing reply must move to `xcrsigned2_`
  and QR parts together; the request (`xcrunsigned1_`) and member shares (`xcrshare1_`) are
  unchanged.
- **Checked recipient (`xcrunsigned2_`):** an `xcrunsigned1_` request names only a one-time
  address, so the offline device can't tell who it pays. `cold-prepare` now writes an
  `xcrunsigned2_` request (three QR codes) that also carries the recipient's private address,
  the entropy the online device drew, and the note. The offline device works out the one-time
  address, view tag and value commitment again and refuses the request if any differs; its
  review names the recipient by a contact saved on the device or by their short code, with the
  amount, fee and total, and the new-recipient shield judges the payment to that recipient. What
  is signed, and its digest, is unchanged. An `xcrunsigned1_` request still signs, with the
  review saying the recipient was not checked. Multisig members check the same way.
- **Claiming on a cold wallet (`xcrview1_`, `xcrclaimreq1_`, `xcrclaimsig1_`):** the online
  device finds the cold wallet's private payments with its view key (which can't claim or
  spend) and asks for their claim; the offline device refuses a claim into any Pocket but its
  own or of a payment that isn't its own, and signs each claim with its hybrid stealth spend key
  for the network (`export-view-key`, `cold-claim-prepare`, `cold-sign`,
  `cold-claim-broadcast`).


---

## 10. References

- FIPS 202: SHA-3 Standard (Keccak / SHAKE)
- FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)
- FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)
- FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- RFC 8391: XMSS (WOTS+ and Merkle tree construction)
- NIST SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes (state management)
- NIST IR 8547: Transition to Post-Quantum Cryptography Standards
