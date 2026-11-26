# Quantum Readiness

**Status:** Items 1, 2, 4 and 5 done · item 6 must land before genesis · **Last updated:** 2026-11-29 · **Mainnet genesis:** 2027-01-01 (confirmed)

This document records how quantum computing affects Credits (`XCR`), what we found when we
checked the claims against the code, and the decisions we made, including *why* each one was
made this way for now. Update it whenever any item below changes status.

---

## 1. Threat Model

| Quantum algorithm | What it breaks | Effect on Credits |
|---|---|---|
| **Shor's algorithm** | Elliptic-curve discrete log (ECDLP) | Breaks all Curve25519 and X25519 cryptography: signatures, key exchange, stealth addresses, Pedersen binding, Bulletproofs, FROST, and RingCT key images. Given a public key, an attacker can compute the private key. |
| **Grover's algorithm** | Brute-force search (quadratic speedup) | SHA-256 and 256-bit symmetric keys keep about 128-bit security. **No change needed.** |

**Harvest now, decrypt later.** An adversary can record data today and break it once quantum
hardware exists. For Credits, the main long-term exposure is **stealth-address data stored
permanently on-chain**. Recorded network traffic matters less, because gossiped transactions
become public anyway. What leaks from traffic is mostly metadata, such as which IP address sent
which transaction.

---

## 2. Current Inventory

| Component | Location | Primitive | Quantum status |
|---|---|---|---|
| Account signatures (`PocketSchnorr25519`, `Ed25519`) | `xcr-crypto` | Schnorr over edwards25519, SHA-256 challenges | ❌ Vulnerable (hybrid replacement planned before genesis, §6.1) |
| Vault guardian keys (`WotsPlusMerkle`) | `xcr-crypto`, `xcr-sdk` | WOTS+ / Merkle (hash-based), 1,024 signatures per key | ✅ Quantum-resistant. Key reuse **fixed** (§3.1) |
| P2P transport handshake | `xcr-crypto/src/aead.rs` | Noise-style 4× X25519 DH | ❌ Vulnerable (harvest-now risk is mostly metadata) |
| Session encryption | `xcr-crypto/src/aead.rs` | SHA-256 stream and MAC | ✅ Safe (Grover only) |
| Stealth addresses | `xcr-crypto` | X25519 ECDH + Schnorr claim | ❌ Vulnerable |
| Threshold custody | `xcr-sdk/src/frost.rs` | FROST threshold Schnorr | ❌ Vulnerable |
| Backup shares | `xcr-sdk/src/shamir.rs` | GF(256) Shamir | ✅ Safe (secure against unlimited computing power) |
| Confidential amounts | `xcr-zk` | Pedersen + Bulletproofs | ⚠️ Hiding is safe; **binding and soundness are not** (see §4) |
| Shielded pool | `xcr-sdk/src/shielded_pool.rs` | MLSAG RingCT | ❌ Vulnerable (linkability and forgery) |
| Hashing, Merkle trees, addresses | everywhere | SHA-256 | ✅ Safe |
| SHA-3 / SHAKE (building block for ML-DSA and ML-KEM) | `xcr-crypto/src/keccak.rs` | FIPS 202 Keccak-f[1600] | ✅ Safe (Grover only). Passes every NIST CAVP vector (§9, item 4) |
| ML-DSA-65 signatures (for hybrid accounts) | `xcr-crypto/src/ml_dsa.rs` | FIPS 204 module lattices | ✅ Quantum-safe. Passes every applicable NIST ACVP vector (§9, item 5). Not yet used by accounts (item 6) |

---

## 3. Issues Found That Need Fixing Regardless of Quantum

### 3.1 WOTS+ one-time keys were reused: ✅ Fixed (2026-11-29)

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

**Known limitation:** a wallet restored from its 24 words on a new device has no counter file,
so it **refuses to sign** guardian authorizations rather than risk reuse. Guardian key rotation
(item 12) will let a restored wallet register a fresh guardian key.

### 3.2 Two scheme names promised more than the code did: ✅ Fixed (2026-11-29)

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

### 3.3 Validator vote weight counted without a signature check: ⏳ Open

In `xcr-consensus/src/lib.rs`, `Ed25519` and `PocketSchnorr25519` validators get their weight
counted when a locally held keypair matches the committee entry. **They never sign or verify
anything.** That's acceptable in an in-process simulation, but it isn't real quorum
verification. It gets fixed as part of batched voting (§6.3).

---

## 4. Corrections to the Initial Assessment

Some initial concerns were overstated and others pointed at the wrong mechanism:

| Initial claim | What's actually true |
|---|---|
| Quantum attackers can see Pedersen-committed amounts | **No.** Pedersen commitments hide amounts perfectly, even against unlimited computing power. What breaks is **binding**: an attacker can open a commitment to a different value and forge range proofs. The real danger is **creating coins from nothing**, not revealing amounts. |
| RingCT anonymity breaks because of the commitments | **It breaks, but through key images and stealth ECDH**, not the commitments. Recovering private keys lets an attacker link spends to ring members. |
| Shamir backup is at risk | **No.** GF(256) Shamir is secure against unlimited computing power. |
| Every exposed public key is immediately at risk | **Partly softened.** Addresses are hashes of the public key, so the key stays hidden until its first spend. Stealth outputs are one-time. Reused addresses are exposed. |
| Harvest-now on Noise traffic is a major risk | **Valid but limited.** Gossip mostly carries transactions that end up public. Permanent on-chain stealth data is the bigger harvest target. |
| WOTS+ is already quantum-safe | **Only when keys are never reused.** That wasn't true until the §3.1 fix. |

---

## 5. Decisions

| # | Decision | Date |
|---|---|---|
| D1 | Quantum-safe spending paths from genesis, not a later switchover | 2026-11-29 |
| D2 | Hybrid signatures: Ed25519 **and** ML-DSA-65, both required | 2026-11-29 |
| D3 | ML-DSA-65 rather than Falcon-512 or SLH-DSA | 2026-11-29 |
| D4 | Addresses stay a hash of the public key | 2026-11-29 |
| D5 | Keep mainnet genesis at **2027-01-01** | 2026-11-29 |
| D6 | Batched validator voting, on condition it only adds benefits | 2026-11-29 |

### D1. Quantum-safe spending from genesis, not a later switchover

**Why:**
- **Before genesis, switching costs nothing.** There are no existing accounts to migrate and no
  public keys exposed on-chain.
- **A later switchover has a problem with no good answer.** Every holder must move funds before
  a cutoff. Coins whose owners are gone or have lost their keys then force a choice: freeze
  them (confiscation in practice), or leave them for a quantum attacker to take. That's
  Bitcoin's "Satoshi coins" dilemma, and starting quantum-safe avoids it.
- NIST's migration guidance (IR 8547) already plans to deprecate elliptic-curve signatures and
  key exchange. A chain launching in 2027 shouldn't add to that migration debt.

### D2. Hybrid signatures: Ed25519 **and** ML-DSA-65, both required

Every spend carries an Ed25519 signature **and** an ML-DSA-65 signature. A transaction is valid
**only if both verify**.

**Why:**
- The project has no external dependencies, so **we write ML-DSA ourselves.** New, self-written
  cryptography is the most likely place for a bug.
- With hybrid, a bug in our ML-DSA code leaves funds with **today's classical security**, not
  none. A future quantum computer breaking Ed25519 still leaves ML-DSA protecting them. An
  attacker has to break **both**.
- The extra cost is 64 bytes on top of a ~3.3 KB signature, which is negligible.
- This is the same approach being taken across the industry, for example hybrid X25519 +
  ML-KEM key exchange in TLS.

### D3. ML-DSA-65 rather than Falcon-512 or SLH-DSA

| Scheme | Public key | Signature | Why not / why |
|---|---|---|---|
| **ML-DSA-65 (FIPS 204)** | 1,952 B | 3,309 B | ✅ **Chosen.** Standardized, integer-only arithmetic, simplest to implement safely, fast verification. |
| Falcon-512 (FN-DSA) | 897 B | ~666 B | Almost fits in one 1.2 KB packet, but needs constant-time floating-point Gaussian sampling, the hardest of these to implement safely from scratch. **Worth revisiting** once a well-tested implementation path exists. |
| SLH-DSA (FIPS 205) | 32–64 B | 7.8–49 KB | Hash-based and very conservative, but signatures are far too large for per-transaction use. |

### D4. Addresses stay a hash of the public key

An address commits to `hash(Ed25519 key ‖ ML-DSA key)`. The full ~2 KB key bundle is published
once, on first spend, and kept in chain state. Later transactions carry only signatures.

**Why:** small addresses and QR codes, no key material exposed before first spend, and no need
to resend a 2 KB public key with every transaction.

### D5. Keep mainnet genesis at 2027-01-01

**Consequence: work is split by what genesis actually locks in.**
- **Must land before genesis:** anything that decides **who can spend funds**, meaning items
  4–6 (Keccak, ML-DSA-65, hybrid accounts and addresses). If accounts launch with
  Curve25519-only spending, D1's whole reason ("no later switchover") is lost.
- **Can follow through normal protocol upgrades:** validator vote format (§6.3), transport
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

---

## 6. Component Plan

### 6.1 Accounts, Pocket and Vault (**genesis-critical**)
- Hybrid Ed25519 + ML-DSA-65 (D2) for all spending, with hash-of-key-bundle addresses (D4).
- **Hardware passkeys:** phone and laptop secure enclaves only support P-256 today, which isn't
  quantum-safe, so the quantum-safe key lives in software. The Pocket's **daily spending limit**
  caps the damage if a software key leaks. The Vault's **24-hour withdrawal delay** and
  emergency cancel still apply.

### 6.2 Vault guardian (WOTS+)
- **Done:** key-reuse fix (§3.1).
- **Next:** guardian key rotation (item 12), so a wallet restored from its seed can register a
  fresh guardian key.
- **Later:** once ML-DSA lands, decide whether the guardian moves to the hybrid scheme or keeps
  the WOTS+ key as an extra, purely hash-based guardian.

### 6.3 Validator consensus votes
- Adaptive batching (D6): sign immediately when idle, batch only under load.
- Includes the missing signature check (§3.3).

### 6.4 P2P transport
- Hybrid **X25519 + ML-KEM-768 (FIPS 203)** handshake: the session key is derived from **both**
  shared secrets.
- **Why hybrid:** same reasoning as D2. A bug in our self-written ML-KEM can't make the
  transport weaker than today.
- **Cost:** about 1.1–1.2 KB extra per handshake, paid once per connection.

### 6.5 Stealth addresses
- Hybrid **X25519 + ML-KEM-768** for the shared secret, and hybrid **Ed25519 + ML-DSA-65** for
  claim signatures.
- **Why this is relatively easy:** claiming already reveals the recipient's long-term spend
  key, so this design doesn't depend on elliptic-curve key tweaking. The quantum-safe versions
  slot in without redesigning the protocol.
- **Cost:** each output's key-exchange data grows from 32 B to about 1,120 B.
- **Existing privacy limitation (not caused by this change):** because claims reveal the long-term
  spend key, an observer can link all of a recipient's outputs **once they're claimed**.
  Outputs are unlinkable only until claimed.

### 6.6 Threshold custody (FROST)
- Replace with **k-of-n multisig** of separate hybrid signatures.
- **Why:** there's no mature quantum-safe threshold signature scheme yet. Threshold ML-DSA is
  still being researched.
- **Cost:** k × ~3.4 KB per spend, and the k-of-n policy is visible on-chain (FROST hid it).
- **Shamir backups stay unchanged:** they're already secure against unlimited computing power.

### 6.7 Shielded pool (RingCT, Pedersen, Bulletproofs)
- **Stays classical at genesis** and will be **clearly labeled as not quantum-safe** in the
  wallet and docs.
- **Why:** quantum-safe ring signatures and range proofs run to tens of KB per transaction and
  aren't ready to build into a zero-dependency, sub-second chain yet.
- **Mitigation: a supply turnstile** (as in Zcash). Keep a public running total of value
  entering and leaving the pool, and reject any withdrawal that would make it negative. Even
  if commitments or range proofs are forged, **an attacker can't take out more than went in**,
  so a quantum break can't inflate total supply.
- **Long term:** research hash-based (STARK) or lattice-based confidential transactions.

### 6.8 Hashing and symmetric encryption
- **No change.** SHA-256 and 256-bit symmetric keys keep about 128-bit security against Grover.

---

## 7. Size Reference

| Item | Today | Hybrid quantum-safe |
|---|---|---|
| Account signature | 64 B | 64 + 3,309 = **3,373 B** |
| Account public key | 32 B | 32 + 1,952 = **1,984 B** (published once, on first spend) |
| Simple transfer | fits in 1 packet (< 1.2 KB) | about **3.5 KB** (3 packets) |
| Vault guardian (WOTS+) signature | **2,469 B** (was 2,277 B) | unchanged |
| Stealth output key-exchange data | 32 B | 32 + 1,088 = **1,120 B** |
| Transport handshake (per connection) | 129 B per flight | about **1.2–1.3 KB** per flight |
| Validator vote | 65 B per transaction | about 3.4 KB **per batch** (adaptive, D6) |

---

## 8. Known Limitations We're Accepting for Now

1. **No hardware-enclave protection for the quantum-safe key.** Software keys, with Pocket
   limits and Vault delays as backstops (§6.1).
2. **The shielded pool isn't quantum-safe.** The turnstile protects total supply. Privacy and
   per-note soundness don't survive a quantum break (§6.7).
3. **k-of-n multisig reveals the custody policy on-chain** (§6.6).
4. **Stealth outputs become linkable once claimed** (§6.5, an existing limitation).
5. **Bandwidth per transaction rises about 25×.** That's the price of D1 + D2.
6. **Self-written ML-DSA, ML-KEM and Keccak.** The risk is offset by the hybrid design and by
   requiring every official NIST test vector to pass.
7. **Restored wallets can't sign guardian authorizations** until guardian key rotation exists
   (§3.1, item 12). They fail safe rather than risk one-time key reuse.

---

## 9. Work Order and Status

| # | Item | Before genesis? | Status |
|---|---|---|---|
| 1 | Fix WOTS+ key reuse, save the counter to disk, grow tree to height 10 (§3.1) | — | ✅ Done |
| 2 | Rename `HybridPqMlDsa65` / `PasskeyP256`, correct `SECURITY.md` and `WHITEPAPER.md` (§3.2) | — | ✅ Done |
| 3 | Shielded-pool supply turnstile (§6.7) | Recommended | ⏳ Planned |
| 4 | Keccak / SHAKE (FIPS 202), checked against NIST test vectors | **Required** | ✅ Done |
| 5 | ML-DSA-65 (FIPS 204), checked against NIST test vectors | **Required** | ✅ Done |
| 6 | Hybrid account signatures and hash-of-key-bundle addresses (D2, D4, §6.1) | **Required** | ⏳ Next |
| 7 | Adaptive batched validator votes with real signature checks (D6, §6.3, §3.3) | No | ⏳ Planned (approved) |
| 8 | ML-KEM-768 (FIPS 203) and hybrid transport handshake (§6.4) | No | ⏳ Planned |
| 9 | Hybrid stealth addresses (§6.5) | No | ⏳ Planned |
| 10 | Replace FROST with k-of-n hybrid multisig (§6.6) | No | ⏳ Planned |
| 11 | Label the shielded pool "not quantum-safe" in the wallet and docs (§6.7) | Recommended | ⏳ Planned |
| 12 | Guardian key rotation for wallets restored from seed (§3.1, §6.2) | No | ⏳ Planned |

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
- **Caller supplies randomness:** key generation and hedged signing take their random bytes
  from the caller.

---

## 10. References

- FIPS 202: SHA-3 Standard (Keccak / SHAKE)
- FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)
- FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)
- FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- RFC 8391: XMSS (WOTS+ and Merkle tree construction)
- NIST SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes (state management)
- NIST IR 8547: Transition to Post-Quantum Cryptography Standards
