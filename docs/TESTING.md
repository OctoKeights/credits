<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) testing specification

**Applies to:** `core-0.5.5` (December 2026) · **Status:** agreed design, being built · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

This specification sets out how Credits proves that its code does what its documents say. It exists because a review in December 2026 found documented protections that were written and unit-tested but never called by the running node. The aim is that no document can promise something that a test does not prove, and that every safeguard is tested in the running network, not only in isolation.

The framework has five layers. Each change to the code or the documents must keep all of them passing.

---

## 1. The claims ledger: documents tied to tests

1. **Every factual promise has an ID.** Each statement in the documents about what Credits does (for example "an ordinary payment hides sender, recipient and amount") is recorded in a ledger with a stable ID, such as `CLAIM-PRIV-01`, the document and section that make it, and its status: `active`, `planned` or `reserved`.
2. **Every active claim names its proof.** An active claim lists the tests that prove it. A planned or reserved claim lists none, and the document that makes it must say "planned" or "reserved" in the same words.
3. **CI enforces the link.** The check fails when:
   - an active claim has no test, or its test fails;
   - a test names a claim that is not in the ledger;
   - a document's wording about a claim's status disagrees with the ledger;
   - a claim's status changes without the document changing with it.
4. **Promotion is explicit.** A planned claim becomes active only in the commit that adds its passing tests and updates the document.

## 2. Wiring tests: the running node uses each rule

1. A rule that exists only in a library proves nothing about the network. For every safeguard and consensus rule in the ledger, at least one test drives the real node (`xcr-node`, through its request handlers and epoch seals) and observes the rule taking effect.
2. Each wiring test checks both sides: the case the rule must allow, and the case it must refuse. Examples:
   - a guardian action the rule must refuse is refused by the node;
   - a handle on an empty wallet dormant for five years is freed, and a handle on a funded wallet is kept;
   - once supply nears the supply line (a year of fees), the burn beyond issuance goes to the Security Endurance Pool instead ([SUPPLY_MANAGEMENT.md](SUPPLY_MANAGEMENT.md)).
3. A safeguard is listed as active in [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) only when its wiring test passes.

## 3. Network tests: real nodes, end to end

1. A harness starts a small network of real node processes on one machine (7 to 20 nodes) on a private network, with controllable clocks, latency and packet loss.
2. Scripted scenarios run against it from start to finish, including:
   - payments, private payments and their disclosure through viewing keys;
   - epoch seals, committee rotation and the reward split, including forwarding pay;
   - contract operations confirming at the seal;
   - a node crashing and rejoining, catch-up sync, and a network split and heal;
   - a signed release spreading in waves, and a desktop update prompt;
   - the Mainnet genesis unlock from a Bitcoin header chain.
3. Every claim about how the network behaves as a whole is proven here, not only piece by piece.
4. The harness is `crates/xcr-testnet`. It starts 7 real `xcr-node` processes by default (up to 20) on the loopback address, each with its own data folder and port, on the development network's profile. The nodes reach each other only through a relay inside the harness, which adds latency, jitter and packet loss and splits the network into sides and joins it again. Its scenarios are in `crates/xcr-testnet/tests/network.rs`. Clocks cannot be controlled yet: a node reads the operating system's clock and has no setting to change it.

## 4. Attack tests: every known weakness

1. Each known weakness, and each weakness found later, becomes a test that attempts the attack against the real node and must fail. Examples:
   - farming free transfers by hopping one coin through new Pockets;
   - catch-up sync that adopts a ledger without a seal certificate;
   - spoofed handshakes that force expensive key exchanges;
   - forged or colluding forwarding receipts, and deliberately slowing the network to raise forwarding pay;
   - a release signed by too few keyholders, or a release that 85% of compute has not backed.
2. Randomised fuzzing covers every wire format, request handler and stored record, so that inputs nobody thought of are tried too.
3. A weakness that is known but not yet fixed is recorded in the ledger as an open claim with its attack test marked expected to fail, so it cannot be forgotten.
4. The attack tests run against a test network of real nodes, in `crates/xcr-testnet/tests/attacks.rs`.

## 5. Long-horizon simulations: 1,000 years and more

1. A fast, deterministic simulator runs the economic and permanent rules over at least 1,000 years of epochs: issuance and the tail, the fee burn and the supply line, the Security Endurance Pool, the forwarding thermostat with its self-adjusting target, floor and ceiling, handle expiry, and the release rule that keeps the keys on the send decision and requires 85% of compute before a node installs.
2. Each rule is run under growth, collapse, sudden shocks, sustained attack and extreme latency, and checked for overflow, drift and stuck states.
3. Results, including charts, are kept with the release as evidence. A permanent rule is not activated until its simulations pass, because it cannot be corrected later.

---

## Cryptography: vectors, differential tests and constant-time tests

`xcr-crypto` implements its primitives from scratch, so besides the five layers it is checked three ways. None of them is a proof; the independent cryptography audit ([SECURITY.md](SECURITY.md) §4) is still needed.

1. **Official test vectors, inside `cargo test`:** the full NIST CAVP SHA-3/SHAKE suite, every NIST ACVP ML-KEM (FIPS 203) and ML-DSA (FIPS 204) key-generation, signing, verification, encapsulation and decapsulation vector (`crates/xcr-crypto/tests/fips20{2,3,4}_nist_vectors.rs`, files unmodified in `tests/vectors/` with their provenance), the RFC vectors for SHA-256, X25519, ChaCha20-Poly1305, BLAKE2b and Argon2id, and the C2SP Wycheproof vectors for ML-KEM-768, ML-DSA-65 verification, X25519 and ChaCha20-Poly1305 (`crates/xcr-crypto/tests/wycheproof_vectors.rs`; Apache-2.0, files unmodified in `tests/vectors/wycheproof/` with the upstream licence, and their SHA-256 digests checked before use). Wycheproof's cases are built to catch known implementation mistakes: wrong-length, non-canonical and unreduced keys, malleated ciphertexts, bit-flipped signatures, malformed hint encodings, norm-bound violations, over-long contexts and low-order X25519 points. Every case must give its expected result, and for the invalid ML-KEM keys and low-order X25519 keys the stealth-address sender must refuse to pay too. Wycheproof's Ed25519 set is not run because `xcr-crypto` has no RFC 8032 Ed25519 (its Curve25519 signatures are Credits' own Schnorr construction).
2. **Differential tests against independent implementations** (`tools/differential`, CI job `differential`): random inputs go to `xcr-crypto` and to RustCrypto `ml-kem`, `ml-dsa`, `sha2`, `sha3`, `shake`, `blake2`, `chacha20poly1305`, `argon2` and to `curve25519-dalek` / `x25519-dalek`, and every output byte and every accept/reject decision must agree (ML-KEM and ML-DSA at all three parameter sets, including implicit rejection and tampered signatures; scalar and point arithmetic; point decoding, where `xcr-crypto` must also refuse the non-canonical encodings dalek accepts). The NIST ACVP key-generation vectors and the Wycheproof ML-KEM-768 encapsulation, ML-DSA-65 verification and X25519 vectors go through both implementations too, and both must give the expected result. The tool is its own Cargo workspace with its own `Cargo.lock`, so those crates never enter `xcr-core`'s build, which stays free of third-party crates.
3. **Statistical constant-time tests** (`crates/xcr-bench-fuzz/src/bin/ct_timing.rs`, CI job `constant-time`): a dependency-free test in the style of dudect. Each target times an operation on a fixed secret and on fresh random ones, interleaved at random, and Welch's t-test compares the two; it covers tag comparison, ChaCha20-Poly1305 tag checks, X25519, Edwards fixed- and variable-base multiplication, Schnorr signing, ML-KEM-768 decapsulation (valid against rejected ciphertexts, fixed against random message, fixed against random secret key, prepared keys) and ML-DSA-65 signing. A target fails above |t| = 10 in two runs one after the other, a conservative threshold because shared CI machines are noisy. It shows that no timing difference was measured on that machine and compiler, not that the code is constant-time everywhere; key generation is not measured because FIPS 203 and FIPS 204 allow its rejection sampling to vary. It found one real leak, now fixed: LLVM's x86 cmov converter had turned ML-KEM's masked conditional subtraction into data-dependent branches inside the NTT, so decapsulation time depended on the decrypted message.

**Frozen key derivation.** Golden vectors pin what one public test recovery phrase gives on every chain the wallet supports, so a change to any derivation fails CI ([UPGRADES.md](UPGRADES.md) §8, CLAIM-REL-07): `crates/xcr-wallet/tests/frozen_seed_derivation.rs` here, and `crates/xcr-multichain/tests/frozen_seed_derivation.rs` in `xcr-ui` for the seven other chains.

A Valgrind-based check (ctgrind / TIMECOP, marking secrets as undefined memory) is not used: it needs Valgrind client requests, which `xcr-crypto` cannot make without `unsafe` code or a third-party crate.

---

## When each layer runs

| Layer | Every push | Every merge to `main` | Nightly | Before a release |
| :--- | :---: | :---: | :---: | :---: |
| 1. Claims ledger | Yes | Yes | Yes | Yes |
| 2. Wiring tests | Yes | Yes | Yes | Yes |
| 3. Network tests | | Yes | Yes | Yes |
| 4. Attack tests and fuzzing | | Yes | Yes (longer fuzzing) | Yes |
| 5. Long-horizon simulations | | | Yes | Yes |

## Launch readiness

A launch-readiness report lists every claim in the ledger with its status and the result of its tests. Mainnet ships only when every claim marked as required for launch is active and proven, and every launch-blocking attack test passes.

## Order of work

1. Build the claims ledger and its CI check, and record every current claim with its true status.
2. Build the wiring-test and network-test harnesses.
3. Make each code change test-first: write the failing claim test, then the code, then promote the claim.
4. Add the attack tests and simulations alongside the changes they cover.
