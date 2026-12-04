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
   - fees below the supply floor go to the Security Endurance Pool instead of being burned.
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
   - a release signed by too few keyholders, or a release the network has not backed after the Phase 2 handover.
2. Randomised fuzzing covers every wire format, request handler and stored record, so that inputs nobody thought of are tried too.
3. A weakness that is known but not yet fixed is recorded in the ledger as an open claim with its attack test marked expected to fail, so it cannot be forgotten.
4. The attack tests run against a test network of real nodes, in `crates/xcr-testnet/tests/attacks.rs`.

## 5. Long-horizon simulations: 1,000 years and more

1. A fast, deterministic simulator runs the economic and permanent rules over at least 1,000 years of epochs: issuance and the tail, the fee burn and the supply floor, the Security Endurance Pool, the forwarding thermostat with its self-adjusting target, floor and ceiling, handle expiry, and the Phase 2 thresholds and release handover.
2. Each rule is run under growth, collapse, sudden shocks, sustained attack and extreme latency, and checked for overflow, drift and stuck states.
3. Results, including charts, are kept with the release as evidence. A permanent rule is not activated until its simulations pass, because it cannot be corrected later.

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
