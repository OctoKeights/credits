<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`): technical whitepaper

**Author:** Sam Keightley
**Version:** 0.5 (December 2026) · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

---

## Abstract

Cash settles instantly, costs nothing to hand over, keeps everyday purchases private and needs no intermediary, but it can't travel over the internet. Today's digital alternatives each keep only some of these qualities:

- **Card and bank payments** settle over days and depend on account custodians.
- **Proof-of-work coins** launched fairly, but confirm in minutes on public ledgers.
- **Proof-of-stake chains** need an initial token distribution.
- **Fully opaque coins** struggle with regulated merchants.
- **Stablecoins** depend on central custodians and on one country's monetary policy.

Credits (`XCR`, symbol `∀`) aims to bring these qualities together in one protocol:

1. **A fair launch.** Nothing is premined. Every unit is earned from the first epoch through **Proof of Network Compute (PoNC)**. A protocol-level reward ledger, the **Epoch Share-DAG**, pays solo computers every 60 seconds without mining pools, and scales to dedicated proving servers.
2. **Sub-second finality.** A payment from a single owner is final after **one network round trip (about 150–250 ms)**, confirmed by a committee elected from compute work. Operations on shared state run in one agreed order when the committee seals the 60-second epoch. A private payment through the shielded pool is final the same way, in one round trip once the wallet has made its proof on the device; ordinary payments are private by default from pool activation (decided by Sam on 2026-12-04, [ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §2).
3. **Privacy by default, with disclosure at the edge.**
   - Payments go to one-time stealth addresses.
   - Amounts carry Pedersen commitments with 672-byte Bulletproof range proofs, and there are no protocol-level freeze keys.
   - An optional shielded pool hides sender, recipient and amount using hash-based zero-knowledge proofs (STARKs).
   - When a counterparty needs assurance, the wallet can attach a **Proof of Innocence** (a zero-knowledge proof that the private notes a payment spends come from a published clean set, revealing neither which notes nor their amounts; a clean set can also hold the outputs of payments whose inputs all proved clean, so money received and change can prove clean again) and an encrypted **ISO 20022** receipt, without revealing balances or history.
4. **Quantum resistance from launch.** Accounts, validator votes, multisig, the network handshake and stealth addresses combine classical and post-quantum cryptography (ML-DSA-65, ML-KEM-768). See [QUANTUM_READINESS.md](QUANTUM_READINESS.md).
5. **Long-term sustainability.**
   - Fees are split 70% to active workers, 15% to a one-year **Security Endurance Pool** and 15% burned.
   - Inactive accounts are archived into compact Merkle proofs, and never expire.
   - Upgrades need at least 85% of compute support. There is no coin-weighted voting on mainnet. See [UPGRADES.md](UPGRADES.md).
   - Phase 2 adds over-collateralised **Reserve Vaults** that track a basket of nine everyday price categories.

---

## 1. Unit, symbol and precision

- **Symbol.** The Double-Bar V (`assets/brand/credit-symbol.svg`) combines `∀` ("for all") and "V" ("verified value") with the parallel bars used in currency signs such as € and ¥.
- **Ticker.** `XCR` follows the ISO 4217 convention of an `X` prefix for currencies not issued by a single state (`XAU`, `XDR`).
- **Precision.** 1 XCR = 100 Chips = 1,000,000 bits (six decimal places), with exact `u64` integer arithmetic throughout.

---

## 2. Consensus: separating fair participation from fast finality

### 2.1 A verifiable fair launch
Mainnet epoch 0 (`xcr-mainnet-2027`) begins at the genesis time fixed in the release: 00:00 UTC on 1 January 2027 (`MAINNET_GENESIS_UNIX = 1,798,761,600`), the official launch. If the network is ready earlier, the launch release moves this constant and pins the Bitcoin checkpoint to match.

- **Before launch,** mainnet nodes wait in a standby state (`xcr-node genesis-status` shows it), so no work can be done ahead of time.
- **At launch,** every node takes the **first Bitcoin block dated at or after the genesis time**: the lowest such block on the chain of Bitcoin headers that follows a checkpoint pinned in the release, each header checked against Bitcoin's real difficulty, once six more blocks are built on it (about an hour later). The checkpoint is not yet pinned in the code; until it is, the genesis check fails closed and mainnet cannot start. No server or data source is trusted, and every node arrives at the same block ([CONSENSUS_PONC.md](CONSENSUS_PONC.md)). Its hash seeds the first epoch (`XCR.GENESIS.FAIR_LAUNCH_BEACON.V2`), with circulating supply at exactly zero.

### 2.2 Proof of Network Compute and the Epoch Share-DAG
In each 60-second epoch $E_k$, nodes contribute verifiable work of these kinds:

- **CPU work (laptops, desktops and servers).** `CpuVm` runs data-dependent 64-bit multiply, rotate and XOR loops over a scratchpad sized for L2/L3 cache, on background threads (Eco, Balanced or Max in Credits Desktop, or `--threads N`). Rewards scale smoothly with the work done, weighted by $w(s) = \lfloor (100 \cdot 256 \cdot 2^z) / d \rfloor$, and splitting one machine into many identities earns nothing extra.
- **Proving (GPUs and servers).** `RecursiveZkState` produces epoch state-folding proofs weighted by verified transaction throughput, and stays idle when there are no transactions.
- **Forwarding traffic (specified, not yet active).** Nodes will also be paid for forwarding other nodes' traffic, proven by signed receipts. The forwarding share of each epoch's rewards adjusts itself to how quickly payments confirm, between a floor and a ceiling that adjust themselves as the network grows, and never exceeds one half. Once active, the formula is permanent ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §2.3). Until then, nodes refuse these shares and forwarding earns no reward.

Phones don't mine: only nodes do. An `EarnOnlyCpu` share type, once for phones, is retired, and every network refuses it.

Shares that meet the share target $T_{\text{share}}$ enter the `EpochShareDag` directly. When the epoch closes, new issuance $M(E_k)$, the workers' 70% of fees $F_{\text{worker}}(E_k)$ and the Security Endurance Pool's release $D_{\text{endurance}}(E_k)$ are shared in proportion to each contributor's weight:

$$R_i(E_k) = \left( M(E_k) + F_{\text{worker}}(E_k) + D_{\text{endurance}}(E_k) \right) \cdot \frac{W_i}{\sum_j W_j}$$

### 2.3 Committees, the one-round-trip fast path and epoch seals
- **Committees.** Each epoch's committee is drawn by a weighted lottery, seeded by the epoch seed, from the contributors to the recent Share-DAG window. Committees have at most 21 members. When three or more serve, no single machine's voting weight may exceed one third. `xcr-consensus` can assign validators to $S = 2^b$ shards by address prefix (`ShardedFastPathCluster`); the node does not shard validators today.
- **Fast path.** A single-owner `FastTransfer` changes only the sender's own state, so it needs no global ordering. Each validator:
  1. locks `(from, nonce)`;
  2. checks the signature, the Bulletproof, the daily limit and the fee;
  3. records the transaction in its write-ahead log;
  4. returns a vote.

  Votes are **batched**: a validator signs one Merkle root covering every transaction it is voting on, and each transaction gets an inclusion proof. A quorum of votes forms a `QuorumCertificate`. The whole exchange takes **one round trip (about 150–250 ms)**.
- **Private payments.** A shielded-pool spend uses the same one-round-trip vote: each validator locks the spend's nullifiers instead of `(from, nonce)`, checks its STARK proof and its anchor, and votes in the same batch. The certified spend is final; the epoch seal must list every spend the committee voted for, and places its outputs in the note tree. Making the proof happens on the device before sending and is not part of the round trip. Ordinary payments are private by default from pool activation (decided by Sam on 2026-12-04); see [CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.3.1.
- **Epoch seals.** An epoch closes when its committee agrees on a **seal** by propose, prevote and precommit rounds, with a quorum of more than two thirds of the committee's weight. A contract operation (an order, a pool swap, a vault withdrawal, a cancellable send and so on), opening a Pocket and claiming a stealth output do not run when they arrive. The seal lists them, and every node runs them in that order at the seal's time, so every node reaches the same state. They confirm when the epoch is sealed: within a minute on the public networks. The seal also reserves the Pockets its operations spend from, so an operation and an instant payment never take the same money. See [CONSENSUS_PONC.md](CONSENSUS_PONC.md), sections 4.2 to 4.2.2.
- **BFT DAG.** A three-round pipelined BFT DAG (`BftDagEngine`, about 450 ms) is implemented and tested in `xcr-consensus`. The node does not route operations through it today.

---

## 3. Cryptography and edge compliance

1. **Accounts and signatures.** Accounts use hybrid **Schnorr (edwards25519) + ML-DSA-65** signatures. A signature is valid only if both halves verify. An address is a hash of the account's key bundle, which is published once, on first spend. Validators sign with the same hybrid scheme. Multisig accounts (`HybridMultisig`) require k separate hybrid signatures. Vault guardian keys use hash-based WOTS+ one-time signatures. Key rotation is built but not active yet: every node carries the rule that lets an account change its key without changing its address, the ledger record it writes and the requests that run it, dormant until a signalled upgrade switches it on. Until then it is not available on any network, and each Pocket's 32-byte slot for it (`PocketState::aux_commitment`) stays zero ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)).
2. **Stealth addresses.** The sender combines an X25519 key exchange **and** an ML-KEM-768 encapsulation into a shared secret. That secret produces a one-time address, a one-byte view tag (a quick check once the wallet has recomputed the secret, which takes one ML-KEM decapsulation per output) and the key for an encrypted memo. Addresses are shared as `address/private:…`, or as a short `xcrsid1_…` code that wallets look up and check against its hash.
3. **Pedersen commitments and Bulletproofs.** Each payment commits to its amount on Curve25519 as $C = vB + \gamma H$. `BulletproofRange64` proves $v \in [0, 2^{64})$ in **672 bytes** (six inner-product folding rounds), and `ConfidentialTransferProof` checks $\sum C_{\text{in}} - \sum C_{\text{out}} - \text{fee}\cdot B = r_{\text{excess}} H$. Commitment hiding is safe against quantum computers; binding isn't (see [QUANTUM_READINESS.md](QUANTUM_READINESS.md), section 4). An ordinary payment also shows its amount in clear, and the ledger moves that amount with checked arithmetic; no node yet checks that the commitment opens to it ([ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §2.2).
4. **Shielded pool.**
   - **The pool** (`xcr-stark`) uses zero-knowledge STARKs with RPO and SHA-256 commitments. Spends are authorised by the proof itself, so no public key is revealed. Notes are encrypted to recipients with ML-KEM-768. Incoming (`xcrivk1_`) and full (`xcrfvk1_`) viewing keys let auditors see activity without being able to spend.
   - It has a **turnstile**: the pool can never pay out more than its public balance.
   - **On Mainnet, deposits open after the external audit** of `xcr-stark`: until a signalled rule entry turns `shielded_pool_deposits` on, nodes refuse any deposit into the pool. Stealth payments work from day one ([ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §3).
5. **Proofs of Innocence and receipts.** For a shielded-pool payment, wallets attach a zero-knowledge STARK proof (`CleanOriginProof`) for each note spent, showing that the note is in a clean set published at the edge without revealing which one. The recipient verifies it. Clean sets can hold the outputs of payments whose inputs all proved clean, so received money and change can prove clean again. They can attach an encrypted ISO 20022 receipt that only the sender and recipient can read.
6. **Light clients.** An `EpochStateHeader` (188 bytes) plus $O(\log_2 N)$ Merkle branches let a phone verify a balance with under 200 bytes of state.
7. **Network transport.** Peers connect with a hybrid handshake (four X25519 exchanges plus ML-KEM-768), and each side proves its hybrid validator key by signing the whole handshake, so a session is only ever set up with a node that has proven who it is. Sessions are encrypted with ChaCha20-Poly1305 under 256-bit keys. Changes to shared state (new accounts, contract operations, private-pool transactions and stealth announcements) are acknowledged by each peer and sent again until they arrive.

---

## 4. Self-custody and the built-in exchange

- **Spending Pocket.** Everyday funds, protected by the account's hybrid key and a configurable daily limit. Each registered Pocket gets three fee-free transfers a day.
- **Safety Vault and backups.**
  - Vault withdrawals wait 24 hours (by default) and can be cancelled with `emergency_cancel`.
  - Cancellable sends: a sender may give a payment a window of 10 minutes to 24 hours in which they can cancel it. The money has left the sender but is not yet the recipient's, who cannot accept early. A cancel runs at the time of the seal that lists it and must be dated before the window ends. Every node settles the send at the first seal dated 5 minutes or more after the window, and it is final from then on. Both happen at a seal's time, so every node ends each send the same way. Only the sender, or a co-pilot the sender registered before making the send, can cancel, and a cancel only returns the money to the sender. Ordinary payments stay final in one round trip.
  - Every wallet file, with or without a duress PIN, uses the two-slot `XCRENC06` keystore: Argon2id (RFC 9106, 64 MiB, 3 passes) per slot and ChaCha20-Poly1305 sealing, so a file with a decoy looks like one without. Older `XCRENC01`-`XCRENC04` files still open and are converted when unlocked.
  - Shamir backup shares (over GF(256)) protect recovery words.
  - k-of-n multisig accounts and offline QR signing (`xcrsigned2_`, a full hybrid signature shown as a short sequence of QR codes, and pre-signed transfers `xcrpresigned1_` that stay valid while the account keeps spending) are available.
- **Further payment forms.** Each is a contract operation with its own rule in `xcr-contracts`, or a wallet feature built on the operations above:
  - Payment lanes, which let pre-signed transfers stay valid while the account keeps spending, and payment channels for many small payments to one payee.
  - Metered cheques: a payer signs a ceiling and then a running total, and the payee cashes the latest total once.
  - Milestone pledges: a group pledge that pays the receiver in two to four tranches, which backers holding more than half of the pledged amount can veto.
  - Cash links: a payment sent as a link, optionally protected by a PIN, that returns to the sender if it is not claimed.
  - Wallet safeguards: a new-recipient shield that turns a risky payment into a cancellable send, a co-pilot who can cancel it, guardians who can cancel a vault withdrawal made under duress, group tabs for splitting costs, and an estate seal that splits an inheritance kit among guardians.
- **Exchange and assets.**
  - Fixed-supply tokens.
  - `CredScript` two-of-three escrows for cash trades.
  - Constant-product liquidity pools and an on-chain limit order book, with swaps routed to whichever gives the better price.
  - Trade-only restricted keys for market makers, bound to one token and to price, volume and fee limits that the owner sets.
  - Atomic swaps (SHA-256 hash time-locks) with Bitcoin, Lightning and EVM chains.

See [BITCOIN_ETHEREUM_XRP.md](BITCOIN_ETHEREUM_XRP.md) for how swaps keep the project out of custody.

---

## 5. Sustainability and phased stability

### 5.1 The 70 / 15 / 15 fee split
Every fee is divided by `FeeSplit` and `SecurityEndurancePool`:

- **70% to workers,** paid to that epoch's Share-DAG contributors.
- **15% to the Security Endurance Pool,** an on-chain reserve that releases 1/525,600 of its balance each minute (a one-year time constant), smoothing rewards through quiet periods.
- **15% burned,** removed from circulating supply. Together with the endurance share, this makes 30% of every fee an immediate cost, which discourages circular spam. Once supply has come down to one year of the fees the network pays (the **supply line**), the part of the burn beyond each epoch's issuance goes to the Security Endurance Pool instead, tapering smoothly as supply nears the line. So fees can never shrink supply below what a year of use requires. The line comes from settled fees alone and has no value to tune ([SUPPLY_MANAGEMENT.md](SUPPLY_MANAGEMENT.md)).

### 5.2 Archiving and governance
- **Dormant accounts.** Accounts inactive for at least two years (1,051,200 epochs) are never taxed or forfeited. They move out of validators' memory into a 32-byte `ArchiveRoot`, and revive in one round trip with an inclusion proof of under 256 bytes.
- **Upgrades.** A protocol upgrade activates only after at least **85% of compute** supports it over a 30-day signalling window, followed by a 30-day review period for users. The one exception is a fix for a consensus bug, which may activate at a fixed epoch under a published policy. Features and economic changes never may. The emission schedule, the 0% premine and the absence of freeze or clawback can never change. Mainnet has no coin-weighted parameter voting. See [UPGRADES.md](UPGRADES.md).
- **Upgrades can't touch the money.** Whoever signs or votes for a release decides only which release is offered, never what it may do to the money (decided by Sam, December 2026; in force, except holder consent, which is being built). Every running node checks each release against the money rules (emission, issuance only at seals, no premine, balances, the pool turnstile) and refuses one that breaks them; runs it beside itself on live traffic for a day and refuses it on any difference; goes back to the previous release by itself if the network gets slower; and installs nothing without a public notice period. Holders consent too, privately, with zero-knowledge proofs over coins held before the proposal: they can refuse a change but never start one. See [UPGRADES.md](UPGRADES.md) §12.

### 5.3 Phase 1 and Phase 2
- **Phase 1 (bootstrap).**
  - Issuance starts at 100 XCR per epoch, and the part above a 5 XCR tail halves every year.
  - That gives about 52.56 M XCR in year 1, 80.15 M by the end of year 2, 109.9 M by year 5 and 126.1 M by year 10.
  - After that the tail adds 2.628 M XCR a year, before fee burns. That is about 2.1% of supply in year 10, falling slowly as supply grows: roughly 1% around year 60 and 0.5% only after about 160 years. Fee burns can offset this tail but never take supply below the supply line (§5.1).
- **Phase 2 (basket stability).**
  - **When it starts:** once the network's own seals show that it is broadly held and used, on every day of a 30-day window: it takes at least 10,000 miners, counted from the largest down, to make up half of each day's compute; no single miner holds more than 15% of it; and every epoch settles fees, with the last 30 days' fees at least those of the 30 days before. Every node measures this from the same seals and the ledger records when it happened. These measures were decided by Sam Keightley on 2026-12-04, in place of "500 autonomous systems" and "deep liquidity", which nothing on chain can measure ([UPGRADES.md](UPGRADES.md) §11 item 4).
  - **What it adds:** `EpochLifecycleEngine` enables over-collateralised `ReserveVault`s, minted at no less than 200% collateral and liquidated at 150%. These rules are implemented and tested in `xcr-consensus`; the node does not enable them today.
  - **How it's steered:** an integer `PidRateController` tracks a trimmed-median price index of nine pillars.
  - **Software releases:** at the same thresholds the release keyholders retire for good, and new releases install only when 85% of the network's compute signals for them, after a 30-day grace period. Nodes enforce this, and follow the keyholders' signed replacement policies until then ([UPGRADES.md](UPGRADES.md) §11). On Mainnet the ledger measures the thresholds from genesis, so the handover starts by itself.

| Pillar | Weight | Scope |
| :--- | :---: | :--- |
| Shelter and materials | 20% | Housing, infrastructure and construction inputs |
| Food and clean water | 17% | Essential nutrition and drinking water |
| Energy | 15% | Electricity and clean fuel for homes, industry, robotics and compute |
| Healthcare and medicine | 13% | Diagnostics, clinical care and essential medicines |
| Education and open knowledge | 9% | Schooling, vocational skills and open data |
| Compute, robotics and bandwidth | 9% | Standardised compute-hours, inference and data transit |
| Science and research | 6% | Laboratory equipment, materials and biological research, open science |
| Emergency services and resilience | 6% | Emergency response, public safety and disaster recovery |
| Culture and recreation | 5% | Arts, media, sport and community leisure |

A basket-referencing token may count as an asset-referenced token under EU rules. Phase 2 therefore needs a legal opinion before it unlocks (see [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md), section 2.6).
