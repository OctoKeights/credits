<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Bitcoin, Ethereum, XRP and Credits

**Snapshot:** late November 2026 (market and regulatory data); Credits column checked against the code on 4 December 2026 · **Status:** research and planning notes, not legal or investment advice

This document looks closely at the three cryptocurrencies Credits is most often compared with: **Bitcoin** (the store of value), **Ethereum** (the programmable platform) and **XRP** (the payments network). For each it sets out the strengths and weaknesses, what Credits does better, and what Credits doesn't do as well. Section 5 then covers **how Credits can work with all three without becoming an exchange or a custodian**, and without falling foul of current or likely future rules.

It builds on [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md) (the regulatory map), [QUANTUM_READINESS.md](QUANTUM_READINESS.md), [CRYPTO_COIN_COMPARISON.md](CRYPTO_COIN_COMPARISON.md) and [CRYPTO_PROTOCOL_COMPARISON.md](CRYPTO_PROTOCOL_COMPARISON.md).

---

## 1. Side by side

| | Bitcoin (`BTC`) | Ethereum (`ETH`) | XRP (`XRP`) | Credits (`XCR`) |
| :--- | :--- | :--- | :--- | :--- |
| **Price (late Nov 2026)** | about $59,000 | about $1,650 | about $0.94 | Not trading (pre-launch; Mainnet launches on 1 January 2027, or earlier if the network is ready) |
| **Market cap** | about $1.18 T (57% of crypto) | about $198 B (10%) | about $58 B (3%) | None yet |
| **Circulating supply** | 20.1 M | 122.2 M | 63.5 B | 0 today; 52.56 M after year 1 |
| **Maximum supply** | 21 M, fixed | No cap (issuance offset by fee burn) | 100 B, all created at launch | No cap: 126 M after 10 years, then 2.628 M a year, less burns |
| **Launch and distribution** | Mined from 2009, no premine | 2014 presale and foundation allocation | All 100 B created in 2012; most given to Ripple and its founders | No premine, no sale: every coin earned |
| **Consensus** | Proof of work (SHA-256, specialised mining hardware) | Proof of stake (about 1 M validators, concentrated in large staking providers) | Federated consensus: validators trust recommended lists (UNLs) | Proof of Network Compute elects committees; batched hybrid-signed BFT votes |
| **Time to finality** | About 60 min for 6 confirmations (probabilistic) | About 13 min (2 epochs) | 3–5 s | About 150–250 ms for payments; contract operations (swaps, escrows, orders, new accounts) confirm at the next epoch seal, within a minute |
| **Typical fee** | Variable, from cents to several dollars | Base layer variable; layer 2s cost cents | 0.00001 XRP (burned) | Sub-tenth-cent target; 3 free transfers a day |
| **Privacy** | Public ledger | Public ledger | Public ledger | Public Pockets and private stealth addresses; optional quantum-safe shielded pool (not yet audited) |
| **Programmability** | Limited script | General-purpose virtual machine (EVM) | Built-in features (DEX, AMM, escrow, payment channels, tokens) plus an EVM sidechain | Built-in contract types (HTLCs, payment channels, vaults, AMM, order book, escrows, metered cheques, milestone pledges, native assets) |
| **Account signatures** | ECDSA and Schnorr (secp256k1) | ECDSA (secp256k1) | ECDSA or Ed25519 | Hybrid Schnorr + ML-DSA-65 |
| **Quantum readiness** | BIP-360 draft, no activation date; about 7 M BTC have exposed public keys | Roadmap targets full post-quantum protection around 2029 | No published migration plan found | Post-quantum hybrid accounts, votes, transport and stealth addresses from genesis |
| **US status** | Treated as a commodity; spot ETFs since 2024 | Commodity-like; spot ETFs since 2024 | SEC case ended 2025; spot ETFs since November 2025 | Fair launch; no sale. The SEC said in 2025 that protocol mining rewards aren't securities transactions |
| **Track record** | 17 years | 11 years | 14 years | None (pre-launch, unaudited) |

---

## 2. Bitcoin

### How it works
Miners race to solve a SHA-256 puzzle about every 10 minutes. The winner adds a block of transactions and earns newly issued bitcoin plus fees. The reward halves every four years, approaching a hard cap of 21 million. Security comes from the huge amount of energy and specialised hardware an attacker would need to outspend. Small payments increasingly move to the Lightning Network, which settles instantly between parties and only touches the chain to open and close channels.

### Advantages
- **Security and decentralisation.** The largest proof-of-work network ever built. Changing its history would cost an attacker billions in hardware and energy.
- **Monetary credibility.** A fixed 21 M supply that has never been changed, and a "digital gold" story understood by institutions.
- **Liquidity and access.** Listed on every exchange, held in spot ETFs, accepted as collateral by banks and brokers.
- **Conservatism.** Very hard to change, which holders see as protection against inflation or capture.
- **Lightning.** Instant small payments for those who run or rent channels.

### Disadvantages
- **Slow, variable settlement.** About an hour for strong finality. Fees rise sharply when blocks are full.
- **Public by default.** Every payment and balance can be traced, and chain-analysis firms do exactly that.
- **Limited functionality.** No native exchange, escrow or stable assets without extra layers.
- **Energy and hardware.** Mining needs specialised chips, so participation is industrial, not personal.
- **Quantum exposure.** Its signatures can be broken by a large enough quantum computer. Coins in old address types, reused addresses and about a million early coins have **exposed public keys** (about 7 M BTC in total, by one estimate). BIP-360 (a new quantum-resistant output type) is a draft with no activation date, and it only protects coins that move into new addresses. Coins whose owners have lost their keys may never move.
- **The security budget.** As block rewards halve, security must come increasingly from fees, which have been low outside busy periods.

### What Credits does better (by design)
- Payments settle in **under a second**, rather than in about an hour.
- **Private payments** through stealth addresses and a shielded pool, with transparent public Pockets kept for exchanges.
- **Quantum-resistant accounts from day one**, so no migration and no stranded coins.
- **Participation on ordinary computers** (memory-hard CPU work run by nodes) rather than specialised mining farms.
- **Consumer safety built in:** a 24-hour Safety Vault with emergency cancel, k-of-n multisig, and daily Pocket limits.
- **Built-in exchange, escrow and assets,** with no extra layers needed.

### What Bitcoin does better
- **Proven security.** Seventeen years under attack, against Credits' zero.
- **Scarcity.** Bitcoin's fixed cap is simpler and more credible than Credits' perpetual 2.628 M-a-year tail, even though the tail funds long-term security.
- **Liquidity, listings, ETFs and institutional acceptance.**
- **Small transactions.** About 250 bytes, against Credits' 3.4–5.4 KB post-quantum signatures, so every Credits payment uses more bandwidth.
- **Simplicity.** A small, conservative codebase that's easier to audit than Credits' much larger scope.

---

## 3. Ethereum

### How it works
Validators lock 32 ETH each to propose and attest to blocks every 12 seconds, and blocks become final after about two epochs (about 13 minutes). Fees are partly burned. A general-purpose virtual machine (the EVM) runs smart contracts, which host most of DeFi, stablecoins and tokenised assets. Most everyday activity has moved to **layer 2 rollups** (Arbitrum, Base, Optimism and others) that batch transactions and settle them on Ethereum. The next upgrade, **Glamsterdam** (enshrined proposer-builder separation, block-level access lists, a 200 M gas-limit target), went live on the Sepolia and Hoodi testnets in October 2026. Its mainnet date wasn't confirmed at the time of writing.

### Advantages
- **Programmability.** Anything that can be written as a contract can run there, and most crypto innovation happens on Ethereum first.
- **Ecosystem.** The most developers, tools, audits and users. The home of most stablecoins and tokenised real-world assets.
- **Credible neutrality** of the base layer, and a large, distributed validator set.
- **A planned post-quantum path.** The Ethereum Foundation formed a post-quantum team in January 2026 and targets full protection around 2029, using hash-based signatures for validators and flexible account signatures for users.

### Disadvantages
- **Complexity and fragmentation.** Users must pick between many rollups, bridges and wrapped versions of the same assets.
- **Base-layer cost and speed.** About 13 minutes to economic finality, and fees that spike.
- **Staking concentration.** A few liquid-staking providers and exchanges control a large share of staked ETH (see [CRYPTO_PROTOCOL_COMPARISON.md](CRYPTO_PROTOCOL_COMPARISON.md)).
- **Public by default,** with a public mempool where bots front-run trades.
- **Smart-contract risk.** Bugs and bridge hacks cause most crypto losses. FATF linked about 76% of 2026's hacking losses to two April attacks on DeFi platforms.
- **Quantum exposure until about 2029,** and longer for accounts that never migrate.

### What Credits does better (by design)
- **Sub-second payment finality on one layer,** with no rollups or bridges to choose between. Contract operations confirm at the next epoch seal, within a minute.
- **No public mempool on the payment fast path.** Contract operations such as pool swaps run in the one order the epoch's seal lists them, which its proposer takes from the order they arrived ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1).
- **Private payment options** built into the base layer.
- **Post-quantum now,** not in 2029.
- **No staking concentration.** Validators come from compute work, not locked coins.
- **Fewer moving parts.** Built-in contract types are far smaller attack surfaces than arbitrary user code.

### What Ethereum does better
- **General programmability.** Credits can't host new financial applications without a protocol change.
- **Ecosystem and composability.** Thousands of applications that build on each other.
- **Stablecoins and tokenised assets** are overwhelmingly on Ethereum and its rollups.
- **Developer tooling and audit industry.**
- **Years of adversarial testing** of its consensus.

---

## 4. XRP and the XRP Ledger

### How it works
The XRP Ledger (XRPL) closes a new ledger every 3–5 seconds. Validators agree on transactions through a consensus protocol in which each validator trusts a **Unique Node List (UNL)**, usually one recommended by Ripple or the XRPL Foundation. All 100 billion XRP were created at launch in 2012. Most went to Ripple, which has released them gradually from escrow. Fees are tiny and burned. XRPL has unusually rich **built-in features**: a decentralised exchange, an AMM (since 2024), escrow (time- and condition-based), payment channels, multisig, issued tokens (such as Ripple's RLUSD stablecoin), and an EVM-compatible sidechain.

In the US, the SEC's case against Ripple ended in 2025, and spot XRP ETFs launched from November 2025. Ripple's **national trust bank charter** received final OCC approval on 26 October 2026. The bank manages RLUSD's reserves and offers custody, and gives XRP itself no stated role.

### Advantages
- **Fast, cheap settlement.** 3–5 seconds for a fraction of a cent.
- **Rich built-in features** that need no smart-contract risk: DEX, AMM, escrow, payment channels, tokens.
- **Regulatory clarity and institutional reach** in the US after 2025: ETFs, a bank charter, and partnerships with payment firms.
- **RLUSD**, a regulated dollar on the same ledger.
- **14 years of operation.**

### Disadvantages
- **Concentrated supply.** Ripple and its founders received most of the supply, and Ripple still controls much of the roughly 36 B XRP not in circulation.
- **Trust in validator lists.** In practice most validators follow the recommended UNL, which concentrates influence.
- **Unclear token role.** Ripple's growth (the bank, RLUSD, custody) doesn't clearly need XRP, and XRP fell more than 50% in the year to late 2026 despite good news.
- **Public ledger.**
- **Quantum exposure.** ECDSA and Ed25519 keys, and no published migration plan was found.
- **Issued tokens can be frozen and clawed back** by their issuers, which compliance requires but which differs from bearer money.

### What Credits does better (by design)
- **Faster payments:** about 0.2 s against 3–5 s. (Credits' exchange and escrow operations confirm at the next epoch seal, within a minute, which is slower than XRPL.)
- **Fair launch:** no company created or holds the supply.
- **Open participation:** validators are elected from compute work, not trusted lists.
- **Private payment options.**
- **Post-quantum now.**

### What XRP does better
- **Regulated partnerships, a bank charter, ETFs and a regulated stablecoin.** Credits deliberately has no company to hold these.
- **Mature built-in DEX and payments features,** proven in production.
- **Liquidity and listings.**
- **A long track record.**

### The closest peer
Of the three, XRP is closest to Credits' goals: fast, cheap payments with built-in exchange features. The main differences are **who controls it** (Ripple and its validator lists against an issuer-less, open network), **privacy**, and **quantum readiness**.

---

## 5. Working with Bitcoin, Ethereum and XRP without becoming an exchange

### 5.1 The legal line

Financial rules mostly apply to **businesses in the middle of a trade or payment**: exchanges, brokers, custodians, money transmitters and trading-platform operators. Software that lets people trade with each other directly, without anyone holding their money, generally sits outside those rules. That line is still being drawn, and it is drawn on the facts:

| Rule | Where it stands (late 2026) | What it means for Credits |
| :--- | :--- | :--- |
| **EU MiCA** | In force since December 2024. It licenses crypto-asset service providers (CASPs), including exchange, custody, transfer services and operating a trading platform. It largely exempts services provided in a **fully decentralised** way. A review is under way (AMLA and ECB responses, October 2026). | The project must never operate, control or profit from trading. "Fully decentralised" isn't defined, so this is a question for a lawyer. |
| **EU AMLR** | Applies from **10 July 2027**. CASPs may not handle anonymity-enhancing coins. | Exchanges should only touch public Pockets (see [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md), 2.1). |
| **FATF** (global standard-setter) | The July 2026 targeted update says DeFi arrangements are in scope where a person exercises **"control or sufficient influence"**. Stablecoins dominate illicit on-chain activity. Peer-to-peer transfers between unhosted wallets are flagged as a risk. | The project must keep no control over swaps: no admin keys, no fee switch, no listing power. |
| **US: developer liability** | FinCEN's 2019 guidance says non-custodial software isn't money transmission. But the Tornado Cash developer was convicted on one count in 2025 and faces a retrial on others, and the Samourai founders pleaded guilty. The **Blockchain Regulatory Certainty Act** (protecting non-custodial developers) was introduced in January 2026 and hasn't passed. | The most personal risk. Never hold keys or funds, and never take a cut. Keep a written record of design choices showing no control. |
| **US: market structure** | The **CLARITY Act** failed a Senate procedural vote 49–50 on 15 September 2026 and lapses with this Congress on 3 January 2027. The SEC's March 2026 token taxonomy and its proposed **Regulation Crypto Assets** (August 2026) are moving, and the SEC has said it will explore safe harbours for software developers. | No settled federal framework yet. Design for the strictest likely outcome. |
| **US: stablecoins (GENIUS Act)** | The OCC's final rule came out on 21 October 2026, with key standards applying from **18 January 2027**. Permitted issuers must be able to comply with lawful orders, including freezing tokens. | A regulated stablecoin can't be issued natively on Credits, which has no freeze function by design. Swap with stablecoins on their home chains instead. |
| **UK** | The FCA's final rules (June 2026) start on **25 October 2027**. The authorisation window runs from 30 September 2026 to 28 February 2027. DeFi policy is still being developed. | Same principle: no regulated activity by the project. Watch the FCA's DeFi work. |

**The rule of thumb**, from [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md): a feature is safe to add if it lives **at the edge** rather than in the protocol, lets users **prove** something rather than giving others access, and never makes the project **hold or coordinate anyone's money**.

### 5.2 What to build

Ordered from safest to most sensitive. Status is **Built**, **Planned** or **Proposed** (new in this document).

#### 1. Atomic swaps: the core mechanism
An atomic swap trades XCR for another coin using a **hash time-locked contract (HTLC)** on each chain, locked to the same secret. Either both sides complete or both refund. Nobody, including the project, ever holds both sides.

| Pair | How | Status |
| :--- | :--- | :--- |
| **XCR ↔ BTC (on-chain)** | Credits HTLC plus a Bitcoin P2WSH HTLC script (`OP_SHA256`), built by `xcr_sdk::build_bitcoin_p2wsh_htlc` | **Built** |
| **XCR ↔ BTC (Lightning)** | A Lightning BOLT-11 invoice whose payment hash is the Credits hashlock | **Built** |
| **XCR ↔ ETH and ERC-20s (USDC, USDT, WBTC)** | `swaps/CreditAtomicSwap.sol` (in the `xcr-gateway` repository) on any EVM chain, using the SHA-256 precompile so the same secret unlocks both sides | **Built, closed on Mainnet until audited.** See below. |
| **XCR ↔ XRP and XRPL tokens (RLUSD)** | XRPL's native `EscrowCreate` with a `PREIMAGE-SHA-256` crypto-condition equal to the Credits hashlock, and `CancelAfter` set later than the Credits HTLC's expiry. The taker claims XCR with the secret; the maker finishes the XRPL escrow with the same secret. No XRPL changes are needed, since Credits hashlocks are already SHA-256 of a 32-byte secret. | **Proposed** |

**The EVM contract opens after its audit** (decided December 2026). `CreditAtomicSwap.sol` has not had an independent audit, so the project deploys it on no chain and publishes no address, and Mainnet lists no swap offer that needs it. A Mainnet node's offer book refuses an offer whose counter-asset is anything other than Bitcoin, Lightning or Litecoin, and `xcr-wallet` refuses to make one, both with "swaps against Ethereum and other EVM chains open on Mainnet after the swap contract's independent audit" (`swap_offer_open_on_mainnet` in `crates/xcr-contracts/src/htlc_offers.rs`; the gateway refuses to start one too). Bitcoin and Lightning swaps use script HTLCs and are open from launch, and practice networks list every offer so the contract keeps being exercised. After a clean audit report, the release that sets `EVM_SWAP_CONTRACT_AUDITED` deploys the contract and publishes its addresses here. Until then nothing of the user's can sit in it through Credits software.

**Safety rules the software must enforce** (in both wallets): the party who generates the secret locks first, with the **longer** timeout. The other side locks with a shorter one. Neither side reveals the secret before the counterparty's lock is confirmed. Wallets warn when timeouts are too close together.

**How far apart, and what "confirmed" means.** These numbers apply on every chain (decided December 2026, audit XCR-AUD-07):

- **The gap between the two timeouts** is at least **1 hour plus the other chain's late-inclusion window**. That window is how long after the time its blocks carry a chain can still add a transaction to its history. While a rollup's sequencer is down, a claim, and with it the secret, can reach the rollup's history hours later, still carrying a time before the timeout. The windows are 0 for Bitcoin, Lightning, Ethereum and Credits; **12 hours** for OP Stack rollups (Optimism, Base), their sequencing window of 3,600 Ethereum blocks; and **24 hours** for Arbitrum One, its force-inclusion delay. So the gap is 1 hour, 13 hours or 25 hours. A chain whose window isn't known is treated as 24 hours.
- **The other side's lock on a rollup is as long as the window plus 2 hours.** A sequencer that is up but holds the secret holder's claim back can still include the depositor's refund, which moves the rollup's clock past the lock's expiry. The claim can be forced in through Ethereum only once the window has passed, and a forced transaction carries the later time, so on a lock shorter than the window it reverts as expired. So the other side's lock lasts 26 hours on Arbitrum One (and on a chain whose window isn't known), 14 hours on OP Stack rollups and 2 hours on Ethereum, and the secret holder's own lock grows by the same amount: 53 hours for Arbitrum One, 29 for OP Stack, 5 for Ethereum and 4 for Bitcoin and Lightning.
- **Confirmed** means final: sealed on Credits; in the `finalized` block on Ethereum (about 13 minutes); in a block the rollup reports as `finalized` (its batch is in a finalized Ethereum block); and six blocks on Bitcoin. A lock that a reorganisation can still drop is not confirmed, so neither side answers it and the secret's owner does not claim it.
- **Where it is enforced.** `xcr-gateway` applies the gap to the swaps it starts (`POST /api/htlc/lock`, `SwapSchedule` in `crates/xcr-gateway/src/live_wallet/instruments.rs`). It reads the chain from the asset code and sets the counter-lock: 1 hour for Bitcoin and Lightning, and for an EVM chain 2 hours plus the rollup's window (so its owner can wait for finality before claiming, and a forced claim still lands in time). `CreditAtomicSwap.sol` states the rule but can't check it, because it cannot see the other chain. It bounds a single lock to between 1 hour and 30 days, and an ERC-20 lock must deliver exactly the amount asked for. Credits Desktop and `xcr-wallet` don't check the other side's timeout or finality yet. They only warn ("Only lock after checking the other side of the trade"), so the wallet rule is **planned** (`CLAIM-SWAP-01` in [CLAIMS.md](CLAIMS.md)).
- **What no rule removes.** Whoever holds the secret has a free option while both sides are locked: they can let the swap lapse if the price moves. Short offer windows limit it. The ledger does not enforce a minimum HTLC timeout either: `htlc::lock` accepts any expiry in the future. The gap is the wallets' job, not a consensus rule.

**Why this stays outside "exchange" rules.** The project doesn't choose prices, match orders, hold funds or take fees. Two users trade with each other, and the software only enforces the rules both agreed to.

#### 2. A self-custodial multi-chain wallet
Let users hold **their own** BTC, ETH and XRP keys in Credits Desktop and Credits Mobile, derived from the same backup, never sent anywhere. Wallet software that never holds users' keys on a server is generally outside custody rules.

- **Status:** **Built**, opt-in and off by default. Credits Desktop and Credits Mobile have an "Other assets" wallet (the `xcr-multichain` crate in the `xcr-ui` repository) that derives keys for Bitcoin, Litecoin, Ethereum and its rollups (including USDC and USDT), Solana and the XRP Ledger from the wallet's own seed and signs on the device. Credits Desktop also has atomic-swap screens.
- **Care needed:** to show balances, the app talks to public servers for each chain. Users can replace each one with their own node in Settings, and nothing routes through a project server.

#### 3. Accepting other coins as a merchant
`xcr-gateway`, run by the merchant, could show BTC, ETH or XRP invoices next to XCR ones, paid straight to the **merchant's own** wallets. The project converts nothing and holds nothing. **Status: Proposed.**

#### 4. Finding a counterparty without a project-run marketplace
This is the most sensitive part. A swap needs someone on the other side, and an order book run by the project would look like operating a trading platform.

- **Do:** let users publish **signed swap offers** peer to peer through the Credits network (the protocol's native assets and orderbook already work this way, with no operator). Let wallets import offers from links or QR codes. Show offers without ranking or recommending any.
- **Don't:** run a matching engine, a featured-offers list, market making, or any service that takes a spread or fee.
- Market makers who provide liquidity at scale may themselves need licences. That's **their** responsibility, and the software shouldn't steer users to any of them.
- **Status:** **Built** for XCR-native assets (on-chain order book) and for signed cross-chain offers that users pass to each other as text or QR codes (`xcroffer1_`, `xcr-contracts/src/htlc_offers.rs`). **Proposed** for publishing cross-chain offers through the network.

#### 5. Stablecoins: swap, don't host
Users will want dollars. Under the GENIUS Act a regulated issuer must be able to freeze tokens, and Credits deliberately can't. So the route is **atomic swaps with USDC, USDT or RLUSD on their own chains** (Ethereum and its rollups through `CreditAtomicSwap.sol`, XRPL through escrow; Tron's EVM-compatible machine should run the same contract but is untested), rather than issuing them on Credits.

- **Status:** **Built** for ERC-20 stablecoins (through `CreditAtomicSwap.sol`). **Proposed** for RLUSD on XRPL.
- A stablecoin issuer is free to issue on Credits as a native asset, but it would bear its own compliance obligations, and Credits' no-freeze base layer likely rules out regulated issuers.

#### 6. Tax records for swaps
In most countries a swap is a disposal for tax. The wallet's local tax export ([FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md), 2.7) should record both legs of each atomic swap, with the date and the amounts given and received, so users can work out gains. **Status: Proposed** for the XCR export. The "Other assets" wallet has its own on-device tax export, which groups the legs of a swap.

#### 7. Ownership proofs at exchanges
When a user withdraws BTC, ETH or XRP from an exchange to their Credits wallet, the exchange may need to check that they own it (the EU travel rule, for transfers over €1,000). Credits already has `xcrown1_` proofs for XCR addresses. Each chain also has its own message-signing standard (BIP-322 for Bitcoin, EIP-191 for Ethereum, and XRPL's signing), which the wallet could use. **Status:** **Built** for XCR. **Proposed** for BTC, ETH and XRP.

### 5.3 Red lines: what the project must not do

| Never | Why |
| :--- | :--- |
| Hold anyone's coins or keys, even briefly, even "to help" a swap | Custody and money transmission |
| Issue wrapped BTC, ETH or XRP on Credits | Requires a custodian. It's a regulated issuer or custody business, and the biggest hack target in crypto. |
| Run a matching engine, order book service or featured-offers list | Operating a trading platform (MiCA), and "control or sufficient influence" (FATF) |
| Take any fee, spread or rebate on swaps | Profit from facilitating exchange, which is the core of exchange regulation |
| Provide liquidity or market-make from project funds | Acting as a dealer |
| Offer fiat on- or off-ramps | Money transmission and e-money |
| Ship default counterparties, arbiters or "recommended" exchanges | Puts the project in the middle of users' trades ([FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md), 2.4 and 4.5) |
| Market swaps as a way around KYC, sanctions or exchange rules | Intent matters in developer prosecutions |
| Keep admin keys or upgrade powers over swap contracts | Control. `CreditAtomicSwap.sol` must stay immutable and ownerless. |

### 5.4 How the design holds up if the rules change

| If… | Then Credits… |
| :--- | :--- |
| The US passes developer protections (the Blockchain Regulatory Certainty Act, or market-structure law in the next Congress) | Is clearly covered, as long as it keeps no custody and no control. |
| The EU decides DeFi front ends are CASPs (MiCA review) | Keeps its apps as locally run software with no hosted front end or project-run server in the trade path. |
| AMLR treats Credits as an anonymity-enhancing coin | Exchanges handle only transparent public Pockets. If that isn't accepted, Credits remains usable peer to peer and through atomic swaps, while exchange access in the EU narrows. This is the highest-impact open question. |
| FATF and national rules tighten on peer-to-peer and unhosted-wallet transfers | Users already have ownership proofs, viewing keys and tax exports to show what they need to, when they need to. |
| Regulators push stablecoins to require freezes everywhere they circulate | Credits doesn't host them; it only swaps with them on their own chains. |
| Governments mandate post-quantum cryptography (NIST's roughly 2030–2035 deadlines) | Already compliant. Bitcoin, Ethereum and XRP will need migrations. |

### 5.5 Questions to add to the lawyer list
These extend section 4 of [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md):

1. Is relaying signed cross-chain swap offers through Credits nodes "operating a trading platform" under MiCA, or "arranging deals" under UK rules, if no one matches or ranks them?
2. Does publishing and maintaining `CreditAtomicSwap.sol`, an immutable, ownerless contract, create any obligation for its authors?
3. Does a wallet that holds the user's own BTC, ETH and XRP keys, and shows swap offers, need any licence in the EU, the UK or the US states where its developers live?
4. Can the project document "no control" in a way that would satisfy FATF's "control or sufficient influence" test, such as no admin keys, no fees and no hosted services?

---

## Sources

- Prices and market caps: CoinMarketCap historical snapshot, 20 November 2026 (<https://coinmarketcap.com/historical/20261120/>); market reports, 28 November 2026 (<https://wisevoter.com/world/2026/11/28/crypto-market-cap-falls-2-06-trillion>)
- Bitcoin BIP-360 and exposed coins: <https://www.quanchain.ai/guides/bitcoin-bip-360-p2qrh-quantum-resistance>, <https://shattered.io/bitcoin-quantum-risk-bip-360-2026/>, <https://bitcoinsuisse.com/uae/industry-blog/bitcoin-takes-first-steps-toward-post-quantum-resistance>
- Ethereum Glamsterdam: <https://thedefiant.io/news/blockchains/ethereum-glamsterdam-final-devnet-200m-gas-limit-target>, <https://crypto.news/ethereum-glamsterdam-hits-sepolia-with-200-million-gas-limit-test/>
- Ethereum post-quantum roadmap: <https://pq.ethereum.org/>, <https://ethereum.org/roadmap/future-proofing/quantum-resistance/>, <https://www.coindesk.com/tech/2026/03/25/ethereum-foundation-prepares-for-quantum-threat-with-new-cryptography-roadmap>
- Ripple's charter, RLUSD and XRP ETFs: <https://www.bankingdive.com/news/ripple-occ-charter-bny-robinhood-partnerships-garlinghouse-alderoty/872896/>, <https://memeburn.com/ripple-national-trust-bank/>, <https://www.jakeclaver.com/xrp-statistics/>
- CLARITY Act: <https://www.americanbanker.com/news/crypto-market-structure-bill-fails-in-senate-vote-49-50>, <https://www.lw.com/en/us-crypto-policy-tracker/legislative-developments>
- SEC token taxonomy and Regulation Crypto Assets: <https://www.sec.gov/files/rules/proposed/2026/33-11434.pdf>, <https://www.fintechanddigitalassets.com/2026/04/sec-clarifies-the-application-of-the-securities-laws-to-cryptoassets/>
- GENIUS Act OCC final rule: <https://www.federalregister.gov/documents/2026/10/23/2026-21706/implementing-the-guiding-and-establishing-national-innovation-for-us-stablecoins-act-for-the>, <https://www.mayerbrown.com/en/insights/publications/2026/11/occ-finalizes-genius-act-rulemaking>
- Developer liability, BRCA and the Roman Storm retrial: <https://www.tradingview.com/news/cointelegraph:67a774df7094b:0-us-lawmakers-move-to-protect-blockchain-devs-from-prosecution/>, <https://decrypt.co/360521/trumps-doj-seeks-october-retrial-tornado-cash-developer>
- FATF 2026 targeted update and DeFi report: <https://www.fatf-gafi.org/en/publications/Fatfrecommendations/targeted-updated-virtualassets-vasps-2026.html>, <https://www.fatf-gafi.org/en/publications/Virtualassets/targeted-report-decentralised-finance-2026.html>
- EU AMLR and the MiCA review: <https://cryptoticker.io/en/privacy-coins-eu-amlr-delisting/>, <https://financialcrime.lu/2026/10/07/AMLA-AMLAs-Response-to-ECs-Targeted-Consultation-on-the-Review-of-MiCA/>, <https://www.lw.com/en/markets-in-crypto-assets-regulation-tracker>
- UK regime: <https://www.mayerbrown.com/en/insights/publications/2026/11/uk-cryptoasset-regime-the-fca-authorisation-gateway-is-now-open>, <https://www.fca.org.uk/news/press-releases/fca-sets-landmark-crypto-rules-cement-uks-place-global-hub>
- Credits' swap code: `crates/xcr-contracts/src/htlc_offers.rs` (SHA-256 hashlocks, re-exported by `xcr-sdk`), `crates/xcr-sdk/src/bolt11_swap.rs`, and `swaps/CreditAtomicSwap.sol` in the `xcr-gateway` repository
- Rollup inclusion windows (checked 4 December 2026): Arbitrum One's force-inclusion delay, 7,200 Ethereum blocks or 24 hours (<https://docs.arbitrum.io/arbitrum-essentials/reference/chain-params>, <https://docs.arbitrum.io/sequencer>); the OP Stack sequencing window, 3,600 Ethereum blocks or 12 hours (<https://specs.optimism.io/protocol/configurability.html>, <https://docs.optimism.io/stack/transactions/forced-transaction>)

Several regulatory points rest on secondary reporting and were still moving at the time of writing. Check the primary texts and get legal advice before relying on any of them.
