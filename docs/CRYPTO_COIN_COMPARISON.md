<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits and the 50 largest cryptocurrencies

**Snapshot:** late November 2026 (market data); Credits column checked against the code on 4 December 2026 · **Status:** research notes, not investment advice

This document compares Credits (`XCR`) with the 50 largest cryptocurrencies by market capitalisation: what each one does well, where it falls short, and how big it is next to Credits. It is meant for planning and positioning, not for deciding what to buy. Prices move daily, so treat every number as a snapshot.

For protocols (DeFi, bridges, staking) see [CRYPTO_PROTOCOL_COMPARISON.md](CRYPTO_PROTOCOL_COMPARISON.md). For a closer look at Bitcoin, Ethereum and XRP, and how Credits can work with them legally, see [BITCOIN_ETHEREUM_XRP.md](BITCOIN_ETHEREUM_XRP.md).

---

## 1. How to read this

- **Sources.** Ranks 1–20 come from CoinMarketCap's historical snapshot for 20 November 2026, which includes circulating supply. Ranks 21–50 come from cv.cm's top-100 ranking for 29 November 2026, which gives price and market cap but no supply. For those rows, supply is **derived as market cap ÷ price** and marked `≈`. The two dates differ by nine days, so some ranks near the boundary may have swapped.
- **Market share** is each coin's market cap as a share of the whole crypto market, about **$2.06 trillion** on 28 November 2026. Bitcoin's share was about 58.5–58.7%.
- **"Size vs Credits."** Credits has no market cap: Mainnet has not launched (it launches on 1 January 2027, or earlier if the network is ready), nothing has been issued, and XCR is not traded anywhere. So size is compared on **supply** instead. The table shows each coin's circulating supply as a multiple of Credits' **first-year issuance, 52.56 million XCR**. A figure below 1× means fewer coins than Credits will have after its first year.
- **Quantum status** refers to the signatures that protect ordinary accounts. See [QUANTUM_READINESS.md](QUANTUM_READINESS.md) for why that matters.

---

## 2. Credits as the baseline

| Property | Credits (`XCR`) |
| :--- | :--- |
| **Launch** | Pre-launch. Mainnet launches on 1 January 2027 at 00:00 UTC (chain ID `xcr-mainnet-2027`). Not yet trading, so no price or market cap. |
| **Initial allocation** | Zero. No premine, venture allocation or token sale. Every XCR is earned. |
| **Issuance** | 100 XCR per 60-second epoch in year 1. The bonus above a 5 XCR tail halves each year. |
| **Supply over time** | 52.56 M after year 1 · 80.15 M after year 2 · 109.9 M after year 5 · 126.1 M after year 10. Then a permanent tail of 2.628 M a year (about 2.1% in year 10, falling slowly), less the 15% of fees that are burned. |
| **Consensus** | Proof of Network Compute (memory-hard CPU work, with GPU proving and paid traffic forwarding defined for later) elects committees. Batched hybrid-signed BFT votes. |
| **Finality** | About 150–250 ms for single-owner payments. Contract operations, new accounts and stealth claims confirm at the next epoch seal, within a minute. |
| **Fees** | Sub-tenth-cent target. 70% to workers, 15% to an endurance pool, 15% burned. Three free transfers a day per Pocket. |
| **Privacy** | Public Pockets (`address:`) and private stealth addresses (`address/private:`), which hide the recipient. An optional quantum-safe shielded pool with viewing keys, which hides sender, recipient and amount. |
| **Quantum status** | Accounts, validator votes, multisig, transport and stealth addresses use hybrid classical + post-quantum cryptography (ML-DSA-65, ML-KEM-768). |
| **Smart contracts** | A fixed set of built-in contract types (HTLCs, payment channels, vaults, AMM, order book, escrows, metered cheques, milestone pledges, native assets). There's no general-purpose virtual machine. |
| **Maturity** | Pre-launch. The post-quantum cryptography and the STARK pool are written from scratch, checked against official test vectors, and **not yet externally audited**. On Mainnet the shielded pool accepts deposits only after an external audit of `xcr-stark`. |

**Where the comparison is honest about Credits.** Every coin below has something Credits doesn't: a live market, liquidity, exchange listings, years of adversarial testing, or an ecosystem of developers and applications. Credits' advantages are design advantages, and they won't count until the network is running, audited and used.

---

## 3. The top 50 at a glance

| # | Coin | Ticker | Market cap | Share | Circulating supply | Supply vs Credits year 1 |
| ---: | :--- | :--- | ---: | ---: | ---: | ---: |
| 1 | Bitcoin | `BTC` | $1.18T | 57.4% | 20.1M | 0.38× |
| 2 | Ethereum | `ETH` | $198.0B | 9.6% | 122.2M | 2.33× |
| 3 | Tether USDt | `USDT` | $174.4B | 8.5% | 174.8B | 3,326× |
| 4 | BNB | `BNB` | $70.9B | 3.4% | 131.5M | 2.50× |
| 5 | USDC | `USDC` | $68.4B | 3.3% | 68.4B | 1,302× |
| 6 | XRP | `XRP` | $57.8B | 2.8% | 63.5B | 1,208× |
| 7 | Solana | `SOL` | $40.7B | 2.0% | 591.9M | 11× |
| 8 | TRON | `TRX` | $28.7B | 1.4% | 95.0B | 1,808× |
| 9 | Hyperliquid | `HYPE` | $15.4B | 0.7% | 252.3M | 4.80× |
| 10 | Zcash | `ZEC` | $12.8B | 0.6% | 17.0M | 0.32× |
| 11 | Monero | `XMR` | $8.6B | 0.4% | 18.8M | 0.36× |
| 12 | Dogecoin | `DOGE` | $8.5B | 0.4% | 156.8B | 2,984× |
| 13 | UNUS SED LEO | `LEO` | $8.4B | 0.4% | 919.9M | 18× |
| 14 | Chainlink | `LINK` | $6.4B | 0.3% | 748.1M | 14× |
| 15 | Cardano | `ADA` | $5.3B | 0.3% | 36.8B | 701× |
| 16 | Ethena USDe | `USDe` | $4.9B | 0.2% | 4.9B | 93× |
| 17 | Stellar | `XLM` | $4.5B | 0.2% | 35.4B | 674× |
| 18 | Dai | `DAI` | $4.4B | 0.2% | 4.4B | 83× |
| 19 | Bitcoin Cash | `BCH` | $3.9B | 0.2% | 20.1M | 0.38× |
| 20 | NEAR Protocol | `NEAR` | $3.7B | 0.2% | 1.3B | 25× |
| 21 | Litecoin | `LTC` | $3.3B | 0.2% | ≈ 77.8M | ≈ 1.48× |
| 22 | Canton | `CC` | $2.8B | 0.1% | ≈ 40.1B | ≈ 763× |
| 23 | Uniswap | `UNI` | $2.8B | 0.1% | ≈ 623.9M | ≈ 12× |
| 24 | Ripple USD | `RLUSD` | $2.8B | 0.1% | ≈ 2.8B | ≈ 53× |
| 25 | Avalanche | `AVAX` | $2.8B | 0.1% | ≈ 446.6M | ≈ 8.5× |
| 26 | Tether Gold | `XAUt` | $2.7B | 0.1% | ≈ 750K oz | ≈ 0.01× |
| 27 | Gram (prev. Toncoin) | `GRAM` | $2.7B | 0.1% | ≈ 2.9B | ≈ 55× |
| 28 | Sui | `SUI` | $2.6B | 0.1% | ≈ 4.1B | ≈ 79× |
| 29 | Global Dollar | `USDG` | $2.6B | 0.1% | ≈ 2.6B | ≈ 49× |
| 30 | World Liberty Financial USD | `USD1` | $2.5B | 0.1% | ≈ 2.5B | ≈ 48× |
| 31 | PayPal USD | `PYUSD` | $2.3B | 0.1% | ≈ 2.3B | ≈ 44× |
| 32 | Hedera | `HBAR` | $2.2B | 0.1% | ≈ 44.3B | ≈ 843× |
| 33 | Bittensor | `TAO` | $2.1B | 0.1% | ≈ 11.7M | ≈ 0.22× |
| 34 | Shiba Inu | `SHIB` | $2.0B | 0.1% | ≈ 588T | ≈ 11 million× |
| 35 | Cronos | `CRO` | $2.0B | 0.1% | ≈ 52.1B | ≈ 991× |
| 36 | OKB | `OKB` | $1.7B | 0.1% | ≈ 21.1M | ≈ 0.40× |
| 37 | MemeCore | `M` | $1.7B | 0.1% | ≈ 2.3B | ≈ 44× |
| 38 | Quant | `QNT` | $1.7B | 0.1% | ≈ 12.1M | ≈ 0.23× |
| 39 | PAX Gold | `PAXG` | $1.6B | 0.1% | ≈ 448K oz | ≈ 0.01× |
| 40 | United Stables | `U` | $1.6B | 0.1% | ≈ 1.6B | ≈ 31× |
| 41 | USDD | `USDD` | $1.5B | 0.1% | ≈ 1.5B | ≈ 28× |
| 42 | Aave | `AAVE` | $1.4B | 0.1% | ≈ 15.4M | ≈ 0.29× |
| 43 | Pepe | `PEPE` | $1.4B | 0.1% | ≈ 413T | ≈ 7.9 million× |
| 44 | Aster | `ASTER` | $1.4B | 0.1% | ≈ 2.8B | ≈ 53× |
| 45 | Ondo | `ONDO` | $1.3B | 0.1% | ≈ 4.9B | ≈ 92× |
| 46 | Ethena | `ENA` | $1.3B | 0.1% | ≈ 13.5B | ≈ 257× |
| 47 | Mantle | `MNT` | $1.2B | 0.1% | ≈ 3.3B | ≈ 63× |
| 48 | Venice Token | `VVV` | $1.2B | 0.1% | ≈ 49.8M | ≈ 0.95× |
| 49 | JUST | `JST` | $1.2B | 0.1% | ≈ 8.0B | ≈ 153× |
| 50 | Pieverse | `PIEVERSE` | $1.1B | 0.1% | ≈ 299.5M | ≈ 5.7× |

**What the list says about the market.**

- **Bitcoin is over half of everything.** Ethereum is next at under 10%, and no other volatile coin reaches 4%.
- **Twelve of the 50 are dollar or gold tokens:** USDT, USDC, USDe, DAI, RLUSD, USDG, USD1, PYUSD, U, USDD, XAUt and PAXG. The ten dollar tokens alone total about **$265 billion**, more than Ethereum and about 13% of the whole market. Almost all are issued by companies that can freeze balances.
- **Three are exchange tokens** (BNB, LEO, OKB), and Cronos is close. Their value rests on a single company.
- **Three are memecoins** (DOGE, SHIB, PEPE, and MemeCore is built for them).
- **Two privacy coins are in the top 11** (Zcash at #10, Monero at #11), both above Dogecoin. Demand for private money is strong, even as the EU prepares to bar regulated exchanges from handling anonymity-enhancing coins from **10 July 2027**.
- **None of the 50 protects ordinary accounts with post-quantum signatures by default**, as far as we could find. Bitcoin has a draft proposal (BIP-360) with no activation date. Ethereum targets full post-quantum protection around 2029.

---

## 4. Coin by coin

Each entry gives the main advantages, the main disadvantages, and how Credits compares. "Credits does better" means **by design**; none of it is proven until mainnet.

### 1. Bitcoin (`BTC`)
- **Advantages:** The most secure and most decentralised network, with 17 years of uptime. Fixed 21 M supply, the deepest liquidity, spot ETFs and institutional custody. The Lightning Network handles fast small payments.
- **Disadvantages:** 10-minute blocks, and an hour for strong confirmation. Fees spike when it's busy. A fully public ledger. Limited scripting. Energy-intensive proof of work. ECDSA and Schnorr keys are vulnerable to quantum attack, and about 7 M BTC already have exposed public keys; BIP-360 is only a draft.
- **vs Credits:** Credits settles payments in under a second, offers private payments and has post-quantum accounts. Bitcoin has an unmatched security budget, track record and brand. See the [deep dive](BITCOIN_ETHEREUM_XRP.md).

### 2. Ethereum (`ETH`)
- **Advantages:** The largest smart-contract platform, home to most DeFi, stablecoins and tokenisation. A large developer base and a rollup ecosystem. Proof of stake, and a fee burn.
- **Disadvantages:** Base-layer fees and about 13 minutes to economic finality. Activity is fragmented across rollups. Staking concentrates in a few providers (Lido, exchanges). A public ledger. ECDSA accounts, with a post-quantum plan targeting about 2029.
- **vs Credits:** Credits is a payment currency with built-in contracts rather than a general computer, so it does less but settles faster. Ethereum wins on programmability and ecosystem. See the [deep dive](BITCOIN_ETHEREUM_XRP.md).

### 3. Tether USDt (`USDT`)
- **Advantages:** The most-used dollar token, especially for cross-border payments and trading in emerging markets. Available on many chains.
- **Disadvantages:** A single private issuer that can freeze any balance. Reserve transparency has been questioned for years. FATF reports that most on-chain illicit activity now uses stablecoins. Dollar-only.
- **vs Credits:** Tether is a claim on a company, and Credits is a bearer asset with no issuer. Users who want dollars want Tether, so Credits should let them swap, not compete (see the deep dive, section 5).

### 4. BNB (`BNB`)
- **Advantages:** Fuels BNB Chain and Binance's ecosystem: fee discounts, launchpads and a large user base. Cheap, fast EVM chain.
- **Disadvantages:** A small validator set closely tied to Binance. Value depends on one exchange and its regulators. ECDSA accounts.
- **vs Credits:** Credits has no company at its centre and a fair launch. BNB has an exchange's distribution behind it.

### 5. USDC (`USDC`)
- **Advantages:** A regulated, audited dollar token. Authorised as an e-money token under MiCA in the EU, and set to be a payment stablecoin under the US GENIUS Act. Widely integrated.
- **Disadvantages:** A centralised issuer with freeze powers, and dependence on banks and US policy.
- **vs Credits:** The same as Tether, with much less regulatory risk. It's the natural "dollar side" of a Credits swap.

### 6. XRP (`XRP`)
- **Advantages:** 3–5 second settlement, tiny fees, a built-in decentralised exchange, escrow and AMM. Legal clarity in the US after the SEC case ended in 2025, and spot ETFs since November 2025. Ripple now holds a national trust bank charter (October 2026).
- **Disadvantages:** Ripple holds a large share of supply in escrow. Validators rely on recommended lists, which concentrates trust. The token's role in Ripple's bank and stablecoin products is unclear. ECDSA and Ed25519 keys are quantum-vulnerable.
- **vs Credits:** XRP is the closest match in speed and payments focus. Credits settles payments faster, offers private payments, is quantum-resistant, and has no company holding supply. See the [deep dive](BITCOIN_ETHEREUM_XRP.md).

### 7. Solana (`SOL`)
- **Advantages:** High throughput, low fees, a fast consumer and trading ecosystem, and strong developer tooling.
- **Disadvantages:** A history of network outages. Validators need expensive hardware. Inflationary staking. Memecoin and bot-driven activity. Ed25519 keys.
- **vs Credits:** Solana is a general high-performance computer. Credits aims for similar payment speed on laptops, with private, quantum-resistant accounts, but has no comparable ecosystem.

### 8. TRON (`TRX`)
- **Advantages:** The main network for USDT transfers in many countries: cheap, fast and widely supported by exchanges.
- **Disadvantages:** 27 elected super representatives, so it's highly centralised. Founder controversy. Heavily used for illicit stablecoin flows.
- **vs Credits:** Credits offers TRON's cheapness without central control, but TRON has the stablecoin users.

### 9. Hyperliquid (`HYPE`)
- **Advantages:** A purpose-built chain for perpetual-futures trading, with centralised-exchange speed on-chain. Large revenue-funded buybacks.
- **Disadvantages:** A small validator set. Concentrated token ownership. Derivatives regulation risk. Its own bridge is a central point of failure.
- **vs Credits:** Different goals. Hyperliquid is a trading venue and Credits is money. It shows fast purpose-built chains can win users.

### 10. Zcash (`ZEC`)
- **Advantages:** Strong optional privacy with zero-knowledge proofs and no trusted setup (Halo 2). Viewing keys. Bitcoin-like supply.
- **Disadvantages:** Most users still use transparent addresses. Delistings in Europe ahead of AMLR. The shielded pools' cryptography (elliptic curves) isn't quantum-safe.
- **vs Credits:** The closest privacy design. Credits' shielded pool uses hash-based STARKs, so its privacy survives quantum computers; Zcash's doesn't. Zcash has years of real-world use and audits; Credits' pool has none yet.

### 11. Monero (`XMR`)
- **Advantages:** Private by default (ring signatures, stealth addresses, confidential amounts). CPU-friendly mining (RandomX), similar in spirit to Credits' laptop participation.
- **Disadvantages:** Delisted from most regulated exchanges, and the AMLR exchange ban applies from July 2027. Ring signatures give limited anonymity sets. The cryptography is elliptic-curve.
- **vs Credits:** Credits shares Monero's ethos but keeps transparent public Pockets for exchanges, aiming to stay listable. Monero has battle-tested privacy.

### 12. Dogecoin (`DOGE`)
- **Advantages:** Brand recognition, low fees, a simple proof-of-work chain merge-mined with Litecoin.
- **Disadvantages:** No cap (5 B new DOGE a year). Little development. Value driven by sentiment.
- **vs Credits:** Credits has a declining issuance curve and far more functionality. Dogecoin has cultural reach.

### 13. UNUS SED LEO (`LEO`)
- **Advantages:** Bitfinex's exchange token, with regular buybacks and burns.
- **Disadvantages:** Value rests on one exchange. Thin real use outside Bitfinex.
- **vs Credits:** Not directly comparable: a company's utility token rather than an issuer-less currency.

### 14. Chainlink (`LINK`)
- **Advantages:** The leading oracle network and cross-chain messaging (CCIP), used by banks in tokenisation pilots.
- **Disadvantages:** The token's value capture is debated, and much of the supply is held by the team.
- **vs Credits:** Credits does not take a price feed. Purchasing power is verified work per credit, from the seals.

### 15. Cardano (`ADA`)
- **Advantages:** Peer-reviewed design, Ouroboros proof of stake, a UTXO-style smart contract model, an active community.
- **Disadvantages:** Slow delivery of features. Modest DeFi use. Ed25519 keys.
- **vs Credits:** Both value careful engineering. Credits ships quantum-resistant accounts now; Cardano has a running network.

### 16. Ethena USDe (`USDe`)
- **Advantages:** A dollar-like token backed by crypto collateral hedged with short futures, so it pays a yield.
- **Disadvantages:** Depends on funding rates and on centralised exchanges holding collateral. Can lose its peg in a crisis.
- **vs Credits:** A caution against stability that depends on derivatives markets and custodians. Credits does not peg to a currency.

### 17. Stellar (`XLM`)
- **Advantages:** Payments-focused, with 5-second settlement, low fees, built-in asset issuance, and "anchors" that connect to banks. Used for USDC and remittances.
- **Disadvantages:** The Stellar Development Foundation controls a large share of supply. Validator trust is set by quorum configuration. Ed25519 keys.
- **vs Credits:** A close payments peer. Credits adds privacy, post-quantum accounts and a fair launch. Stellar has regulated on- and off-ramps.

### 18. Dai (`DAI`)
- **Advantages:** A decentralised, over-collateralised dollar (now part of Sky), and the original crypto-backed stablecoin.
- **Disadvantages:** Much of its backing has come from USDC and real-world assets, which reintroduces central points of failure. Governance complexity.
- **vs Credits:** Dai was the shape once considered for a Credits vault. That vault is withdrawn. Credits publishes verified work per credit and does not lend credits from one person to another.

### 19. Bitcoin Cash (`BCH`)
- **Advantages:** Bitcoin's design with bigger blocks, cheap on-chain payments, and the same 21 M cap.
- **Disadvantages:** Small share of Bitcoin's hash power, so it's easier to attack. Low merchant adoption.
- **vs Credits:** Both chase cheap everyday payments. Credits settles faster and privately.

### 20. NEAR Protocol (`NEAR`)
- **Advantages:** Sharded proof of stake, human-readable accounts, "chain abstraction" so users can act on other chains, and AI tooling.
- **Disadvantages:** Modest usage for its valuation. Inflationary staking.
- **vs Credits:** NEAR's account names resemble Credits' `@handles`. Both aim to make chains invisible to users.

### 21. Litecoin (`LTC`)
- **Advantages:** A long-running proof-of-work coin, with 2.5-minute blocks, optional privacy (MWEB) and wide exchange support.
- **Disadvantages:** Little differentiation from Bitcoin. Privacy is opt-in and rarely used.
- **vs Credits:** A useful precedent: Litecoin's optional privacy kept its listings, which supports Credits' approach of private payments alongside transparent public Pockets.

### 22. Canton (`CC`)
- **Advantages:** A privacy-preserving network for regulated institutions (built by Digital Asset), used for tokenised assets and settlement by large financial firms.
- **Disadvantages:** Built around permissioned participants. Most value flows through institutions rather than the public.
- **vs Credits:** It shows institutions want privacy too. Credits offers it to individuals without permission.

### 23. Uniswap (`UNI`)
- **Advantages:** Governance token of the largest decentralised exchange, which runs on many chains.
- **Disadvantages:** The token's claim on protocol fees has long been contested. Regulatory focus on DeFi front ends.
- **vs Credits:** Credits has a built-in AMM and orderbook with no separate token. See the protocol comparison.

### 24. Ripple USD (`RLUSD`)
- **Advantages:** A dollar stablecoin issued under New York trust regulation, with reserves now managed by Ripple's national trust bank. Native on XRPL and Ethereum.
- **Disadvantages:** A centralised issuer with freeze powers. Small next to USDT and USDC.
- **vs Credits:** A candidate "dollar side" for swaps with XRPL (see the deep dive).

### 25. Avalanche (`AVAX`)
- **Advantages:** About 1–2 second finality, custom app-specific chains, and institutional tokenisation pilots.
- **Disadvantages:** Activity spread across many small chains. Token unlocks.
- **vs Credits:** Comparable speed. Credits keeps one chain and focuses on payments.

### 26. Tether Gold (`XAUt`)
- **Advantages:** One token per troy ounce of physical gold held in Swiss vaults.
- **Disadvantages:** Custodial: you trust Tether to hold and release the gold.
- **vs Credits:** Tokenised gold is a natural swap counterpart. Credits does not track a commodity basket.

### 27. Gram, previously Toncoin (`GRAM`)
- **Advantages:** Built into Telegram's wallet and mini-apps, reaching a very large user base. A sharded, fast chain. (TON's native token was renamed from TON to GRAM on 15 June 2026; balances carried over unchanged.)
- **Disadvantages:** Ties to one messaging company. Concentrated early supply.
- **vs Credits:** A lesson in distribution: being built into an app people already use matters as much as the technology.

### 28. Sui (`SUI`)
- **Advantages:** The Move language, an object-based model and fast parallel execution, with sub-second consensus.
- **Disadvantages:** Large token unlocks. Concentrated insider holdings.
- **vs Credits:** Similar speed goals. Credits has a fair launch; Sui has general programmability.

### 29. Global Dollar (`USDG`)
- **Advantages:** A Paxos-issued dollar token shared across a consortium of firms (including exchanges and fintechs) that split its reserve income.
- **Disadvantages:** Centralised and freezable, like any regulated stablecoin.
- **vs Credits:** Another dollar counterpart. Consortium distribution is the strategy.

### 30. World Liberty Financial USD (`USD1`)
- **Advantages:** Fast growth through high-profile backing and exchange deals.
- **Disadvantages:** Political conflict-of-interest questions given its links to the US President's family. Concentrated issuer risk.
- **vs Credits:** Shows how politics and regulation now shape stablecoins. Credits stays neutral.

### 31. PayPal USD (`PYUSD`)
- **Advantages:** Backed by PayPal's brand and distribution, and issued by Paxos.
- **Disadvantages:** Centralised and freezable. Modest use outside PayPal.
- **vs Credits:** A reminder that big payment companies control distribution.

### 32. Hedera (`HBAR`)
- **Advantages:** Fast, final, low-fee consensus (hashgraph), governed by a council of large companies.
- **Disadvantages:** Nodes are permissioned by the governing council. Modest public adoption.
- **vs Credits:** Comparable speed, but anyone can participate in Credits.

### 33. Bittensor (`TAO`)
- **Advantages:** A market for decentralised machine-learning work. A 21 M cap and halvings, like Bitcoin.
- **Disadvantages:** Hard to measure the quality of the AI work. Subnet incentives can be gamed.
- **vs Credits:** Both reward useful compute. Credits rewards verifiable compute and proving, and could learn from Bittensor's incentive problems.

### 34. Shiba Inu (`SHIB`)
- **Advantages:** A large community. An Ethereum layer 2 (Shibarium).
- **Disadvantages:** A memecoin whose value rests on sentiment. A huge supply.
- **vs Credits:** Not directly comparable: a community token without a separate use.

### 35. Cronos (`CRO`)
- **Advantages:** Crypto.com's ecosystem token and chain, with the exchange's users behind it.
- **Disadvantages:** Value tied to one company. A large supply reissue in 2025 hurt trust.
- **vs Credits:** A corporate token versus an issuer-less currency.

### 36. OKB (`OKB`)
- **Advantages:** OKX's exchange token, with a fixed supply after a 2025 burn, and its X Layer chain.
- **Disadvantages:** Single-company risk.
- **vs Credits:** Not directly comparable.

### 37. MemeCore (`M`)
- **Advantages:** A layer 1 built for memecoins ("Proof of Meme").
- **Disadvantages:** Extreme volatility (a reported 75% drop), concentrated supply and speculative use.
- **vs Credits:** Not directly comparable; included because of its market cap.

### 38. Quant (`QNT`)
- **Advantages:** Enterprise software (Overledger) that connects ledgers, aimed at banks and central bank digital currency pilots.
- **Disadvantages:** Closed-source core. The token's link to the software's revenue is indirect.
- **vs Credits:** Institutional interoperability. Credits' route to other chains is atomic swaps instead.

### 39. PAX Gold (`PAXG`)
- **Advantages:** One token per ounce of London Good Delivery gold, issued by Paxos under New York regulation.
- **Disadvantages:** Custodial.
- **vs Credits:** As for Tether Gold.

### 40. United Stables (`U`)
- **Advantages:** A newer stablecoin (launched December 2025) aiming to consolidate fragmented stablecoin liquidity, with fintech partnerships.
- **Disadvantages:** Short track record. Limited independent information, which we didn't verify in depth.
- **vs Credits:** Included by market cap.

### 41. USDD (`USDD`)
- **Advantages:** The TRON ecosystem's stablecoin, used across TRON DeFi.
- **Disadvantages:** A history of losing its peg and of questions over its collateral.
- **vs Credits:** A warning for any algorithmic or semi-algorithmic stability design.

### 42. Aave (`AAVE`)
- **Advantages:** Governance token of the largest lending protocol, with deep, battle-tested markets on many chains.
- **Disadvantages:** Smart-contract and oracle risk. Liquidation cascades in crashes.
- **vs Credits:** Credits has no lending market. See the protocol comparison.

### 43. Pepe (`PEPE`)
- **Advantages:** Brand recognition.
- **Disadvantages:** A pure memecoin.
- **vs Credits:** Not directly comparable.

### 44. Aster (`ASTER`)
- **Advantages:** A fast-growing perpetual-futures exchange on BNB Chain and other chains.
- **Disadvantages:** Derivatives regulation risk. Disputed trading-volume figures. Concentrated ownership.
- **vs Credits:** Not directly comparable: it is a trading venue rather than a currency.

### 45. Ondo (`ONDO`)
- **Advantages:** A leader in tokenised US Treasuries and stocks, working with large asset managers.
- **Disadvantages:** Relies on regulated custodians and securities law. Access is restricted by country.
- **vs Credits:** Tokenised real-world assets are a separate market. Credits' native assets could host them only if an issuer took on the compliance.

### 46. Ethena (`ENA`)
- **Advantages:** Governance token of Ethena, with fast USDe growth.
- **Disadvantages:** Its value depends on USDe's yield and peg holding.
- **vs Credits:** As for USDe.

### 47. Mantle (`MNT`)
- **Advantages:** An Ethereum layer 2 with a large treasury, and an exchange (Bybit) behind it.
- **Disadvantages:** Treasury-driven, with centralised sequencing.
- **vs Credits:** Not directly comparable.

### 48. Venice Token (`VVV`)
- **Advantages:** Access to a privacy-focused AI service; staking buys inference capacity.
- **Disadvantages:** Value tied to one product.
- **vs Credits:** Interesting as a model of tokens that buy compute. Credits pays people for compute instead.

### 49. JUST (`JST`)
- **Advantages:** The TRON ecosystem's DeFi token (JustLend and stablecoin infrastructure).
- **Disadvantages:** Tied to TRON's founder and ecosystem.
- **vs Credits:** Not directly comparable.

### 50. Pieverse (`PIEVERSE`)
- **Advantages:** Payments and "agentic neobank" infrastructure for AI agents; it raised $10 M in 2025.
- **Disadvantages:** Very new, with limited independent information. We couldn't confirm details beyond press coverage.
- **vs Credits:** Included by market cap. Machine-to-machine payments are a use case Credits' sub-second, low-fee transfers suit; `xcr-gateway` has HTTP 402 payments for agents, including metered payments for streamed responses.

---

## 5. What this means for Credits

**Where Credits is genuinely different (by design):**

1. **Post-quantum accounts from day one.** None of the top 50 has this for ordinary accounts by default. Bitcoin and Ethereum need multi-year migrations, and coins with exposed public keys may never fully migrate.
2. **Speed with participation open to laptops.** Solana, Sui, Avalanche and Hedera are as fast but need servers or permissioned nodes. Credits aims for sub-second finality with ordinary computers taking part.
3. **Privacy that stays listable.** Monero and Zcash show the demand for privacy, and their delistings show the cost. Credits' private stealth addresses and shielded pool, plus transparent public Pockets for exchanges, are its answer. A lawyer has to confirm it works under AMLR (see [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md)).
4. **A fair launch and no issuer.** Most of the top 50 have a company, foundation or insiders holding large supply.

**Where Credits is behind, honestly:**

1. **No market, no liquidity, no listings and no users yet.**
2. **No independent audit** of its self-written cryptography, STARK system or shielded pool.
3. **Bigger transactions.** A post-quantum signature is about 3.4–5.4 KB, versus about 250 bytes for a Bitcoin transaction, so bandwidth per payment is higher.
4. **No general-purpose smart contracts,** so it can't host arbitrary DeFi the way Ethereum or Solana can.
5. **Distribution.** Telegram (GRAM), PayPal (PYUSD) and the exchanges (BNB, OKB, CRO) show that being built into products people already use often matters more than technology.

**The opportunity.** Stablecoins are the market's biggest use and are controlled by issuers. Privacy coins are in demand but face delisting. Most large chains will spend years migrating to post-quantum cryptography. A fast, private, quantum-resistant bearer currency that swaps directly with these assets, without becoming an exchange or custodian, fills a gap none of the 50 fills. [BITCOIN_ETHEREUM_XRP.md](BITCOIN_ETHEREUM_XRP.md) sets out how.

---

## Sources

- CoinMarketCap historical snapshot, 20 November 2026: <https://coinmarketcap.com/historical/20261120/>
- cv.cm top 100 by market cap, 29 November 2026: <https://cv.cm/en/rankings/crypto-market-cap/>
- Total market cap and late-November prices: <https://wisevoter.com/world/2026/11/28/crypto-market-cap-falls-2-06-trillion>, <https://www.altcoinbuzz.io/crypto-market-cap-falls-2-4-to-2-06t-as-bitcoin-sheds-3-3>
- Toncoin renamed Gram: <https://coinmarketcap.com/academy/article/toncoin-rebrands-to-gram>
- MemeCore, United Stables and Pieverse: <https://oakresearch.io/en/assets/coins/memecore/vs/united-stables>, <https://cryptobriefing.com/markets/memecore/>
- Ripple charter, RLUSD and XRP ETFs: <https://www.bankingdive.com/news/ripple-occ-charter-bny-robinhood-partnerships-garlinghouse-alderoty/872896/>, <https://www.jakeclaver.com/xrp-statistics/>
- FATF 2026 targeted update on stablecoins and illicit use: <https://www.fatf-gafi.org/en/publications/Fatfrecommendations/targeted-updated-virtualassets-vasps-2026.html>
- Bitcoin BIP-360 status: <https://www.quanchain.ai/guides/bitcoin-bip-360-p2qrh-quantum-resistance>, <https://shattered.io/bitcoin-quantum-risk-bip-360-2026/>
- Ethereum post-quantum roadmap: <https://pq.ethereum.org/>, <https://www.coindesk.com/tech/2026/03/25/ethereum-foundation-prepares-for-quantum-threat-with-new-cryptography-roadmap>
- Credits' issuance: `crates/xcr-ponc/src/lib.rs` (`INITIAL_EPOCH_EMISSION_BITS`, `TAIL_EPOCH_EMISSION_BITS`) and `crates/xcr-ponc/src/epoch_dag.rs` (`phase1_epoch_emission`)

Descriptions of individual coins draw on public project documentation and general knowledge as of 2026, checked against the sources above where they apply. Verify current details before relying on them.
