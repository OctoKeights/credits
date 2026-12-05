<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) and financial regulation

**Version:** 0.2 (November 2026; Credits status checked against the code on 4 December 2026) · **Status:** working notes, not legal advice

This document looks at the financial rules a payment network like Credits is likely to meet, and at how to work with them without giving up what Credits is for: bearer ownership, everyday privacy, a fair launch, and no one who can freeze or take a user's money.

It is a map for planning and for conversations with lawyers, not a legal opinion. It reflects the rules as they stood in late November 2026. Several are still changing, so please check the current position before relying on any of it, and take advice from a lawyer who works on crypto-assets before mainnet.

For the hacks, frauds and collapses that produced most of these rules, see [HARD_LESSONS.md](HARD_LESSONS.md).

---

## 1. The principle

Nearly every financial rule applies to a **person or business in the middle of a payment**: someone who holds customers' money, exchanges currencies for customers, or runs a payment service. Software that people run for themselves, to hold their own money, is generally not the target.

So Credits keeps three lines:

1. **The protocol stays neutral.** Layer 1 has no freeze, blacklist or seizure keys, and no compliance logic. Compliance lives at the edges, with the exchanges, merchants and services that the rules actually apply to.
2. **Disclosure is the user's choice.** When a user needs to show something (that they own an address, where funds came from, what they owe in tax), the wallet lets them **prove** it. Nobody else gets standing access.
3. **The project never holds or coordinates anyone's money.** No project custody, no project-run escrow arbiter, no project-run mixer, no cut of fees.

Any proposed compliance feature can be checked against three questions:

| Question | Better answer |
| :--- | :--- |
| Does it live in the protocol or at the edge? | At the edge |
| Does it give someone else access, or let the user prove something? | Let the user prove something |
| Does it make the project hold or coordinate anyone's money? | No |

A feature that passes all three can be added without weakening Credits.

---

## 2. Hurdles and responses

Each item lists the rule, why it matters to Credits, and the response. Status is one of **Built**, **Planned** or **Policy** (a rule the project follows rather than code).

### 2.1 EU ban on "anonymity-enhancing" coins

- **The rule.** The EU Anti-Money Laundering Regulation (AMLR) applies from **10 July 2027**. It bars regulated exchanges and custodians (crypto-asset service providers, CASPs) from handling anonymity-enhancing coins. Exchanges began delisting Monero and Zcash in Europe well before that date.
- **Why it matters.** Mainnet launches on 1 January 2027 (or earlier if the network is ready), before this rule applies. If Credits is classed as an anonymity-enhancing coin, EU users lose regulated ways to buy and sell it.
- **Response.**
  - Credits has **public pocket addresses** (`address:…`) alongside private stealth addresses (`address/private:…`). Exchanges only ever need to deposit to, and withdraw from, public pockets. Other users can keep paying to stealth addresses or through the shielded pool. *(Built)*
  - Publish an **exchange integration guide** that sets out a public-pockets-only deposit and withdrawal flow, the ownership proof (2.2) and the travel-rule data (2.2). *(Planned)*
  - Whether "privacy by default, transparent at regulated exchanges" is enough under AMLR was not settled in mid-2026. It depends on how the EU's new AML authority (AMLA) and national regulators read the rule. **This is the first question for a lawyer.**

### 2.2 The travel rule and self-hosted wallets

- **The rule.** FATF Recommendation 16, and in the EU the Transfer of Funds Regulation (applied from 30 December 2024), require exchanges to send sender and recipient information with transfers. When an EU exchange sends more than €1,000 to or from a **self-hosted wallet**, it must check that its customer owns or controls that wallet.
- **Why it matters.** Every Credits wallet is self-hosted. If owning a wallet is hard to prove, exchanges either refuse withdrawals or ask for screenshots and other weak evidence.
- **Response.**
  - **Address ownership proof.** The exchange shows the user a challenge. The wallet signs the challenge with the pocket key and gives back an `xcrown1_` proof. The exchange checks it offline, with no node, and learns only that this person controls this address. The proof uses the account's hybrid Schnorr + ML-DSA-65 key and embeds its key bundle, so it can be checked from the address alone, and it stays sound against quantum attacks. The signed message is domain-separated (`XCR.ADDRESS_OWNERSHIP.V2`) and names the network and its genesis, so a proof can never be replayed as a transaction, and a practice-network proof never checks as a mainnet one. *(Built: `xcr_sdk::ownership`, `xcr-cli prove-address` / `verify-address-proof`, Credits Desktop and Credits Mobile)*
  - **Travel-rule data in receipts.** The end-to-end encrypted receipts can carry the standard IVMS101 originator and beneficiary fields: name, account, address, national id, date and place of birth, customer number, and both exchanges. The wallet checks the originator is identifiable as FATF Recommendation 16 requires before paying, and the exchange exports the fields as IVMS101 JSON. The receipt is sealed to the exchange's private address with the same hybrid X25519 + ML-KEM exchange private payments use, and goes wallet to exchange (posted to the `receipt=` address in its deposit link, or copied by hand), never on-chain. It also carries evidence of the payment, so an exchange can match it to the deposit. An exchange's deposit link asks for the fields with `tr=1`; the wallet refuses to pay that link without them. *(Built: `xcr_sdk::payment_receipts`, `xcr-cli pay-with-receipt` / `receipt-accept`, `xcr-gateway` `/api/receipt`, Credits Desktop and Credits Mobile)*
  - **Proof of reserves without exposing customers.** An exchange or shop that holds customers' XCR publishes a report proving its pockets hold at least what it owes. Each customer balance is a Pedersen commitment with a Bulletproof range proof, summed in a Merkle sum tree; the pockets sign an ownership proof over the tree's root; and a final range proof shows assets minus liabilities is not negative. Neither the total owed nor any balance or customer is revealed, and each customer checks their own entry. Credits itself holds nothing: this is a tool for the businesses that do. *(Built: `xcr_sdk::reserves`, `xcr-cli reserves-build` / `reserves-verify`, `xcr-gateway` `/api/reserves`, the reserves check in both apps)*

### 2.3 Developer liability for non-custodial tools

- **The rule.** US regulators have long said that software which never takes custody of funds is not money transmission (FinCEN guidance, 2019). In 2025, though, the Tornado Cash developer was convicted of conspiring to operate an unlicensed money-transmitting business, and the Samourai Wallet founders pleaded guilty to the same charge. US prosecutors also said in 2025 that they would not pursue developers of truly decentralised, non-custodial software who lacked criminal intent. The line still depends on the facts. In 2026 the Justice Department sought a retrial on the remaining Tornado Cash counts. The Blockchain Regulatory Certainty Act, which would confirm that non-custodial developers aren't money transmitters, was introduced in January 2026 and hasn't passed. The CLARITY Act, the wider market-structure bill, failed a Senate procedural vote on 15 September 2026 and lapses with this Congress.
- **Why it matters.** This is the most personal risk: it falls on the people who write and run the project, not on the network.
- **Response.**
  - **Never hold keys or money.** Fees split 70% to workers, 15% to the on-chain Security Endurance Pool and 15% burned. None goes to the project, and that stays true. *(Built, Policy)*
  - **Keep project infrastructure replaceable.** Seed nodes (`MAINNET_SEED_NODES`), `xcr-gateway` and the explorer must all be things anyone can run. The apps must keep working when the project's own servers are gone. Before Mainnet, check how much of the first committee runs on the project's own machines, and encourage independent operators to join. *(Policy)*
  - **Describe privacy as everyday privacy**, like cash or a closed bank statement. Never market it as a way around the law. *(Policy)*

### 2.4 Peer-to-peer fiat escrow

- **The rule.** Whoever holds a key that can move a user's funds in a dispute starts to look like a custodian or money transmitter.
- **Why it matters.** The `2-of-3` CredScript fiat escrow needs a third key-holder to settle disputes. If the project holds that key, or appoints who does, the project is in the middle of the payment. Centralised peer-to-peer platforms that did this were eventually regulated or shut down.
- **Response.** The two traders choose any arbiter they both accept. The project ships no default arbiter and runs none. *(Policy)*

### 2.5 Sanctions

- **The rule.** Sanctions law (for example OFAC in the US, and EU and UK lists) bars dealing with listed people and addresses. Exchanges and many merchants must screen.
- **Why it matters.** Credits has no freeze keys, so the protocol cannot block an address, and it should not try.
- **Response.**
  - **Optional screening at the edge.** Off-by-default screening in `xcr-gateway` against a list the merchant chooses. *(Planned)*
  - **Proofs of Innocence.** A payer proves their funds come from a published set of clean deposits without revealing their history (the Privacy Pools approach, which launched on Ethereum in 2025). For shielded-pool payments, wallets attach a zero-knowledge STARK proof bound to each note spent, and recipients verify it before accepting the payment. Clean sets can hold the outputs of payments whose inputs all proved clean, so received money and change can prove clean again. See [ZK_COMPLIANCE.md](ZK_COMPLIANCE.md), section 4. *(Built)*

### 2.6 Phase 2 purchasing-power stability

- **The rule.** Under the EU Markets in Crypto-Assets Regulation (MiCA), a token that keeps a stable value by referring to a basket of assets is an **asset-referenced token**, with heavy obligations on its issuer: authorisation, reserves and redemption rights. US stablecoin law (the GENIUS Act, 2025; the OCC's final rule followed in October 2026) covers tokens pegged to a single currency, so a basket fits it less clearly. It also requires issuers to be able to freeze tokens on lawful order, which an issuer-less design can't do.
- **Why it matters.** Phase 2's Reserve Vaults and the 9-Pillar Civilization Basket are the part of Credits most likely to be read as a regulated stable token.
- **Response.**
  - Keep the "no identifiable issuer" design. Users open their own over-collateralised vaults, and no company stands behind the value or offers redemption. MiCA largely excludes crypto-assets with no identifiable issuer, but how far that reaches is untested. *(Built in design)*
  - Get a legal opinion before Phase 2 unlocks. This is the area most likely to need design changes, but it is years away. *(Planned)*

### 2.7 Tax reporting

- **The rule.** The OECD Crypto-Asset Reporting Framework (CARF), the EU's DAC8 (from 1 January 2026) and US broker reporting on Form 1099-DA all require **exchanges and brokers** to report their customers' transactions. Wallets are not brokers. Users still owe tax: on mining rewards as income in most countries, and on gains when they sell or spend.
- **Why it matters.** Honest users need records. Without a wallet export, they rebuild them by hand, or give their history to a third-party tax service.
- **Response.** **Local tax export.** The wallet writes a CSV of its own activity (UTC date, type, signed XCR amount, reference, memo), built on the device from its encrypted history. Nothing is sent anywhere. Every wallet keeps that history in step with its balance (`xcr_sdk::PocketBook`). It records what the app does (sends, private payments received), and writes down any balance change those entries don't explain as an incoming payment or reward, or as a fee. So the history always adds up to the real balance, including money that arrived while the app was closed. Records start from when a wallet first runs this version, with one history per wallet and network. *(Built: `xcr-cli tax-export`, Credits Desktop Advanced → Tax Records, Credits Mobile Settings → Records)*

### 2.8 Data protection and the right to erasure

- **The rule.** The EU and UK GDPR, and similar laws elsewhere, give people a right to have personal data erased. Public blockchains cannot erase anything.
- **Why it matters.** Credits is in good shape: stealth addresses break the link between payments and identity, and receipts stay off-chain and encrypted. The weak spot is **`@name.xcr` handles**, which can hold a real name permanently on-chain.
- **Response.** Let owners release their handles, let the network free the handles of dead wallets, and store only the name-to-address link with nothing else about the person. A handle record holds the name, its owner's address and key, a stealth address and the epoch its current owner took it. A handle stays with its wallet until the owner releases it (`ReleaseHandle`, `xcr-cli handle-release`), and the network frees it only when that wallet has a zero balance and no signed activity for five years plus a 30-day grace period ([LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) item 9). A freed or released handle's record is removed from the ledger. *(Built: active on Mainnet from genesis and on the practice network from epoch 1,000,000.)*

### 2.9 Pressure through software updates

- **The rule.** Few rules address this directly, but authorities anywhere can push a developer to ship a change.
- **Why it matters.** If one key signs desktop and mobile releases, that key is the obvious place to apply pressure for a backdoor.
- **Response.**
  - Sign releases with a k-of-n hybrid multisig. Every desktop and node updater already refuses a release without a signature under one pinned quantum-safe key, and that key may be a `k`-of-`n` policy requiring up to six signatures (`xcr-release/src/release_authority.rs`, `xcr-cli release-policy`). The key is not yet pinned, and whether it will be a single signer or a policy is still to be decided. *(Built in code; pinning is an operator step, see [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md))*
  - Make builds reproducible, so anyone can check that a binary matches the source: done in December 2026 ([REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md)); independent builders' signed hashes are kept on the `build-attestations` branch, and keyholders sign only reproduced releases. Publishing release hashes in a public, append-only transparency log. *(Planned)*

  Together these turn "trust the developer" into "check it yourself", which protects both users and developers.

---

## 3. What already works in Credits' favour

- **24-hour Safety Vault with `emergency_cancel`:** genuine consumer protection against theft and scams.
- **Review screens before every money action:** the same "check before you pay" idea as UK confirmation-of-payee and authorised-push-payment fraud rules.
- **Viewing keys (`xcrivk1_`, `xcrfvk1_`):** users of the shielded pool can show their history to an auditor, accountant or court when they choose, with no backdoor for anyone else.
- **Fair launch:** no premine, no venture allocation and no token sale. Every Credit is earned. This keeps XCR as far as possible from being treated as a security. In 2025 US securities regulators said that protocol mining rewards are not securities transactions.
- **Post-quantum cryptography:** governments have set deadlines to retire RSA and elliptic-curve cryptography (NIST, roughly 2030–2035), so hybrid accounts and stealth addresses will read as foresight.

---

## 4. Questions for a lawyer before mainnet

1. Does AMLR's ban on anonymity-enhancing coins catch a coin that is private by default but has transparent public pockets for exchanges?
2. Does the project's operation of seed nodes, the gateway and the explorer create any licensing obligation in the jurisdictions where its developers live?
3. Which entity, if any, should publish the apps, and in which jurisdiction?
4. Is the Phase 2 basket mechanism an asset-referenced token under MiCA, given there is no issuer?
5. Does any default in the apps (a suggested arbiter, a default node, a featured exchange) put the project "in the middle" of users' payments?

Four more questions about cross-chain swaps with Bitcoin, Ethereum and XRP are in [BITCOIN_ETHEREUM_XRP.md](BITCOIN_ETHEREUM_XRP.md), section 5.5.

---

## 5. Key dates

| Date | Event |
| :--- | :--- |
| 30 Dec 2024 | MiCA and the EU Transfer of Funds Regulation (travel rule) fully apply |
| 1 Jan 2026 | EU DAC8 tax reporting begins |
| 16 Jul 2026 | FATF's targeted update brings DeFi into scope where a person has "control or sufficient influence" |
| 15 Sep 2026 | The US CLARITY Act fails a Senate procedural vote (49–50) |
| 30 Sep 2026 – 28 Feb 2027 | The UK FCA's authorisation window for crypto firms |
| 1 Jan 2027 | Official Credits Mainnet launch, 00:00 UTC (earlier if the network is ready) |
| 18 Jan 2027 | GENIUS Act standards apply to US payment stablecoin issuers |
| 2027 | First CARF exchanges of 2026 data between tax authorities |
| **10 Jul 2027** | **EU AMLR applies, including the ban on anonymity-enhancing coins** |
| 25 Oct 2027 | The UK's crypto-asset regime begins |
