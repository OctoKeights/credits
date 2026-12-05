<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) privacy and compliance specification

**Version:** 0.4 (December 2026) · **Crates:** `xcr-crypto`, `xcr-zk`, `xcr-stark`, `xcr-sdk`, `xcr-wallet`

This specification describes how Credits keeps everyday payments private, and how users can still show a regulated merchant or institution what it needs to know without giving anyone standing access to their finances.

---

## 1. The principle: everyday privacy that works with commerce

Cash has two qualities people value:

1. **Direct ownership.** Money in your wallet is under your control.
2. **Everyday confidentiality.** Buying something doesn't publish your savings or your history.

Regulated merchants, employers and institutions, for their part, often need assurance that a payment isn't from stolen or sanctioned funds. Credits serves both:

- **The base layer offers private payments** (stealth addresses, section 2, and a shielded pool, section 3) and has no `freeze()` or `blacklist()` keys.
- **Users prove what's needed, when it's needed.** A Proof of Innocence (section 4) shows that funds come from a published set of clean deposits, without revealing balances, counterparties or identity. Viewing keys let a user show an auditor their history, by choice.

The regulatory side of this is covered in [FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md).

---

## 2. Base-layer privacy

**Private by default (active where the pool takes deposits).** Private-by-default payments start where the shielded pool takes deposits: on Mainnet when the pool opens (section 3), not at launch, and they do not hold the launch back; on the practice network and development networks now. Every ordinary payment hides its sender, recipient and amount by default, and only the user can open their own payments to an auditor, tax agent or authority, through viewing keys and per-payment receipts they choose to share. Where the pool does not take deposits yet, an ordinary payment (`FastTransfer`) shows its sender and amount, a stealth address hides only the recipient, and the wallet says so in one line before it pays (`xcr_wallet::private_default`). How it works:

- **Private by default from pool activation** (decided by Sam on 2026-12-04). Shielded-pool deposits stay closed at Mainnet launch and open by a signed epoch activation after an external audit of `xcr-stark`. Ordinary payments become private by default from then on; private payments do not block the Mainnet launch, and until the pool opens an ordinary payment is a public Pocket payment.

- **Every ordinary payment is a pool spend.** The wallet pays from its shielded notes (section 3). The spend is final in one round trip, about 150–250 ms after it is sent, when the committee certifies its nullifiers, and settles into the note tree when the epoch is sealed ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.3.1). Making the proof comes first, on the device (below).
- **Public Pockets stay** for mining rewards, exchanges and anyone who chooses public payments. A public send is an explicit choice in the wallet and the CLI (`--public`), never a silent fallback: a payment to a public address without `--public` is refused with a line asking for the payee's private address (`address/shielded:`, from `xcr-cli pool-keys`), `--public` to a private address is refused too, and a wallet whose shielded notes cannot cover a payment says so and offers to shield first (`xcr-cli pool-shield`).
- **Money enters the pool from a Pocket.** Mining rewards arrive in the miner's Pocket. The wallet moves them into the pool (a deposit, a contract operation charged to the Pocket's daily limit and confirmed at the next seal) up to a private balance the user sets, by default the Pocket's daily limit. Money above it stays in the Pocket, under the Pocket's daily limit and its Safety Vault rescue, so the protection the daily limit gives against a stolen key still covers most of a large balance. On Mainnet deposits open only after the external audit of `xcr-stark` (section 3), so this design cannot be the default there before then. *When* the wallet shields is the reading this section implies, written down on 2026-12-04: each time it contacts a node to check its balance or to make a private payment, and only while deposits are open at that node's epoch, it makes one deposit of the gap up to the target, no more than the Pocket holds or its daily limit allows, and none when that is not more than the fee. A public payment does not shield first, since it pays from the Pocket. The target is a wallet setting kept beside the wallet (`xcr-cli pool-target --amount <XCR>`), and a target of 0 turns auto-shield off.
- **Fees.** A pool spend pays the network minimum fee from inside the pool. The three free transfers a day belong to a Pocket and do not apply to pool spends, which name no account to count them against.
- **Proving on phones.** A one- or two-note spend proof takes about 1.3 s on the reference desktop (`xcr-stark`, release build); on a phone it is expected to take a few seconds. It is made before sending and is not part of the confirmation time. A wallet keeps its notes consolidated so that a payment needs at most two of them.
- **How a recipient confirms receipt.** The recipient's wallet asks a node for the spend's status (`GetPoolSpendStatus`, by the transaction id from the sender's receipt, section 5.1), which answers with the spend's certificate epoch and encrypted outputs once it is final. The wallet decrypts its output with its incoming viewing key and shows the payment as received (`xcr-cli pool-status --to <TX_ID>`). The note can be spent once the next seal has placed it in the tree.
- **Disclosure is the user's choice, and only theirs.** No node, validator or issuer holds a key that opens a payment. A user can give an auditor, tax agent or authority their incoming viewing key (`xcrivk1_`, every payment received) or full viewing key (`xcrfvk1_`, every payment received and sent, so the balance and history), exported from the wallet (`xcr-cli pool-keys`), and the auditor scans the pool with it (`xcr-cli pool-audit`). To show one payment and nothing else, the user shares that payment's receipt (section 5.1). Neither a viewing key nor a receipt can spend.

### 2.1 Stealth addresses (`address/private:`)
A recipient publishes a reusable stealth address made of three parts: an X25519 scan key, an ML-KEM-768 scan key, and the commitment to a hybrid (Schnorr + ML-DSA-65) spend key. To pay it:

1. **Shared secret.** The sender makes an ephemeral X25519 key pair **and** an ML-KEM-768 encapsulation to the recipient. Both shared secrets go into one combined secret $s$, bound to the ephemeral key, the ciphertext and the spend commitment.
2. **What $s$ produces:**
   - **A one-byte view tag,** a quick first check on each payment. The wallet has to recover $s$ before it can check the tag, which costs one ML-KEM decapsulation (about 80 µs) per payment. A cheaper pre-filter from the X25519 half alone would leak a little to a quantum attacker, so it isn't used. Instead, wallets check payments on every core and skip the ones they've already ruled out.
   - **A one-time address,** which can't be linked to the recipient or to other payments to them, even by a quantum attacker who breaks X25519.
   - **The key for an optional encrypted memo.**
3. **Claiming.** The recipient claims with a hybrid signature, so the sender, who knows $s$, still can't take the funds back.

A full address is 1,248 bytes. Wallets can instead share a **short code** (`xcrsid1_…`): the payer's wallet fetches the full address from the network and checks it against the code's hash, so a dishonest node can't redirect the payment.

### 2.2 Pedersen commitments and 672-byte Bulletproofs
Each payment commits to its amount with a Pedersen commitment on Curve25519 ($-x^2 + y^2 = 1 + d x^2 y^2 \bmod 2^{255}-19$, subgroup order $\ell$):

$$C(v, \gamma) = v \cdot B + \gamma \cdot H$$

Here $H = 8 \cdot \text{HashToCurve}(\text{"XCR.PEDERSEN.H.V1"})$, which has no known discrete logarithm relative to $B$.

1. **Range proofs** (`BulletproofRange64`). A logarithmic Bulletproof shows $v \in [0, 2^{64})$ in **672 bytes**, using six inner-product folding rounds $(L_j, R_j)_{j=1..6}$.
2. **Balance** (`ConfidentialTransferProof`). Validators check that value is conserved directly on the commitments, with a Schnorr proof on $H$:

$$\sum C_{\text{in}} - \sum C_{\text{out}} - \text{fee} \cdot B = r_{\text{excess}} \cdot H$$

An ordinary fast-path payment (`FastTransfer`) names its sender and shows its amount in clear; its stealth address hides the recipient. Hiding sender, recipient and amount together is what the shielded pool is for.

For such a payment the ledger moves the amount shown in clear, with checked 64-bit arithmetic, and that is what keeps it from creating money. The payment also carries a commitment and a 672-byte range proof: the node decodes both strictly (canonical scalars below $\ell$, canonical points in the prime-order subgroup, exactly 672 bytes), the proof's challenges hash the commitment, and the signed transaction commits to the commitment's hash. Nothing yet checks that the commitment opens to the amount shown in clear, so for a `FastTransfer` the range proof shows only that *some* committed value is below $2^{64}$, not that the payment's amount is. Binding the two needs a change to the payment format and is left to a later release.

---

## 3. The shielded pool (`xcr-stark`)
For users who want sender, recipient and amount all hidden, with protection that survives quantum computers:

- **Notes.** Each note is a hash commitment to its owner, value and randomness, held in a depth-32 Merkle tree built with the RPO hash. Spending reveals only a **nullifier**, bound to the note and its position in the tree.
- **The spend proof.** One zero-knowledge STARK proves, for up to two inputs and two outputs:
  - that the spender owns each input;
  - that each input is in the tree;
  - that each nullifier is correct;
  - that each output's value is below $2^{60}$;
  - and that inputs minus outputs equals the public amount entering or leaving the pool.
  The proof is bound to the rest of the transaction, so it is also the spend authorisation, and no public key is revealed.
- **Encrypted notes.** Each output's contents are encrypted to its recipient with ML-KEM-768.
- **Viewing keys.**
  - The **incoming viewing key** (`xcrivk1_`) finds and decrypts every note sent to a wallet.
  - The **full viewing key** (`xcrfvk1_`) also recognises the wallet's own spends, so an auditor can check its whole balance and history.
  - Neither key can spend.
- **Scanning.** A wallet trial-decrypts each note with its incoming viewing key, on every core, so no node learns which notes are the wallet's. It keeps an encrypted cache of what it has scanned, so later scans fetch only new notes.
- **Turnstile.** The pool's public balance limits every withdrawal, so even a forged proof couldn't take out more than went in. The balance is an exact count of bits in the ledger and in its state root, so every node holds the same figure and checks it when it applies the seal that runs the transaction. A deposit adds exactly its amount; a withdrawal, an estate sweep and the fee each take theirs out; arithmetic is checked, never wrapped. The ledger checks again that no pool record creates money, when the record is written and when the log is replayed at start-up, and a node catching up adopts the pool total only inside a state root the committee certified.

- **Fast confirmation (active).** On networks whose rules have `fast_pool_spends` (development networks, Mainnet from genesis, the practice network from epoch 1,000,000), a spend that moves money only inside the pool, or out of it to a Pocket, is final when the committee certifies its nullifiers in one round trip, and settles at the epoch's seal, which must list every spend the committee voted for ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.3.1). Deposits into the pool stay contract operations, confirmed at the seal.

**Closed on Mainnet until audited (decided December 2026).** The pool works on the practice network and has no deposit cap there. `xcr-stark` was written from scratch and has **not yet been externally audited**, so on Mainnet the pool stays closed at launch: the rule `shielded_pool_deposits` is off in Mainnet's genesis rules (`crates/xcr-consensus/src/rules.rs`), so the pool accepts no deposits, and with no deposits there are no notes to spend. It opens when a signed release adds a rule entry that turns the rule on at an announced epoch, through the signalled-upgrade process ([UPGRADES.md](UPGRADES.md) §3), after an external audit of the zero-knowledge code. Spending and withdrawing notes that exist are never gated by the rule, so nobody's notes can be shut in. Until then no Mainnet savings depend on the pool, and a fix to it puts no user's money at risk. Stealth payments (section 2.1) work from day one. Every node refuses a deposit under the closed rule, with the reason "shielded deposits open after the external audit" (`crates/xcr-ops/src/pq_pool.rs`), and `xcr-cli pool-shield` says the same on Mainnet before proving anything. The practice network and local development networks keep deposits open, so the pool stays exercised. Once deposits open there is no deposit cap; the Pocket daily limit still bounds what one Pocket can move in a day.

---

## 4. Proofs of Innocence (Privacy Pools)

When paying a regulated merchant, payroll provider or institution:

1. **Clean sets, published at the edge.** Compliance groups, security researchers or regional institutions publish Merkle roots $R_{\text{clean}}$ of pool notes they consider clean: deposits they have checked, excluding known theft or ransomware proceeds, and, carried forward (item 6), the outputs of payments whose inputs all proved clean against their set. A leaf names a note at its place in the pool: $H(\mathit{cm}, \mathit{position})$, so another note that happens to share the commitment, at another position, is not clean. A publisher keeps every root it has published, and a proof against any of them counts. Validators stay neutral: only the receiving party, and the publisher when it carries proofs forward, check a root.
2. **The proof.** **Zero-knowledge proof** (`xcr_stark::CleanOriginProof`), active for shielded-pool payments. For each note a payment spends, the payer's wallet proves in a STARK that it holds the note, that the note at its pool position is a leaf of $R_{\text{clean}}$, and that the same note at the same position opens the payment's public spend nullifier. Each proof is also bound to the payment's transaction id. The wallet (`xcr-wallet`, `build_innocent_payment`) spends only notes from the clean set, never merges notes first, and hands the recipient the payment and its proofs (`xcr_stark::pool_innocence::PoolInnocence`, about 68 KB per spent note) without submitting it (`xcr-cli pool-pay-clean`).
3. **What the recipient checks.** The recipient's wallet (`accept_innocent_payment`; `xcr-cli pool-accept-clean`) checks that there is one proof per spent note, each naming that note's nullifier and this transaction, against a clean set it accepts, and that the payment's own spend proof and every clean-origin proof verify. Only then does it submit the payment, and it accepts the funds only if the network accepts this very transaction (a node that already holds it says so, which counts). So:
   - a proof about a clean note can't vouch for a payment that spends another note;
   - a proof can't be moved to another transaction;
   - a clean note vouches for one payment only, because its nullifier can be spent once;
   - a payer can't show the recipient one payment and settle another, because the shown payment is the one submitted.
4. **What the recipient learns.** The clean-set root, the spend nullifiers (already public in the transaction), one exclusion nullifier per note and the proofs. It learns no Merkle path, leaf, leaf position, note commitment, value or owner. Validators never see or check the proof.
5. **Public payments.** A payment from a public Pocket spends no note, and its source is public, so it carries no Proof of Innocence. The earlier membership proof that the SDK attached to fast-path payments was not bound to the funds being spent and revealed the leaf, so it has been removed.
6. **Carry-forward.** Active. Proofs carry forward to a payment's outputs, so received money and change can prove clean again. A payment's outputs (the recipient's note and the payer's change) are new notes in no clean set. Either party sends the payment and its proofs to the set's publisher (`xcr-wallet`, `admit_innocent_payment`; `xcr-cli pool-carry-forward`), which adds the outputs to its set only when:
   - every note the payment spends carries a valid proof against a root this publisher has published (a proof against another set, or one that leaves a spent note uncovered, adds nothing);
   - every proof is bound to this payment (a proof replayed from another payment adds nothing);
   - the network has accepted this very payment;
   - each output commitment appears exactly once in the pool, so its position is unambiguous.

   The publisher then adds $H(\mathit{cm}, \mathit{position})$ for each output. A payment it has already carried forward adds nothing the second time. The publisher learns only what is already public (the payment, its nullifiers and output commitments, and where those outputs sit in the pool) and the zero-knowledge proofs. It does not learn which of its leaves was spent, the amounts or the owners. No consensus change is involved.

---

## 5. Encrypted ISO 20022 receipts (optional)

For receipts, invoices, payroll and accounting, a payment can carry an end-to-end encrypted `Iso20022Memo`:

| Field | Contents |
| :--- | :--- |
| `message_id` | A receipt or settlement reference (for example, a `pacs.008` or `remt.001` identifier) |
| `purpose_code` | A four-letter ISO 20022 purpose code (`GDDS` goods, `SALA` salary, `SUPP` supplier) |
| `jurisdiction` | An optional ISO 3166 region code for the merchant's accounts |
| `invoice_ref` | An order or invoice reference |
| `tax_amount` | The VAT or GST included, in XCR |

The receipt is encrypted with a key shared by the sender and recipient (`XCR.ISO20022.ENC.V1`), so only they can read it. A user can export a per-receipt view key to share one receipt with an accountant or auditor.

### 5.1 Receipts sent wallet to shop (`xcrreceipt1_`)

A wallet can also hand a shop or exchange a fuller receipt after paying (`xcr_sdk::payment_receipts`). It is sealed to the recipient's private address: a fresh hybrid X25519 + ML-KEM-768 encapsulation, exactly as for a private payment, keys ChaCha20-Poly1305 (`XCR.RECEIPT.KEY.V1`). Only the holder of that address's scanning key can open it, and it never touches a node. It carries:

| Part | Contents |
| :--- | :--- |
| Payment evidence | For a private payment, the transfer exactly as signed and the output it paid: the shop recomputes the transaction id, checks the output opens with its own scanning key, and asks a node that the transaction is final. For a transfer to a public pocket, its transaction id, sender and amount, which the exchange matches to the deposit. |
| Invoice and ISO 20022 fields | The invoice reference and, optionally, an `Iso20022Memo` |
| Travel rule | Optional IVMS101 originator and beneficiary details and both exchanges' names; exported as IVMS101 JSON |
| Return address | Optional: a one-time private output the customer's wallet made out to itself, with a sealed note |

**Private refunds.** The return address is a complete stealth output (one-time address, ephemeral keys, KEM ciphertext, view tag) that the customer's wallet derived to its own private address. A shop refunds by paying that output and announcing it with the customer's pre-sealed note. The customer's ordinary scan finds it, and on chain it looks like any other private payment. The shop never learns an address the customer uses again. One refund per return address.

**Kept private:** the receipt's contents from everyone but the recipient; the customer's long-term addresses from the shop.

---

## 6. Private proof of reserves

A business holding customers' XCR can prove it holds at least what it owes them without showing what it owes or to whom (`xcr_sdk::reserves`).

1. **Liabilities.** Each customer balance `b_i` becomes a Pedersen commitment `C_i = b_i·B + r_i·H` with a 64-bit Bulletproof that `b_i ∈ [0, 2^64)`, so no entry can be negative and cancel out a real debt. A leaf names its customer only by a salted tag (`XCR.RESERVES.CUSTOMER.V1`). Leaves are shuffled, may be padded with zero balances to hide the customer count, and form a Merkle sum tree: each node hashes its children and their summed commitment (`XCR.RESERVES.NODE.V1`), and the root binds the leaf count (`XCR.RESERVES.ROOT.V1`). The root commitment `C_L = Σ C_i` commits to the total owed, `L`.
2. **Assets.** Each public pocket counted signs an ownership proof (`xcrown1_`, hybrid Schnorr + ML-DSA-65) over a challenge naming the report, the liability root and the asset total `A`, so a proof can't be reused in another report. Pocket balances are public.
3. **Surplus.** A Bulletproof over `A·B − C_L`, which commits to `A − L` with blinding `−Σ r_i`, shows `A ≥ L`.

A verifier checks every range proof (batched), rebuilds the tree, checks each ownership proof against the challenge, reads each pocket's balance from a node (it must still hold at least what was counted), and checks the surplus proof.

Each customer receives an entry (`xcrreserve1_`) opening their own leaf, and checks it against what they know themselves: their customer id at the business and the least they are owed (`check_entry`). The leaf's tag is recomputed from the id the customer supplies, not one written in the entry, the leaf's commitment must open to the entry's balance, and that balance must be at least what the customer expects. An entry made for another customer, or one that counts less, is refused, so one leaf can't be handed to many customers. The verifier also refuses a report in which a customer tag or a pocket appears twice.

- **Kept private:** every customer's balance and identity, and the total owed (so also the surplus).
- **Shown:** the pockets counted and their balances (public on chain anyway), and the number of leaves (padding can blur it).
- **Limits:** a report is a snapshot. A verifier sees today's balances, so funds moved out afterwards are caught, but funds borrowed for the moment of the check are not. Customers who never check their entry give no assurance that their own balance was included. A business could omit liabilities it owes to people who don't check.
