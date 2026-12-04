<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) consensus specification

**Applies to:** `core-0.5.5` (December 2026) · **Crates:** `xcr-ponc`, `xcr-consensus`, `xcr-node`

This specification covers Proof of Network Compute (PoNC), the Epoch Share-DAG that pays participants, the committees that confirm payments, and how new XCR is issued.

The rules differ between networks in a few places. Where they do, this document names the value for Mainnet and for the practice network (`TestnetBeta`); both come from the rule tables in `crates/xcr-consensus/src/rules.rs`.

---

## 1. Goals

1. **A fair launch.** Supply starts at zero. Every unit is earned through verifiable participation, with no pre-allocated stake.
2. **Open, useful participation.** Ordinary CPUs earn steady rewards without joining pools. The share format also has a class for proving work on GPUs and servers (§2.2).
3. **Sub-second finality (about 150–250 ms).** Payment confirmation doesn't wait for 60-second epoch boundaries.
4. **Low, balanced fees.** Fees stay low (after three free transfers a day per account), while 30% of every fee is an immediate cost that discourages spam, and a reserve smooths security funding over years.

---

## 2. Layer A: Proof of Network Compute

PoNC separates **Sybil-resistant participation** from **real-time transaction ordering**. In each 60-second epoch $E_k$, nodes submit verifiable work. The share format defines four classes of work. Which of them a network accepts is set by its rule table:

| Work class | Mainnet at genesis | Practice network |
| :--- | :--- | :--- |
| CPU work (`CpuVm`, §2.1) | Accepted | Accepted |
| Proving (`RecursiveZkState`, §2.2) | Not accepted (`recursive_zk_fold_enabled: false`) | Accepted |
| Forwarding traffic (`EdgeRelay`, §2.3) | Not accepted | Not accepted |
| Earn-only CPU work (`EarnOnlyCpu`, §2.4) | Not accepted (retired) | Not accepted (retired) |

A class that Mainnet does not accept at genesis can be switched on only by a signalled upgrade ([UPGRADES.md](UPGRADES.md) §3). Earn-only work is retired on every network and has no switch (§2.4).

### 2.1 CPU work (`CpuVm`)
- **Hardware:** laptops, desktops and standard servers.
- **Scratchpad:** from the epoch seed $S_k \in \{0,1\}^{256}$ and the participant's worker address $A$ (its own address, or one derived from it and its reward address; see §3, item 5), the VM fills an array $M[0..W-1]$ of 64-bit words, sized for L2/L3 cache. A domain-separated SHA-256 hash (`XCR.PONC.SCRATCH.V2`) seeds the fill, and a multiply, rotate and XOR recurrence expands it. Mainnet uses 262,144 words (2 MiB) and 4,096 rounds; the practice network uses 4,096 words and 256 rounds ([FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md) §4.1).
- **Loop:** $R$ data-dependent rounds of 64-bit multiplication, rotate-and-XOR mixing, and pseudo-random read-modify-write access to the scratchpad. This suits general-purpose CPU caches and integer units.

### 2.2 Proving (`RecursiveZkState`)
- **Headless Linux servers** (`xcr-gpu-sys`, used by `xcr-node`): probes `libOpenCL.so.1` at run time (NVIDIA, AMD and Intel drivers, with no display server needed), behind a safe interface. Without a GPU, it falls back to the CPU. `xcr-node` itself forbids `unsafe` code.
- **Desktops** (`wgpu` in Credits Desktop): a WGSL compute shader on DirectX 12, Metal or Vulkan.
- **Only when needed:** the proof, an 8-round SHA-256 state fold (`execute_zk_fold_from_context`, `MIN_ZK_ZERO_BITS = 6`), runs only when the epoch has verified transactions (`verified_tx_count > 0`). Its weight (`canonical_zk_share_weight`) grows with the number of verified transactions, counted up to 10,000, and checking it costs eight SHA-256 compressions on any CPU.
- **Where it is accepted:** the practice network. Mainnet's genesis rules refuse this class (§2).

### 2.3 Forwarding traffic (`EdgeRelay`)
- **Status:** specified, being built; not active on any network. The share format has an `EdgeRelay` class that pays a node for forwarding other nodes' authenticated packets, but no network accepts it: such a share carries no work that another node can verify, so every node refuses it (`ShareError::EdgeRelayDisabled`, `crates/xcr-ponc/src/epoch_dag.rs`). Nodes forward traffic, but are not paid for it today; they earn through CPU work (§2.1).

**Specification.** This is the agreed design for paying nodes to forward traffic. It takes effect only when the code below is built and tested, and this section will then point to it. Values written as *proposed* are starting points to be confirmed by long-horizon simulation before activation.

1. **What earns.** A node earns forwarding credit only for packets it forwarded that the receiving peer acknowledges with a signed receipt, and only for traffic the sender had its own reason to send: its payments, votes, seal messages and committee traffic. Receipts are checked by the committee when the epoch is sealed; anything not checkable earns nothing.
2. **Collusion limits.** Credit between any one pair of nodes is limited per epoch, and receipts must come from distinct peers that themselves did verified CPU work in recent epochs. Splitting one operator into many nodes must not earn more than running one.
3. **Diminishing returns.** Within the forwarding pool, a node's share grows with the square root of its verified forwarding credit (*proposed*), so a data centre earns more than a home computer but not in proportion to its bandwidth.
4. **The forwarding pool.** Each epoch, a share $\phi(E_k)$ of the epoch's rewards (issuance, the workers' fees and the Security Endurance Pool release) goes to forwarding; the rest is paid for work as in §3.
5. **The thermostat.** $\phi$ moves in small, bounded steps (*proposed*: at most 1% of its value per day) according to how quickly payments are confirmed, measured as the median of the confirmation and seal timings that committees already sign. When confirmations are slower than the target, $\phi$ rises; when faster, it falls.
6. **The target adjusts itself.** The target is the network's own long-run median confirmation time (*proposed*: over the trailing 525,600 epochs, about a year), not a fixed number of milliseconds. The rule therefore holds however fast or slow connections become.
7. **The floor and ceiling adjust themselves.** $\phi$ stays between a floor and a ceiling. If $\phi$ sits at the ceiling for a long window, the ceiling rises slowly; if it sits at the floor, the floor falls slowly (*proposed*: a window of months, so a short attack cannot move them). The floor never reaches zero.
8. **Fixed safety limit.** $\phi$ never exceeds one half. Most of every epoch's reward always goes to work that any node can verify.
9. **Nobody can change it.** Once active, the formula, its self-adjusting target and bounds, and the one-half limit are permanent rules ([UPGRADES.md](UPGRADES.md) §5): no signalled deployment, emergency fix or poll may change them.
10. **Built to last.** The formula uses integer arithmetic only, counts time in epochs rather than calendar dates, and must not overflow for at least 1,000 years of epochs. Before activation it is simulated over very long periods, including rapid growth, collapse, deliberate slowing of the network to raise forwarding pay, and very high latency, because a permanent rule cannot be corrected later.

### 2.4 Earn-only CPU work (`EarnOnlyCpu`): retired
- **Status:** retired. This class was once for phones, which mined without running a node. Phones don't mine: only nodes do (Credits Desktop and `xcr-node`), so only work done by a node counts. No network accepts this class: every node refuses it in gossip, in catch-up sync and in a seal (`ShareError::EarnOnlyRefused`, `crates/xcr-ponc/src/epoch_dag.rs`), and answers the retired wallet requests `GetMiningJob` (tag 160) and `SubmitEarnOnlyShare` (tag 161) with an error. The class and the tags are kept only so that they still decode and are never reused.

---

## 3. The Epoch Share-DAG

In protocols with one winner per block, rare rewards push solo miners into custodial pools. Credits instead records shares on-chain, in an **Epoch Share-DAG**, so everyone earns smoothly in proportion to their work.

1. **Continuous difficulty weighting** (`canonical_cpu_share_weight`). A share $s$ counts if its `execute_ponc_vm` digest $H(s)$ has at least the network's minimum number of leading zero bits (`min_cpu_zero_bits`: 10 on Mainnet, 3 on the practice network; §6 describes how Mainnet raises it under load). Its weight uses the leading-zero count $z$ and the next eight bits as a mantissa $d \in [256, 511]$:

$$w(s) = \left\lfloor \frac{100 \cdot 256 \cdot 2^{\min(z, 36)}}{d} \right\rfloor$$

   This form holds while the minimum is at most 10 bits. Above that, $z$ is counted from a moving baseline ([FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md) §4.2).

2. **Many cores, two shares each** (`upsert_best_cpu_share`). Background threads (`--threads N`, or Eco, Balanced or Max in Credits Desktop) run continuously without delaying payments. The DAG keeps each worker's two highest-weight shares per epoch (`MAX_CPU_SHARES_PER_WORKER = 2`), which reduces variance and keeps epoch seals small.
3. **Proportional payouts.** When epoch $E_k$ closes, issuance $M(E_k)$, the workers' 70% of fees $F_{\text{worker}}(E_k)$ and the Security Endurance Pool's release $D_{\text{endurance}}(E_k) = \max(\lfloor P_{\text{pool}} / 525{,}600 \rfloor, 1\text{ bit})$ (zero when the pool is empty) are shared out:

$$R_i(E_k) = \left( M(E_k) + F_{\text{worker}}(E_k) + D_{\text{endurance}}(E_k) \right) \cdot \frac{\sum_{s \in S_i} w(s)}{\sum_{s \in S_{\text{all}}} w(s)}$$

4. **Solo-friendly and split-neutral.** The minimum difficulty is low enough for one laptop thread to find a share in every epoch, so a solo miner is paid every epoch without a pool. More cores earn proportionally more, and splitting one machine across several identities earns nothing extra.
5. **Rewards go where the miner chose** (rule `reward_bound_shares`, in force from genesis on every network). A share travels with two keys: its author's node key and the key whose Spending Pocket is paid. Desktop miners keep these apart, paying into `miner.wallet` or their Credits Desktop wallet rather than the node key. Since any peer that relays a share, and the coordinator that seals the epoch, passes the reward key on, the work itself fixes it:
   - A share may name a **reward address** $P$ (`ComputeShare::reward`). Its `CpuVm` or `RecursiveZkState` work is then computed for the worker address $A = H(\texttt{XCR.PONC.REWARD\_BOUND\_WORKER.V1} \,\|\, A_{\text{author}} \,\|\, P)$ instead of the author's own, so naming another reward address means redoing the work. The address travels with the share under work tags 6 (`CpuVm`) and 7 (`RecursiveZkState`). `EdgeRelay` work can't commit to one, and an `EdgeRelay` share that names one is refused.
   - Validators pay a share that names $P$ only to a key whose address is $P$, and a share that names none only to its author's own key.
   - Every share an author has in one epoch names the same reward key. Gossip and catch-up sync refuse a share that breaks either rule, so a copy with a swapped key leaves the miner's own entry untouched. A seal (§4.2) that pays any share elsewhere, or splits one author's shares between keys, is refused as a whole.

---

## 4. Layer B: committees and settlement

### 4.1 Electing the committee
When epoch $E_k$ closes, contributors with verified Share-DAG weight become candidates for the next committee $Q_{k+1}$. Every contributor runs a node (§2.4), so every one can vote if drawn.

- **Size.** With 21 or fewer candidates, all serve. Otherwise **21 are drawn by a weighted lottery** without replacement, seeded by the epoch seed. The cap keeps quorum certificates of hybrid (post-quantum) votes small enough for one network packet.
- **Weight cap.** When three or more members serve, no single machine's voting weight may exceed one third of the total. Reward payouts are not capped.
- **Keys.** Each member's hybrid key bundle is attached to the committee, so every node can check votes.

With total voting weight $W_{\text{total}}$, the quorum threshold is:

$$W_{\text{quorum}} = \left\lfloor \frac{2 W_{\text{total}}}{3} \right\rfloor + 1$$

### 4.2 Sealing an epoch
An epoch closes when its **seal** is applied. The seal carries the time the epoch closes, the contract operations it runs, the fees it settles and every share it pays; applying it runs those operations, pays the rewards, elects the next committee (§4.1) and derives the next epoch's seed. Every node applies exactly the same seal, so every node reaches the same state.

**Every epoch after the first is sealed only by its committee** (`crates/xcr-consensus/src/seal_bft.rs` and `seal_bft/`, the rules in `crates/xcr-kernel/src/seal.rs` and `seal_shares.rs`, and the node's side in `crates/xcr-node/src/mesh_node/seal_agreement.rs` and `seal_agreement/`):

1. **Propose.** When the epoch's time is up, one committee member (its turn fixed by the epoch seed) builds a seal from the shares it holds and signs a proposal for it.
2. **Prevote.** Each member checks the proposal and prevotes for it, or prevotes nil if it fails a check or doesn't arrive in time. A member votes for a seal only if:
   - every share in it verifies for this epoch and pays the key its miner chose (§3, item 5), with no more shares per author than a node keeps;
   - its time is not earlier than the previous seal's and is close to the member's own clock (at most 30 seconds behind it or 10 seconds ahead);
   - it credits every miner the member has itself known of for a short while (up to two seconds) with at least the work the member knows of. A miner may be left out only when the seal is full, and then only the lightest. So a proposer cannot drop miners to tilt the rewards or the next committee;
   - it settles no more fees than the member has itself seen paid;
   - the member holds every contract operation it lists (§4.2.1).
3. **Precommit.** A member that sees prevotes for one seal worth at least $W_{\text{quorum}}$ locks on that seal and precommits it.
4. **Decide.** Precommits for one seal worth at least $W_{\text{quorum}}$ are the seal's **certificate**. A node applies a seal only with its certificate, and passes both on.

If a round fails (the proposer is offline, or the votes split), the next member proposes in a new round. A member locked on a seal keeps voting for it in later rounds, which is what makes two different seals for one epoch impossible while members holding less than a third of the weight misbehave. A validator writes each vote to disk before sending it (`seal_votes.bin`), so a restart cannot make it vote twice.

**There is no fallback.** If members holding more than a third of the committee's weight are offline, the epoch stays open until enough of them return. The members that remain never seal with a smaller quorum, and no node outside the committee can seal in its place. Payments already final stay final; no epoch closes and nothing is minted while the committee is short. Because each seal elects the next committee from the miners it pays, a member that stays away drops out of the committee at the next seal, as long as the rest still hold a quorum.

**Epoch 0** is the one epoch with no committee before it. It is valid by work alone: its seal needs shares from at least the configured number of distinct node authors (`min_quorum_peers`, never fewer however long a node waits), and it settles no fees. Its authors become the first committee.

**What a seal commits to.** The committee votes on a seal's id, the hash of its **header** (`XCR.MESH.SEAL.V6`, bound to the network's `chain_id` and genesis hash; `crates/xcr-kernel/src/seal.rs`):

- the epoch it closes and that epoch's seed;
- the id of the seal before it (zero for Epoch 0), so seals form a chain;
- its time;
- the digest of its body: the operations it runs, the reserves, the fees it settles and every share it pays (`XCR.MESH.SEAL_BODY.V1`);
- what applying it leads to: the next epoch's seed, the root of the committee it elects (`XCR.MESH.COMMITTEE.V1`: each member's address, key and weight) and the Security Endurance Pool afterwards.

A member computes that outcome itself from the seal's shares before it votes, and votes only if the proposal names the same one. Proposals and votes are signed for the network and its genesis (`XCR.CONSENSUS.SEAL_PROPOSAL.V2`, `XCR.CONSENSUS.SEAL_VOTE.V2`), so a certificate from another network or another run proves nothing here.

**The ledger's state root is attested, not committed.** Payments (§4.3) are not ordered by seals, so two honest nodes may hold different ledgers at the moment a seal applies, and the seal id cannot name a ledger root. Instead each precommit carries the root of the state its signer held right after it applied the previous seal, and its signature covers that root. The root covers the ledger's state root and everything else a catch-up snapshot of that moment carries (`XCR.NODE.SNAPSHOT_ROOT.V1`: the fees waiting for the next seal, the finalized transaction ids, the reward tallies, the seal's contents), so nothing a joiner adopts is left unproven. Every node keeps each seal header with its certificate in its data directory (`seal_chain.bin`), and on restart resumes from the latest one it holds.

A node that falls behind catches up through the chain of certified seals (§4.2.3).

#### 4.2.1 Contract operations run in the seal's order, at the seal's time
A **contract operation** is any request that changes contract state: an HTLC, a payment channel, a pool swap, an order, a handle, a vault withdrawal, a cancellable send and so on. Opening a Pocket and claiming a stealth output into a Pocket are contract operations too, so every node creates the same Pockets in the same order. The result of one often depends on what ran before it (two swaps on one pool, two claims on one drop) and on the time (an expiry, a deadline). If each node ran operations as they reached it, on its own clock, two nodes could end with different ledgers. So **no node runs a contract operation when it arrives** (`crates/xcr-node/src/mesh_node/contract_ops.rs`):

1. **Submit.** A wallet sends the operation to any node. The node checks what it would do against the ledger as it stands, without changing anything. One that would change nothing (a bad signature, an expired lock, something already done) is answered at once with the reason. Any other is held, passed on to the other nodes, and the wallet is told it is pending.
2. **List.** The member that proposes the epoch's seal checks each operation it holds once more, in the order they reached it, and lists by id those that would still change something (at most 256 a seal; the rest wait for the next). With them it lists what the seal **reserves** for them (§4.2.2). The list, its order and the reserves are part of what the committee votes on, so there is exactly one list for an epoch. A member votes for a seal only if it holds every operation listed, which means a decided seal's operations can always be fetched from the members that voted for it.
3. **Run.** Every node that applies the seal runs the listed operations in that order, each at the time the seal carries, and then pays out whatever fell due by that time (cancellable sends past their window, matured vault withdrawals, the due tranches and refunds of milestone pledges). Nothing in an operation's result depends on the node's own clock or on when the operation reached it. An operation that is no longer valid when its turn comes (an earlier one in the list spent the money) changes nothing, on every node alike.
4. **Answer.** The node keeps each operation's result, the newest 8,192 of them, in memory and in a small file beside its log (`contract_receipts.bin`), so a node that restarted still answers a wallet that sent an operation before it stopped. The wallet asks again with the same request and gets the result once the seal that ran it is applied; the SDK does this by itself. The file is the node's own record, not state: losing it costs the wallet a check of the ledger, never money.

An operation therefore confirms when the epoch it was sent in is sealed: within a minute on the public networks, and within a second on a development node (`xcr-node daemon`). A new Pocket exists, and a claimed stealth output is in its Pocket, from that seal on. Payments (§4.3) stay final in a fraction of a second. Epoch 0's seal lists no operations, because no committee exists yet to order them.

#### 4.2.2 An operation and an instant payment never take the same money
Payments (§4.3) are not ordered by seals. A payment is final the moment a quorum has voted for it, and each node applies it when it hears so. Without more care a Pocket's owner could spend one balance twice: a payment to a shop and, at the same moment, an operation that locks the same money, each affordable alone. Some nodes would apply the payment first and some the operation, and they would end with different ledgers. Three things prevent it (`crates/xcr-node/src/mesh_node/payment_guards.rs`, `crates/xcr-storage/src/ledger.rs`).

1. **A seal reserves what its operations spend.** For each operation the proposer notes which Pockets it would take money from, and the seal lists each of those Pockets with the number of payments it had made (at most 192 Pockets a seal). For a stealth claim it lists the output and the amount it held (at most 64 outputs). A node runs the seal's operations only once each reserved Pocket stands at exactly that number of payments, and each reserved output holds at least that amount; until then it waits and asks its peers for the payments it lacks. While the operations run, the ledger refuses any record that would take money from a Pocket the seal did not reserve, or change how such a Pocket may spend. An operation that tries is refused whole, on every node alike, and its wallet is told to send it again. Paying *into* any Pocket is always allowed: the order of a credit and a payment does not change the result. A claim takes exactly the reserved amount; anything paid into the output later stays there for a later claim. A seal that pays out an estate (a Heartbeat Legacy Split whose grace window has ended, or a finalized estate that has received XCR since) empties the owner's Pocket, so it is a spend too: the proposer reserves the owner's Pocket, and a seal pays out only the estates whose Pocket it reserves (or whose owner has no Pocket). One it does not reserve waits for a later seal, on every node alike.
2. **A payment vote binds the seal vote.** While a validator has voted for a payment it has not yet seen applied, it accepts no seal that reserves the payer's Pocket at or before that payment's number. The payment may already be final without the validator knowing. A proposer leaves such an operation for a later seal. So that an unfinished payment cannot hold a Pocket's operations back for long, the validator takes the payment up itself and asks the committee for the votes its sender never collected.
3. **A seal vote binds payment votes.** From the moment a validator accepts a seal as valid until the epoch is sealed, it votes for no payment from any Pocket that seal reserves. A wallet that pays from such a Pocket in that moment is told to try again; this lasts for the vote on one seal.

A final payment and a decided seal each need more than two thirds of the committee's weight, so they share an honest validator, and that validator did one before the other. Whichever came first, rule 2 or rule 3 stopped it doing the second. So of a payment and a seal that reserve the same Pocket at the same payment number, at most one becomes final, and every node applies a Pocket's history in one order: its first *n* payments, the seal that reserves it at *n*, then its later payments.

Both rules must survive a restart. A validator therefore writes each payment vote, and each Pocket a seal it accepts reserves, to a journal in its data directory (`payment_guards.bin`), and the journal has reached the disk before the vote is signed. If the journal cannot be written the validator does not vote.

What this does not cover: a payment's votes come from the committee of the epoch it was sent in, and a seal's from the committee of the epoch it closes. For a payment sent in the last moments of an epoch, the argument above relies on the two committees sharing honest members holding more than a third of the weight, which holds while the committee changes slowly. A Pocket's owner who signs two different payments with the same number can leave that Pocket unable to pay or run operations (nobody else is affected); this was already so for payments.

#### 4.2.3 Catching up through the chain of certified seals
A node that falls behind, or joins late, never takes a peer's word for the epoch, its seed, its committee or its ledger (`crates/xcr-kernel/src/seal_chain.rs`, `crates/xcr-node/src/mesh_node/sync_handlers.rs`):

1. **Snapshots at seal boundaries.** Right after applying a seal a node pins a copy of its ledger with the header, and keeps the last two. It serves a snapshot only once the next seal's certificate attests the pinned root (below); until then it answers that it is not ready, and the joiner asks again later without blaming the peer. Each pinned snapshot is also written once to the node's data directory by a background thread (`seal_snapshots/<epoch>.bin`, with a check hash; only the last two are kept, `crates/xcr-node/src/mesh_node/seal_snapshot_store.rs`), and a restarted node loads them, so it serves joiners at once instead of only after two more seals. This matters most when every node restarts together (an upgrade) or the committee is short and no seal comes.
2. **The chain.** With a snapshot the peer sends a chain of seal headers from Epoch 0 to the seal after the snapshot, each with its proof and the committee it elects, plus the key bundles the signers need: Epoch 0's seal, then one link per checkpoint as far as checkpoints have been handed over (below), then every seal after the last of them.
3. **Checks.** The joiner starts from a point it trusts: the latest certified seal it holds itself; if the chain no longer holds that seal, the latest checkpoint seal it holds; or else Epoch 0. The chain must hold that seal with the same id (a different one is a fork). Every later seal must follow the one before it (epoch, previous id, seed, time), elect a well-formed committee whose root is the one in its header, and carry a certificate that verifies against the committee the seal before it elected. A checkpoint link instead follows the previous checkpoint seal and carries its handover, which must verify against the committee that checkpoint elected. Epoch 0's seal is checked by its work as above, and its header's outcome is recomputed from its shares. A gap, a broken link, a fork from a seal the node applied, or a certificate or handover from anyone outside the committee refuses the whole snapshot.
4. **The state root.** The joiner imports the ledger into a staging file, computes its state root and digests every other item of the snapshot in the order it arrived (all but the chain, which the certificates prove, and account key bundles, each of which must hash to its account's key). It adopts the snapshot only if precommits in the next seal's certificate holding **more than a third** of that committee's weight name exactly the root of the two together. Members holding a third or less may be faulty, so at least one honest member held that ledger. Otherwise the snapshot is refused and the peer is set aside.

**Checkpoints and handovers.** Every certificate holds up to 21 hybrid signatures (about 50 KB), and a new committee is elected every epoch, so a chain of every seal from Epoch 0 would grow by tens of gigabytes a year. The seal of every 1,440th epoch (about a day; every 8th on a development network, `checkpoint_interval`) is a **checkpoint**. When a node applies a checkpoint seal, each member of the committee that the *previous* checkpoint seal elected signs a handover to it (`XCR.CONSENSUS.SEAL_HANDOVER.V1`, over both checkpoint seals' epochs and ids, bound to the network), and sends it again at intervals until the handovers of members holding a quorum of that committee's weight form a **handover certificate** (`crates/xcr-consensus/src/seal_bft/handover.rs`, `crates/xcr-node/src/mesh_node/handovers.rs`). Every node records the certificate in `seal_chain.bin` and passes it on; one that missed it asks its peers. A joiner that trusts a checkpoint seal learns the next one, and the committee it elects, from its handover alone: the joiner checks one link a day of history plus the seals since the last handed-over checkpoint, about 40 MB for a year instead of tens of gigabytes.

An honest member signs a handover only to a checkpoint seal it applied, which its own epoch's committee had certified, so two handovers from one checkpoint to different seals need members holding more than a third of that committee's weight to sign falsely: the same bound as two certified seals for one epoch. The trust root is unchanged (the joiner's own seals, or Epoch 0), and the snapshot itself is still attested by the next seal's certificate as in step 4. What is new is that a checkpoint committee's members must still hold more than two thirds of its weight honestly a checkpoint interval after their term, when they sign; a member's key leaking later cannot rewrite a handover already given, because nodes keep the first one they record. If a checkpoint committee never gathers its quorum of handovers (its members left the network), nothing breaks: nodes keep, and serve, every seal after the last handed-over checkpoint.

**What a node keeps.** A node keeps Epoch 0's seal, every checkpoint seal (with its handover in place of its certificate once it has one) and every seal after the latest handed-over checkpoint at least three seals back (`crates/xcr-node/src/mesh_node/seal_chain_store.rs`). Its memory and disk grow by one checkpoint link a day, not one certificate an epoch.

"More work wins" is gone: a snapshot is adopted because certificates prove it, never because it claims more work, and no snapshot carries uncertified shares or committee members. The share plausibility check on shares from a future epoch was removed too, since only a certificate can admit a node to a later epoch; a future share now only prompts a catch-up. That prompt is cheap and bounded: the node asks the sharing peer (at most twice a second per peer) for the seal it is missing, which it checks itself. It syncs the whole state only once some peer has proven that the network sealed its epoch, with a certificate that verifies against the node's own committee, or, when the seal is no longer kept whole, with one link of the chain of seals (`SealLinkProof`: the seal, or the handover to the next checkpoint) that checks against the node's last seal or last checkpoint; and then it syncs from that peer. A flood of fake future shares therefore starts no sync at all.

What this does not cover: a brand-new node trusts the Epoch 0 seal it is shown, so it relies on its peers for which Epoch 0 is real (weak subjectivity) until a genesis seal is pinned in the release. The chain a peer serves still grows by one checkpoint link a day. A snapshot is attested only when enough members held the same ledger at the seal, so under a steady stream of payments a joiner may wait a few epochs.

#### 4.2.4 Opening a Pocket, and what a Pocket may spend
**Only a Pocket's own key opens it.** A registration (`RegisterPocket`) is signed by the key whose address the Pocket has, over the address, the daily limit, the starting grant it asks for (test networks only; zero on Mainnet) and the network (`XCR.POCKET.REGISTER.V1`, `crates/xcr-contracts/src/pocket_registration.rs`). A node refuses one whose signature does not verify, so nobody can open a Pocket for someone else's key or choose its daily limit for them, and a registration for one network or run opens nothing on another. Registering a Pocket that exists changes nothing.

A registration is kept rather than letting Pockets appear only when first credited: it is how an owner chooses their own daily limit before any money arrives, how a wallet opens the Pocket it moves to, and how a test network hands out its starting grant. It is signed, so it is never free state creation by a third party, and a seal runs at most 256 operations, which bounds how fast anyone can open Pockets with their own keys. A Pocket can also come into being while its owner claims money into it: a stealth output, a held payment, a drop or a cheque. Each of those is signed by the new owner, and the Pocket it opens gets the protocol's one default daily limit (`DEFAULT_POCKET_DAILY_LIMIT`, 250 XCR), never one the sender chose. A miner's reward Pocket that does not exist yet is opened with the same default. The Pocket is opened by the same log record that credits it (a cashed cheque's `SettleCheck` carries the new Pocket, as a claimed held payment or drop does), so an operation is never left half-written with the money taken and no Pocket to receive it.

**Every spend counts against the daily limit, on the seal's day.** A Pocket's daily limit caps what it spends in a UTC day, by payments and by contract operations together. The ledger itself enforces it for operations (`crates/xcr-state/src/pocket_spending.rs`): before a seal's operations a node writes the seal's epoch and time to its log (`OpenSeal`, WAL tag 54), and every record that lowers a Pocket's balance is charged to that Pocket's daily spend on the seal's day (the seal's time divided by 86,400), resetting it when the day has moved on. A record that would take more than the Pocket may still spend that day is refused whole, before it is written, on every node alike; the operation's answer says so. No handler has its own copy of the rule, and none can leave it out. The one spend not charged is moving a Pocket's money into its owner's own Safety Vault (`UpsertVaultState`), so a Pocket whose limit is below what it holds can always rescue it ([LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) #25); an estate being distributed is cleared the same way. The three free transfers a day are counted the same way: a free transfer names the UTC day it was signed for, and the ledger refuses it whole unless that is the seal's day, so a sender cannot use the slots of the day before and the day after as well (nine in one day).

**Liveness for inheritance plans.** A spend shows its owner alive (Heartbeat Legacy Splits) at an epoch every node agrees on: an operation at the epoch of the seal it runs in, and a payment at the epoch it was certified in, which its log record carries. Never at the epoch a node happens to have reached when it applies the payment. A payment applied after the seal that started a claim on its sender's estate cancels the claim only if the claim could not have started had the payment been known, so a node that applied the payment first and one that applied it later end the same.

**The state root commits to the limit.** A Pocket's state-root leaf (`XCR.STATE.POCKET_LEAF.V4`, `pocket_leaf_hash`) holds its balance, nonce, daily limit, what it has spent on its current day, that day, and its spare commitment. Two nodes that disagree on what a Pocket may still spend today therefore have different roots and cannot certify the same seal, and a wallet's light-client proof (`LightAccountProof`, leaf `XCR.LIGHT.ACCOUNT_LEAF.V2`) proves the limit and the day's spending along with the balance. The leaf does not hold the Pocket's public key: the address is the key's hash, so it pins the key until accounts can rotate keys ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)). All nodes upgrade together to the new leaf.

**Free transfers.** Three transfers a day from a Pocket pay no fee (`FreeDailyTransfer`), as long as each leaves at least 1 XCR in the Pocket (`FREE_TRANSFER_MIN_BALANCE_BITS`). The minimum is measured after the transfer, so fee-free transfers cannot spend it. A Pocket's balance is already its unlocked money: what it put into a contract is no longer in it.

### 4.3 Path 1: the single-owner fast path (about 150–250 ms)
A single-owner payment changes only the sender's own state, so it needs protection against equivocation rather than a global ordering of unrelated accounts:

1. **Send (half a round trip).** The sender sends a signed `FastTransfer` to the shard's committee.
2. **Lock and vote (half a round trip).** Each validator checks the signature, the daily Pocket limit, the fee, that `(from, nonce)` is unused and that it has accepted no seal this epoch that reserves the sender's Pocket (§4.2.2), then locks `(from, nonce)`, records the vote on disk and votes. Votes are **batched**: the validator signs one Merkle root over every transaction it is voting on, and each transaction gets an inclusion proof.
3. **Finality (one round trip in total).** Once votes worth at least $W_{\text{quorum}}$ arrive, they form a `QuorumCertificate` and the payment is final. Peers check the certificate before treating it as final.

A final payment is never dropped. A node that cannot apply one yet (an earlier payment of the sender, or the seal that opens the sender's Pocket, has not reached it) keeps it and applies it as soon as it can. The day a payment counts against the sender's daily limit is the day its epoch opened, by the time of the seal that opened it, so every node fills and resets a daily limit alike whatever its own clock says. That is the same day the operations of that opening seal were charged to (§4.2.4). Nodes tell each other which payments they have applied, the newest and in turn the older ones they still keep, and a node asks for any it lacks, by id or by sender and number. A node keeps every certified payment it applied, in memory and in a file beside its log (`certified_commits.bin`, so a restart loses none), until the sender's number has passed it in each of the sealed states the node serves to peers catching up (the last two): from then on a peer that starts from any of those states has the payment in the state and needs no copy of it. Before, only the newest 512 were kept, and a peer that missed an older one while its sender went quiet had no node to ask. At most 16,384 are kept if seals stop for a long time. This is node-local and changes no consensus rule.

#### 4.3.1 Private payments: the pool fast path (being built)

**Status: being built.** This is the agreed design for confirming shielded-pool spends (§3 of [ZK_COMPLIANCE.md](ZK_COMPLIANCE.md)) in one round trip; it is not active on any network yet. Today a pool transaction is a contract operation (§4.2.1) and confirms when its epoch is sealed. Mainnet takes it at genesis; the practice network takes it from a future rule-table entry (`fast_pool_spends`), and all practice nodes upgrade together before that epoch.

A pool spend hides its sender, recipient and amount. What it shows is its **nullifiers** (one per note spent), the note-tree root it proves against, its fee, its encrypted outputs and, for a withdrawal, the Pocket paid. A nullifier can be spent once, so the committee's job is the same as for a single-owner payment: make sure no two spends of one nullifier are both confirmed. Nullifier sets commute (marking one spent does not depend on any other), but the note tree is append-only and ordered, so a spend is **final** after one round trip and **settles** (its outputs get their places in the tree) when the epoch is sealed.

1. **Send (half a round trip).** The wallet makes the spend proof on the device first (§3 of ZK_COMPLIANCE.md; proving time is extra and comes before sending), then sends the transaction (`PqPoolTransact`) to any node. The node checks it (below) and sends a vote request carrying the whole transaction (`PoolSpendVoteRequest`) to the committee.
2. **Lock and vote (half a round trip).** Each member checks, against its ledger as the seal that opened the epoch left it:
   - the transaction is for this network and genesis, carries no deposit (a deposit takes money from a Pocket and stays a contract operation), spends at least one note, and pays at least `min_base_fee_bits`;
   - the STARK proof verifies;
   - the root it proves against is an **anchor**: the note-tree root after one of the last 32 seals (`POOL_ANCHOR_WINDOW`). A root from before that window, or one the network never had, is refused;
   - no nullifier is spent, frozen (item 5) or locked by this member to another transaction, and the transaction does not name one nullifier twice;
   - the pool holds what the transaction takes out (the turnstile);
   - the member has not begun voting on this epoch's seal, and has voted for fewer than `MAX_SEAL_POOL_SPENDS / max_committee_members` spends this epoch (146 with a committee of 21).

   It then locks each nullifier to the transaction, writes the lock to disk (`pool_spend_votes.bin`) and votes. The vote is a leaf of the same signed batch as payment votes, over `H("XCR.POOL.SPEND_VOTE.V1", network, genesis, tx id)`, so a pool-spend vote can never count as a payment vote or on another network, and the transaction id already commits to the network and genesis.
3. **Finality (one round trip in total).** Votes worth at least $W_{\text{quorum}}$ form the spend's `QuorumCertificate`. The node that coordinated it answers the wallet, and sends the transaction with its certificate to every node (`PoolSpendCommit`). A certified spend is final.

**The conflict rule.** A member votes for at most one transaction per nullifier in an epoch, and only while it has not begun voting on that epoch's seal. Two certificates for conflicting spends in one epoch would need two quorums of that epoch's committee, which share members holding more than a third of its weight, at least one of them honest, and an honest member voted for only one. So two conflicting spends never both get a certificate while members holding less than a third of the weight misbehave.

**What the seal does.**

4. **Every voted spend is listed.** The proposer lists, in a separate message (`SealPoolSpends`, at most `MAX_SEAL_POOL_SPENDS` = 3,072 entries), every valid pool spend it holds for the epoch, and the seal's reserves commit to the list's digest and length, so the seal's id commits to the list. A member prevotes for the seal only if the list names **every spend it has itself voted for in this epoch** and it holds every listed transaction. A certified spend had votes worth a quorum; the seal's prevotes are worth a quorum too; the two share an honest member, who voted for the spend before it began voting on the seal (it votes for no spend after), and so prevoted only for seals that list it. **A decided seal therefore lists every certified spend of its epoch, whatever its proposer wanted.** A proposer that omits one gets no quorum, and the next member proposes. The cap on each member's votes keeps the union of every member's votes within the list's room, so a list that satisfies everyone always exists.
5. **Applying the list.** Every node that applies the seal takes the listed spends in order, after the seal's contract operations. For each it checks again, as at the vote: the proof, that its root was an anchor before this seal, that its nullifiers are unspent and unfrozen, and the turnstile. A spend that passes is applied exactly like a pool transaction today (`UpsertPqPool`: nullifiers spent, outputs appended to the note tree, a withdrawal credited, the fee charged). A spend whose nullifiers another listed spend also uses is not applied: those nullifiers are **frozen**, with the competing transactions recorded. Only the sender can cause this, by signing two spends of one note. A frozen nullifier is released only by a later seal that lists one of the competing transactions with a certificate from the epoch in which it was frozen; at most one can have one. A listed spend that fails a check changes nothing, on every node alike; with honest members that only happens to a spend no quorum certified.
6. **Anchors.** After applying the seal, the node records the note-tree root as the newest anchor and drops the one 32 seals back. The anchors and the frozen nullifiers are part of the ledger's state root (`XCR.STATE.POOL_FAST.V1`), so joiners get them with a snapshot (§4.2.3).

**Fees.** A pool spend pays its fee from inside the pool (the proof's public value balance is the fee, plus any withdrawal). The fee is charged when the seal applies the spend: the record burns the fee's burned share and the rest joins the unsettled fees that the next seal settles (§5), so supply is conserved to the bit. There is no free daily allowance for pool spends: a free allowance needs an account to count against, and a pool spend names none. Fees stay at the network minimum.

**What a recipient sees.** A spend is final when it is certified, about 150–250 ms after the wallet sends it. The recipient's wallet learns of it from the sender (a receipt, ZK_COMPLIANCE.md §5.1, carrying the transaction id) or by asking a node (`GetPoolSpendStatus`), which answers `voting`, `final` with the epoch and the transaction's encrypted outputs, `settled` once the seal has placed the outputs in the tree, `frozen` or `refused`. The recipient decrypts its output with its incoming viewing key, so it knows the amount at once. It can spend the note once it is settled (the next seal), because a spend needs the note's place in the tree.

**Restarts.** A member writes each pool-spend vote to `pool_spend_votes.bin` before signing it, and keeps the record until the epoch is sealed, so a restart cannot make it vote for a conflicting spend or forget a vote the seal must list. Whether it has begun voting on the seal survives a restart in `seal_votes.bin`.

**Limits.** At most 3,072 pool spends a seal, and 146 votes per member per epoch with a full committee. That bounds the work of applying a seal (each proof verifies in about 1.4 ms) and the room the list takes. Every existing safety limit of the pool stays: the turnstile, the chain binding of every proof, the refusal of unknown roots, and the Pocket daily limit on deposits into the pool. The pool has no deposit cap, and `xcr-stark` has not yet been externally audited; an external audit should come before this path is switched on.

What this does not cover: a spend's anonymity set is the notes in the tree under its anchor, so a wallet should prove against the newest anchor. A sender who signs two spends of one note freezes it until one of them is certified. Pool spends and payments from Pockets do not interact: a pool spend takes no money from a Pocket.

### 4.4 Path 2 (library only): the three-round BFT DAG
`BftDagEngine` (`crates/xcr-consensus/src/bft_dag.rs`) is an uncertified, pipelined BFT DAG designed to order operations on shared, multi-party state, such as Phase 2 Reserve Vault positions, with deterministic finality in three message rounds (about 450 ms in the design).

**Status: library only.** The engine is implemented in `xcr-consensus` and covered by unit tests, the fuzz suite (`xcr-bench-fuzz`) and the genesis simulation example (`crates/xcr-node/examples/genesis_simulation.rs`). The same applies to the sharded fast-path cluster (`ShardedFastPathCluster`, `crates/xcr-consensus/src/sharding.rs`) and the epoch lifecycle engine (`EpochLifecycleEngine`, `crates/xcr-consensus/src/lifecycle.rs`). The node does not call any of them, and no settlement runs through them today. Every contract operation, Savings Vault operations included, is ordered and executed by the epoch seal (§4.2.1 and §4.2.2), and single-owner payments use the path in §4.3.

---

## 5. Issuance, the Security Endurance Pool and burning

- **At launch:** supply is exactly zero. Mainnet stays locked until its **genesis time** (`MAINNET_GENESIS_UNIX`) and takes its Epoch 0 seed from the first Bitcoin block dated at or after that time. The constant is `1,798,761,600` (`2027-01-01T00:00:00Z`), the official launch time. Mainnet may launch earlier if the network is ready; the launch release would then move it together with the Bitcoin checkpoint. Every node works the Bitcoin block out for itself from Bitcoin headers and must reach the same answer, whichever peer supplied them (`crates/xcr-consensus/src/btc_genesis.rs`):
  - **Anchored chain.** The launch release pins one deeply buried Bitcoin block, the checkpoint (`MAINNET_BTC_GENESIS_CHECKPOINT`). A proof is every 80-byte header after it, in order, each naming the one before it as its parent. The checkpoint is not pinned yet: the constant is `None`, so no build can unlock Mainnet today, and the test `mainnet_bitcoin_genesis_checkpoint_is_pinned` fails on purpose until it is set ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §5).
  - **Real difficulty.** Every header must carry exactly the `nBits` target Bitcoin's rules require at its height, including the 2,016-block retarget if the proof crosses one, and must meet it. A header mined at a target its author chose is refused.
  - **One crossing block.** The seed comes from the lowest-height block after the checkpoint whose time is at or after the genesis time. Bitcoin block times are not sorted, so "a block before the genesis time followed by one after" can occur more than once on the same chain; "the lowest height" occurs once.
  - **Six confirmations.** At least six valid headers must follow the crossing block (`GENESIS_CROSSING_CONFIRMATIONS`). A block that lost a race at that height never collects them. Epoch 0 therefore starts about an hour after the genesis time.
  - **Same answer from any proof.** A longer chain, or one with a different tip, selects the same block. Changing the answer would take a competing branch of seven blocks at Bitcoin's full difficulty. A node that has started Epoch 0 ignores any later proof.
  - Nodes fetch the headers themselves from public Bitcoin peers and pass the proof to each other (`AnnounceGenesisProof`). An operator can also supply it with `xcr-cli unlock-genesis-headers`. A bare block hash unlocks nothing.
- **Phase 1 issuance** (`phase1_epoch_emission`):
  - 100 XCR per epoch in year 1. The part above a 5 XCR tail halves every 525,600 epochs (about a year).
  - That is about 52.56 M XCR in year 1 and 126.1 M after ten years.
  - The tail then adds 2.628 M XCR a year before burns, about 2.1% of supply in year 10, falling slowly as supply grows.
- **The 70 / 15 / 15 fee split:**
  - **70% to workers,** paid to the epoch's Share-DAG contributors.
  - **15% to the `SecurityEndurancePool`,** an on-chain reserve that releases 1/525,600 of its balance per one-minute epoch, supporting quiet periods.
  - **15% burned,** removed from circulating supply (`burned = fee - worker - endurance`), except below the supply floor, where it goes to the `SecurityEndurancePool` instead (`FeeSplit::compute_with_supply_guard`; [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md), item 16).
- **The supply floor** (`supply_floor_bps` in the rule table). While supply, everything ever issued less everything ever burned, is below this share of everything ever issued, a seal sends the fees' 15% burn to the pool instead. Workers keep exactly 70% either way, so a validator spamming itself still loses 30%. The floor is measured against issuance, not a fixed number of XCR, so it stays meaningful however long the network runs.
  - **Where it applies.** Mainnet from Epoch 0. The practice network from epoch 1,000,000 (`PRACTICE_SUPPLY_FLOOR_EPOCH`, its rule version 2); every practice node must run a release that knows it by then. The local development network has no floor.
  - **Where fees burn.** On a network with a floor, fees burn at the seal, never when they are charged: a payment's or an operation's record lowers no supply, the whole fee waits as the epoch's unsettled fees, and the seal splits the fees it settles `70 / 15 / 15` with the guard. Supply then changes only at seals (issuance, the fees' burn, and burns that the seal's own operations make), so every node that has applied the same seals compares the same supply with the floor, whichever payments it has applied since. The seal compares the supply it finds before its own operations run (`SupplyBeforeSeal`, `crates/xcr-kernel/src/seal.rs`).
  - **Proposed value: 5,000 basis points (half of everything ever issued), not yet agreed.** Fees can never burn more than half of all XCR ever issued. The long-horizon simulator (`crates/xcr-sim`, `run_with_supply_floor`; supply here includes the pool) gives, for each floor:

    | Scenario | No floor | 25% | **50%** | 75% | 90% |
    | :--- | :--- | :--- | :--- | :--- | :--- |
    | Burn outruns issuance (100 XCR of fees an epoch): first year the floor engages | — | 13 | **8** | 4 | 1 |
    | Burn outruns issuance: supply after 30 years (XCR) | 2.67 M (33,000 outside the pool) | 44.7 M | **89.4 M** | 134.0 M | 160.8 M |
    | Burn outruns issuance: supply after 100 years (XCR) | 2.66 M | 90.7 M | **181.3 M** | 272.0 M | 326.4 M |
    | Boom and bust (decades of 50 XCR an epoch, then none): supply after 100 years (XCR) | 165.6 M | 165.6 M | **194.5 M** (engages in year 50) | 278.6 M (from year 8) | 329.0 M (from year 3) |
    | Steady (1 XCR an epoch) and growth (0.1 doubling to 1,000 XCR an epoch) | never engages | never | **never** | never | growth only, from year 87 |

    At 50% the floor never touches ordinary or growing demand, lets the burn offset issuance for decades, and under demand that would otherwise burn circulation down to about 33,000 XCR keeps supply at half of everything issued, still growing at half the tail rate (about 1.3 M XCR a year). A higher floor (75%) protects more against coins lost with their keys, which the ledger cannot see, at the cost of switching the burn off sooner. The value is a rule-table entry, so a signalled upgrade can change it.
- **When each part moves** on a network without a floor (the practice network until its rule version 2). The burn is taken when the fee is charged: the payment's or the operation's own ledger record lowers circulating supply by `FeeSplit::compute(fee).burned`. The rest of the fee, its unburned part (`worker + endurance`), waits as the epoch's unsettled fees, and every handler counts it through one function (`add_unsettled_fee`). The seal settles that sum (`settle_epoch_unburned`): it divides it `70 : 15` between the workers and the pool (`FeeSplit::settle_unburned`, the workers' share rounded down and the rest to the pool) and burns nothing more. An epoch with no work pays its whole unburned fees into the pool. So supply before a fee is supply after it plus the fee's burn, to the bit, and a seal adds exactly its emission. Before this rule the unsettled fees counted only the workers' share, and the seal split that again as if nothing had been burned, so the pool's share and 30% of the workers' share reached nobody and were never counted as burned; all nodes upgrade together to the new settlement.

---

## 6. Autonomous difficulty scaling

On networks whose rules set `dynamic_ponc_difficulty` (Mainnet, from Epoch 0; not the practice network), the minimum share difficulty moves with demand. Difficulty is measured in `Q8.8` units: 256 units are one leading zero bit.

- **Raising it.** Each epoch's minimum is derived from the shares of the previous seal (`derive_epoch_difficulty_q8`, `crates/xcr-kernel/src/epoch.rs`). While that seal held at most 192 CPU shares (`DEFAULT_TARGET_EPOCH_SHARES`), the minimum is the floor, `min_cpu_zero_bits`. When it held more, the minimum moves half-way from the floor to the difficulty of the 192nd-best share. The value depends only on the previous seal, so a node that catches up computes the same one.
- **Share weight above 36 bits.** `canonical_cpu_share_weight_at_q8` counts leading zero bits from a baseline ten bits below the minimum, so weights keep their resolution however high the minimum rises.
- **Lowering it after silence.** While an epoch holds shares from fewer voting authors than the node's quorum setting (`min_quorum_peers`) and has run past its normal length, the node lowers the minimum by one bit for each further interval that passes, down to an emergency floor of three bits (`crates/xcr-node/src/mesh_node/mine_and_vote.rs`). The remaining miners can then still produce shares.
- **Proving-work cap.** `max_zk_work_share_bps` limits the part of an epoch's settlement and committee weight that `RecursiveZkState` shares may claim while CPU miners are present: 30% on Mainnet (`3_000`), no limit on the practice network. Mainnet does not accept `RecursiveZkState` shares at genesis (§2), so the cap has no effect there until that class is switched on.

`xcr-ponc` also contains `DynamicDifficultyController` (`crates/xcr-ponc/src/difficulty.rs`), a stateful controller with the same target. The node uses the stateless derivation above, not the controller. [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) covers the long-term analysis.
