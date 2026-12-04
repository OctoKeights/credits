<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Upgrades

**Status:** Phase A, Phase B (`85%` compute-signalled `RuleSchedule`), and the zero-CDN P2P Merkle-Swarm Self-Updater (`1% -> 10% -> 100%` Canary Waves) are all built, verified, and live in `v0.5.1` ahead of genesis (see §9 and §10) · **Last updated:** 3 December 2026
· **Mainnet launch:** 1 January 2027

This document explains how the rules of Credits (`XCR`) change after launch, who decides, which
rules can never change, and what node operators and upgrade authors need to do. Parts of it
describe software that is still being built. §9 says exactly which parts exist today.

**In brief.**
- Nobody holds an upgrade key. A rule changes only when a release defines it **and** at least
  **85% of compute** signals for it over **30 days**. It then waits a further **30 days** before it
  takes effect.
- The one exception is a fix for a **consensus bug**, which may take effect at a fixed epoch
  announced in advance. It may never add a feature or change the economics.
- The emission schedule, the 0% premine, and the absence of any freeze or clawback can never
  change.
- Mainnet has no coin-weighted voting on parameters. The practice network keeps advisory
  **polls**, which record opinion and change no rule.
- Software that is too old says so and refuses what it doesn't understand. It never quietly
  drops or misreads newer data.

---

## 1. Principles

1. **Every rule belongs to an epoch.** Each network (mainnet, the practice network) has its own
   rule schedule. Every check asks for the rules in force at a given epoch, and new rules start
   at an epoch. Old data is always checked against the rules of its own epoch, so history stays
   valid after an upgrade.
2. **Two ways for a rule to start.**
   - **Signalled** (the normal way): compute signals for it, it locks in, then it waits out a
     grace period (§3).
   - **Fixed epoch** (emergencies only): a consensus-bug fix starts at an epoch written into the
     release (§4).
3. **No one can change the rules for you.** A change reaches your node only when you install a
   release that contains it. Signalling decides *when* an installed change starts, and only if
   most of the network's compute wants it.
4. **Fail loudly.** A node that meets data from a newer protocol version refuses it with an error
   that says so. It never drops the unknown part or cuts the data short and carries on.

---

## 2. Epochs and dates

Mainnet epoch *N* starts *N* minutes after 00:00 UTC on 1 January 2027
(`MAINNET_GENESIS_UNIX + 60 × N`). So:

| Span | Epochs |
| :--- | ---: |
| 1 day | 1,440 |
| 30 days (one signalling window or one grace period) | 43,200 |
| 1 year (365 days) | 525,600 |

| Epoch | Starts (UTC) |
| ---: | :--- |
| 0 | 1 January 2027, 00:00 |
| 84,960 | 1 March 2027, 00:00 |
| 129,600 | 1 April 2027, 00:00 |
| 172,800 | 1 May 2027, 00:00 |
| 216,000 | 31 May 2027, 00:00 |
| 525,600 | 1 January 2028, 00:00 |

---

## 3. How a signalled upgrade happens

### The five stages

1. **Deployment in a release.** A release defines a *deployment*: a short name, a **signal bit**,
   a **start epoch**, and the new rule-table entries it switches on. The release notes publish
   the specification. The start epoch is set far enough after the release for miners to install
   it.
2. **Signalling.** From the start epoch, miners running the release set the deployment's bit in
   their compute shares. The bit is bound into the share itself, so a peer relaying the share
   can't add or remove it. Releases that don't know the deployment never set the bit, so **only
   compute from upgraded nodes counts** towards the threshold. A miner who doesn't want the
   change doesn't signal for it.
3. **Lock-in.** The signalling window is the 43,200 epochs (30 days) that begin at the start
   epoch. When it closes, nodes compare the verified Share-DAG weight that carried the bit with
   all verified weight in the window. At **85% or more**, the deployment is *locked in*.
   Otherwise it has *failed*: it never takes effect, and trying again needs a new release with a
   new deployment and a new window.
4. **Grace.** A locked-in deployment waits another 43,200 epochs (30 days). No rule changes
   during this time. It exists so that every operator, wallet and exchange can upgrade, and so
   that users can read the change before it applies to them. Nodes that are behind warn during
   this period (§7).
5. **Activation.** From the first epoch after the grace period, the new rules apply. Every
   upgraded node switches at exactly that epoch, because they all compute the same tally from
   the same Share-DAG.

### A worked example

| Stage | Epochs | Dates (UTC) |
| :--- | :--- | :--- |
| Release published | around 84,960 | 1 March 2027 |
| Signalling window | 129,600 to 172,799 | 1 April to 30 April 2027 |
| Locked in (if 85% or more signalled) | from 172,800 | 1 May 2027, 00:00 |
| Grace period | 172,800 to 215,999 | 1 May to 30 May 2027 |
| **Active** | from **216,000** | **31 May 2027, 00:00** |

From the start of signalling to activation always takes at least 60 days, plus the time between
the release and its start epoch.

### Why compute, and why 85%

- **Compute is what secures Credits.** It elects the committees that finalise payments and
  earns every new coin. The people providing it are the ones who must run the new rules.
- **85% is a broad majority, not a narrow one.** Miners who haven't upgraded count against the
  change, so it can't start while a large part of the network is still on old software.
- **Coins don't vote** (§6).

---

## 4. Emergency fixes at a fixed epoch

A release may switch on a rule at a fixed epoch, without signalling, **only to fix a consensus
bug**. Never for a feature, a fee, issuance, or any other economic change. Those always go
through §3.

### What counts as a consensus bug

A consensus bug is a flaw in the node software that makes it break the rules as published (in
the [whitepaper](WHITEPAPER.md) and the specifications of deployments that have activated), or
that lets honest nodes disagree about the state. For example:

- **Money from nothing:** accepting a transaction, proof or reward that creates coins the rules
  don't allow, or lets a shielded pool pay out more than went in.
- **Spending without permission:** accepting a spend that lacks a valid signature or proof, or
  a double spend.
- **Disagreement:** two honest nodes reaching different state roots from the same history, for
  example through behaviour that depends on the platform, the timing or the order of arrival.
- **Halting:** valid data that crashes or stalls honest nodes, so that the network can't
  finalise.

**Not consensus bugs:** slow code, a missing feature, a fee or limit that someone thinks is
wrong, a wallet or interface bug, or a transaction someone regrets. A bug outside consensus is
fixed in an ordinary release, with no activation epoch at all.

### What a fix may and may not do

- It makes the code enforce the published rules again, with the smallest change that does so.
  The release notes name the rule that was broken.
- It takes effect from its activation epoch onward. **It doesn't rewrite history, reverse
  transactions, or take, freeze or move anyone's coins**, even coins that came from the bug.
- It never touches anything in §5.

### How a fix is announced

- **Release notes** give the activation epoch and its date, and the class of bug. If publishing
  the details would help someone exploit the bug before most nodes have upgraded, the full
  details follow after activation.
- **The signed desktop update manifest** carries the protocol version and a **required-by
  epoch**, so Credits Desktop can tell its user that the update must be installed before that
  epoch.
- **Node warnings.** Peers tell each other which protocol version they run. A node behind a
  version that becomes required at a scheduled epoch warns: "upgrade required before epoch *N*".

The activation epoch gives operators as much time as the danger allows. For example, a fix
released on 10 June 2027 might activate at epoch 241,920 (18 June 2027, 00:00 UTC).

---

## 5. What can never change

These are constitutional. Neither a signalled deployment nor an emergency fix may change them:

1. **The emission schedule.** 100 XCR per epoch at launch; the part above a 5 XCR tail halves
   every year; after that the tail adds 2.628 M XCR a year ([WHITEPAPER.md](WHITEPAPER.md) §5.3).
   No upgrade may raise, lower, redirect or add to it.
2. **No premine.** Every coin is earned through Proof of Network Compute. No upgrade may allocate
   coins to anyone: not the project, a foundation, developers or early holders.
3. **No freeze, blacklist, seizure or clawback.** No upgrade may add a way to freeze an account,
   block an address, take coins or reverse a settled payment.

**How this is enforced, honestly.** No protocol can stop people from running different software.
What this section means is: no Credits release will ever define a deployment that changes these
rules, the rule schedule has no place for one, and a chain that changes them is not Credits.
Holders and nodes running Credits software keep the original rules. The software already refuses
polls about them (`check_poll_parameter` in `xcr-sdk`).

---

## 6. What mainnet doesn't have: coin-weighted parameter voting

The code includes **polls**: coin holders can open a poll about a parameter such as the minimum
relay fee, vote in proportion to balance, or delegate their vote (`poll-create`, `poll-vote`,
`poll-delegate`, `poll-list`). A poll records opinion. **Its result is never applied**, on any
network.

**Mainnet has no polls. The practice network keeps them** for experiments. On every network,
parameters such as the minimum relay fee, the CredScript operation limit and the dormancy
threshold change only through a signalled deployment in a release (§3).

**Why:**
- **Coins can be bought or borrowed.** In 2022 Beanstalk lost $182 million when a flash loan
  bought enough votes to pass a proposal paying the attacker ([HARD_LESSONS.md](HARD_LESSONS.md)).
  Compute can't be borrowed for one transaction.
- **A vote shouldn't change your node's rules without you.** An on-chain vote that changes
  parameters changes consensus even for operators who never installed anything and disagree.
  With signalling, a change needs a release that each operator chooses to install.
- **A lever that exists gets pulled.** On-chain control over parameters is exactly what a large
  holder, or anyone able to pressure large holders, would try to use. With no such lever, there
  is nothing to demand ([FINANCIAL_REGULATION.md](FINANCIAL_REGULATION.md)).
- **One route, not two.** Two mechanisms able to change the same rules could disagree, and
  operators would have to follow both.
- **A fair launch should stay fair.** Coins are earned through compute. Letting the largest
  balances steer the rules would hand early holders a power the launch was designed to avoid.

---

## 7. For node operators

### How to tell an upgrade is coming

- **Release notes** on GitHub list every deployment, with its signal bit, start epoch and
  specification, and every emergency fix, with its activation epoch.
- **Credits Desktop** offers signed updates; the manifest says when an update is required by a
  given epoch.
- **Your node's log and RPC** warn when peers run a newer protocol version that becomes required at a
  scheduled epoch ("upgrade required before epoch *N*") and report live status via
  `xcr-cli node-update-status --node <ip:port>`. Convert *N* to a date with §2.
- **Signalling is public and live (Phase B connected):** `RuleSchedule` tallies every PoNC share's
  `signal_bits` weighted by verified compute work (`>= 85%` lock-in -> grace period -> activation)
  and reports each deployment's live progress in `node-update-status`.

### How to update (100,000-node P2P swarm self-updater & sovereign controls)

1. **Automatic P2P Merkle-Swarm Self-Updates (`--auto-update=canary`, default on `xcr-node peer`):**
   - Nodes gossip post-quantum signed multi-platform release manifests (`XCR_NODE_RELEASE_V1`,
     verified with both Curve25519 Schnorr and `HybridSchnorr25519MlDsa65` / optional `k`-of-`n`
     `HybridMultisig`).
   - Instead of relying on GitHub or any central CDN, peers download `32 KiB` binary chunks in
     parallel over encrypted QUIC-UDP (`RequestReleaseChunk` / `ReleaseChunkData`), verifying each
     chunk's `O(log2 N)` Merkle proof before writing or relaying it, with HTTPS as an optional
     last-resort fallback.
   - Every downloaded binary must pass `<staged_bin> --self-check` in an isolated subprocess
     (verifying ML-DSA-65 + Schnorr25519, CPU PoNC share execution, and a 64-bit Bulletproof)
     before it can be staged.
   - **Canary Health Waves (`1% -> 10% -> 100%`):** deterministic per-node slots derived from
     `H(node_id || build_number)` roll out to `1%` of nodes immediately, wait for epochs to keep
     sealing cleanly before unlocking the next `9%`, and stagger the remaining `90%` smoothly so
     at most `~1%` of the network restarts in any minute.
   - **Boot Watchdog Rollback:** the previous binary is preserved as `xcr-node.prev`; if a new
     build crashes twice before sealing an epoch, the startup watchdog automatically restores
     `xcr-node.prev` and quarantines the broken build number.
   - **Sovereign Operator Modes (`--auto-update=<mode>` or `XCR_AUTO_UPDATE`):**
     - `canary` (default): automatic `1% -> 10% -> 100%` canary rollout.
     - `locked-in`: stages and verifies updates over P2P, and installs Consensus Rule upgrades only
       after the `>= 85%` compute-weight supermajority has locked in on-chain.
     - `stage`: downloads, Merkle-verifies, `--self-check`s, and seeds chunks to peers, waiting for
       the operator to restart manually.
     - `eager`: installs immediately once pre-flight `--self-check` passes.
     - `off`: disables binary downloads while keeping protocol version warnings active.
     - A value that is none of these stops the node at start with an error, in the flag and in
       the variable alike, so a mistyped `off` never leaves a node on `canary`.
     - A staged binary is installed only if its `--self-check` reports the build number its
       signed manifest names.
2. **Credits Desktop** updates itself against the pinned classical + post-quantum V3 release keys
   and SHA-256 hash before installing.
3. **Manual / Scripted Installs:** operators who prefer `--auto-update=off` or `stage` can still
   update via `scripts/install.sh`, `scripts/install.ps1`, or `scripts/redeploy-testnet-node.sh`.
4. Keep your data directory. Upgrading never needs a fresh sync (and on the practice network, a
   newer `PRACTICE_NETWORK_RUN` in a signed release automatically archives the old run's ledger
   while preserving `node_identity.bin` and `miner.wallet`).
5. **Install during the grace period, not on the last day.** Thirty days is there so that nobody
   has to rush.

### What happens to a node that doesn't upgrade

- **Before activation:** nothing changes, apart from the warnings.
- **From the activation epoch:** the node no longer follows the network. Upgraded peers send it
  data from the newer protocol version, which it refuses with an error naming that version, so
  its state stops matching theirs. A mining node stops earning, because shares and votes made
  under the old rules no longer count. A wallet connected to an old node sees an out-of-date
  balance.
- **Recovery:** install the current release and restart. The node catches up from its peers.

**Never downgrade.** A data directory written by a newer release may contain records an older
release doesn't understand. The older release refuses to open it rather than skip those records.

### Restarting the practice network

Mainnet is never restarted: after genesis every change is additive (§8) and activates as above.
The practice network can instead start again from epoch 0 when a release changes too much to
upgrade it in place, as the release with Phase A did (run 2) and the release that removed the
original RingCT shielded pool did (run 3), the release in which epochs are sealed only by
committee certificate did (run 4), and the release in which contract operations run only in
the order a seal lists them, on Pockets the seal reserves, did (run 5). A restart leaves the old chain and its test coins
behind.

- **Runs.** `PRACTICE_NETWORK_RUN` (`xcr-consensus/src/lifecycle.rs`) names the current run. A
  node writes its network and run into `network.txt` in its data directory, and refuses a data
  directory from another network or an earlier run, before reading or changing anything in it.
- **Validators** run `XCR_RESET=1 scripts/redeploy-testnet-node.sh`. It backs up the data
  directory, stops the node, moves the directory aside, and starts the new build in a fresh one
  that keeps the node's identity (`node_identity.bin`) and `miner.wallet`. All validators do this
  within a few minutes of each other, so the new run's first epochs have a quorum.
- **Credits Desktop** moves its own practice-network node folder aside by itself.
- **Wallets** keep their recovery words. Practice balances start from zero; wallets
  earn or ask the faucet again.

A restart is also the only way to make an incompatible change before genesis on the practice
network. It never replaces the activation rules above for mainnet.

---

## 8. For upgrade authors: add, don't redefine

**The rule:** a consensus change adds new things. It doesn't change the meaning of existing
ones.

- **New message, transaction or record?** Give it a **new tag**. Don't reuse or reinterpret an
  existing tag's bytes.
- **New limit or check?** Add a **new entry to the rule table** that starts at the activation
  epoch. Don't edit the value an existing entry had for past epochs.
- **Retiring an old format?** Do it in a **separate, later deployment**, once wallets have
  stopped producing it.

**Why:**

1. **Old nodes must fail loudly, not misread.** A node that doesn't know a tag refuses it and
   says why. A node that knows a tag but reads it the old way silently computes a different
   state.
2. **History must stay valid.** Nodes replay their write-ahead log on restart and late joiners
   import history through catch-up sync. Each record is checked against the rules of its own
   epoch. If an existing format changed meaning, old records would be read wrongly.
3. **The minute around activation is a boundary.** A contract operation is checked under the
   rules of the epoch whose seal runs it ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1), which
   is the same epoch on every node. But an operation built in the last seconds of epoch *N − 1*
   may be run by the seal of epoch *N*, and payments and announcements are still checked by
   each node as they arrive. With an added tag, every node treats the message the same way on
   both sides of the boundary: refused everywhere before *N*, accepted by upgraded nodes from
   *N*, and an old-format message means the same thing throughout. If an existing format changed
   meaning at *N*, the same bytes could mean two things in that minute.

**Checklist for a consensus change:**

- [ ] Uses new tags and new rule-table entries only, and changes no existing meaning.
- [ ] Every check reads the rules for the epoch of the data being checked, not "the current
      rules".
- [ ] Old records, messages and proofs still validate after activation, in tests that replay a
      log across the activation epoch.
- [ ] A node without the change refuses the new data with a clear error and doesn't crash.
- [ ] Wallets don't send the new kind of message until at least one full epoch after activation.
- [ ] Touches nothing in §5.
- [ ] Release notes give the deployment's name, signal bit, start epoch and specification.

---

## 9. Status

What exists today, what is being built, and what comes later. Planned parts are described above
as they will work; this table is the authority on what works now.

| Part | Status |
| :--- | :--- |
| 85% / 30-day / 30-day tally (`RuleSchedule` + `UpgradeGovernanceEngine`, `xcr-consensus/src/{rules,governance}.rs`) | **Built, connected, and tested.** `RuleSchedule` tallies verified PoNC share `signal_bits` at every epoch seal, locks in at `>= 8,500 bps` (`85.00%`), activates after `grace_epochs`, and reports status over `GetNodeUpdateStatus`. |
| Advisory polls (`poll-create`, `poll-delegate`, `poll-vote`, `poll-list`) | **Testnet and devnet only.** Mainnet's rules (`polls_enabled: false`) refuse polls, votes, delegation and votes by restricted key, with a message pointing here. Results are never applied on any network. |
| Check on poll parameters (`check_poll_parameter`) | **Built and enforced.** Refuses polls about changing emission, adding a premine, or adding freeze or clawback powers. |
| Signed desktop & node update manifests (`XCR_UPDATE_V1` V3 + `XCR_NODE_RELEASE_V1`) | **Built and post-quantum hardened.** Both Desktop and Node manifests verify classical Curve25519 Schnorr plus mandatory V3 post-quantum `HybridSchnorr25519MlDsa65` (`5,359`-byte self-contained signature) and optional `k`-of-`n` `HybridMultisig`. |
| **Phase A + Phase B: built and verified** | Per-network epoch rule schedule; fixed-epoch and `85%` compute-signalled activations; real PoNC mining carrying active `signal_bits`; `Hello` protocol-version & build tracking; `GetNodeUpdateStatus` (`tag 192`) / `NodeUpdateStatus` (`tag 113`); framed catch-up sync items; WAL forward-version safety; and zero-CDN P2P Merkle-swarm self-updating (`AnnounceNodeRelease` `tag 31`, `RequestReleaseChunk` `tag 32`, `ReleaseChunkData` `tag 33`, `SeedNodeReleaseChunk` `tag 191`) with `1% -> 10% -> 100%` canary waves, `--self-check`, and `.prev` watchdog rollback. |

---

## 10. Multi-repository update tiers and rapid security fixes

Because Credits is separated into seven repositories ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md)), most updates and security patches ship **without** any chain reset or 60-day consensus signalling cycle:

| Tier | Repositories / Scope | Network Coordination Needed |
| :--- | :--- | :--- |
| **Tier 1 — Client, Web & Merchant Edge** | `xcr-web`, `xcr-ios`, `xcr-android`, `xcr-ui`, `xcr-gateway` | **None.** Publish or redeploy independently at any time; zero node restarts. |
| **Tier 2 — Rolling Node & Desktop Patches** | `xcr-desktop`, plus non-consensus `xcr-core` updates (P2P/RPC DoS guards, catch-up validation, performance, CLI/SDK helpers, additive client RPC tags) | **None.** Existing and patched nodes share identical state roots; `xcr-node` rolls forward via P2P `1% -> 10% -> 100%` Canary Waves keeping `.xcr-data` intact. |
| **Tier 3 — Consensus / Wire Rule Additions** | `xcr-core` changes to `state_merkle_root()`, PoNC share validity, ZK/STARK verifiers, or WAL record meanings | **Epoch-gated via `RuleSchedule`** (§3 `85%` compute signalling for features; §4 fixed-epoch `required_by_epoch` for consensus bug fixes). Mainnet never resets. |

### Where each tier's code lives in `xcr-core`

The workspace is kept in three layers. A crate may use the layers above it in this table and never one below; `crates/xcr-contracts/tests/layers.rs` fails the build's tests if one does, or if a new crate is added without a layer.

| Layer | Crates | What a change here means |
| :--- | :--- | :--- |
| **Rules** | `xcr-types`, `xcr-codec`, `xcr-crypto` (with `xcr-os-rng`), `xcr-ponc`, `xcr-zk`, `xcr-stark`, `xcr-consensus`, `xcr-contracts` | What every node must compute identically. A change to what these compute is **Tier 3**. `xcr-contracts` and `xcr-codec` are sealed: `crates/xcr-contracts/tests/firewall.rs` fails if either names a file, socket, clock, thread or random-number API. |
| **Node** | `xcr-net`, `xcr-storage`, `xcr-node`, `xcr-release`, `xcr-secrets`, `xcr-gpu-sys` | How a node talks, stores and updates itself. Most changes are **Tier 2**. Three things in this layer are still Tier 3, because nodes must agree on them: the state root (`xcr-storage`), the order in which the node applies the rules at a seal (`xcr-node`), and any change to an existing message or record rather than an added one. |
| **Client** | `xcr-sdk`, `xcr-wallet`, `xcr-cli`, `xcr-bench-fuzz` | Wallets and tools. No node links them (`xcr-node` uses `xcr-sdk` only in its tests), so they change with **no** network coordination. |

Every byte that nodes exchange or store is written as one table line per message or record and pinned by a file of examples: signing digests (`crates/xcr-sdk/tests/vectors/signing_digests.txt`), node requests and replies (`crates/xcr-net/tests/vectors/rpc_wire.txt`), peer messages (`p2p_wire.txt` beside it) log records (`crates/xcr-storage/tests/vectors/wal_records.txt`) and the state leaves they produce (`wal_leaf_hashes.txt` beside it). A change that leaves these files untouched cannot have changed a format. A change that needs one re-written (`XCR_BLESS_VECTORS=1`) is a format change, and the diff of the file shows exactly which messages it touches: an added line is a new message or record, and a changed line alters one that nodes already exchange or store, which is always Tier 3.

### Four rapid-response lanes for security flaws between wider upgrades

1. **Wallet, UI, or Gateway fixes (`Tier 1` / `xcr-desktop`):** Tag a point release and publish a V3 hybrid-signed `XCR_UPDATE_V1` desktop manifest (checked on launch and every 30 minutes) or mobile store update.
2. **Node P2P, RPC, or DoS fixes (`Tier 2`):** Sign an `XCR_NODE_RELEASE_V1` manifest and seed chunks into any node via `xcr-cli node-release-seed`. Peers verify `32 KiB` Merkle proofs, run `<staged_bin> --self-check`, roll out across `1% -> 10% -> 100%` Canary Health Waves without any central CDN, and auto-revert to `xcr-node.prev` if a binary fails boot health checks.
3. **BFT Quorum Containment (`> 1/3` validator shield):** Because validators verify transaction and contract validity before signing votes (`on_contract_vote_request` / `FastTransfer`), a patch that rejects malformed exploit inputs blocks `2/3` `QuorumCertificate` formation across the **entire** network as soon as `> 1/3` of committee weight updates.
4. **Consensus-splitting or inflation bugs (§4 fixed-epoch emergency fix):** Gate the minimal rule repair at a near-term `required_by_epoch = N` in `RuleSchedule`, distribute via `XCR_NODE_RELEASE_V1` + `XCR_UPDATE_V1` (withholding exploit specifics until after epoch `N`), and activate synchronously across all upgraded nodes at epoch `N`.

For the 50- to 1,000-year autonomous resilience architecture (all 27 safeguards, including zombie-compute signalling horizons and founderless reproducible builds), see [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md).
