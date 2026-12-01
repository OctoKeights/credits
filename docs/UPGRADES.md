# Upgrades

**Status:** Phase A is built and tested, not yet released, and meant to land before genesis;
Phase B ships after genesis with the first signalled upgrade (see §9) · **Last updated:** 1 December 2026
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
- **Your node's log** warns when peers run a newer protocol version that becomes required at a
  scheduled epoch: "upgrade required before epoch *N*". Convert *N* to a date with §2.
- **Signalling** is public: once the tally is connected (Phase B), nodes will report each
  deployment's progress and lock-in.

### How to update

1. **Credits Desktop** updates itself. Every update is checked against the pinned release key
   and its SHA-256 hash before it's installed. An app that missed the key handover in build 117
   can't update itself and needs a fresh download.
2. **Command-line installs:** run the installer again (`scripts/install.sh` or
   `scripts/install.ps1`). It checks SHA-256 before installing.
3. **Practice-network validators:** run `scripts/redeploy-testnet-node.sh`. It backs up the
   node's data, never installs an older build, and restarts the node.
4. Keep your data directory. Upgrading never needs a fresh sync.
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
original RingCT shielded pool did (run 3). A restart leaves the old chain and
its test coins behind.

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
3. **The minute around activation is a boundary.** Gossiped contract operations are checked at
   the *receiving* node's epoch, not the sender's. An operation built in the last seconds of epoch
   *N − 1* can reach a peer that has already moved to epoch *N*, and gossip re-sends each message
   for up to about 2.4 seconds. With an added tag, every node treats the message the same way on
   both sides of the boundary: refused everywhere before *N*, accepted by upgraded nodes from
   *N*, and an old-format message means the same thing throughout. If an existing format changed
   meaning at *N*, two honest nodes could apply the same bytes differently in that minute and
   end with different state roots.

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
| 85% / 30-day / 30-day tally (`UpgradeGovernanceEngine`, `xcr-consensus/src/governance.rs`) | **Exists, not connected.** Unit tests cover lock-in at 85%, failure below it and activation after the grace period. No node runs it, so nothing on any network counts signals today. |
| Advisory polls (`poll-create`, `poll-delegate`, `poll-vote`, `poll-list`) | **Testnet and devnet only.** Mainnet's rules (`polls_enabled: false`) refuse polls, votes, delegation and votes by restricted key, with a message pointing here. Results are never applied on any network. |
| Check on poll parameters (`check_poll_parameter`) | **Exists.** Refuses polls about changing emission, adding a premine, or adding freeze or clawback powers. |
| Signed desktop update manifest | **Exists**, with a protocol version and optional required-by epoch under a second (V2) signature; V1 apps still verify it. Its key is classical Curve25519, not post-quantum ([QUANTUM_READINESS.md](QUANTUM_READINESS.md), item 15). |
| **Phase A: built and tested, not yet released** | Per-network rule schedule keyed by epoch (`xcr-consensus/src/rules.rs`) that the node's fee, committee, PoNC and account checks read; fixed-epoch activations (a multi-process test raises the minimum fee at an epoch); signal bits bound into PoNC shares; the `Hello` message, chain-id check and "upgrade required" warnings; framed catch-up sync items, so unknown ones are skipped or stop the sync with an upgrade message; the WAL refusing newer records instead of truncating; manifest V2; polls off on mainnet. Phase A changes the share and sync formats, and the same release renames the signing and state tags of the features that were renamed from other chains' names (tokens, order book, polls and the rest), which changes their signatures, ids and state root; it also gives wallets separate keys on each network (`network_seed`) and binds each share's reward key into its work. Rather than migrate, the practice network starts again from epoch 0 with this release (run 2, `PRACTICE_NETWORK_RUN`): see "Restarting the practice network" below. |
| Not in Phase A | A status RPC that reports the protocol version and peers' versions (the node logs them for now; it can be added after genesis without a wire break). A multi-process test with mixed old and new nodes. |
| **Phase B: ships after genesis, in the same release as the first signalled deployment** | Connecting the 85% tally to the node, so that deployments move through signalling, lock-in, grace and activation, and nodes report their progress. |

**What this means between genesis and Phase B:** shares can carry signal bits, but nothing counts
them, so no signalled upgrade can happen. The only way the mainnet rules can change in that time
is an emergency consensus-bug fix at a fixed epoch (§4).
