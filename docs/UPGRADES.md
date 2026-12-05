<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Upgrades

**Applies to:** `core-0.5.5` · **Last updated:** 4 December 2026

**Status.** The rule schedule, compute signalling and the peer-to-peer node updater are
implemented and tested. No updated version defines a signalled deployment yet, and two things must be
finished before one can: the release key must be pinned (§7), and the signalling tally
must survive a restart (§9). §9 says exactly what works today.

**Mainnet launch.** The official Mainnet launch is 1 January 2027 at 00:00 UTC
(`2027-01-01T00:00:00Z`), or earlier if the network is ready. Where this document shows calendar
dates, they are worked examples counted from that time. An earlier launch would move every date
below with it.

This document explains how the rules of Credits (`XCR`) change after launch, who decides, which
rules can never change, and what node operators and upgrade authors need to do.

**In brief.**
- Nobody holds an upgrade key. A rule changes only when an updated version defines it **and** at least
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
- **Upgrades can't touch the money** (§12). The running node checks every updated version against the
  money rules and refuses one that changes them, whoever signed it and however the vote went;
  runs it in a shadow on live traffic before switching; returns to the previous updated version by
  itself if the network gets slower; and installs nothing without a public notice period. Coin
  holders can refuse a rule change privately, but never start one. These safeguards are being
  built.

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

An epoch lasts 60 seconds when its seal arrives on time. An epoch closes only when its committee
seals it ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2), so a late seal makes every later epoch
late by the same amount. Epoch 0 starts when the Mainnet genesis proof verifies, about an hour
after the genesis time. Epoch *N* therefore starts no earlier than *N* minutes after Epoch 0.

| Span | Epochs |
| :--- | ---: |
| 1 day | 1,440 |
| 30 days (one signalling window or one grace period) | 43,200 |
| 1 year (365 days) | 525,600 |

The examples in this document count epochs from the genesis time
(`MAINNET_GENESIS_UNIX`, `2027-01-01T00:00:00Z`) and assume that every epoch seals on time:

| Epoch | Earliest start (UTC) |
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
   can't add or remove it. Deployments use bits 0 to 23; the top byte of the same field carries
   the highest protocol version the miner's release knows. Releases that don't know the deployment never set the bit, so **only
   compute from upgraded nodes counts** towards the threshold. A miner who doesn't want the
   change doesn't signal for it.
3. **Lock-in.** The signalling window is the 43,200 epochs (30 days) that begin at the start
   epoch. When it closes, nodes compare the verified Share-DAG weight that carried the bit with
   all verified weight in the window. At **85% or more**, the deployment is *locked in*.
   Otherwise it has *failed*: it never takes effect, and trying again needs a new release with a
   new deployment and a new window.
   A share from a release more than three protocol versions behind the version in force counts
   at half its weight for each further version, so compute left unattended on an old release
   cannot block an upgrade for ever. Its rewards are unchanged.
4. **Grace.** A locked-in deployment waits another 43,200 epochs (30 days). No rule changes
   during this time. It exists so that every operator, wallet and exchange can upgrade, and so
   that users can read the change before it applies to them. Nodes that are behind warn during
   this period (§7).
5. **Activation.** From the first epoch after the grace period, the new rules apply. Every
   upgraded node is meant to switch at exactly that epoch, because each computes the tally from
   the same sealed shares. §9 lists what is still missing for that to hold for a node that
   restarts or joins during a window.

### A worked example

The dates assume a launch at the genesis time and on-time seals (§2).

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

Before Mainnet launches there is one exception. When a safeguard is added to Mainnet's genesis
rules, the practice network receives the same rule through a fixed-epoch entry well ahead of its
current epoch, so that it keeps running without a restart and every practice node can upgrade
first. Signalled activation is not ready for a real deployment yet (§9), and the practice
network carries no real value. The first such entry is version 2, at epoch 1,000,000
(`PRACTICE_SUPPLY_FLOOR_EPOCH`).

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
- **Node warnings.** Peers tell each other which protocol version they run. When a third or
  more of a node's peers know a newer protocol version than it does, the node logs
  `[upgrade] UPGRADE REQUIRED` with the versions and build numbers, at most every ten minutes.

The activation epoch gives operators as much time as the danger allows. For example, a fix
released at epoch 230,400 might activate at epoch 241,920, which is 11,520 epochs (eight days)
later.

---

## 5. What can never change

These are constitutional. Neither a signalled deployment nor an emergency fix may change them:

1. **The emission schedule.** 100 XCR per epoch at launch; the part above a 5 XCR tail halves
   every 525,600 epochs (about a year); after that the tail adds 2.628 M XCR a year ([WHITEPAPER.md](WHITEPAPER.md) §5.3).
   No upgrade may raise, lower, redirect or add to it.
2. **No premine.** Every coin is earned through Proof of Network Compute. No upgrade may allocate
   coins to anyone: not the project, a foundation, developers or early holders.
3. **No freeze, blacklist, seizure or clawback.** No upgrade may add a way to freeze an account,
   block an address, take coins or reverse a settled payment.
4. **The forwarding-pay formula, once active.** How the share of rewards paid for forwarding
   traffic is set, including its self-adjusting target, floor and ceiling and the rule that it
   never exceeds one half ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §2.3). The formula is not
   active yet; when the release that activates it ships, it joins this list permanently.
5. **Who may send a release, and who may install one.** The release keys, with the founder in
   spot 0, decide when an update can be sent, from epoch 0 on. They do not retire. There is no
   second phase. A node installs a signed release after the shadow run agrees. Once its window
   is full and spread so that one author cannot block an 85% vote, it also waits for that vote
   and the grace period (§11). The ledger records the epoch the old size thresholds were met.
   That record does not change who may send or install an update.
6. **The pool turnstile.** The shielded pool never pays out more than went into it.
7. **The safeguards of §12.** The check of every release against the money rules, the shadow
   run, automatic rollback and the notice period. No release may remove or weaken them.

**How this is enforced, honestly.** No protocol can stop people from running different software.
What this section means is: no Credits release will ever define a deployment that changes these
rules, the rule schedule has no place for one, and a chain that changes them is not Credits.
Holders and nodes running Credits software keep the original rules. The software already refuses
polls about them (`check_poll_parameter` in `xcr-contracts`). Beyond that, every running node
checks each new release against the money rules before installing it and refuses one that
changes them, whoever signed it and however compute signalled (§12, being built).

---

## 6. What mainnet doesn't have: coin-weighted parameter voting

The code includes **polls**: coin holders can open a poll about a parameter such as the minimum
relay fee, vote in proportion to balance, or delegate their vote (`poll-create`, `poll-vote`,
`poll-delegate`, `poll-list`). A poll records opinion. **Its result is never applied**, on any
network.

**Mainnet has no polls** (`polls_enabled: false`). **The practice network keeps them** for experiments. On every network,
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
- **Credits Desktop** offers signed updates. The manifest says when an update is required by a
  given epoch, and the app then shows "Required before epoch *N*".
- **Your node's log** warns when a third or more of its peers know a newer protocol version
  (`[upgrade] UPGRADE REQUIRED`).
- **`xcr-cli node-update-status --node <ip:port>`** reports the node's build and protocol
  version, the newest updated version it has seen, its update mode and rollout wave, how many peers are
  ahead, and the progress of each signalled deployment. Convert an epoch to a date with §2.
- **Signalling is public.** `RuleSchedule` adds up the `signal_bits` of every sealed share,
  weighted by verified work, and locks a deployment in at 85% or more (§3).

### How to update

**Before a node release is signed.** `xcr-cli node-release-sign` runs `xcr-node --release-suite` on each binary it is about to sign, and signs nothing if that fails. The binary recomputes every pinned message, log record, state leaf, fee split and named refusal, and it runs an accept and a refuse through each crate and each node module compiled into it. The kernel is checked through every decision it makes: each public rule and both sides of each branch, every epoch of the first two years of issuance and every halving boundary after that, and the seal chain's forged, broken, and minority cases. Those results must match the pins compiled into it (`crates/xcr-node/src/self_update/release_suite.rs`). The modules that only run once a socket is open are named and are not started here. A case with no pin is not covered. This is earlier than the shadow run: the shadow run still happens on each node's own ledger after the release is sent.

**Before a node update can install.** The node updater accepts only a node binary signed under
the release authority compiled into it: the pinned authentication key and the release key
(`crates/xcr-release/src/release_authority.rs`). A screen change does not use that path (§10).
The release key, `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`, is still a placeholder. Until it is
pinned, no node release verifies under the official authority, so the node updater installs
nothing on the public networks, and the readiness test `official_release_authority_is_pinned` fails
([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §5). A private network can name its own
authority in `XCR_RELEASE_AUTHORITY`. Until the key is pinned, operators update with the scripts
in item 3.

**How a node hears a release.** A node does not look one up. It hears a release when a peer
sends the signed manifest. That starts when someone seeds the signed release into any node.
That node can still be running the old binary. Every node that holds the manifest tells each
new peer as they connect, and passes a newly accepted one on once. A neighbor's build number
only says which binary that neighbor is running. If no peer serves the file, and the manifest
names an HTTPS address, the node tries that address once and checks the bytes the same way.
After the checks in this section have passed, `xcr-node peer` replaces its own binary and
restarts. Its place in the rollout waves is the wait that remains.

1. **The node updates itself over the peer-to-peer network** (`--auto-update=canary`, the
   default for `xcr-node peer`).
   - **Manifests.** Nodes pass on signed manifests for updated versions, for every platform
     (`XCR_NODE_RELEASE_V1`). A manifest needs both a classical Curve25519 Schnorr signature and
     a quantum-safe signature under the pinned key: one `HybridSchnorr25519MlDsa65` key, or a
     `k`-of-`n` `HybridMultisig` policy.
   - **Download.** Peers fetch the binary in `32 KiB` chunks over the encrypted transport
     (`RequestReleaseChunk`, `ReleaseChunkData`) and check each chunk's Merkle proof before
     writing it or passing it on. If no peer answers and the manifest names an HTTPS address,
     the node tries that once; the result is checked the same way.
   - **Self-check.** A downloaded binary must pass `<staged_bin> --self-check` in a separate
     process before it is staged. The check verifies an ML-DSA-65 and Schnorr signature, runs a
     CPU PoNC share and verifies a 64-bit Bulletproof. The binary is installed only if its
     self-check reports the build number that its signed manifest names.
   - **Money-rule check and shadow run** (§12). The node then checks the binary
     against the money rules (`--constitution-report`) and runs it for a day beside itself on
     its own live ledger (`--shadow-replay`). An updated version that fails either is never installed.
   - **Never older, checked again when installed.** A node takes an updated version only for a build
     number higher than the one compiled into the running binary, so a replayed older manifest
     is refused, before and after a restart. When the update is applied, the node reads the
     staged file again in full, checks its length, SHA-256 and chunk root against the manifest's
     entry for this OS and CPU, and writes exactly those checked bytes over the executable
     (`verified_staged_binary`). Manifests carry no expiry date: a node that is cut off from
     newer manifests stays on its build, and the `required_by_epoch` of a needed upgrade, not a
     manifest's age, is what stops an outdated node. **No signed expiry, decided December
     2026:** an expiry could strand a node that was offline longer than it, because the
     manifest of the upgrade it needs to follow a `required_by_epoch` would have expired, and
     after the handover (§11) there are no keys left to sign a fresh one. A replayed manifest
     can only offer a build the node already has or has passed, which it refuses.
   - **Mainnet needs a pinned `k`-of-`n` policy.** A Mainnet node trusts only the release
     authority compiled into its build, and only once that is a pinned `k`-of-`n` policy (§11).
     Until then its updater is off and refuses every updated version, with no fallback to an unsigned
     hash, and an `XCR_RELEASE_AUTHORITY` setting is an error on Mainnet. Test networks may use
     a single key, or a key named in `XCR_RELEASE_AUTHORITY`.
   - **Rollout waves.** Each node derives a slot from its address and the build number. Nodes
     in the first 1% install as soon as the updated version has passed its shadow run (§12); the next 9%
     install after a quarter of the rollout window that the manifest sets; the remaining 90% are
     spread over the rest of it. A node outside
     the first 1% installs only after at least one epoch has sealed since it first saw the
     updated version.
   - **Rollback.** The previous binary is kept as `xcr-node.prev`. If the new build fails to
     start twice before it reaches its normal running loop, the next start restores
     `xcr-node.prev` and sets the failed binary aside (`update_boot_guard.txt` in the data
     directory keeps the count). It also goes back by itself if seals or confirmations get
     clearly slower in the day after the switch (§12 item 4, being built).
   - **Modes** (`--auto-update=<mode>` or `XCR_AUTO_UPDATE`):
     - `canary` (default): the waves above.
     - `locked-in`: as `canary`, but an updated version with a newer protocol version installs only once
       its deployment has locked in, the manifest sets a required-by epoch, or a third of the
       node's peers already know that version.
     - `stage`: downloads, verifies, self-checks and passes chunks on, then waits for the
       operator to restart.
     - `eager`: installs as soon as the self-check, the money-rule check and the shadow run
       (§12) have passed, without waiting for a rollout wave.
     - `off`: never downloads or replaces the binary. Protocol version warnings stay on.
     - Any other value stops the node at start with an error, in the flag and in the variable
       alike, so a mistyped `off` never leaves a node on `canary`.
2. **Credits Desktop** runs a node in the background so the wallet can follow the network and
   mine. That copy does not replace itself, and a node release is not installed inside the app.
   The screens and the wallet are §10. A button or a layout ships without the release keys, for
   people to download. The app can still offer **Update now** for a desktop build signed with
   the pinned keys: it checks a few seconds after launch and every 30 minutes, and installs
   nothing until the person chooses it. That check is not the shadow run and not the compute
   vote. The node program inside the app changes when the person installs a new desktop build.
   Desktop binaries are published on GitHub with build-provenance attestations
   ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1).
3. **Manual or scripted installs.** `scripts/install.sh` and `scripts/install.ps1` install
   `xcr-node` and `xcr-cli` from an updated version published on GitHub, and `scripts/redeploy-testnet-node.sh` updates
   a running practice-network validator. Each checks that updated version's signed archive manifest
   (`XCR_ARCHIVES_V1`) and the download with `xcr-release-verify` under the pinned authentication key and the release key.
   Until the release key is pinned they warn and check only the SHA-256 file published with that
   updated version, which catches a damaged download but is not an authorisation key, and only for a testnet
   updated version: a Mainnet install or update without a verified authorisation key is refused (exit status 1)
   ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1).
4. **Keep your data directory.** Upgrading never needs a fresh sync. On the practice network, a
   node that receives a signed updated version with a newer `PRACTICE_NETWORK_RUN` sets the old run's
   ledger aside and keeps `node_identity.bin` and `miner.wallet`.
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
upgrade it in place. It has done so four times: for the release that introduced the rule
schedule (run 2), the release that removed the original RingCT shielded pool (run 3), the
release in which epochs are sealed only by committee certificate (run 4), and the release in
which contract operations run only in the order a seal lists them, on Pockets the seal reserves
(run 5, the current run). A restart leaves the old chain and its test coins behind.

- **Runs.** `PRACTICE_NETWORK_RUN` (`crates/xcr-consensus/src/lifecycle.rs`) names the current run. A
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

### The same rule for wallets: keys and wallet files

A client update must never change which keys a recovery phrase gives, or how a wallet file
already on someone's disk is read. Most funds lost to wallet updates in other projects were lost
this way: a patch changed a derivation string, or rewrote an unversioned file format, and people
who had not kept their recovery words could not get back in. Decided December 2026:

- **Derivation is frozen.** The domain strings and paths that turn the 24 words into the XCR keys
  and the keys for the seven other chains (Bitcoin, Litecoin, Ethereum, Base, Arbitrum, Solana and
  XRPL, in `xcr-multichain`) never change. A new key type gets a new domain string.
- **Golden vectors guard it.** A fixed test phrase must give the same addresses on all eight
  chains in every release, and a release whose tests give anything else does not ship. The
  phrase is public test data (the seed `01 02 … 20`): `amberborn april grainborn …`. In
  `xcr-core`, `crates/xcr-wallet/tests/frozen_seed_derivation.rs` pins, for Mainnet and the
  practice network, the network seed, the Pocket address and key commitment, the legacy Pocket
  address, the stealth meta-address and view key, the guardian and escape keys and the
  shielded-pool keys, plus the word list and every `XCR.WALLET.*` domain string and network id.
  In `xcr-ui`, `crates/xcr-multichain/tests/frozen_seed_derivation.rs` pins the same phrase's
  Bitcoin, Litecoin, Ethereum, Base, Arbitrum, Solana and XRPL addresses on both networks, the
  exported keys, and every BIP-32 / SLIP-0010 path and HMAC key. A failing test says "this would
  lose users' funds; add a new versioned derivation instead". The XCR Pocket and stealth values
  and every other-chain address were also computed by independent code (Python with hashlib,
  `cryptography`, dilithium-py, kyber-py, bip_utils and xrpl-py), not only by this code.
- **Every wallet file says its format.** Each `.wallet` format starts with its own 8-byte header
  (`XCRSEED1` for a plain file, `XCRENC01` to `XCRENC06` for the encrypted ones), and a new format
  gets a new header instead of changing an old one. An app keeps reading every format it ever
  wrote, and never rewrites a file in an older app's format. It moves an older file to the
  current format only after the file has opened, keeping the old file beside it as
  `<name>.v<old>.bak` until the next open, and it refuses a file from a newer version, asking
  the user to upgrade, instead of opening or overwriting it. One file of every format is kept as
  a test fixture, and a test fails if the current format's bytes change
  ([SECURITY.md](SECURITY.md), "Wallet file versions").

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

This table is the authority on what works now.

| Part | Status |
| :--- | :--- |
| Per-network rule schedule (`RuleSchedule`, `crates/xcr-consensus/src/rules.rs`) | **Built and enforced.** Every check reads the rules of the epoch it concerns. Mainnet's and the local development network's tables hold one entry, their genesis rules, which include recording the release handover (`records_release_handover`, §11 item 4). The practice network's adds a second (version 2, fixed at epoch 1,000,000, `PRACTICE_SUPPLY_FLOOR_EPOCH`) with safeguards Mainnet has from genesis: the supply line of [SUPPLY_MANAGEMENT.md](SUPPLY_MANAGEMENT.md), the pool fast path of [CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.3.1, handle release and expiry, stateless guardian keys, the heirs' claim window, pool note eras and the seal-time cap ([LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) §3). |
| Planned Mainnet deployment: shielded-pool deposits | **Decided, not defined yet.** Mainnet launches with `shielded_pool_deposits: false`, so its nodes refuse deposits into the shielded pool ([ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §3). Once an external audit of `xcr-stark` signs off, a release adds a second `MAINNET_TABLE` entry, a signalled one (§3) that changes nothing but `shielded_pool_deposits: true`, and deposits open at the epoch it activates. It needs the signalling tally to survive restarts first (below). The practice network and local devnets have deposits open from genesis. |
| Fixed-epoch activation (§4) | **Built and tested** with local test schedules. Used once, on the practice network only, for the entry above; signalled activation is not ready for a real deployment yet (below). No Mainnet entry uses one. |
| Signalled activation: 85% over 30 days, then 30 days of grace (§3) | **Built and tested; no release defines a deployment yet.** Miners set `signal_bits` in their shares, and the node adds them up at every seal (`record_epoch_share_signals`), locks in at 8,500 basis points and activates after `grace_epochs`. From the first seal of a window the tally is a ledger record (`SetSignalTally`, tag 62) and a leaf of the state root, so a restart, a compaction and a catch-up all keep it, and a node that has not seen the window cannot invent one. Before any window the record is absent and the state root is unchanged. No release defines a deployment today. |
| Stale-version weighting (`effective_governance_weight`, `crates/xcr-consensus/src/governance.rs`) | **Built and enforced.** Shares carry their release's highest known protocol version in the top byte of `signal_bits`; the tally counts a share more than three versions behind the version in force at half its weight for each further version (`record_seal_signals`). Shares that name no version (relay and proving work, and releases before this rule) count in full. `UpgradeGovernanceEngine` is library code the node does not use. |
| Update status (`GetNodeUpdateStatus`, request tag 192; `NodeUpdateStatus`, reply tag 113) and peer version tracking in the `Hello` message | **Built.** |
| Advisory polls (`poll-create`, `poll-delegate`, `poll-vote`, `poll-list`) | **Practice network and local devnet only.** Mainnet's rules (`polls_enabled: false`) refuse polls, votes, delegation and votes by restricted key, with a message pointing here. Results are never applied on any network. |
| Check on poll parameters (`check_poll_parameter`) | **Built and enforced.** Refuses polls about changing emission, adding a premine, or adding freeze or clawback powers. |
| Signed update manifests (`XCR_UPDATE_V1` for Credits Desktop, `XCR_NODE_RELEASE_V1` for the node) | **Built; waiting for the release key.** Both need a classical Curve25519 Schnorr signature and a quantum-safe signature (`HybridSchnorr25519MlDsa65`, or a `k`-of-`n` `HybridMultisig` of at most 6 signatures) under the pinned authority. `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` is a placeholder until the key is pinned (§7). |
| Peer-to-peer node updater (`AnnounceNodeRelease`, P2P tag 31; `RequestReleaseChunk`, tag 32; `ReleaseChunkData`, tag 33; `SeedNodeReleaseChunk`, request tag 191) | **Built and tested** (`crates/xcr-node/src/self_update.rs` and `self_update/`; end-to-end test `crates/xcr-cli/tests/p2p_self_update_swarm.rs`), with rollout waves, `--self-check` and rollback to `.prev`. It installs nothing under the official authority until the release key is pinned. |
| Who may publish releases (§11): `k`-of-`n` policy, signed replacement policies checked from the pinned authority, and the compute vote before a node installs | **Built and enforced** by the node updater (`crates/xcr-node/src/self_update/handover.rs`). The keys are for a node binary only (§10). They decide when that binary can be sent. A concentrated window cannot veto it. A wide window also requires 85% and the grace period. The ledger measures every seal against the thresholds of §11 item 4 and records the epoch they were met (`crates/xcr-state/src/release_handover.rs`), on Mainnet and the local development network from genesis (`records_release_handover`); the practice network does not record it. That record does not change the install rule. Credits Desktop still checks the pinned keys before it offers Update now; a screen change that should not wait is published for download instead. |
| Forward-version safety: framed catch-up sync items, and a write-ahead log that refuses records it doesn't know | **Built and tested.** |
| Upgrades that can't touch the money (§12): the money-rule check before install, the money guard on every seal, the shadow run, automatic rollback, and the notice period with its countdown | **Built** (Sam's decision, 4 December 2026). Every node's updater runs them. |
| Two-sided consent (§12 item 3): private holder signals over coins held at the snapshot | **Being built** (Sam's decision, 4 December 2026). The zero-knowledge signal and the refusal rule are written; signals are not yet carried in seals. Until they are, and while the shielded pool is closed on Mainnet, compute decides alone. |

---

## 10. Multi-repository update tiers and rapid security fixes

### What needs the release keys

The release keys do two jobs: they allow a **node** binary to be sent, and a node checks that signature before it will run it. Changing who the keyholders are uses the same keys. Nothing else does.

| What is changing | Release keys | Shadow run and the compute vote |
| :--- | :--- | :--- |
| A button, a label, a colour, a layout, help text, a website, a phone screen, or a gateway page | **No.** Publish it. | **No.** No node restarts. |
| Credits Desktop, the wallet, and the CLI, when the change is what a person sees or does on their own machine | **No.** People install it when they choose. It is not a node release. | **No.** |
| A new `xcr-node` binary, including a small fix inside that binary | **Yes.** The keys sign the manifest. | **Yes.** The shadow run always. The 85% vote and the grace period only once that node's window is wide enough (§11). |
| What every node must compute the same way: a state root, a share, a contract, a proof, or the meaning of a stored record | **Yes,** because it ships in a node binary. | **Yes,** and it also waits for its epoch (§3 or §4). |
| Who the keyholders are | **Yes.** The current keys sign the replacement. | No. This is not a software install. |

A button does not go through the node path. The node cannot see that a new binary only changed a log line, so the way to avoid the keys, the shadow run, and the vote is to keep the change out of `xcr-node`. Credits Desktop still checks the pinned keys before it offers **Update now**; a screen change that should not wait on the custodians is published for people to download, and is not pushed out as a node release.

Credits is split into seven repositories ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md)), so most updates and security patches ship without a chain reset and without the 60-day signalling cycle:

| Tier | Repositories and scope | Network coordination needed |
| :--- | :--- | :--- |
| **Tier 1: screens and a person's own tools** | `xcr-web`, `xcr-ios`, `xcr-android`, `xcr-ui`, `xcr-gateway`, `xcr-desktop`, and the CLI, wallet, and SDK when the change does not alter what a node computes | **None.** No release keys. Publish or redeploy at any time. No node restarts. |
| **Tier 2: a new node binary that does not change consensus** | `xcr-core` changes outside the rules layer (P2P and RPC denial-of-service guards, catch-up validation, performance, added client RPC tags) | **The release keys, the shadow run, and the compute vote when it counts (§11).** Patched and unpatched nodes still compute the same state roots. The node is updated in place and keeps its data directory. |
| **Tier 3: consensus and wire rule additions** | `xcr-core` changes to `state_merkle_root()`, PoNC share validity, what a contract operation does, ZK or STARK verifiers, or the meaning of a WAL record | **Gated by epoch in `RuleSchedule`:** §3 signalling for features, §4 fixed epoch for consensus bug fixes. Mainnet never resets. |

### Where each tier's code lives in `xcr-core`

The workspace is kept in three layers. A crate may use the layers above it in this table and never one below; `crates/xcr-contracts/tests/layers.rs` fails the build's tests if one does, or if a new crate is added without a layer.

| Layer | Crates | What a change here means |
| :--- | :--- | :--- |
| **Rules** | `xcr-types`, `xcr-codec`, `xcr-crypto` (with `xcr-os-rng`), `xcr-ponc`, `xcr-zk`, `xcr-stark`, `xcr-consensus`, `xcr-contracts`, `xcr-wire`, `xcr-kernel`, `xcr-state`, `xcr-ops` | What every node must compute identically, including how an epoch is sealed (`xcr-kernel`), the ledger state, its records and its root (`xcr-state`), what each contract request writes to the ledger (`xcr-ops`), and every message nodes and wallets exchange (`xcr-wire`). A change to what these compute, or to an existing message, is **Tier 3**; a new message is additive. `xcr-codec`, `xcr-contracts`, `xcr-wire`, `xcr-kernel`, `xcr-state` and `xcr-ops` are sealed: `crates/xcr-contracts/tests/firewall.rs` fails if one names a file, socket, clock, thread or random-number API outside its tests (`xcr-wire` may carry an IP address as a value, never open a socket). `xcr-ops` also uses `xcr-stark`, which is not sealed, to verify the shielded pool's proofs (`xcr-ops/src/pq_pool.rs`). The firewall lets `xcr-stark` name such an API only on the lines it lists: the scoped threads in `par.rs`, whose results do not depend on the number of threads, and the solvency prover's random seed, which verifying never reads. |
| **Node** | `xcr-net`, `xcr-durable-fs`, `xcr-storage`, `xcr-node`, `xcr-release`, `xcr-secrets`, `xcr-gpu-sys` | How a node talks, stores and updates itself: sockets, the encrypted transport, the DHT and the RPC client (`xcr-net`), the ledger, and the daemon. Most changes are **Tier 2**. One thing in this layer is still Tier 3, because nodes must agree on it: the order in which the node applies the rules at a seal (`xcr-node`). |
| **Client** | `xcr-sdk`, `xcr-wallet`, `xcr-cli`, `xcr-bench-fuzz` | Wallets and tools. No node links them (`xcr-node` uses `xcr-sdk` only in its tests), so they change with **no** release keys and **no** network coordination. |

Every byte that nodes exchange or store is written as one table line per message or record and pinned by a file of examples: signing digests (`crates/xcr-sdk/tests/vectors/signing_digests.txt`), node requests and replies (`crates/xcr-wire/tests/vectors/rpc_wire.txt`), peer messages (`p2p_wire.txt` beside it), log records (`crates/xcr-state/tests/vectors/wal_records.txt`) and the state leaves they produce (`wal_leaf_hashes.txt` beside it). A change that leaves these files untouched cannot have changed a format. A change that needs one re-written (`XCR_BLESS_VECTORS=1`) is a format change, and the diff of the file shows exactly which messages it touches: an added line is a new message or record, and a changed line alters one that nodes already exchange or store, which is always Tier 3.

### Four ways to ship a security fix between wider upgrades

1. **A screen, a wallet, or the gateway (Tier 1).** Publish it. No release keys and no node release. Phone apps go out through their stores. A desktop build is there for people to install; it is not put through the node updater.
2. **Node P2P, RPC or denial-of-service fixes (Tier 2).** Sign an `XCR_NODE_RELEASE_V1` manifest (`xcr-cli node-release-sign`) and hand the binary to any node with `xcr-cli node-release-seed`. Peers verify each `32 KiB` chunk's Merkle proof, run `<staged_bin> --self-check`, install in waves and restore `xcr-node.prev` if the new binary fails to start twice (§7). This path needs the release key to be pinned.
3. **Payment checks contained by the quorum.** Each validator checks a payment before it votes for it (`validate_fast_transfer_state`, `check_fast_transfer_signature`), and a payment is final only with votes from more than two thirds of the committee's weight. A patch that makes validators refuse a malformed payment therefore stops such payments from becoming final as soon as members holding more than one third of the weight run it. This does not extend to contract operations: every node runs the operations a seal lists ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1), so a fix that changes what an operation does is a consensus change and takes lane 4.
4. **Bugs that split consensus or create coins (§4, fixed epoch).** Gate the smallest rule repair at an epoch *N* in `RuleSchedule`, set `required_by_epoch = N` in the `XCR_NODE_RELEASE_V1` and `XCR_UPDATE_V1` manifests, and withhold the details of the exploit until after epoch *N*. All upgraded nodes switch at epoch *N*.

[LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) covers the long-horizon risks, including miners that never upgrade and releases after the founding signers are gone.

---

## 11. Who can publish releases: from key custodians to the network

**Status:** active in the node updater and in the ledger. The release keys decide when an
update can be sent. A node checks that signature against the current release authority: the
one pinned in its build (§7), followed through each replacement policy the previous one signed
(`ReleaseAuthorityChain`, `crates/xcr-release/src/release_succession.rs`). There is no second
phase. While the window a node has seen is too small or too concentrated for an 85% vote to
mean a network, the keys and the shadow run are the install rule, and compute cannot veto.
Once the window is full, every author holds at most 15%, and it takes at least 7 authors to
make half the compute, a node installs only when 85% have signalled for one rebuilt source
and the grace period has passed, and only after its shadow run has agreed (§12). A signal
with no source tree or no toolchain is not counted. The ledger still records the epoch the
old size thresholds were met (item 4, `crates/xcr-state/src/release_handover.rs`). That record
does not change the install rule (`crates/xcr-node/src/self_update/handover.rs`). Mainnet and
the local development network record it from genesis (`records_release_handover` in their rule
tables); the practice network's table has no entry for it.

One part is still to come: Credits Desktop's updater checks releases against its pinned
authority only; following replacement policies and the handover there is planned.

The network itself does not depend on a release key: payments, mining, seals and rewards keep
working without one. The keys decide when an updated version can be sent. The network decides
when a node installs it, from the seals that node has seen
([WHITEPAPER.md](WHITEPAPER.md) §5.3).

### The keys, from epoch 0

1. The key custodians make the release key from their authentication keys (`xcr-cli release-policy`).
   The group has no fixed size, and the size sets the vote (decided by Sam Keightley on
   2026-12-05). More than half of the current group approve an updated version: 2 of 2, 2 of 3,
   3 of 4, 3 of 5, 4 of 6, 4 of 7, or 5 of 8. The software holds at most 8 people and asks for
   at most 6 signatures. They are held by different people on separate offline machines in
   different places. The founder is spot 0 on that list and has the same vote. There is one
   founder. When the founder leaves, spot 0 stays empty and is not counted. It is not filled.
   After that the core maintainers steer.    The keys decide when an updated version can be sent:
   more than half of the people still on the list approve it, and the pinned launch key signs
   it. A node installs it by the rule at the top of this section: the keys and the shadow run
   while its window is too small or too concentrated, and 85% of compute plus the grace period
   once that window is full, every author holds at most 15%, and at least 7 authors make half
   the compute.
2. Each authentication key is also split into Shamir shares held by people that the
   key custodian trusts (`xcr-cli split-backup`), so their place can be taken over if they die or
   become unable to act, without anyone holding the key whole in the meantime: the share holders
   rebuild the key (`combine-backup`) only to approve the replacement that names a successor.
3. Add, remove, and update of a core maintainer use the same functions as an updated version.
   `release-policy --replaces` writes the new list, each key custodian produces an authorisation key
   with `release-cosign`, and `release-combine` puts those keys on the new release key. It takes
   one more authorisation key than an updated version: all of a
   group of 2, 3, or 4, then 4 of 5, 5 of 6, 5 of 7, or 6 of 8. The people who can approve an
   updated version cannot change the group by themselves. The new release key approves later
   updated versions with more than half of the new group, and it is a release key never used
   before. The combiner waits 30 days and leaves out a signature whose owner takes it back
   during that wait; a node accepts the change once those signatures are on it. In a group of
   2, 3, or 4 the change needs every key, so an empty seat is signed with that key's shares.
   From 5 people upward the others can replace one seat without that person's signature.
   Every node checks the chain of replacements from the keys pinned in its build, and refuses a
   second, different replacement from a release key already replaced. Each updated version pins
   the keys current when it was built. No single person or machine can publish an updated
   version or block one. A single founder key, if one was pinned, is refused for updated
   versions and for handing over after ten years (`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`).

### Making the keys: the key ceremony

The keys are made once, in a short session on a computer that has never been online, so
that no private key ever touches a networked machine. Decided December 2026: the policy is 3 of
5 hybrid keys (classical and post-quantum). [KEY_CEREMONY.md](KEY_CEREMONY.md) is the
step-by-step script and checklist for the session, and the list of what it must produce is in
[RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1, *Turning it on*.

1. **Prepare.** Boot a spare computer from a freshly written Linux USB stick, with networking
   off, and copy in an `xcr-cli` binary whose hash matches the updated version.
2. **Make each key.** For each of the five keys, run `xcr-cli release-keygen` with a new
   encrypted release wallet saved to its own USB stick, and back that wallet up as Shamir shares
   (`xcr-cli split-backup`, item 2 above). Write down the public key it prints.
3. **Make the policy.** Run `xcr-cli release-policy --threshold 3 --members <the five public
   keys> --pubkey <the pinned authentication key>`. The authentication key comes from a sixth release
   wallet made in the same session; it adds its authorisation key to each updated version but is not
   a member, so it can't approve one alone. Only public keys and the policy's commitment leave the
   room.
4. **Store the keys apart.** Each USB stick goes to a different place, and some to people the
   founder trusts. No one place or person holds three.
5. **Wipe the computer.** Then pin the public policy in `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`
   ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §5), so the node and Credits Desktop
   updaters accept nothing without three signatures.

Until the real policy is pinned, the key in the code is an all-zero placeholder, which no
signature matches: no updated version installs, and the release workflow refuses to publish a Mainnet
updated version (`official_release_authority_is_pinned`). Each later updated version follows
[KEY_CEREMONY.md](KEY_CEREMONY.md) §7: the publish script checks that three builders reproduced
the files, the pinned authentication key approves it, three key custodians each send one
authorisation key, and the same script publishes. The ceremony has not been held yet.

### The size record

4. **When it starts.** Automatically, when the network's own seals show that it is broadly held
   and used. Nobody switches it on by hand, and no node decides it alone: each seal records in
   the ledger the compute it credits to each share author and the fees it settled
   (`RecordSealCompute`, WAL tag 59), and the ledger records the epoch the Phase 2 thresholds were met at
   (`xcr_state::release_handover`). Every node reaches the same answer from the same seals, the
   answer is in the state root, and a node that joins from a snapshot learns it with the rest of
   the state (`RestoreReleaseHandover`, WAL tag 60).

   *Decided by Sam Keightley on 2026-12-04.* These measures replace "10,000 independent compute
   nodes across 500 autonomous systems, and 43,200 epochs of deep liquidity": seals carry no
   network addresses and nothing on chain defines liquidity, so two of those three could never
   be measured. The measures are read day by day (a day is 1,440 epochs, a thirtieth of the
   window of §3), and a day counts only if the ledger applied every one of its seals. The ledger
   records that epoch at the last seal of a day when all three hold. The keys keep deciding when an
   update can be sent:

   - **Compute nodes.** On each of the last 30 days, it took at least 10,000 share authors,
     counted from the largest down, to make up more than half of that day's compute. There is
     no set minimum share: an author counts only if it holds as much compute as the smallest
     author still needed to reach half, so the bar follows the measured distribution of compute
     as the network grows or shrinks. Work split across many small addresses adds nothing to the
     count, and an address large enough to count costs as much compute as the real node it
     stands beside.
   - **Concentration.** On each of those days, no single author held more than 15% of the day's
     compute: more than that could block every release alone once releases need 85%.
   - **Use.** Every one of the last 43,200 sealed epochs settled fees, and the fees settled in
     the last 30 days are at least those of the 30 days before. Fee volume is judged against the
     network's own history, never against an amount, so it means the same in any century and at
     any price.

   **The values that are fixed, and why.** Every quantity above is measured from seals except
   these. *10,000* is the number in [WHITEPAPER.md](WHITEPAPER.md) §5.3, kept by Sam's
   decision; it is a count of shares of compute, not an amount, so it keeps its meaning at any
   network size. Counted to half the compute, it means at least 20,000 nodes of even size.
   *One half* is the majority line: an operator holding a majority of compute could inflate any
   count by splitting its work, and no measure on chain can tell its addresses from real nodes,
   so the count is taken where an honest majority still decides it. *15%* is `100% - 85%`, the
   release rule's own complement, not a separate choice. *30 days*, *43,200 epochs* and *85%*
   are §3's window and supermajority. A cap on the largest author judged against the
   distribution (a multiple of the median author's share, say) was considered and not adopted:
   the multiple would be a number picked by hand. Concentration is judged against the measured
   distribution by the count itself, which is a concentration measure: how many of the largest
   authors it takes to make up half of the compute. The 15% line adds the one bound the count
   can't give, on a single author large enough to veto releases.

   **What the measures can't see.** An address is not an operator: nothing on chain tells one
   operator running many nodes from many operators. The tests bound what splitting buys rather
   than rule it out: every counted address costs real compute, and only an operator with a
   majority of compute, which could already outvote the network, could pass them alone. Anyone
   can pay fees, so the use tests show sustained use, and the compute tests carry the security
   weight. A node that missed seals measures nothing new itself; it takes the ledger's answer.
5. **What the record does not change.** The founder still sits in spot 0. The keys still decide when an update can be sent. The ledger's record does not change the install rule at the top of this section. When that rule asks for a vote, a node installs a new release
   only when 85% or more of the compute in its window has signalled for one rebuilt source,
   identified by the hash of its reproducible build (`reproducible_build_hash`: the version,
   build number and every binary's hash, not who signed the manifest). Miners signal as in §3,
   with the same weight: each signs the build with the key its shares are authored with
   (`ReleaseBuildSignal`, `XCR_RELEASE_SIGNAL_V1`; `xcr-cli node-release-signal`, handed to its
   node with `xcr-cli node-release-seed --manifest <signal>`), and counts for the compute that
   the seals of the last 30 days credit it with. Signals travel between nodes like manifests; they are not
   carried in shares, so they change no consensus rule. A release the keys did not sign is
   refused. The shadow run still has to agree before a node swaps its binary (§12).
6. **Safeguards.** A release must be reproducible from its published source, so anyone can
   check that the binary matches the code. When the window requires the vote, nodes wait a
   grace period after it reaches 85% before installing it, so operators and users can inspect
   it first: 43,200 epochs (30 days), the grace of §3, counted from the epoch the node first
   saw the build reach 85%. A build that falls below 85% starts its grace again, and no update
   mode skips that wait. While the window is too small or too concentrated, there is no vote
   to wait for. Operators can still turn automatic installation off and install by hand.
7. **One way only.** The ledger's record that the old size thresholds were met cannot be
   reversed, and that record does not change the install rule. If the compute a node has seen
   later becomes concentrated again, compute cannot veto, as at the top of this section. The
   keys still decide when an update can be sent. A node records the epoch in
   `releases/handover.txt` and keeps checking the keys, across restarts. The ledger never
   measures the old thresholds again once it has recorded the epoch: a node that joins from a
   snapshot takes the epoch from its ledger when it starts.

The handover rule, its thresholds and its one-way nature are permanent rules (§5) once the
release that activates them ships.

### Why not do it Bitcoin's way

Bitcoin Core has no self-updater and no release key in its software: each operator downloads a
new version by hand and decides whether to run it. Several developers rebuild every release from
the same source (with Gitian, and now Guix), check that they get identical files, and each signs
the list of hashes, so users can check a release against several known keys. The one master key
Bitcoin did have, the alert key that could send a message to every node, was a single point of
failure: it was retired in 2016 and later published.

Credits keeps what works there and avoids what doesn't:

- **No single key.** The release authority is 3 of 5 keys held apart (above), never one key like
  the alert key. Those keys decide when an update can be sent. While a node's window is too
  small or too concentrated, it installs a signed release after the shadow run agrees, and
  compute cannot veto. Once the window is full and broad, it installs only with 85% of compute
  and the grace period.
- **Many builders.** Releases are built reproducibly and checked by several builders before
  anyone signs ([GOVERNANCE.md](GOVERNANCE.md) §7, [REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md)).
- **Automatic updates for nodes.** Credits nodes update themselves, so that ordinary people who
  connect a computer and leave it running are not left on old software. That is only safe
  because no single stolen key or account can publish a release.

### Why one phase is enough

There is one phase, from epoch 0. The keys decide when an update can be sent. While the
compute a node has seen is too small or too concentrated, it installs after the shadow run,
and compute cannot veto. Once that window is full and broad, it installs only after 85% of
compute, the 30-day grace, and the shadow run. Before launch, the practice network is the
trial stage. Later changes to specific parameters go through signalled upgrades, not a second
phase. Loans between people are not part of this.

---

## 12. Upgrades that can't touch the money

**Decided by Sam, 4 December 2026.** In most networks whoever controls upgrades controls the
money: a release that the vote or the key custodians accept can rewrite supply, fees or balances,
and the nodes run it. Credits closes that gap with five safeguards. Each one is enforced by the
node that is **already running**, against the release that wants to replace it, so a bad release
cannot switch the safeguards off before they have judged it. Together they mean that a release
can neither change the money rules nor cripple the network: it is refused before it installs,
or it rolls itself back after.

**Where each stands.** Safeguards 1, 2, 4 and 5 run in every node's updater
(`crates/xcr-node/src/self_update/`), and the money guard of item 1 in the sealed rules layer.
Safeguard 3, holder consent, is the one still being built: its private proof
(`xcr_stark::holder_signal`) and its refusal rule (`xcr_consensus::holder_consent`) exist, and
carrying signals in seals and counting them in deployments comes next (see item 3). The claims ledger tracks
each one ([CLAIMS.md](CLAIMS.md), `CLAIM-UPG-01` to `CLAIM-UPG-06`).

### 1. The money rules can't be changed by any vote

The **money rules** are these, and they are constitutional (§5):

- **The emission schedule:** exactly the amount of [WHITEPAPER.md](WHITEPAPER.md) §5.3 for every
  epoch, for ever.
- **Issuance only at seals:** new coins appear only in a seal's settlement, never more than that
  epoch's emission, and once per epoch. Fees and payments only move or burn coins.
- **No premine:** nothing exists before Epoch 0.
- **Balances:** no coin moves without its owner's signature or proof; no freeze, blacklist,
  seizure or clawback (§5 item 3).
- **The pool turnstile:** the shielded pool never pays out more than went into it.
- **History:** a rule that applied to an epoch keeps applying to it (§8).

**What every node checks before it installs a release.** After the release's self-check
(§7) the node runs the downloaded binary once more, in a separate process, with
`--constitution-report` and a random challenge, and compares the answer line by line with its
own report for the same challenge (`xcr_kernel::constitution`). It refuses the release, whoever
signed it and however compute signalled, if:

- the release computes a different emission, or a different total issued, for any of 4,096
  epochs: every halving boundary over the first thousand years and epochs drawn from the
  challenge;
- it splits a fee differently between workers, the Security Endurance Pool and burning, for 64
  fees and supplies drawn from the challenge, or a split does not add up to the fee;
- it no longer refuses records that break the money rules: settlements, built from the
  challenge, that mint one bit more than the epoch's emission, mint twice for one epoch or go
  one bit above the schedule, and a shielded-pool record that would create money or pay out more
  than the pool holds. It must refuse every one and accept the exact settlement;
- any entry of the running node's rule tables, on any network, is missing or changed. New
  entries may only be added after the existing ones (§8), and a new entry must be signalled or
  at a fixed epoch, never a second genesis;
- a new fixed-epoch entry activates less than 1,440 epochs (one day) after the node first saw
  the release (item 5).

A refused build is written to `releases/build-<N>/rejected.txt` with the reason and logged as
`[upgrade] RELEASE REJECTED`; the node never installs it.

**Every node guards the money while it runs.** A seal whose settlement would mint more than its
epoch's emission, or mint for an epoch the ledger has already settled, is refused instead of
applied, and on Mainnet a node whose ledger holds more than the schedule has issued up to its
latest epoch will not start (a test network grants new accounts a little money outside seals,
so there only the per-epoch rules apply). This works the same way as the turnstile that already
refuses a record that would create money in the shielded pool. The check is in the sealed rules
layer (`xcr_kernel::money`), which every release carries, and item 1 makes sure no release
drops it.

**Honest limits.** A node cannot prove what arbitrary code will do in the future. The check
catches a release that changes the money rules in what it computes today, by mistake or on
purpose, and the shadow run (item 2) catches one that behaves differently on real traffic. A
release written to hide a change until later is caught by review and reproducible builds
([GOVERNANCE.md](GOVERNANCE.md) §7). The release keys must have allowed it to be sent, and 85%
of compute must still back it (§11). The safeguards make sure that no vote and no signature can **legitimately** change the
money rules: any release that tries is refused by the nodes already running.

### 2. Shadow run before switching

A release that passes item 1 does not install yet. The node starts it in a **shadow run**: the
new binary runs beside the old one, in its own low-priority process with
`--shadow-replay`, and replays this node's own write-ahead log read-only from the start, then
follows it as live payments and seals arrive. It is never in charge. The node starts it with a cleared environment, so it does not inherit
the parent's secrets, and the only path it is given is the log. The node refuses the release
if that process opens a socket, if on Linux it opens `node_identity.bin` or `miner.wallet`,
or if it prints anything other than a checkpoint, an alive line, or a failure
(`crates/xcr-node/src/self_update/shadow.rs`, `trial.rs`).

Just before every seal opens it reports the ledger's state root and its money totals: supply
in circulation, everything burned, the shielded pool, Pockets, stealth outputs and archived
balances (contracts are covered by the root). The running node takes the same checkpoint of its
own ledger at the same point and compares. Until a release's new rules activate it may change
nothing that nodes compute (§8), so every report must match exactly. The shadow also applies the
money guard of item 1 to every record it replays. When the log is compacted (every 50 epochs)
the shadow notices and replays the new log from its start.

- **Passed:** 1,440 seals in a row agree (one day of live traffic). The release then installs in
  its rollout wave (§7). A release whose manifest sets a required-by epoch shadows for half the
  time left before that epoch, at least 60 seals and at most 1,440.
- **Rejected:** a report that differs, a record the release cannot read, a money rule it says
  is broken, a crash, or ten minutes without a report. The node never installs that build, writes the reason to
  `releases/build-<N>/rejected.txt` and logs `[upgrade] SHADOW RUN REJECTED`.

The shadow run holds a second copy of the ledger in memory while it runs. It checks how the new
code reads, applies and adds up the ledger on real traffic; how the new code behaves as a
validator is covered by the rollout waves (§7) and rollback (item 4).

### 3. Two-sided consent

A signalled rule change (§3) needs both sides of the network. A release (§11) needs the shadow run before a node installs it, and the 85% compute vote once that vote is wide enough to count.

- **Compute:** 85% of verified compute signals for it, as §3 and §11 describe.
- **Holders:** coin holders signal too, **privately**. A holder signal is a zero-knowledge proof
  (`xcr-stark`, `holder_signal`) that the signer owns a shielded-pool note that existed, and
  was still **unspent**, at the **snapshot**, 43,200 epochs (30 days) before the signalling
  window opens. It reveals the note's value, which is its weight, the proposal, yes or no, and
  a signal nullifier, and nothing else: not the note, its owner, its position or its spend
  nullifier. A note signals once per proposal (its nullifier repeats), and the nullifier is
  unlinkable to the note's later spends.
- **Why unspent matters** (decided by Sam, 4 December 2026, over locking coins before the
  snapshot, so coins stay usable and any holder can signal without planning ahead). Without it, someone could send coins to themselves before the
  snapshot and signal with both the old note and the new one, multiplying their weight. The
  proof computes the note's spend nullifier privately and shows that its first element lies
  strictly between two neighbouring keys of the **spent-key gap tree**: a Merkle tree, which
  every node builds the same way at the snapshot, over the sorted first elements of every
  nullifier spent by then (with fixed sentinel keys so no gap is wider than 2^61), one leaf per
  gap. The statement names that tree's root, and the node checks it against its own.
  Coins bought or borrowed after the snapshot, or lent for one transaction, have no weight, so
  flash loans and vote buying after the fact don't work, and because no one can see who
  signalled, large holders can't be pressured into signalling one way.

Holders can **refuse** a change but never start one: only a release that compute backs reaches
them. A deployment fails if, over its window, holder weight signalling **no** is more than the
weight signalling **yes** and at least 10% (1,000 basis points) of the value the pool held at the
snapshot. Silence is consent, so low turnout can't block an upgrade, and the notice period (item
5) gives everyone time to object. Holder signals travel as sealed operations, so every node
counts the same ones.

While the shielded pool is closed on Mainnet ([ZK_COMPLIANCE.md](ZK_COMPLIANCE.md) §3) there
are no notes to signal with, so the holder side cannot refuse anything and compute decides
alone. The first deployment, the one that opens the pool, is therefore decided by compute.

### 4. Automatic rollback

For a day after a node switches to a new release, it watches its own health against the day
before the switch:

- **Seal rate:** the median time between seals over the last 60 seals.
- **Confirmation speed:** the median time this node's payments took to reach a quorum.

If seals come more than 1.5 times slower and at least 30 seconds slower than before, if
confirmations take more than twice as long and at least half a second longer, or if no seal
arrives for ten minutes, the node goes back to its previous release (`xcr-node.prev`) by itself,
records the build in `releases/rolled_back.txt` so it never installs it again on its own, and
logs `[upgrade] ROLLED BACK`. The watch ends after 1,440 seals or when the first rule the
previous release doesn't know activates, whichever comes first.

Going back is always safe in that window: until the new rules activate, the shadow run (item 2)
proved both releases compute the same ledger. A slowdown that is not the release's fault also
rolls nodes back, which costs nothing but a retry with the next release.

### 5. A notice period with a public countdown

Nothing changes without warning:

- **Releases:** no node installs a release before its shadow run has passed, in any update
  mode, so ordinarily not until a day after it first sees it; a release with a required-by
  epoch shadows for at least 60 seals (item 2), and a new practice-network run, which starts a
  new chain with no ledger to compare, passes at once. The rollout waves (§7) count from the
  end of the shadow run. `xcr-cli node-update-status` shows where each release stands: checked
  and waiting, the shadow run with the number of seals agreed, rejected with the reason, and
  the soonest epoch it may install.
- **Countdown:** the same status lists every rule change scheduled ahead, fixed or signalled
  and locked in, with its activation epoch and the epochs left.
- **Rule changes:** a signalled change takes at least 60 days from the start of signalling
  (§3), shown in the same status.
- **Fixed-epoch fixes (§4):** a node refuses a release whose new fixed entry activates less than
  1,440 epochs after it first saw that release. A node that was offline past that point is
  updated by its operator (§7 item 3).

### Values chosen

The specification above sets these; they were chosen with the design and can change only by a
release that keeps them at least as strict:

| Value | Setting |
| :--- | :--- |
| Emission epochs checked | 4,096 (every halving boundary for 1,000 years, the rest drawn at random) |
| Shadow run | 1,440 agreeing seals; with a required-by epoch, half the time left, from 60 to 1,440 |
| Shadow silence that rejects | 10 minutes |
| Holder snapshot | 43,200 epochs before the signalling window opens |
| Holder refusal | no > yes, and no at least 10% of the pool's value at the snapshot |
| Rollback watch | 1,440 seals, or until the first new rule activates |
| Rollback triggers | seals 1.5 times slower and +30 s; confirmations 2 times slower and +0.5 s; no seal for 10 minutes |
| Minimum notice for a fixed-epoch fix | 1,440 epochs after the node first sees the release |
