<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Governance and release process

**Applies to:** `core-0.5.5` and all seven `xcr-org` repositories · **Last updated:** 4 December 2026

**Status.** This is the agreed process for changing Credits after launch. Parts of it are in
force today and parts are not active yet:

- **In force:** improvement proposals (§3), the branch and tag names (§5), the release order in
  [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) and the private security route (§9),
  which every website also publishes in its `security.txt`.
- **Not active yet:** branch protection on `main` and `release/*` (signed commits, green CI,
  two approvals, code-owner review). Until it is switched on, the maintainer commits directly to
  `main`. §10 lists the exact GitHub settings that switch it on.
- **In force since December 2026:** reproducible builds checked by several builders (§7,
  [REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md)), and the release rule (§8,
  [UPGRADES.md](UPGRADES.md) §11): the keys decide when an update can be sent. While a node's
  window is too small or too concentrated, it installs after the shadow run and compute cannot
  veto. Once the window is full and broad, it installs only with 85% of compute, a 30-day grace,
  and a shadow run that agrees.
- **In force since December 2026:** the safeguards that keep any upgrade away from the money
  (§8, [UPGRADES.md](UPGRADES.md) §12): the money-rule check, the shadow run, automatic
  rollback and the notice period.
- **Being built:** private holder consent, the second side of those safeguards (§8,
  [UPGRADES.md](UPGRADES.md) §12 item 3).

This document says who decides what, how a change travels from an idea to a running network,
and which branches and tags carry it. [CONTRIBUTING.md](../CONTRIBUTING.md) is the short version
for someone opening their first pull request. [UPGRADES.md](UPGRADES.md) defines how a rule
change activates on the network; this document defines how a change gets into a release in the
first place.

**In brief.**
1. A change to consensus starts as a public **improvement proposal** (`docs/proposals/`).
2. Code arrives as a **pull request from a fork**. Once protection is on, `main` takes only
   signed commits with green CI and two approvals, and the rules layer needs a consensus
   reviewer as well.
3. **Release branches** (`release/X.Y`) are cut from `main` on a rhythm: apps about monthly, the
   node more slowly. Each release candidate runs on the practice network before it ships.
4. Changes to the rules layer get an **outside review**, and every node release is
   **rebuilt by several people**, who must get the same bytes.
5. Releases are **signed** by more than half of the key custodians, and a change to
   the core maintainers takes one more authorisation key than that. The founder stays in spot 0.
   A node installs a signed release after the shadow run agrees. Once its compute window is full
   and no author holds more than 15%, it also waits for 85% of that compute and the 30-day grace
   ([UPGRADES.md](UPGRADES.md) §11). A consensus change only
   ever activates at an epoch.
6. **Security fixes** are prepared in private and disclosed once users are protected.

---

## 1. Principles

1. **Nobody can change the rules for you.** Merging code changes nothing on the network. A rule
   change reaches a node only through a release its operator installs, and activates only
   through signalling or a fixed epoch ([UPGRADES.md](UPGRADES.md) §1).
2. **Open by default.** Proposals, review and release candidates happen in public. The one
   exception is an unfixed vulnerability (§9), and that is disclosed afterwards.
3. **The more nodes must agree on it, the slower it moves.** A website fix can ship the same day.
   A rule change takes months.
4. **No single person can ship an updated version.** It takes more than half of the key
   custodians, from launch on (§8). The founder has one vote, in spot 0, the same as each custodian.
5. **The code is the specification only after review.** Documents, the claims ledger
   ([CLAIMS.md](CLAIMS.md)) and the tests are updated in the same change as the code.

---

## 2. Roles

| Role | Who | What they do |
| :--- | :--- | :--- |
| **Maintainer** | Anyone working on the project | Writes code, reviews changes, and proposes what the project should do. |
| **Core maintainer** | The people who steer the project with the founder. There can be many. | Decide the quality, the direction, and the features. A core maintainer may also be a key custodian. |
| **Key custodian** | A person who holds an authentication key. The group is 2 to 8 people. | Produces an authorisation key. More than half of the custodians approve an updated version. One more than that adds, removes, or updates a core maintainer. A key custodian may also be a core maintainer. |
| **Trusted community representative** | People from the broader technical community. There can be many. | Represent the broader technical community. |
| **Founder** | The one person who started the project. Spot 0 on the list. | Steers with the core maintainers and the trusted community representatives. There is no second founder. The founder still sits in spot 0. When the founder leaves, spot 0 stays empty. It is not filled. |
| **Consensus reviewer** | Maintainers named in `.github/CODEOWNERS` for the rules layer | Must approve every change to the rules layer and to the formats nodes exchange or store (§4). |
| **Outside reviewer** | Someone with no commit access, chosen per release | Reviews rules-layer changes before a release that contains them ships (§7). |
| **Builder** | At least three people on separate machines | Rebuild each node and desktop release from source and publish the hashes they get (§7). |
| **Contributor** | Anyone | Opens issues, proposals and pull requests from their own fork. |
| **Node operator** | Anyone running `xcr-node` | Decides whether to run an updated version, and signals for or against a rule change with compute. |

The founder, the core maintainers, and the trusted community representatives steer the project together. No one has all the answers. Every contribution counts, however small.

The founder is spot 0. There is one founder. There are many core maintainers. The founder still sits in spot 0. When the founder leaves, spot 0 stays empty and is not filled, and the core maintainers steer. A core maintainer may also be a key custodian. A key custodian holds an authentication key and may also be a core maintainer. Trusted community representatives represent the broader technical community.

A node release, and an add, remove, or update of a core maintainer, each need authorisation keys from the key custodians. A screen change does not: a button, a website, a phone screen, or the desktop app ships without those keys ([UPGRADES.md](UPGRADES.md) §10). One person may hold several roles. The author of a change never counts as one of its approvers.

---

## 3. Improvement proposals

### When a proposal is needed

| Change | Proposal? |
| :--- | :--- |
| Anything that is **Tier 3** in [UPGRADES.md](UPGRADES.md) §10: state root, share validity, what a contract operation does, a ZK or STARK verifier, the meaning of a log record, or a changed line in a `tests/vectors/` file | **Required** |
| A new message, RPC tag or log record that other implementations must understand | **Required** |
| A change to a parameter, to the release rule or to this document | **Required** |
| A screen change, Tier 1 in [UPGRADES.md](UPGRADES.md) §10: a button, a website, a phone screen, the gateway, the desktop app, the CLI, or the SDK | Not needed. An issue or the pull request itself is enough. No release keys. |
| A node binary that does not change consensus, Tier 2 | Not needed as a proposal. It still needs the release keys and the shadow run. |
| A fix for a consensus bug that is still secret | Written privately and published with the disclosure (§9). |

### How a proposal works

1. **Draft.** Copy [proposals/TEMPLATE.md](proposals/TEMPLATE.md) to
   `docs/proposals/xip-draft-<short-name>.md` and open a pull request. Discussion happens on that
   pull request.
2. **Numbered.** A maintainer gives it the next number (`XIP-0001`, `XIP-0002`, …) and renames
   the file to `xip-NNNN-<short-name>.md`. A number means the proposal is complete enough to
   discuss, not that it is accepted.
3. **Review.** At least 30 days of public review. Node operators, wallet authors and other
   implementers are asked directly.
4. **Accepted or rejected.** Maintainers record the decision and the reasons in the proposal.
   Acceptance means "we will build and release it". It does not activate anything: the network
   still decides by signalling.
5. **Implemented.** The code merges behind a new entry in `RuleSchedule`, inactive, with the
   proposal's test vectors. The proposal names the release that carries it and its deployment
   (signal bit, start epoch).
6. **Final state.** **Active** from its activation epoch, **Failed** if signalling ends below 85%,
   or **Withdrawn** by its author. A failed proposal can come back only as a new release with a
   new deployment ([UPGRADES.md](UPGRADES.md) §3).

A proposal may never change what [UPGRADES.md](UPGRADES.md) §5 says can never change: the
emission schedule, the 0% premine, the absence of any freeze or clawback, the pool turnstile,
and the safeguards that check every release against these money rules (§12 there). A release
that tried would be refused by the nodes already running.

---

## 4. Pull requests

### From a fork

Contributors work in their own fork and open a pull request against `main`. Maintainers do the
same for anything beyond a typo, so that every change is reviewed the same way. A fix that must
also reach a released version is merged to `main` first and then copied to the release branch
(§5).

### What a pull request must have

1. **Signed commits.** Every commit carries a verified GPG, SSH or S/MIME signature.
2. **Green CI.** All checks pass on all three operating systems. The two Mainnet readiness
   warnings in [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) are warnings, not failures.
3. **Two approvals** from maintainers, neither of them the author. A new push after an approval
   needs a fresh approval.
4. **Code-owner approval** for the paths listed in `.github/CODEOWNERS`. In `xcr-core` these are
   the rules-layer crates, the vector files that pin every wire and storage format, the Tier 3
   parts of the node layer (the state root and how a node applies a seal), release signing, this
   process and the workflows.
5. **Documents in the same change.** If a sentence in `docs/` stops being true, the pull request
   fixes it, and updates [CLAIMS.md](CLAIMS.md) if the sentence is a claim. `cargo test` fails
   otherwise.
6. **Linear history.** Pull requests are rebased or squashed onto `main`; there are no merge
   commits.

The pull request template in `.github/` asks for each of these.

### Extra rules for the rules layer

A change to a rules-layer crate (`xcr-types`, `xcr-codec`, `xcr-crypto`, `xcr-os-rng`,
`xcr-ponc`, `xcr-zk`, `xcr-stark`, `xcr-consensus`, `xcr-contracts`, `xcr-wire`, `xcr-kernel`),
to a vector file, to the state root (`xcr-state`) or to how a node applies a seal
(`xcr-node`) also needs:

- an accepted proposal, if it changes what nodes compute (§3);
- a new `RuleSchedule` entry rather than an edit to an existing rule ([UPGRADES.md](UPGRADES.md)
  §8);
- approval from a consensus reviewer, in addition to the two approvals;
- an outside review before it ships (§7).

A pure refactor of these crates still needs a consensus reviewer, and must leave every vector
file unchanged.

---

## 5. Branches and tags

### Branches

| Branch | Repositories | What it holds | Who writes to it |
| :--- | :--- | :--- | :--- |
| `main` | All seven | The next release. Every change lands here first. | Pull requests (today: the maintainer directly) |
| `release/X.Y` | `xcr-core`, `xcr-gateway`, `xcr-ui`, `xcr-desktop`, `xcr-ios`, `xcr-android` | One release series (`0.5`, `0.6`, …): its release candidates, its point releases and fixes copied from `main`. Never merged back. | Maintainers, by copying commits from `main` |
| `desktop-binaries` | `xcr-desktop` (default branch) | The signed `desktop-update.manifest` and binaries that installed apps read. | The publish script only |
| `explorer-data` | `xcr-gateway` | The network snapshot (`explorer.json`) that the explorer page reads. Rewritten every run. | `.github/workflows/explorer.yml` only |

`xcr-web` has no release branch: the websites publish from `main` (Tier 1), and their reference
pages follow the newest `xcr-core` release.

Branches outside this table are short-lived work branches and are deleted once their work
reaches `main`.

`release/0.5` exists in each of the six versioned repositories from 4 December 2026. It starts
at the same commit as `main` and has no other purpose until the first fix needs to reach a 0.5
release without the rest of `main`.

### Tags

Tags are unchanged ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1): `core-X.Y.Z`,
`ui-X.Y.Z`, `desktop-X.Y.N`, and `v*` for published node binaries. A release candidate adds
`-rc.N`, for example `core-0.6.0-rc.1`. Tags are always made on a `release/X.Y` branch once that
series has one.

### How a release series moves

1. **Cut.** When `main` holds what the next series should contain, a maintainer creates
   `release/X.Y` from `main` and sets `version = "X.Y.0"` on it. `main` moves to the next minor
   version.
2. **Stabilise.** Only fixes reach the branch from now on. Each fix merges to `main` first and is
   copied with `git cherry-pick -x <commit>`, so the branch records where it came from.
3. **Candidate.** Tag `…-X.Y.0-rc.1` and run it on the practice network (§6). Each further fix
   makes a new candidate.
4. **Release.** The last candidate that passed is tagged again without `-rc`, built by several
   builders and signed (§7, §8).
5. **Maintain.** Point releases (`X.Y.1`, `X.Y.2`) come from the same branch. A series is
   maintained until the series after it has been out for 90 days, or longer if a large part of
   the network still runs it.

---

## 6. Release rhythm and release candidates

| What | Typical rhythm | Release candidate |
| :--- | :--- | :--- |
| Websites (`xcr-web`) | Whenever ready | None; CI checks the reference pages |
| Apps (`xcr-ui`, `xcr-desktop`, `xcr-ios`, `xcr-android`) and the gateway | About monthly | At least 1 week with testers, against the practice network |
| Node, Tier 2 (`xcr-core` outside consensus) | About every two months | At least 2 weeks on practice-network nodes |
| Node, Tier 3 (rule changes) | Not more than twice a year, each change tied to a proposal | At least 4 weeks on the practice network with the deployment active there, before the Mainnet start epoch |
| Security fixes | As needed (§9) | As short as the risk allows |

The rhythm is a guide, not a promise: a series ships when its candidate has passed, not on a
date. A Tier 3 release's Mainnet start epoch is set far enough ahead that operators can install
it ([UPGRADES.md](UPGRADES.md) §3), so from its release to activation takes at least about two
and a half months.

---

## 7. Outside review and reproducible builds

**Outside review.** Before a release that changes the rules layer ships, someone without commit
access reviews the diff of the rules layer since the last release and the proposals it
implements. Their findings and the answers go in the release notes. The project aims for an
independent audit before Mainnet carries significant value ([SECURITY.md](SECURITY.md) §4).

**Reproducible builds.** For every node and desktop release, at least three builders on
separate machines rebuild the tagged source and publish the SHA-256 of each binary. Key custodians
sign only when all published hashes match. This was adopted in December 2026, following
Bitcoin's practice ([UPGRADES.md](UPGRADES.md) §11, *Why not do it Bitcoin's way*), and is
built: releases are built in a locked environment (`contrib/repro/`) that gives the same bytes
on any machine, CI builds every binary twice on separate machines and fails on any difference,
builders sign their `SHA256SUMS` with SSH keys listed in `contrib/repro/builders/allowed_signers`,
and `scripts/publish-node-release.sh` and `publish-desktop-release.ps1` sign nothing until at
least three listed builders agree with the release's files. Windows executables are compared
before their Authenticode signature. [REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md) has the
details and the steps for builders and users. Reproducible builds are a condition of every
release ([UPGRADES.md](UPGRADES.md) §11).

---

## 8. Signing and activation

**From launch.** An updated version is sent only when the pinned authentication
key and the release key have both approved it ([KEY_CEREMONY.md](KEY_CEREMONY.md) §7). The
publish script checks the builders' hashes and stops if they disagree. More than half of the
key custodians then each approve it on their own offline machine. The ceremony starts with five, so
that is three. The founder is spot 0 and keeps that vote. The keys are made once in an offline key ceremony and stored apart, with Shamir
backups ([UPGRADES.md](UPGRADES.md) §11, *Making the keys*). The ceremony has not been
held yet, so the release authority is still a placeholder that no update can match
([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §5).

While the compute a node has seen is too small or too concentrated, it installs a signed update
after the shadow run agrees, and compute cannot veto. Once that window is full, every author
holds at most 15%, and at least 7 authors make half the compute, a node installs only when 85%
of that compute has signalled for one rebuilt source, the grace period of 30 days has passed,
and the shadow run agrees ([UPGRADES.md](UPGRADES.md) §11). Those install rules apply from
epoch 0. The keys do not retire.
The ledger still records the epoch the size thresholds were met (at least 10,000 authors counted
to half of each day's compute, no author above 15% of it, and fees settled in every epoch at a
level that is not fading, for 30 days). That record does not take the keys off the decision to
send an update. Miners signal for a build with `xcr-cli node-release-signal`.

**Upgrades that can't touch the money** (decided by Sam, 4 December 2026;
[UPGRADES.md](UPGRADES.md) §12; points 1, 2, 4 and 5 are in force, point 3 is being built). Signatures and signalling decide which updated version is
offered, never what it may do to the money. Every running node:

1. checks each updated version against the money rules (emission, issuance only at seals, no premine,
   balances, the pool turnstile, unchanged history) and refuses one that breaks them, whoever
   signed it and however the vote went;
2. runs it in a shadow beside itself on its own live ledger for a day, and refuses it on any
   difference before its new rules activate;
3. for every signalled rule change, needs holders' consent as well as 85% of
   compute: holders signal privately with zero-knowledge proofs over coins they already held 30
   days before signalling opened, and can refuse a change but never start one;
4. goes back to its previous updated version by itself if seals or confirmations get clearly slower
   after the switch;
5. installs and activates nothing without a public notice period and countdown.

**Replacing a signer.** The current policy's members sign a replacement policy
(`xcr-cli release-policy --replaces`), and every node checks the chain of replacements from the
authority pinned in its build ([UPGRADES.md](UPGRADES.md) §11, items 2 and 3).

**Activation.** Installing a release never changes a rule by itself. A rule
change activates at an epoch: after 85% compute signalling and 30 days of grace for a feature
([UPGRADES.md](UPGRADES.md) §3), or at a fixed epoch announced in advance for a consensus-bug fix
(§4 there).

---

## 9. Security fixes

Vulnerabilities are reported privately through
[GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new), as
[SECURITY.md](SECURITY.md) §5 describes, never in a public issue or pull request. Each of the
four websites names the same channel in `/.well-known/security.txt` (RFC 9116), for example
`https://xcr-credits.org/.well-known/security.txt`.

1. **Acknowledge** within 3 days, and agree a severity with the reporter.
2. **Fix in private.** The fix is written in the advisory's temporary private fork, not on a
   public branch, because a public commit discloses the bug. A maintainer and a consensus
   reviewer review it there; for a rules-layer bug, an outside reviewer is brought into the
   advisory as well.
3. **Ship** by the fastest route that fits ([UPGRADES.md](UPGRADES.md) §10 lists four): a point
   release for apps and the gateway, a signed node release for Tier 2, or a fixed-epoch rule fix
   for a bug that splits consensus or creates coins. The release notes say only that it is a
   security update.
4. **Merge** the fix to `main` and to every maintained `release/X.Y` branch when the release goes
   out (for a fixed-epoch fix, after epoch *N*).
5. **Disclose** by publishing the advisory, with credit to the reporter: once most nodes run the
   fix (usually within 14 days), or after epoch *N* for a fixed-epoch fix. The details are never
   held back for more than 90 days from the report without the reporter's agreement.

---

## 10. Switching on branch protection

**Branch protection is off before launch.** Nothing in this section is switched on today: one
maintainer pushes straight to `main` in every repository, there is no code freeze, and CI
reports problems after a push instead of blocking it. These settings are switched on when the
project starts taking outside pull requests, for each of the six versioned repositories (for
`xcr-web`, use only `main`). Names are those used by GitHub in December 2026.

**Organisation (`github.com/xcr-org` → Settings).**
1. Authentication security: require two-factor authentication for everyone.
2. Teams: create `maintainers` and `consensus-reviewers`, then replace `@OctoKeights` in each
   repository's `.github/CODEOWNERS` with `@xcr-org/maintainers`, and in the rules-layer lines of
   `xcr-core` with `@xcr-org/consensus-reviewers`.

**Each repository → Settings → General → Pull Requests.** Allow squash merging and rebase
merging; turn off merge commits. Turn on "Always suggest updating pull request branches" and
"Automatically delete head branches".

**Each repository → Settings → Actions → General.** Fork pull request workflows: "Require
approval for all external contributors".

**Each repository → Settings → Code security.** Turn on private vulnerability reporting and
Dependabot alerts.

**Each repository → Settings → Rules → Rulesets → New branch ruleset.**
- Name `protect-main-and-releases`, enforcement **Active**, bypass list **empty**.
- Targets: include the default branch (for `xcr-desktop`, add `main` by name, because its
  default branch is `desktop-binaries`) and the pattern `release/**`.
- Rules: Restrict deletions; Require linear history; Require signed commits; Block force pushes;
  Require a pull request before merging, with 2 required approvals, "Dismiss stale pull request
  approvals when new commits are pushed", "Require review from Code Owners", "Require approval of
  the most recent reviewable push" and "Require conversation resolution before merging";
  Require status checks to pass, with "Require branches to be up to date", listing every check of
  the repository's CI workflow that runs on pull requests (for example in `xcr-core`:
  `Build, Lint & Test (ubuntu-latest)`, `Build, Lint & Test (windows-latest)`,
  `Build, Lint & Test (macos-15-intel)`, `Install and redeploy scripts (Linux)`,
  `Dependency audit (cargo-deny)` and `Commit authors`; `Network and attack tests (Linux)` runs
  only after a push to `main`, so it can't be required).

**Each repository → Settings → Rules → Rulesets → New tag ruleset.**
- Name `protect-release-tags`, enforcement **Active**, bypass list: the `maintainers` team.
- Targets: `core-*`, `ui-*`, `desktop-*` and `v*` (whichever the repository uses).
- Rules: Restrict creations, Restrict updates, Restrict deletions.

**Before switching on "Require signed commits",** each maintainer adds a signing key under their
own GitHub Settings → SSH and GPG keys and sets `git config commit.gpgsign true`. Commits pushed
without a signature are refused from then on.
