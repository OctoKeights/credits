<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Multi-repository release, operations and security runbook

**Applies to:** `core-0.5.5` (December 2026) · **Mainnet launch:** 1 January 2027, 00:00 UTC, or earlier if the network is ready

This runbook describes how the seven `xcr-org` repositories fit together, which of them can be updated without network-wide coordination, the order in which a release is tagged, the invariants CI enforces, how security patches roll out between wider upgrades, and the steps that remain before Mainnet can launch.

**Release order.** At launch, Credits publishes the node (`xcr-node` for Linux x86-64 and ARM64) and a small command-line wallet for Linux and Windows. That wallet is the desktop app cut down to what gets a person onto the network: make or restore a wallet, see the balance, send, receive, and talk to a node. The windowed desktop follows, Linux first and then Windows. Android follows those. Mac, iPhone and iPad are last, and they are looked at together. Each step waits until the one before it has been out long enough to see how people use it. The next release is not scheduled on top of the last. The later apps stay in the open repositories and are not released until their step. `ci.yml` in each repository still builds and tests every platform; a release workflow publishes only the step that is current.

Who decides what goes into a release, the `release/X.Y` branches, release candidates on the practice network and the private security route are in [GOVERNANCE.md](GOVERNANCE.md).

**Two values are not pinned yet, on purpose.** `MAINNET_BTC_GENESIS_CHECKPOINT` (`crates/xcr-consensus/src/btc_genesis.rs`) is `None`, and `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` (`crates/xcr-release/src/release_authority.rs`) is a placeholder. The tests `mainnet_bitcoin_genesis_checkpoint_is_pinned` and `official_release_authority_is_pinned` are Mainnet readiness gates: they are marked `#[ignore]`, so an everyday `cargo test --workspace` passes, while CI runs them on every push and shows a "Not ready for Mainnet" warning until both values are set (`.github/workflows/ci.yml`). §5 explains how to pin each.

---

## 1. Seven-repository dependency graph

Credits is split into seven repositories. The node and the gateway build without third-party Rust crates, shared interface code is written once, and the iOS and Android bindings are kept apart from each other and from the desktop code:

```text
xcr-org/xcr-core  (tag: core-X.Y.Z; 27 crates, no external crates in Cargo.lock)
 ├──► xcr-org/xcr-gateway  (pins core-X.Y.Z; no crates.io crates; swaps/CreditAtomicSwap.sol)
 ├──► xcr-org/xcr-ui       (pins core-X.Y.Z; tag: ui-X.Y.Z; xcr-ui, xcr-mobile, xcr-multichain)
 │     ├──► xcr-org/xcr-desktop  (pins both core-X.Y.Z and ui-X.Y.Z; tag: desktop-X.Y.N)
 │     ├──► xcr-org/xcr-ios      (pins ui-X.Y.Z)
 │     └──► xcr-org/xcr-android  (pins ui-X.Y.Z)
 └──► xcr-org/xcr-web      (checks its CLI, RPC, HTTP and SDK reference against xcr-core and xcr-gateway)
```

**How a repository pins another.** A downstream `Cargo.toml` names each upstream crate by Git tag, for example `xcr-sdk = { git = "https://github.com/xcr-org/xcr-core.git", tag = "core-0.5.5" }`. A downstream repository therefore moves to a new core or UI release only when its own `Cargo.toml` is edited. At the time of writing `xcr-gateway`, `xcr-ui` and `xcr-desktop` pin `core-0.5.5`; `xcr-desktop`, `xcr-ios` and `xcr-android` pin `ui-0.5.4`.

### Release tagging and push order

Follow these steps for a release `X.Y.Z` that crosses repositories.

1. **`xcr-core`**
   1. Set `[workspace.package] version = "X.Y.Z"` in `Cargo.toml` and add one to `BUILD_NUMBER`.
   2. Confirm that `Cargo.lock` contains no `source =` line (no external crate).
   3. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. Until the two values above are pinned, expect exactly those two tests to fail.
   4. Commit, push `main`, and push the tag `core-X.Y.Z`. Downstream repositories pin this tag.
   5. To publish node and CLI binaries, also push a tag that starts with `v`. `.github/workflows/release.yml` runs only on `v*` tags. It publishes `credits-<tag>-<platform>.tar.gz` (with `xcr-node` and `xcr-cli`) and `xcr-node-linux-<arch>.tar.gz` to a GitHub Release, each with a `.sha256` file, and the verifier `xcr-release-verify-<platform>` the install scripts use. Its packaging job runs the workspace's library tests first, so it fails until both values are pinned.
   6. On the machine that holds the release keys, run `scripts/publish-node-release.sh <tag>` to sign the release's archive manifest and publish it on its channel (see *Signed release archives* below).
2. **`xcr-gateway` and `xcr-ui`** (in parallel, once `core-X.Y.Z` is on GitHub)
   - **`xcr-gateway`:** set the version in `Cargo.toml` and the tags in `crates/xcr-gateway/Cargo.toml` to `core-X.Y.Z`. Run `cargo update`, confirm that `Cargo.lock` contains no `registry+` entry, run the tests, commit and push `main`.
   - **`xcr-ui`:** set the version in `Cargo.toml` and the tags in `crates/xcr-ui/Cargo.toml`, `crates/xcr-mobile/Cargo.toml` and `crates/xcr-multichain/Cargo.toml` to `core-X.Y.Z`. Run `cargo fetch` (not `cargo update`; see §2, item 2), then `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo test --workspace`. Commit, push `main`, and push the tag `ui-X.Y.Z`.
3. **`xcr-desktop`, `xcr-ios` and `xcr-android`** (in parallel, once `ui-X.Y.Z` is on GitHub)
   - **`xcr-desktop`:** add one to `BUILD_NUMBER`, set the version in `Cargo.toml`, and set the tags in `crates/xcr-desktop/Cargo.toml` (`core-X.Y.Z` and `ui-X.Y.Z`). Run `cargo fetch`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`, then commit and push `main`. Publish the app as described under "Publishing Credits Desktop" below.
   - **`xcr-ios` and `xcr-android`:** set the version in `Cargo.toml` and the tags in `crates/*/Cargo.toml` to `ui-X.Y.Z`. Run `cargo fetch`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`, then commit and push `main`.
4. **`xcr-web`**
   1. Rebuild the reference blocks in `web/dev/` (`scripts/dev-site.rs`) and, if `xcr-core/docs/*.md` changed, rebuild `web/org/` (`web/org/tools/build.rs`):
      ```bash
      rustc --edition 2024 -O scripts/dev-site.rs -o target/dev-site
      ./target/dev-site build
      ./target/dev-site check
      rustc --edition 2021 -O web/org/tools/build.rs -o target/org-build
      ./target/org-build
      bash scripts/build-sites.sh
      ```
   2. Commit the regenerated HTML and JSON files and push `main`.

### Publishing Credits Desktop

Desktop binaries are built by CI and published as a GitHub Release. No signing key is ever in CI. The procedure is in `xcr-desktop` (`.github/workflows/release.yml`, `scripts/publish-desktop-release.ps1`):

1. Add one to `BUILD_NUMBER`, commit, and push the tag `desktop-<major>.<minor>.<BUILD_NUMBER>` (for example `desktop-0.5.204`).
2. The release workflow checks that the tag matches `Cargo.toml` and `BUILD_NUMBER`, that the build number is higher than that of the newest published release, and that the app pins the real release authority. It builds the tag with `--locked` for Windows and Linux (x86-64), signs the Windows executable with the project's Authenticode certificate (see *Windows code signing* below), records a build-provenance attestation for each binary, and stages a **draft** release with the binaries, `SHA256SUMS.txt` and the installers. A draft is not offered to anyone.
3. The holder of the pinned authentication key runs `scripts/publish-desktop-release.ps1 -ReleaseTag desktop-X.Y.N -Policy <xcrmsig1_...>`. The script checks the draft and approves the manifest with that authentication key, then stops. Three keyholders each approve it on their own offline machine and send one line back. The same script, run again with `-AuthorisationKeys` those three lines, checks the manifest, publishes the updated version, and commits the manifest to the `desktop-binaries` branch, which installed apps also read. The steps are in [KEY_CEREMONY.md](KEY_CEREMONY.md) §7.

**What each check proves.** The installers `install-desktop.sh` and `install-desktop.ps1` pin the release authority and the SHA-256 of `xcr-release-verify` from an `xcr-core` release, as the node scripts do. They install a build only if `xcr-release-verify --desktop-update --mainnet` accepts it: the release's `desktop-update.manifest` carries valid classical and `k`-of-`n` quantum-safe signatures under the pinned keys, is for the tag asked for, and signs the download's SHA-256. Credits Desktop is one build for every network, so it always takes the Mainnet rule, and there is no fallback to `SHA256SUMS.txt`: an installer that pins no `k`-of-`n` authority and no verifier installs nothing. They also check the build-provenance attestation where the GitHub CLI is signed in (`XCR_REQUIRE_ATTESTATION=1` for `install-desktop.sh`, or `-RequireAttestation` for `install-desktop.ps1`, makes that check mandatory), which shows that the release workflow of `xcr-org/xcr-desktop` built the file. An installed app accepts an update only if its manifest is signed under the release keys compiled into the app, and only when those keys are a pinned `k`-of-`n` policy; until then it checks and installs nothing (`update_release_authority` in `updater.rs`).

### Windows code signing

The Windows files of a release (`xcr-node.exe` and `xcr-cli.exe` in `xcr-core`, `xcr-desktop-windows-x86_64.exe` in `xcr-desktop`) are signed with the project's Authenticode certificate in [Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/quickstart) (formerly Trusted Signing), so Windows SmartScreen and antivirus software show a named publisher. Each release workflow signs them in a separate `sign-windows` job, after the build and before the checksums, attestations and the release manifest are made, so every later check covers the signed file. The job logs in to Azure with OpenID Connect: GitHub holds no Azure password or key, and only a job running in the repository's `release-signing` environment can obtain a token.

This Authenticode signature tells Windows who published a file. It does not replace the release authority's signature: installed apps and nodes still accept an update only if its manifest is signed with the release keys.

Until signing is set up, a testnet tag publishes unsigned Windows files with a warning. A Mainnet tag of `xcr-core` fails rather than publish them unsigned. To set it up, once:

1. **Azure.** In the Azure portal, register the `Microsoft.CodeSigning` resource provider on the subscription, create an Artifact Signing account and note its region's endpoint (`https://<region>.codesigning.azure.net/`). Complete an identity validation for public trust (the quickstart lists who is eligible), then create a **Public Trust** certificate profile on that validation.
2. **Entra application.** Create an app registration (for example `xcr-release-signing`) with no client secret. Under **Certificates & secrets → Federated credentials**, add one credential per repository: scenario *GitHub Actions deploying Azure resources*, organisation `xcr-org`, repository `xcr-core` (then a second one for `xcr-desktop`), entity type *Environment*, environment `release-signing`.
3. **Role.** On the Artifact Signing account, under **Access control (IAM)**, give that application the role **Artifact Signing Certificate Profile Signer**.
4. **GitHub**, in both `xcr-core` and `xcr-desktop`: **Settings → Environments → New environment** `release-signing`. Under *Deployment branches and tags*, choose *Selected branches and tags* and add the tag rule `v*` (`xcr-core`) or `desktop-*` (`xcr-desktop`). In that environment add three secrets, `AZURE_CLIENT_ID` (the application's client ID), `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID`, and three variables, `ARTIFACT_SIGNING_ENDPOINT` (the endpoint from step 1), `ARTIFACT_SIGNING_ACCOUNT` (the account name) and `ARTIFACT_SIGNING_PROFILE` (the certificate profile name).

The next release tag then signs its Windows files. The job checks each signature and its timestamp with `Get-AuthenticodeSignature` and fails if either is missing.

### Installing and updating a node by script

`scripts/install.sh` (Linux) and `scripts/install.ps1` (Windows) install `xcr-node` and `xcr-cli` from an updated version of `xcr-core` published on GitHub: the newest updated version on a channel (`XCR_CHANNEL`, `testnet` until Mainnet launches, then `mainnet`), or the tag named in `XCR_VERSION`. `scripts/redeploy-testnet-node.sh` updates a running practice-network validator: it finds the node, downloads the prebuilt `xcr-node` (or builds from source), backs up the data directory and restarts the node the way it was running. Its backups hold the node identity and miner wallet, so they are written owner-only (`umask 077`, folder `0700`, files `0600`), and it reads `--data-dir` by walking the node's arguments one by one.

None of them asks GitHub which release is "latest" (GitHub's `latest` skips pre-releases, which every testnet release is). The newest release of a channel is whatever the signed manifest `<channel>.manifest` on the `release-channels` branch names.

### Signed release archives

Each release has an archive manifest, `credits-archives.manifest` (`XCR_ARCHIVES_V1`, `crates/xcr-release/src/archive_manifest.rs`): the tag, the channel, and for each target (`linux-x86_64`, `windows-x86_64`, `node-linux-x86_64`, `node-linux-aarch64`) the archive's file name and SHA-256. The release authority signs it with the same two signatures as a desktop update manifest: one under the authentication key and a quantum-safe one under the release key. Both are required.

- **Reproducible.** `release.yml` builds every binary in the locked environment of `contrib/repro/`, so anyone who rebuilds the tag gets the same Linux archives byte for byte and the same Windows executables once their Authenticode signature is removed. Independent builders sign their `SHA256SUMS` on the `build-attestations` branch, and `.github/workflows/reproducible.yml` builds twice on separate machines after every change to the build and every night ([REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md)).
- **Signing.** `scripts/publish-node-release.sh <tag> --policy <xcrmsig1_...> --wallet <authentication-key wallet>` checks that at least three listed builders reproduced the files (it stops otherwise; `--min-builders` may lower that for testnet only) and approves the manifest with the pinned authentication key. Three keyholders each run `xcr-cli release-cosign` and send one line back. `scripts/publish-node-release.sh <tag> --policy <xcrmsig1_...> --manifest <file> --authorisation-keys <line,line,line>` puts those lines on the manifest, checks it, and publishes it as `<channel>.manifest` on the `release-channels` branch. The steps are in [KEY_CEREMONY.md](KEY_CEREMONY.md) §7.
- **Checking.** The install scripts download `xcr-release-verify` (a small program built from `crates/xcr-release` alone) from the release named in their `VERIFIER_TAG`, check it against the SHA-256 they pin (`VERIFIER_SHA256…`), and run it with the release keys they pin (`RELEASE_CLASSICAL_KEY`, `RELEASE_AUTHORITY_KEY`). It checks the manifest's signatures, that it is for the channel or tag asked for and lists the machine's target, and then that the downloaded archive has the signed SHA-256. Anything else is refused and nothing is installed.
- **Before the key is pinned.** The scripts pin the all-zero placeholder key today. For a testnet release they then print a warning and check the archive only against the `.sha256` file next to it, as before. **Mainnet fails closed:** for the `mainnet` channel, a tag without `testnet` in it (the rule `release.yml` uses for a Mainnet release), or, in `redeploy-testnet-node.sh`, a node that runs or is to start with `--mainnet` or `--network mainnet`, a script that can't verify a signature installs nothing and exits with status 1, and `redeploy-testnet-node.sh` doesn't fall back to building from source (only `XCR_INSTALL=source` builds). Once the key is pinned in a script, there is no fallback for any network: without a pinned verifier, or with a manifest or archive that fails, the script refuses.
- **Mainnet needs k of n.** For the `mainnet` channel or a tag without `testnet` in it, the scripts run the verifier with `--mainnet`, which refuses unless the pinned authority is a `k`-of-`n` release policy (a key starting `05`, not the all-zero placeholder): a Mainnet release signed by a single key is never installed. A Mainnet node's own updater follows the same rule. A build whose compiled-in authority is not a pinned `k`-of-`n` policy runs its updater switched off: it refuses every release document, loads no stored release, downloads nothing and logs a warning at start (`release_authority_for_network`, `NodeSwarmUpdater::open_refusing`). On Mainnet an `XCR_RELEASE_AUTHORITY` setting is an error, so a node never trusts a key an operator names. Test networks keep a single key and, before it is pinned, the `.sha256` check with a warning.
- **How people get the scripts.** Every instruction (README, `docs/GETTING_STARTED.md`, the websites) takes a script from a release tag, never from `main`, and downloads it to a file that the user can read before running it, instead of piping it into a shell. The script then pins what it trusts: the release keys and the verifier's SHA-256.
- **Tests.** `crates/xcr-release` tests the manifest (tampering, wrong authority, wrong target, channel or tag, `k`-of-`n`) and the verifier program, and checks that the three scripts pin exactly `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX` and `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` (and, once the key is pinned, a verifier). CI runs `scripts/test-install-scripts.sh` and the redeploy steps in `ci.yml` against a release made in the job, as shipped and as a copy with a test authority pinned.

**Turning it on.** The release authority is made once, at the key ceremony. [KEY_CEREMONY.md](KEY_CEREMONY.md) is the step-by-step script and checklist; [UPGRADES.md](UPGRADES.md) §11 (*Making the keys*) is the rule. Until then every file below pins the all-zero placeholder, and every updater and installer refuses Mainnet releases.

*What the key ceremony must produce:*

| What | Number and algorithm | Where it goes |
|---|---|---|
| Authentication keys | 5 release wallets (`xcr-cli release-keygen`), one per keyholder. Each holds a `HybridSchnorr25519MlDsa65` key (Curve25519 Schnorr plus ML-DSA-65). Its public key is 66 hex characters starting `04` | Each wallet is passphrase-encrypted (`xcr-cli encrypt-wallet`) on its own labelled USB stick, kept by its keyholder in a different place. No person or place holds three |
| Release key | The keyholders make it from their authentication keys (`HybridMultisig`, `xcr-cli release-policy --threshold 3`). It is 66 hex characters starting `05`. A release key may need at most `MAX_RELEASE_POLICY_THRESHOLD` = 6 signatures | It goes into `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`. Every keyholder gets the `xcrmsig1_` policy text, which they need to sign |
| Pinned authentication key | 1 more release wallet. Its Curve25519 Schnorr key (64 hex characters) authenticates every updated version, as do the keyholders' authentication keys. An updated version needs both. This key cannot publish an updated version on its own | The key goes into `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX`. The wallet goes on its own stick to the person who holds it, who uses it with `publish-node-release.sh --wallet` and `publish-desktop-release.ps1 -ClassicalWallet` |
| Succession shares | Each of the 6 wallets split 2 of 3 with `xcr-cli split-backup --threshold 2 --shares 3` (Shamir shares of the wallet's seed, as `xcrshare1_` URIs) | Copied by hand onto share cards and tested with `combine-backup` before the session ends. They are kept offline by three people the keyholder trusts, and each share holder holds shares of one keyholder only |
| Public record | The 6 public keys, the policy text, the release key, the pinned authentication key, and their SHA-256 | A separate "public" USB stick. Nothing secret is ever copied to it |

*Where the keys are pinned.* `scripts/pin-release-authority.sh keys <authentication key> <release key> --desktop <xcr-desktop checkout>` writes all of them, and a test fails until they agree:

- `crates/xcr-release/src/release_authority.rs`: `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX` and `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`. The node and the CLI read them from here, and so does Credits Desktop, through the `core-X.Y.Z` tag it pins.
- `scripts/install.sh` and `scripts/redeploy-testnet-node.sh`: `RELEASE_CLASSICAL_KEY` and `RELEASE_AUTHORITY_KEY`.
- `scripts/install.ps1`: `$ReleaseClassicalKey` and `$ReleaseAuthorityKey`.
- In `xcr-desktop`, `scripts/install-desktop.sh`: `RELEASE_CLASSICAL_KEY` and `RELEASE_AUTHORITY_KEY`.
- In `xcr-desktop`, `scripts/install-desktop.ps1`: `$ReleaseClassicalKey` and `$ReleaseAuthorityKey`.

*Where the verifier's hashes are pinned.* `scripts/pin-release-authority.sh verifier <tag> --desktop <xcr-desktop checkout>` downloads `xcr-release-verify` from that release, checks each file's build-provenance attestation, and writes:

- `scripts/install.sh`: `VERIFIER_TAG` and `VERIFIER_SHA256` (Linux x86-64).
- `scripts/redeploy-testnet-node.sh`: `VERIFIER_TAG`, `VERIFIER_SHA256_X86_64` and `VERIFIER_SHA256_AARCH64`.
- `scripts/install.ps1`: `$VerifierTag` and `$VerifierSha256` (Windows).
- In `xcr-desktop`, `install-desktop.sh`: `VERIFIER_TAG` and `VERIFIER_SHA256`.
- In `xcr-desktop`, `install-desktop.ps1`: `$VerifierTag` and `$VerifierSha256`.

*The order.* The verifier takes its keys from the script that runs it. So any release made since `--desktop-update` and `--mainnet` were added (xcr-core `cadd131`) will do, including the testnet release whose `xcr-cli` the ceremony uses.

1. Before the ceremony, push a testnet release tag of `xcr-core` (`vX.Y.Z-testnet`). Its archive gives the ceremony its `xcr-cli`, and its assets give the verifier.
2. Hold the ceremony ([KEY_CEREMONY.md](KEY_CEREMONY.md)).
3. On a normal computer, run `scripts/pin-release-authority.sh keys …` and then `scripts/pin-release-authority.sh verifier <the tag from step 1> …`. Then run the tests, commits and pushes listed in [KEY_CEREMONY.md](KEY_CEREMONY.md), *After the ceremony*.
4. Create the `release-channels` branch once (an orphan branch with a README is enough), and protect it like `main`:
   `git switch --orphan release-channels && echo "Signed channel manifests (XCR_ARCHIVES_V1)" > README.md && git add README.md && git commit -m "release channels" && git push origin release-channels`
5. Tag `core-X.Y.Z` and a `v` release. Run `scripts/publish-node-release.sh <tag> --policy <xcrmsig1_...> --wallet <classical wallet>` for that release, and for every release after it.
6. Move `xcr-desktop` to the new `core-X.Y.Z` and publish it with `publish-desktop-release.ps1 -Policy`.

---

## 2. Repository and CI invariants

1. **No external crates in the node or the gateway.**
   - `xcr-core/Cargo.lock` must contain no `source =` line, and `xcr-gateway/Cargo.lock` no `registry+` entry (its only sources are the `xcr-core` Git tag). For `xcr-core`, the CI job `supply-chain` runs `cargo deny check` with `deny.toml`, which refuses any crate from a registry or a Git repository and any workspace crate not under Apache-2.0. For `xcr-gateway` it is a release step (§1) and can be checked by hand (`rg "registry+" Cargo.lock`).
   - `xcr-core` sets `unsafe_code = "forbid"` for the whole workspace (`[workspace.lints.rust]` in `Cargo.toml`). Two crates opt out to call the operating system: `xcr-os-rng` (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix, and the volatile writes that wipe secrets from memory) and `xcr-gpu-sys` (optional OpenCL through `dlopen` on Linux). `xcr-secrets` sets `unsafe_code = "deny"` and allows it on one module only, `owner_only::windows_acl` (owner-only access-control lists for secret files on Windows); a test checks that no other file in the crate uses `unsafe`. Platform bindings also live in `xcr-ios` (UIKit, Keychain, AVFoundation) and `xcr-android` (JNI, Keystore, NDK Camera2).
2. **Bundled open-source licence notices (`cargo fetch`, not `cargo update`).**
   - `xcr-mobile`, `xcr-ios` and `xcr-android` each have `tests/licence_notices.rs` (`bundled_notices_match_*`), which checks `assets/licences.txt` against `Cargo.lock` on every `cargo test`.
   - When moving to a new `core-X.Y.Z` or `ui-X.Y.Z`, run `cargo fetch` so that third-party interface and graphics crates keep their versions. Run `cargo update` only when you mean to update third-party dependencies, and regenerate `assets/licences.txt` in the same change.
3. **Version format test (`xcr-types`).**
   - `crates/xcr-types/build.rs` embeds the version series (`MAJOR.MINOR`, for example `0.5`), the sequential `BUILD_NUMBER` and the seven-character Git hash (for example `0.5.203.2d8bafc`). When `MAJOR.MINOR` changes, update `build_number_and_short_git_hash_version_format` in `crates/xcr-types/src/tests.rs`.
4. **Developer reference generated from source (`xcr-web/scripts/dev-site.rs`).** The `xcr-web` CI checks out `xcr-core` and `xcr-gateway` and fails if a public surface is undocumented:
   - A new `pub mod <name>;` in `crates/xcr-sdk/src/lib.rs` needs an entry in `SDK_MODULES`.
   - A new CLI subcommand or flag in `crates/xcr-cli/src/main.rs` needs an entry in `CLI_DOCS` and, for a flag that takes a value, in `value_hint`.
   - A new JSON-RPC method (`jsonrpc.rs`) or HTTP route (`live_wallet.rs`) in `xcr-gateway` needs an entry in `JSONRPC_DOCS` or `HTTP_DOCS`.
   - A new `NodeRpcRequest` or `NodeRpcResponse` variant is picked up automatically, with its tag read from `crates/xcr-wire/src/rpc/request_table.rs` or `response_table.rs`.
   - Any "<number> crates" in `xcr-web`'s README, `docs/` or `web/` must equal the number of crates in this workspace, and the `xcr-credits.org` pages generated from these documents (`web/org/tools/build.rs`) must match a rebuild from `main`. So a new crate, or a change to `WHITEPAPER.md`, `CONSENSUS_PONC.md`, `QUANTUM_READINESS.md`, `ZK_COMPLIANCE.md`, `UPGRADES.md`, `SECURITY.md`, `LICENSING.md` or `TRADEMARK.md`, turns `xcr-web`'s CI red until the site is regenerated.
5. **Layers and pinned formats (`xcr-core`).** `crates/xcr-contracts/tests/layers.rs` fails if a crate depends on a lower layer or has no layer, and the vector files under `crates/*/tests/vectors/` pin every wire and storage format ([UPGRADES.md](UPGRADES.md) §10).
6. **Workflows run pinned code with the least rights.** Every GitHub Action in every repository is named by a full commit SHA, with the release it came from in a comment (`uses: actions/checkout@fbc6…09 # v5.1.0`), so a moved tag can't change what runs. To update one, look up the new release's commit (`git ls-remote https://github.com/<owner>/<action> refs/tags/<tag>`, using the `^{}` line for an annotated tag) and change the SHA and the comment together. A workflow's top-level `permissions` is `contents: read`; only the jobs that publish a release ask for `contents: write`. CodeQL scans each repository's Rust and workflow files. For Rust, `build-mode: none` is the only mode CodeQL supports; it still compiles and runs build scripts and expands macros through rust-analyzer.

---

## 3. Update tiers (what can ship without a network upgrade)

**Mainnet never resets after it launches.** Updates fall into three tiers:

| Tier | Scope | Coordination required |
| :--- | :--- | :--- |
| **Tier 1: screens and a person's own tools** | `xcr-web`, `xcr-ios`, `xcr-android`, `xcr-ui`, `xcr-gateway`, `xcr-desktop`, and the CLI, wallet, and SDK when a node computes the same things | **None.** No release keys. Ship at any time. No node restarts and no effect on the protocol. |
| **Tier 2: a new node binary that does not change consensus** | `xcr-core` changes outside consensus (P2P and RPC denial-of-service guards, sync checks, performance, added client RPC tags) | **The release keys, the shadow run, and the compute vote when the window is wide enough** ([UPGRADES.md](UPGRADES.md) §10 and §11). No epoch change. Nodes are updated in place and keep their data directory. |
| **Tier 3: consensus and wire rule additions** | `xcr-core` changes to `state_merkle_root()`, PoNC share rules, what a contract operation does, ZK or STARK verifiers, or the meaning of a WAL record | **Gated by epoch in `RuleSchedule`:** 85% compute signalling over 30 days and 30 days of grace for features, or a fixed epoch for a consensus bug fix only. New tags only; an existing wire or WAL tag is never redefined ([UPGRADES.md](UPGRADES.md)). |

---

## 4. Security playbook (between wider upgrades)

1. **Client, wallet or gateway vulnerability.**
   - Patch the affected repository (`xcr-desktop`, `xcr-ios`, `xcr-android`, `xcr-gateway`, or the `xcr-sdk` crate in `xcr-core`) and publish it. No release keys. A desktop build is there for people to install. It is not a node release.
2. **Node denial-of-service, P2P, memory or RPC vulnerability.**
   1. Build `xcr-node` for each platform.
   2. Sign an `XCR_NODE_RELEASE_V1` manifest with `xcr-cli node-release-sign`.
   3. Hand the chunks to a node on the same machine with `xcr-cli node-release-seed --admin-cookie <dir>/admin.cookie`.
   - Nodes in `--auto-update=canary` mode (the default for `xcr-node peer`) fetch `32 KiB` chunks from each other, verify each chunk's Merkle proof, run `<staged_bin> --self-check` in a separate process, and install in waves (1%, then 9%, then the remaining 90%). If the new build fails to start twice before it reaches its normal running loop, the next start restores `xcr-node.prev` (`update_boot_guard.txt` keeps the count).
   - This path works only once the release key is pinned (§5). Until then, update nodes with the scripts in §1.
   - The keys still sign the release ([UPGRADES.md](UPGRADES.md) §11). While the compute a node has seen is too small or too concentrated, the keys and the shadow run are enough and compute cannot veto. Once the window is full, every author holds at most 15%, and it takes at least 7 authors to make half the compute, a node installs only after 85% have signalled for one rebuilt source and the 30-day grace has passed. Seeding hands the release to a node that can still be running the old binary. That is how other nodes hear it. A node does not look a release up. Each miner who signals rebuilds the release from its published source and, if the binaries match, signs a build signal with its node's key (`xcr-cli node-release-signal --data-dir <node folder> --manifest <file> --source-tree-root <hex> --toolchain-digest <hex> --out <signal>`) and hands it to its node (`xcr-cli node-release-seed --manifest <signal>`).
3. **Payments contained by the quorum.**
   - A validator checks a payment before it votes (`validate_fast_transfer_state`, `check_fast_transfer_signature`), and a payment needs votes from more than two thirds of the committee's weight. A patch that makes validators refuse a malformed payment therefore stops such payments from becoming final once members holding more than one third of the weight run it, while the other nodes are still updating.
   - This does not cover contract operations. Every node runs the operations a seal lists ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1), so a fix that changes what an operation does is a consensus change: use item 4.
4. **Bug that splits consensus or creates coins (fixed-epoch fix).**
   - Add the smallest rule fix to `RuleSchedule` at a fixed epoch *N* ([UPGRADES.md](UPGRADES.md) §4), set `required_by_epoch = N` in the `XCR_NODE_RELEASE_V1` and `XCR_UPDATE_V1` manifests, and withhold the details of the exploit until after epoch *N*. All upgraded nodes switch at epoch *N*. History is not rewritten.
5. **An account key is exposed (a user's, a node operator's reward wallet, a gateway's shop wallet, or a release signer's wallet).**
   - **Key rotation is built but not active yet, on Mainnet at launch or any other network.** An address is the hash of the key it was opened with. Changing that key while keeping the address is built into every node, dormant until a signalled upgrade switches it on; until then no network accepts a rotation ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)). An exposed key therefore cannot be retired. The only response is to move the funds to a new wallet before the holder of the key does.
   - Move at once. Pay the Pocket balance to the new wallet's private address. Queue a Safety Vault withdrawal for the rest, and watch it through the 24-hour wait: the key's other holder can queue and cancel withdrawals too. Then point the node's reward address, the gateway's wallet (`xcr-gateway --wallet`), handles and published payment codes at the new wallet. For a release signer, replace the key in the signing policy ([UPGRADES.md](UPGRADES.md) §11); that part does not depend on account key rotation.
   - **What the move leaks, and how to reduce it.** The old Pocket emptying and the Vault withdrawal are public, and their timing tells observers that the key was probably exposed. A public payment also links the old and new addresses and shows the amount. Use private payments only. Do not move several wallets in the same epoch. Let the funds sit before spending them from a public Pocket, and in amounts that differ from the old balance. Do not re-register the same `@handle` unless the link does not matter. Users get the same advice in [GETTING_STARTED.md](GETTING_STARTED.md) §6.

---

## 5. Local operator administration and pre-Mainnet checklist

### Authenticated loopback IPC (`admin.cookie`)

A running `xcr-node` keeps a 256-bit random token in `<data_dir>/admin.cookie` (`crates/xcr-secrets/src/admin_cookie.rs`). It creates the file at first start and replaces it if other users could read it. `ShutdownDaemon`, `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders` and `SeedNodeReleaseChunk` are accepted only from `127.0.0.1` or `::1` and only inside `NodeRpcRequest::WithAdminToken` (tag 193) with that token.

The file is created owner-only: mode `0600` on Linux and macOS, a protected access-control list for the current user and `SYSTEM` on Windows. A cookie that is not owner-only, is a link or belongs to another user is never read; the node replaces it. The CLI never sends a cookie to a node on another port than the one in the `bound_port.txt` beside it ([SECURITY.md](SECURITY.md) §2).

```bash
# Same OS user on the host (finds the per-user runtime cookie, or .xcr-data/admin.cookie when
# .xcr-data/bound_port.txt names port 9500):
xcr-cli shutdown --node 127.0.0.1:9500

# A service account or a systemd data directory:
xcr-cli shutdown --node 127.0.0.1:9500 --admin-cookie /var/lib/xcr/admin.cookie

# Hand a Mainnet standby node the Bitcoin genesis header chain yourself. Only needed when the node
# cannot reach Bitcoin peers on :8333 (see "Mainnet genesis unlock" below):
xcr-cli unlock-genesis-headers --node 127.0.0.1:9500 --headers-file genesis_headers.hex --admin-cookie /var/lib/xcr/admin.cookie
```

### The Mainnet genesis time

The official Mainnet launch is 1 January 2027 at 00:00 UTC. The code carries this as the **genesis time**, before which no Mainnet node mines or accepts anything: `MAINNET_GENESIS_UNIX = 1,798,761,600` (`MAINNET_GENESIS_ISO8601 = "2027-01-01T00:00:00Z"`, `crates/xcr-consensus/src/lifecycle.rs`). Mainnet may launch earlier if the network is ready; the launch release would then move both constants, together with the Bitcoin checkpoint. The chain ID stays `xcr-mainnet-2027`.

The genesis time and the Bitcoin checkpoint must be set **in the same release**. The checkpoint has to be dated 12 to 72 hours before the genesis time, and the test `mainnet_bitcoin_genesis_checkpoint_is_pinned` checks the two against each other. Below, *G* means the genesis time in the release an operator runs.

### Mainnet genesis unlock (Bitcoin header chain)

Mainnet's Epoch 0 seed is the hash of the first Bitcoin block dated at or after *G*. Every node has to pick the same block, so a node accepts only one kind of proof ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §5, `crates/xcr-consensus/src/btc_genesis.rs`):

- every 80-byte Bitcoin header after the **checkpoint pinned in the release**, in order and without gaps;
- each header at exactly the difficulty Bitcoin requires at its height;
- reaching at least **six blocks past** the lowest-height block dated at or after *G*.

A proof holds 7 to 576 headers (at most 46,080 bytes). The earlier two-header proof (`--headers <320 hex>`, `--parent-header`, `--child-header`) and the block-hash beacon (`xcr-node --genesis-beacon`, `xcr-cli unlock-genesis`) no longer unlock anything.

**What happens without operator action.** From *G* a standby node asks public Bitcoin peers (`:8333`) for the headers after the checkpoint. About an hour later, when the first block dated at or after *G* has six blocks on top of it, the node verifies the chain, starts Epoch 0, saves the proof as `<data_dir>/genesis_headers.bin` and sends it to its peers. Nodes still in standby also ask their peers for it. Most operators do nothing.

**Launch-day steps for an operator.**

1. Before *G*, install the launch release and run `xcr-node genesis-status`. It must print `Bitcoin Checkpoint : height <N> (<hash>)`. If it prints `NOT PINNED`, the build cannot unlock Mainnet.
2. Keep the node's clock right (NTP). A node refuses headers dated more than two hours ahead of its own clock, and refuses every proof before *G*.
3. After *G*, wait about an hour. When the proof verifies, the node logs `[GENESIS] Mainnet Epoch 0 unlocked: ...` with the Bitcoin block and the seed, writes `<data_dir>/genesis_headers.bin`, and `xcr-cli status` starts showing epochs. Every node logs the same block hash and seed.
4. Only if the node has no route to Bitcoin peers and no peer that has unlocked: build the header file on any machine with a Bitcoin full node and submit it.

   ```bash
   CHECKPOINT=<height printed by xcr-node genesis-status>
   TIP=$(bitcoin-cli getblockcount)        # must be at least 6 above the first block dated at or after G
   LAST=$(( TIP < CHECKPOINT + 576 ? TIP : CHECKPOINT + 576 ))   # a proof holds at most 576 headers
   : > genesis_headers.hex
   for H in $(seq $((CHECKPOINT + 1)) $LAST); do
     bitcoin-cli getblockheader "$(bitcoin-cli getblockhash $H)" false >> genesis_headers.hex
   done
   xcr-cli unlock-genesis-headers --node 127.0.0.1:9500 --headers-file genesis_headers.hex
   ```

   The file may also be a copy of another node's `genesis_headers.bin`. `scripts/mainnet-genesis-watcher.py` does the same from a public block explorer API (`XCR_BTC_CHECKPOINT_HEIGHT=<N>`). In every case the node checks the whole chain itself; the source of the headers is not trusted. `xcr-cli` exits `0` only when the node reports Epoch 0 unlocked from that chain, and `3` when the node refuses it, printing the reason.

A node that has started Epoch 0 never changes its seed: a later proof is checked and reported, nothing more.

### Pinning the Bitcoin genesis checkpoint (launch release)

`MAINNET_BTC_GENESIS_CHECKPOINT` in `crates/xcr-consensus/src/btc_genesis.rs` is `None` until this is done. While it is `None`, nobody can unlock Mainnet and the readiness test `mainnet_bitcoin_genesis_checkpoint_is_pinned` fails. No flag, file or environment variable stands in for it.

That test and `official_release_authority_is_pinned` are Mainnet readiness gates, marked `#[ignore]` so everyday `cargo test` stays meaningful. CI runs them on every push and shows a "Not ready for Mainnet" warning while they fail. `release.yml` runs them with `--ignored` before packaging any release whose tag does not contain `testnet`, so a Mainnet release cannot be published until both are pinned. Run them yourself with:

```bash
cargo test -p xcr-consensus -p xcr-release --lib -- --ignored --exact \
  btc_genesis::tests::mainnet_bitcoin_genesis_checkpoint_is_pinned \
  release_authority::tests::official_release_authority_is_pinned
```

Pin the checkpoint in the release that sets the genesis time, one to two days before *G*. Choose a block that is:

- on Bitcoin's main chain and **at least 100 blocks deep** when the release is cut;
- dated **24 to 48 hours before** *G* (the test accepts 12 to 72 hours).

On a fully synced Bitcoin node:

```bash
HEIGHT=$(( $(bitcoin-cli getblockcount) - 100 ))
HASH=$(bitcoin-cli getblockhash $HEIGHT)
bitcoin-cli getblockheader $HASH false          # 1. the 160-character header
bitcoin-cli getblockheader $HASH                # check "height", "time", "confirmations"
START=$(( HEIGHT - HEIGHT % 2016 ))             # first block of the checkpoint's difficulty period
bitcoin-cli getblockheader "$(bitcoin-cli getblockhash $START)" | grep '"time"'   # 2. period start time
```

Then set the constant:

```rust
pub const MAINNET_BTC_GENESIS_CHECKPOINT: Option<BitcoinCheckpoint> =
    Some(BitcoinCheckpoint::from_header_hex(
        HEIGHT,                // the height
        "<160 hex characters>", // output 1
        PERIOD_START_TIME,     // output 2, the "time" number
    ));
```

The period start time is needed because Bitcoin changes its difficulty every 2,016 blocks from the time the last 2,016 took. If the proof runs past such a change, the node recomputes the new difficulty from this value and refuses any header that carries another.

Before tagging:

- [ ] `MAINNET_GENESIS_UNIX` and `MAINNET_GENESIS_ISO8601` hold the launch moment, in this same release.
- [ ] Repeat the commands on a second, independent Bitcoin node and compare with two block explorers.
- [ ] `cargo test --offline -p xcr-consensus btc_genesis` passes, including `mainnet_bitcoin_genesis_checkpoint_is_pinned`. It checks the header's own proof of work, so a mistyped header fails.
- [ ] `xcr-node genesis-status` prints the height and hash you chose.
- [ ] Ship the release to every node. A node on an earlier build stays in standby.

A wrong height or period start time cannot make nodes accept a wrong block: at worst every node refuses the real chain and stays in standby until a corrected release is installed.

**After launch.** Six confirmations make a second answer cost seven Bitcoin blocks of work, which is enough on launch day when the whole network unlocks within the hour. A node that joins much later has nothing to compare against if someone hands it a branch mined privately afterwards. So the first release after launch should record the block the network started from, in `MAINNET_BTC_GENESIS_CROSSING` (same file): `Some(bitcoin_block_hash_from_hex("<block hash from the [GENESIS] log line>"))`. From that release on, a proof is accepted only if it selects that block.

### Steps that remain before Mainnet can launch

- [ ] **Release key (`crates/xcr-release/src/release_authority.rs`).** A 3-of-5 group held by separate people, made at the key ceremony ([KEY_CEREMONY.md](KEY_CEREMONY.md); the rule is in [UPGRADES.md](UPGRADES.md) §11, *Making the keys*). Mainnet never takes a single key: on Mainnet the node updater, the install scripts and Credits Desktop accept an updated version only under a pinned release key, so it must be pinned before any updated version can ship. `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` is a placeholder today, and the test `official_release_authority_is_pinned` fails until a release key replaces it.
  1. Hold the ceremony and pin what it produced, as described in §1, *Turning it on*.
  2. Approve each updated version as in [KEY_CEREMONY.md](KEY_CEREMONY.md) §7: your authentication key, then three keyholders, then publish with their three lines.
- [ ] **Genesis time and Bitcoin checkpoint (`crates/xcr-consensus`).** Set the genesis time and pin `MAINNET_BTC_GENESIS_CHECKPOINT` in the launch release (see the two sections above). Until the checkpoint is pinned no build can unlock Mainnet.
- [ ] **Introducer nodes (`crates/xcr-consensus/src/lifecycle.rs`).** Run `scripts/redeploy-testnet-node.sh` on each introducer listed in `TESTNET_SEED_NODES` and `MAINNET_SEED_NODES` (five addresses today; port `9501` for the practice network, `9500` for Mainnet standby) and let them run under multi-region traffic before launch.
- [ ] **Windows code signing.** Set up Azure Artifact Signing as described under *Windows code signing* (§1) in both `xcr-core` and `xcr-desktop`. A Mainnet tag of `xcr-core` refuses to publish unsigned Windows binaries. macOS (Developer ID, notarised), iOS and Android signing follow when those apps ship.
- [ ] **Websites (`xcr-web`).** Confirm that `xcr-credits.{com,org,dev,net}` publish, either through Cloudflare Workers Builds or with the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` repository secrets.
