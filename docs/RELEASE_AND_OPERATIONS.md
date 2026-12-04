<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Multi-Repository Release, Operations & Security Runbook

**Version:** 0.5.1 (December 2026) · **Mainnet Genesis:** Friday 1 January 2027, `00:00:00 UTC` (`MAINNET_GENESIS_UNIX = 1,798,761,600`)

This runbook documents how the seven **`xcr-org`** repositories fit together, which repositories can be updated without network-wide coordination, the exact release-tagging order and CI invariants, how security patches roll out between wider upgrades, and the operational checklist leading into Mainnet Genesis.

---

## 1. Seven-Repository Dependency DAG

Credits is split into seven focused repositories so validator and gateway binaries stay **100% zero-dependency Rust**, shared UI code is written once, and iOS/Android OS bindings stay strictly isolated from each other and from desktop code:

```text
xcr-org/xcr-core  (tag: core-X.Y.Z — 14 crates, 0 external crates in Cargo.lock)
 ├──► xcr-org/xcr-gateway  (0 external crates + swaps/CreditAtomicSwap.sol)
 ├──► xcr-org/xcr-ui       (tag: ui-X.Y.Z — shared xcr-ui + xcr-mobile)
 │     ├──► xcr-org/xcr-desktop  (pins BOTH core-X.Y.Z and ui-X.Y.Z)
 │     ├──► xcr-org/xcr-ios      (pins ui-X.Y.Z)
 │     └──► xcr-org/xcr-android  (pins ui-X.Y.Z)
 └──► xcr-org/xcr-web      (verifies CLI, RPC, HTTP & SDK reference drift against xcr-core + xcr-gateway)
```

### Release Tagging & Push Order

Whenever cutting a cross-stack release (`X.Y.Z`, e.g. `0.5.1`):

1. **`xcr-core` (`d:\- Development\credit`):**
   - Bump `[workspace.package] version = "X.Y.Z"` in `Cargo.toml` and increment sequential `BUILD_NUMBER`.
   - Verify `Cargo.lock` contains **zero** `source =` entries (`0` external crates).
   - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
   - Commit, push `main`, and push tag **`core-X.Y.Z`**.
2. **`xcr-gateway` & `xcr-ui` (parallel once `core-X.Y.Z` is on GitHub):**
   - **`xcr-gateway`:** Bump `Cargo.toml` version and `crates/xcr-gateway/Cargo.toml` git tags to `core-X.Y.Z`. Run `cargo update`, verify `Cargo.lock` contains **zero** `registry+` entries, test, commit, and push `main`.
   - **`xcr-ui`:** Bump `Cargo.toml` version and **both** `crates/xcr-ui/Cargo.toml` and `crates/xcr-mobile/Cargo.toml` git tags to `core-X.Y.Z`. Run `cargo fetch` (not `cargo update`, see §2.2), run `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo test --workspace`, commit, push `main`, and push tag **`ui-X.Y.Z`**.
3. **`xcr-desktop`, `xcr-ios`, & `xcr-android` (parallel once `ui-X.Y.Z` is on GitHub):**
   - **`xcr-desktop`:** Bump `BUILD_NUMBER`, `Cargo.toml`, and `crates/xcr-desktop/Cargo.toml` (`core-X.Y.Z` + `ui-X.Y.Z`). Run `cargo fetch`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`, then commit and push `main`.
   - **`xcr-ios` & `xcr-android`:** Bump `Cargo.toml` and `crates/*/Cargo.toml` (`ui-X.Y.Z`). Run `cargo fetch`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`, then commit and push `main`.
4. **`xcr-web`:**
   - Rebuild `web/dev/` reference blocks (`scripts/dev-site.rs`) and, if `xcr-core/docs/*.md` changed, rebuild `web/org/` (`web/org/tools/build.rs`):
     ```bash
     rustc --edition 2024 -O scripts/dev-site.rs -o target/dev-site
     ./target/dev-site build
     ./target/dev-site check
     rustc --edition 2021 -O web/org/tools/build.rs -o target/org-build
     ./target/org-build
     bash scripts/build-sites.sh
     ```
   - Commit any regenerated HTML/JSON files and push `main`.

---

## 2. Critical Repository & CI Invariants

1. **Zero External Crates on Nodes & Gateways:**
   - `xcr-core/Cargo.lock` and `xcr-gateway/Cargo.lock` must contain **zero** crates.io dependencies. CI fails immediately if any third-party crate enters either lockfile.
   - All protocol, node, SDK, CLI, gateway, UI, and desktop crates enforce `#![forbid(unsafe_code)]`. Scoped OS FFI exists only in `xcr-os-rng` (`BCryptGenRandom` / `/dev/urandom`), `xcr-gpu-sys` (optional Linux OpenCL `dlopen`), `xcr-ios` (UIKit/Keychain/AVFoundation), and `xcr-android` (JNI/Keystore/NDK Camera2).
2. **Bundled Open-Source Licence Manifests (`cargo fetch` vs `cargo update`):**
   - `xcr-mobile`, `xcr-ios`, and `xcr-android` run `tests/licence_notices.rs` (`bundled_notices_match_*`) on every `cargo test`, verifying `assets/licences.txt` against `Cargo.lock`.
   - When bumping `core-X.Y.Z` or `ui-X.Y.Z`, run **`cargo fetch`** rather than `cargo update` so third-party UI/graphics crate versions remain pinned. Only run `cargo update` when intentionally updating third-party dependencies and regenerating `assets/licences.txt`.
3. **Version Format Test (`xcr-types`):**
   - `xcr-types/build.rs` embeds `SEMVER_VERSION` (`MAJOR.MINOR`, e.g. `"0.5"`), sequential `BUILD_NUMBER`, and 7-char `GIT_SHORT_SHA` (`0.5.203.2d8bafc`). If bumping `MAJOR.MINOR` (e.g. `0.5` -> `0.6`), update `build_number_and_short_git_hash_version_format` in `crates/xcr-types/src/tests.rs`.
4. **Source-Generated Developer Docs (`xcr-web/scripts/dev-site.rs`):**
   - `xcr-web` CI checks out `xcr-core` and `xcr-gateway` and fails on any undocumented public surface:
     - Adding a `pub mod <name>;` in `crates/xcr-sdk/src/lib.rs` requires a summary entry in `SDK_MODULES` in `scripts/dev-site.rs`.
     - Adding a CLI subcommand or flag variable in `crates/xcr-cli/src/main.rs` requires an entry in `CLI_DOCS` / `value_hint` in `scripts/dev-site.rs`.
     - Adding a JSON-RPC method (`jsonrpc.rs`) or HTTP route (`live_wallet.rs` / `lib.rs`) in `xcr-gateway` requires an entry in `JSONRPC_DOCS` / `HTTP_DOCS` in `scripts/dev-site.rs`.
     - Adding a `NodeRpcRequest` or `NodeRpcResponse` variant in `crates/xcr-net/src/rpc.rs` is picked up automatically (with its wire opcode parsed from `out.push(<tag>)` inside `encode_into`).

---

## 3. Update Tiers (What Can Ship Without Network Upgrades)

**Mainnet never resets after 1 January 2027.** Updates fall into three operational tiers:

| Tier | Scope | Coordination Required |
| :--- | :--- | :--- |
| **Tier 1 — Client, Web & Merchant Edge** | `xcr-web`, `xcr-ios`, `xcr-android`, `xcr-ui`, `xcr-gateway` | **Zero.** Ship anytime; zero node restarts or protocol impact. |
| **Tier 2 — Rolling Node & Desktop Releases** | `xcr-desktop`, plus non-consensus `xcr-core` changes (P2P/RPC DoS guards, sync checks, performance, CLI/SDK features, additive client RPC tags) | **Zero chain coordination.** Nodes roll forward in place via P2P Canary Waves keeping `.xcr-data` intact. |
| **Tier 3 — Consensus / Wire Rule Additions** | `xcr-core` changes to `state_merkle_root()`, PoNC share rules, ZK/STARK verifiers, or WAL meanings | **Epoch-gated via `RuleSchedule`** (`>= 85%` compute signalling over 30d + 30d grace for features; fixed-epoch `required_by_epoch` only for consensus bug fixes). Additive tags only — never redefine existing wire or WAL tags. |

---

## 4. Rapid-Response Security Playbook (Between Wider Upgrades)

1. **Client, Wallet, or Gateway Vulnerability:**
   - Patch the affected repo (`xcr-desktop`, `xcr-ios`, `xcr-android`, `xcr-gateway`, or `xcr-sdk`), tag a point release, and publish a V3 hybrid-signed `XCR_UPDATE_V1` desktop manifest.
2. **Node DoS, P2P, Memory, or RPC Vulnerability (Zero-CDN Swarm Rollout):**
   - Build cross-platform `xcr-node` binaries, sign an `XCR_NODE_RELEASE_V1` manifest (`xcr-cli node-release-sign`), and seed chunks into any local loopback node (`xcr-cli node-release-seed --admin-cookie <dir>/admin.cookie`).
   - `xcr-node peer` (`--auto-update=canary` default) distributes `32 KiB` Merkle-verified chunks over encrypted QUIC-UDP, runs `<staged_bin> --self-check` in an isolated subprocess, rolls out across **`1% -> 10% -> 100%` Canary Health Waves**, and auto-reverts to `xcr-node.prev` via `update_boot_guard.txt` if a build ever crashes twice before sealing an epoch.
3. **BFT Quorum Containment (`> 1/3` Validator Shield):**
   - Because `on_contract_vote_request` and `FastTransfer` validators verify state validity before signing votes, a patch that rejects malformed/exploit inputs neutralizes the exploit network-wide **as soon as `> 1/3` of committee weight updates**, preventing any `2/3` `QuorumCertificate` from forming even while remaining nodes finish rolling out.
4. **Consensus-Splitting or Inflation Bug (`required_by_epoch` Emergency Fix):**
   - Add a minimal epoch-gated rule fix in `RuleSchedule` at `required_by_epoch = N` (see [UPGRADES.md §4](UPGRADES.md)), withhold exploit details until after epoch `N`, and seed via `XCR_NODE_RELEASE_V1` + `XCR_UPDATE_V1`. All upgraded nodes switch synchronously at epoch `N` with zero history rewrite.

---

## 5. Local Operator Administration & Pre-Mainnet Checklist

### Authenticated Loopback IPC (`admin.cookie`)
Every running `xcr-node` generates a 256-bit random `<data_dir>/admin.cookie` (`0600` owner-only permissions) on startup and requires `NodeRpcRequest::WithAdminToken` (`tag 193`) from `127.0.0.1` / `::1` for `ShutdownDaemon`, `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders`, and `SeedNodeReleaseChunk`:

```bash
# Same OS user on the host (auto-discovers runtime port cookie or .xcr-data/admin.cookie):
xcr-cli shutdown --node 127.0.0.1:9500

# Custom service account / systemd data directory:
xcr-cli shutdown --node 127.0.0.1:9500 --admin-cookie /var/lib/xcr/admin.cookie

# Hand a Mainnet standby node the Bitcoin genesis header chain yourself. Only needed when the node
# cannot reach Bitcoin peers on :8333 (see "Mainnet genesis unlock" below):
xcr-cli unlock-genesis-headers --node 127.0.0.1:9500 --headers-file genesis_headers.hex --admin-cookie /var/lib/xcr/admin.cookie
```

### Mainnet genesis unlock (Bitcoin header chain)

Mainnet's Epoch 0 seed is the hash of the first Bitcoin block of 2027. Every node has to pick the same block, so a node accepts only one kind of proof ([CONSENSUS_PONC.md](CONSENSUS_PONC.md), `crates/xcr-consensus/src/btc_genesis.rs`):

- every 80-byte Bitcoin header after the **checkpoint pinned in the release**, in order and without gaps;
- each header at exactly the difficulty Bitcoin requires at its height;
- reaching at least **six blocks past** the lowest-height block dated at or after `2027-01-01T00:00:00Z`.

A proof holds 7 to 576 headers (at most 46,080 bytes). The old two-header proof (`--headers <320 hex>`, `--parent-header`, `--child-header`) and the block-hash beacon (`xcr-node --genesis-beacon`, `xcr-cli unlock-genesis`) no longer unlock anything.

**What happens by itself.** From 00:00 UTC a standby node asks public Bitcoin peers (`:8333`) for the headers after the checkpoint every 30 seconds. About an hour later, when the first block of 2027 has six blocks on top of it, the node verifies the chain, starts Epoch 0, saves the proof as `<data_dir>/genesis_headers.bin` and sends it to its peers. Nodes still in standby also ask their peers for it. Most operators do nothing.

**Launch-day steps for an operator.**

1. Before 31 December, install the final readiness release and run `xcr-node genesis-status`. It must print `Bitcoin Checkpoint : height <N> (<hash>)`. If it prints `NOT PINNED`, the build is too old and can never unlock Mainnet.
2. Keep the node's clock right (NTP). A node refuses headers dated more than two hours ahead of its own clock, and refuses everything before the genesis time.
3. After 00:00 UTC, wait about an hour. When the proof verifies, the node logs `[GENESIS] Mainnet Epoch 0 unlocked: ...` with the Bitcoin block and the seed, writes `<data_dir>/genesis_headers.bin`, and `xcr-cli status` starts showing epochs. Every node logs the same block hash and seed.
4. Only if the node has no route to Bitcoin peers and no peer that has unlocked: build the header file on any machine with a Bitcoin full node and submit it.

   ```bash
   CHECKPOINT=<height printed by xcr-node genesis-status>
   TIP=$(bitcoin-cli getblockcount)        # must be at least 6 above the first block of 2027
   LAST=$(( TIP < CHECKPOINT + 576 ? TIP : CHECKPOINT + 576 ))   # a proof holds at most 576 headers
   : > genesis_headers.hex
   for H in $(seq $((CHECKPOINT + 1)) $LAST); do
     bitcoin-cli getblockheader "$(bitcoin-cli getblockhash $H)" false >> genesis_headers.hex
   done
   xcr-cli unlock-genesis-headers --node 127.0.0.1:9500 --headers-file genesis_headers.hex
   ```

   The file may also be a copy of another node's `genesis_headers.bin`. `scripts/mainnet-genesis-watcher.py` does the same from a public block explorer API (`XCR_BTC_CHECKPOINT_HEIGHT=<N>`). In every case the node checks the whole chain itself; the source of the headers is not trusted. `xcr-cli` exits `0` only when the node reports Epoch 0 unlocked from that chain, and `3` when the node refuses it, printing the reason.

A node that has started Epoch 0 never changes its seed: a later proof is checked and reported, nothing more.

### Pinning the Bitcoin genesis checkpoint (final readiness release, about 2026-12-30)

`MAINNET_BTC_GENESIS_CHECKPOINT` in `crates/xcr-consensus/src/btc_genesis.rs` is `None` until this is done. While it is `None`, Mainnet cannot be unlocked by anyone and the readiness test `mainnet_bitcoin_genesis_checkpoint_is_pinned` fails. There is no flag, file or environment variable that stands in for it.

That test and `official_release_authority_is_pinned` are Mainnet readiness gates, marked `#[ignore]` so everyday `cargo test` stays meaningful. CI runs them on every push and shows a "Not ready for Mainnet" warning while they fail. `release.yml` runs them with `--ignored` before packaging any release whose tag does not contain `testnet`, so a Mainnet release cannot be published until both are pinned. Run them yourself with:

```bash
cargo test -p xcr-consensus -p xcr-release --lib -- --ignored --exact \
  btc_genesis::tests::mainnet_bitcoin_genesis_checkpoint_is_pinned \
  release_authority::tests::official_release_authority_is_pinned
```

Choose a block that is:

- on Bitcoin's main chain and **at least 100 blocks deep** when the release is cut;
- dated **24 to 48 hours before** `2027-01-01T00:00:00Z` (the test accepts 12 to 72 hours).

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

- [ ] Repeat the commands on a second, independent Bitcoin node and compare with two block explorers.
- [ ] `cargo test --offline -p xcr-consensus btc_genesis` passes, including `mainnet_bitcoin_genesis_checkpoint_is_pinned`. It checks the header's own proof of work, so a mistyped header fails.
- [ ] `xcr-node genesis-status` prints the height and hash you chose.
- [ ] Ship the release to every node. A node on an earlier build stays in standby.

A wrong height or period start time cannot make nodes accept a wrong block: at worst every node refuses the real chain and stays in standby until a corrected release is installed.

**After launch.** Six confirmations make a second answer cost seven Bitcoin blocks of work, which is enough on launch day when the whole network unlocks within the hour. A node that joins much later has nothing to compare against if someone hands it a branch mined privately afterwards. So the first release after launch should record the block the network started from, in `MAINNET_BTC_GENESIS_CROSSING` (same file): `Some(bitcoin_block_hash_from_hex("<block hash from the [GENESIS] log line>"))`. From that release on, a proof is accepted only if it selects that block.

### Final Operational Steps Before `2027-01-01T00:00:00Z`
- [ ] **Bitcoin Genesis Checkpoint (`crates/xcr-consensus/src/btc_genesis.rs`):** Pin `MAINNET_BTC_GENESIS_CHECKPOINT` in the final readiness release around 2026-12-30 (see "Pinning the Bitcoin genesis checkpoint" above). Until it is pinned no build can unlock Mainnet.
- [ ] **8 Regional Introducer VPS Nodes (`crates/xcr-consensus/src/lifecycle.rs`):** Run `scripts/redeploy-testnet-node.sh` across all 8 regions (`:9501` Practice Testnet active + `:9500` Mainnet Standby armed) and soak under multi-region WAN traffic through December 2026.
- [ ] **Air-Gapped Quantum-Safe Release Key Handover:** Every updater (desktop and node) refuses a release without a valid signature under the pinned quantum-safe release key, so the key must be pinned before a release can ship. Either run `xcr-cli release-keygen --wallet <offline release wallet>` for a single signer, or have each signer run it on their own offline wallet and run `xcr-cli release-policy --threshold <k> --members <key,key,...>` for a `k`-of-`n` policy (at most 6 signatures per release). Pin the printed key in `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX` (`crates/xcr-release/src/release_authority.rs`), the one place the desktop app, the node and the CLI read it from. The `official_release_authority_is_pinned` test fails until this is done. For a `k`-of-`n` policy each release is signed with `release-sign --policy` (or `node-release-sign`), then `release-cosign` by `k` members, then `release-combine`.
- [ ] **Platform Code Signing:** Sign Windows Authenticode + macOS Developer ID notarized builds (`xcr-desktop`), TestFlight/App Store bundle (`xcr-ios`), and Play Store AAB/APK (`xcr-android`).
- [ ] **Cloudflare Static Workers (`xcr-web`):** Confirm `xcr-credits.{com,org,dev,net}` Workers Builds (or `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` repository secrets).
