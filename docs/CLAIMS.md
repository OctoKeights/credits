<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) — Claims Ledger

This ledger maps every protocol, security, and operational guarantee made across the Credits documentation to its current implementation state and the automated tests that verify it. Serving as **Layer 1** of the verification suite ([TESTING.md](TESTING.md) §1), it is enforced on every `cargo test --workspace` run by `crates/xcr-claims`—ensuring documentation can never promise behaviour that the test suite does not prove.

**Entry Schema & Colour Legend**

| Field | Colour-Coded Values | Meaning |
| :--- | :--- | :--- |
| **`status`** | `🟢 active`<br>`🟡 planned`<br>`🔵 reserved`<br>`🔴 open` | **Active:** implemented and proven by the listed tests.<br>**Planned:** agreed design; not yet built or not yet enabled.<br>**Reserved:** architectural hook kept in place with no scheduled activation.<br>**Open:** known defect or limitation; its stress/attack test is marked ignored until resolved. |
| **`launch`** | `🔶 required`<br>`🔹 not required` | **Required:** blocks Mainnet genesis until the entry reaches `🟢 active`.<br>**Not required:** post-launch or audit-gated activation; does not block genesis. |
| **`proof`** | `⬜ unit`<br>`🟦 wiring`<br>`🟩 network`<br>`🟥 attack`<br>`🟪 simulation` | Minimum test tier required to satisfy the guarantee:<br>`⬜ unit` isolated crate logic · `🟦 wiring` node or consensus kernel · `🟩 network` multi-process live nodes · `🟥 attack` adversarial exploit harness · `🟪 simulation` 1,000-year horizon. |
| **`doc`** | `path \| "anchor"` *(optional `\| "status"`)* | Target file path, exact substring identifying the paragraph/row/bullet making the promise, and (where applicable) the status wording that passage must carry. |
| **`test`** | `path::function_name` | Automated test proving the guarantee; each referenced test carries the entry's identifier in its preceding comment. |
| **`note`** | *Free text* | Design context, activation gates, audit references, or edge constraints. |

**CI Enforcement Rules (`crates/xcr-claims`)**

The workspace check fails automatically if any of the following hold:
- A `🟢 active` entry lacks tests, or lacks a test meeting its required `proof` tier.
- A referenced test function is missing, marked `#[ignore]`, or omits the entry identifier in its doc/comment header.
- Any source test or documentation file cites an identifier absent from this ledger.
- A target document's prose or status wording diverges from the ledger's `doc` specification.

Consequently, changing a guarantee's status requires an atomic commit updating this ledger, the corresponding documentation wording, and (when promoting to `🟢 active`) the passing tests. Run `cargo run -p xcr-claims -- report` at any time to print the Mainnet launch-readiness summary.

---

# Workspace

## CLAIM-INV-01: The money supply fits inside 64-bit integer amounts for millennia, conserving value to the exact bit across issuance, fees, burns, and the Security Endurance Pool

- status: 🟢 active
- launch: 🔶 required
- proof: 🟪 simulation
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **Fixed-point monetary supply (`Amount(u64)`)** |"
- test: crates/xcr-sim/tests/money.rs::a_thousand_years_of_money_is_conserved_and_never_overflows

## CLAIM-INV-05: Every crate in xcr-core compiles with zero third-party Rust dependencies

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **No external Rust dependencies** |"
- doc: README.md | "compile with **zero external Rust dependencies**"
- doc: docs/SECURITY.md | "**No external dependencies in the node or the gateway.**"
- test: crates/xcr-claims/tests/workspace.rs::the_workspace_has_no_third_party_crates_and_the_documents_count_it_right

## CLAIM-INV-06: Unsafe Rust is forbidden across the workspace except in the two OS-interface crates and a single Windows ACL module in xcr-secrets

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: README.md | "`unsafe` code is forbidden in"
- test: crates/xcr-claims/tests/workspace.rs::only_the_two_operating_system_crates_may_use_unsafe_code

# Mining

## CLAIM-MINE-01: Mobile devices do not mine: every network rejects earn-only shares so rewards accrue strictly to full nodes

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/CONSENSUS_PONC.md | "This class was once for phones"
- doc: docs/WHITEPAPER.md | "Phones don't mine: only nodes do."
- test: crates/xcr-node/src/mesh_node/share_work_tests.rs::no_network_accepts_earn_only_work

## CLAIM-MINE-02: Nodes earn rewards for relaying peer traffic via verified receipts, bounded by anti-collusion limits, square-root diminishing returns, and a self-adjusting relay share capped at 50%

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "- **Status:** specified, being built; not active on any network." | "being built"
- doc: docs/WHITEPAPER.md | "**Forwarding traffic (specified, not yet active).**"
- note: Specified in CONSENSUS_PONC.md §2.3 and UPGRADES.md §5 item 4. Requires adversarial tests (forged/colluding receipts and deliberate throttling) plus 1,000-year economic simulations prior to activation.

## CLAIM-MINE-03: OpenCL GPU drivers execute inside an isolated worker process rather than the node; a worker crash, hang, or invalid nonce never halts the node or credits unverified CPU work

- status: 🟢 active
- launch: 🔹 not required
- proof: 🟦 wiring
- doc: docs/CONSENSUS_PONC.md | "**OpenCL runs outside the node.**"
- test: crates/xcr-node/src/mesh_node/gpu_prover.rs::a_gpu_worker_that_crashes_is_stopped_restarted_after_a_pause_then_given_up
- test: crates/xcr-node/src/mesh_node/gpu_prover.rs::a_gpu_worker_that_hangs_or_answers_nonsense_is_stopped
- test: crates/xcr-node/src/mesh_node/gpu_prover.rs::a_nonce_from_the_gpu_earns_only_if_the_cpu_finds_the_work_in_it

# Privacy

## CLAIM-PRIV-01: Standard payments are private by default once the shielded pool opens—hiding sender, recipient, and amount while permitting user-controlled disclosure via viewing keys and receipts

- status: 🟢 active
- launch: 🔹 not required
- proof: 🟩 network
- doc: docs/ZK_COMPLIANCE.md | "**Private by default (active where the pool takes deposits).**"
- test: crates/xcr-testnet/tests/network.rs::an_ordinary_payment_is_private_by_default_and_final_in_one_round_trip
- test: crates/xcr-wallet/src/private_default.rs::payments_are_private_by_default_once_the_pool_opens
- note: Private-by-default routing activates automatically upon shielded-pool opening (December 2026 architecture baseline). Because Mainnet shielded-pool deposits remain gated at genesis pending an independent external audit of xcr-stark, this entry does not block Mainnet launch. Relies on the shielded fast path in CLAIM-PRIV-10 and CLAIM-PRIV-11.

## CLAIM-PRIV-02: Proofs of Innocence are zero-knowledge: wallets attach a STARK clean-origin proof bound to the spend nullifier and recipients verify it without learning the source note

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/ZK_COMPLIANCE.md | "**Zero-knowledge proof** (`xcr_stark::CleanOriginProof`)" | "active"
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_proof_about_clean_note_a_cannot_vouch_for_a_spend_of_note_b
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_proof_of_innocence_cannot_be_replayed_or_reused
- test: crates/xcr-wallet/src/pq_wallet.rs::the_wallet_attaches_the_clean_origin_proof_and_the_recipient_verifies_it
- test: crates/xcr-stark/tests/pool_innocence.rs::the_recipient_learns_no_leaf_path_or_commitment
- test: crates/xcr-stark/src/clean_origin.rs::the_proof_is_bound_to_the_spend_nullifier_of_the_proven_note
- note: Each proof binds cryptographically to the shielded-pool spend nullifier of the note it vouches for (ZK_COMPLIANCE.md §4). Verified at the edge by recipients rather than consensus validators; transparent Public Pocket transfers carry no proof. Direct output-extension of clean sets is not yet built.

## CLAIM-PRIV-03: Proofs of Innocence compose forward: a clean-set publisher admits the outputs of any transfer whose inputs all proved membership against its set, learning nothing beyond public chain data

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/ZK_COMPLIANCE.md | "**Carry-forward.**" | "Active"
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_publisher_carries_a_proven_payment_forward_to_its_outputs
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_publisher_refuses_foreign_partial_replayed_and_duplicated_proofs
- test: crates/xcr-stark/src/clean_origin.rs::a_clean_leaf_names_a_note_at_its_pool_position
- note: Per ZK_COMPLIANCE.md §4 items 1 and 6, each leaf commits to a note at its exact pool index, H(cm, position); publishers verify proofs against their own published roots, network finality of the spend, and unambiguous output positions without requiring consensus changes.

## CLAIM-PRIV-04: Mainnet shielded-pool deposits remain closed from genesis until a signed, compute-signalled upgrade activates them at a scheduled epoch following an external ZK audit

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/ZK_COMPLIANCE.md | "**Closed on Mainnet until audited (decided December 2026).**"
- test: crates/xcr-consensus/src/rules.rs::shielded_pool_deposits_are_closed_on_mainnet_until_a_later_entry_opens_them
- test: crates/xcr-cli/src/commands/shielded_pool.rs::pool_shield_says_deposits_open_after_the_audit_on_mainnet
- test: crates/xcr-node/src/pq_pool_turnstile_attack_tests.rs::a_deposit_before_the_pool_opens_is_refused_but_spends_and_withdrawals_are_not
- note: Governed by `ProtocolRules::shielded_pool_deposits` (`false` in Mainnet genesis rules; `true` on testnet and local devnets). Enforced across every node inside `xcr_ops::pq_pool::transact_decoded` (covering both epoch-sealed contract execution and the fast path, which independently rejects deposits via `crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_deposit_cannot_enter_the_pool_through_the_fast_path`), while `xcr-cli pool-shield` aborts pre-proof on Mainnet. Spends, withdrawals, and day-one stealth addresses are never gated. Activation uses a signalled deployment (UPGRADES.md §§3, 9) persisted in ledger state across restarts and snapshot syncs.

## CLAIM-PRIV-05: The shielded-pool turnstile invariant holds on every node: aggregate pool balance is tracked in the state root, uncovered withdrawals are rejected regardless of proof validity, and value is conserved to the bit across restarts

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/ZK_COMPLIANCE.md | "**Turnstile.** The pool's public balance limits every withdrawal"
- test: crates/xcr-node/src/pq_pool_turnstile_attack_tests.rs::a_withdrawal_the_pool_cannot_cover_is_refused_by_every_node
- test: crates/xcr-node/src/pq_pool_turnstile_attack_tests.rs::pool_operations_conserve_money_and_the_pool_total_survives_restart
- note: State validation (`xcr-state/src/pq_pool_check.rs`, error E18) rejects value-inflating pool records on both live append and WAL replay (`crates/xcr-storage/src/tests.rs::shielded_pool_records_that_create_money_are_refused_on_append_and_replay`). Catching-up nodes accept pool totals exclusively inside certified state roots.

## CLAIM-PRIV-10: Shielded-pool spends reach finality in one round trip once the committee certifies their nullifiers, and the subsequent epoch seal applies every certified spend even if omitted by the seal proposer

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/CONSENSUS_PONC.md | "in the node, under the rule `fast_pool_spends`"
- doc: docs/ZK_COMPLIANCE.md | "**Fast confirmation (active).**"
- test: crates/xcr-node/src/mesh_node/pool_spend_tests.rs::a_certified_pool_spend_is_final_and_the_seal_applies_it
- test: crates/xcr-node/src/mesh_node/pool_spend_tests.rs::a_conflicting_second_spend_is_refused
- test: crates/xcr-node/src/mesh_node/pool_spend_tests.rs::a_seal_that_omits_a_certified_spend_is_refused_and_the_spend_still_applies

## CLAIM-PRIV-11: No shielded note can be double-spent via the fast path: split-committee race attempts settle at most once, stale Merkle roots are rejected, and certificates cannot replay across networks or genesis hashes

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/CONSENSUS_PONC.md | "**The conflict rule.**"
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_double_spend_raced_across_two_halves_of_a_committee_settles_at_most_once
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_spend_against_a_stale_root_is_refused_at_the_vote_and_at_the_seal
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_certificate_replayed_on_another_network_or_genesis_proves_nothing
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_deposit_cannot_enter_the_pool_through_the_fast_path

## CLAIM-PRIV-12: Viewing-key isolation holds strictly: only the recipient's incoming or full viewing key decrypts private payment details, and unrelated keys reveal nothing

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/ZK_COMPLIANCE.md | "**Disclosure is the user's choice, and only theirs.**"
- test: crates/xcr-wallet/src/pq_wallet.rs::only_the_recipients_viewing_key_opens_what_a_payment_paid

# Consensus

## CLAIM-CONS-01: Shared multi-party contract state is ordered by the epoch seal; the BFT DAG that can order it is library-only

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "**Status: library only.** The engine is implemented in `xcr-consensus`"
- note: Any active DAG ordering path must carry quorum certification—certified epoch seals replaced the earlier uncertified DAG path under audit fix XCR-02.

# Network

Verified across multi-process local networks of live `xcr-node` instances (`crates/xcr-testnet`, [TESTING.md](TESTING.md) §3).

## CLAIM-NET-01: Valid fast-path payments reach unanimous finality across all peers, while underfunded transfers are rejected network-wide

- status: 🟢 active
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "A final payment is never dropped."
- test: crates/xcr-testnet/tests/network.rs::payments_confirm_across_the_network

## CLAIM-NET-02: Epochs seal sequentially with identical state transitions across all nodes, paying eligible workers and minting zero unauthorised coins

- status: 🟢 active
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "An epoch closes when its **seal** is applied."
- test: crates/xcr-testnet/tests/network.rs::epochs_seal_and_every_miner_is_paid

## CLAIM-NET-03: A crashed node that misses multiple epochs recovers cleanly from disk and synchronises via certified seals to the exact canonical state

- status: 🟢 active
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "A node that falls behind, or joins late, never takes a peer's word"
- test: crates/xcr-testnet/tests/network.rs::a_crashed_node_rejoins_through_catch_up_sync

## CLAIM-NET-04: Network partitions lacking committee quorum halt sealing cleanly without forking, and converge onto a single canonical state once connectivity heals

- status: 🟢 active
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "**There is no fallback.**"
- test: crates/xcr-testnet/tests/network.rs::a_partition_heals_into_one_network

## CLAIM-NET-05: Nodes booting simultaneously at genesis converge deterministically onto a single canonical Epoch 0

- status: 🟢 active
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/CONSENSUS_PONC.md | "**Nodes that start together seal one Epoch 0**"
- doc: docs/SECURITY.md | "**Nodes that start a network together end on one Epoch 0.**"
- test: crates/xcr-testnet/tests/network.rs::seven_nodes_started_together_agree_on_one_epoch_0
- note: Resolved a December 2026 localnet race where simultaneous seven-node boot left two to four peers stranded on isolated provisional Epoch 0 forks. Epoch 0 now runs its full duration under standard seal verification, and any node holding an uncertified provisional Epoch 0 switches exclusively to a certified chain signed by >1/3 of its own genesis committee. The 20-node variant (`twenty_nodes_started_together_agree_on_one_epoch_0`) runs in nightly CI pending resolution of CLAIM-NET-07.

## CLAIM-NET-06: Loopback operator authentication cookies (`admin.cookie`) enforce strict owner-only file permissions on both Unix and Windows

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/SECURITY.md | "**Loopback operator IPC authentication (`admin.cookie`).**"
- test: crates/xcr-secrets/src/admin_cookie.rs::a_new_cookie_is_owner_only_and_leaves_no_temporary_file
- test: crates/xcr-secrets/src/admin_cookie.rs::a_cookie_others_can_read_or_behind_a_link_is_ignored
- test: crates/xcr-secrets/src/admin_cookie.rs::on_windows_the_cookie_has_an_owner_only_list
- note: Enforced on Windows natively via the audited Win32 ACL module (`owner_only::windows_acl`—the sole `unsafe` module in `xcr-secrets`) rather than shelling out to `icacls`, and verified continuously on the Windows CI runner.

## CLAIM-NET-07: Twenty co-located nodes sustain continuous multi-epoch sealing without quorum timeouts

- status: 🔴 open
- launch: 🔶 required
- proof: 🟩 network
- doc: docs/SECURITY.md | "twenty nodes on one machine stop sealing after a few epochs" | "known weakness"
- test: crates/xcr-testnet/tests/network.rs::open_weakness_twenty_nodes_keep_sealing
- note: Identified during December 2026 localnet stress testing: 20 co-located debug-mode `xcr-node` processes (3 founders + 17 joiners) on a 4-core host stall after ~10 epochs. Nodes validate proposals and possess complete committee key bundles, yet fail to accumulate quorum votes before round expiry—under investigation to isolate CPU scheduling saturation (post-quantum vote verification under debug builds) from potential gossip fan-out bottlenecks.

# Attacks

Adversarial exploit regressions executed against live `xcr-node` processes ([TESTING.md](TESTING.md) §4), covering all findings from the December 2026 security review and localnet harness testing.

## CLAIM-ATK-01: Catch-up synchronisation rejects uncertified state snapshots outright, preventing malicious peers from injecting forged ledgers

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/CONSENSUS_PONC.md | "A node that falls behind, or joins late, never takes a peer's word"
- test: crates/xcr-testnet/tests/attacks.rs::catch_up_sync_refuses_a_ledger_without_a_seal_certificate

## CLAIM-ATK-02: Unverified source addresses trigger zero cryptographic key-exchange work: nodes enforce stateless return-routability before executing ML-KEM or X25519 handshakes

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/SECURITY.md | "**Return-routability before any work**"
- test: crates/xcr-testnet/tests/attacks.rs::spoofed_handshakes_force_no_key_exchange

## CLAIM-ATK-03: Daily free transfers resist Sybil farming: a fee-free send must leave a 1 XCR minimum balance, Pockets open strictly under their own key, and free-transfer signatures expire outside their calendar day

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/CONSENSUS_PONC.md | "**Free transfers.** Three transfers a day from a Pocket pay no fee"
- doc: docs/CONSENSUS_PONC.md | "**Only a Pocket's own key opens it.**"
- doc: docs/SECURITY.md | "| **Fee-free transfers farmed from empty Pockets** |"
- doc: docs/CONSENSUS_PONC.md | "The three free transfers a day are counted the same way"
- test: crates/xcr-testnet/tests/attacks.rs::hopping_one_coin_through_new_pockets_earns_no_free_transfers
- test: crates/xcr-node/src/mesh_node/seal_clock_tests.rs::a_free_transfer_runs_only_in_a_seal_of_its_own_day

## CLAIM-ATK-04: A minority partition sealing a rival Epoch 0 cannot pull honest nodes off canonical genesis: provisional Epoch 0 handover requires signatures from >1/3 of the node's own genesis committee

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/CONSENSUS_PONC.md | "**The one exception: a provisional Epoch 0**"
- test: crates/xcr-testnet/tests/attacks.rs::a_minority_that_seals_its_own_epoch_0_cannot_pull_honest_nodes_onto_it
- test: crates/xcr-kernel/src/seal_chain_tests.rs::a_minority_epoch_0_cannot_pull_a_node_off_its_own
- test: crates/xcr-kernel/src/seal_chain_tests.rs::handover_signatures_of_the_own_committee_back_a_rival_epoch_0

# Wallets

## CLAIM-WAL-01: Wallet keystores carry explicit format versions: legacy formats migrate safely with automatic backups, newer unknown formats fail closed without mutation, and wallet creation never overwrites existing files

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/SECURITY.md | "**Wallet file versions.**"
- doc: docs/UPGRADES.md | "**Every wallet file says its format.**"
- test: crates/xcr-sdk/tests/wallet_file_formats.rs::every_wallet_file_version_ever_written_still_opens
- test: crates/xcr-sdk/tests/wallet_file_formats.rs::a_wallet_file_from_a_newer_version_is_refused
- test: crates/xcr-sdk/src/duress.rs::the_current_wallet_file_format_has_not_changed
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::an_older_wallet_file_is_migrated_with_a_backup_kept_until_the_next_open
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::a_wallet_file_from_a_newer_version_is_never_opened_or_written_over
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::the_plain_wallet_format_has_not_changed
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::making_a_wallet_never_writes_over_an_existing_one
- note: Prevents silent keystore corruption or fund loss across client upgrades or downgrades. Pinned regression fixtures in `crates/xcr-sdk/tests/vectors/wallet_files/` preserve immutable artefacts for every historical format (`XCRSEED1` and `XCRENC01` at `7eba071`, `XCRENC02` at `a7eef5a`, `XCRENC03` at `7cd32aa`, `XCRENC04` at `119e73f`, and `XCRENC05`/`06` at `a7a5d5d`).

# Swaps

## CLAIM-SWAP-01: Client wallets refuse to counter-lock a cross-chain HTLC swap whose timeout margin falls below the chain's safe inclusion gap or whose funding lock lacks finality

- status: 🟡 planned
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/BITCOIN_ETHEREUM_XRP.md | "**Where it is enforced.**" | "planned"

## CLAIM-SWAP-02: Mainnet rejects cross-chain swap offers requiring the Solidity EVM swap contract until its independent external audit completes, while keeping Bitcoin and Lightning script swaps open

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/BITCOIN_ETHEREUM_XRP.md | "**The EVM contract opens after its audit**"
- test: crates/xcr-node/src/contracts/tests.rs::mainnet_refuses_evm_swap_offers_until_the_contract_is_audited

# Releases

## CLAIM-REL-01: Nodes verify k-of-n threshold release signatures and follow signed policy rotations from the pinned root. The keys decide when an update can be sent. A concentrated or incomplete window cannot veto a signed release whose shadow run passed. A full, wide window installs only after 85% have signalled for a rebuild and the grace period has passed

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/UPGRADES.md | "**Status:** active in the node updater and in the ledger."
- doc: docs/WHITEPAPER.md | "**Software releases:** the release keys decide when an update can be sent"
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_release_signed_by_too_few_keyholders_is_refused
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_replacement_policy_chain_is_checked_from_the_pinned_root
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::keys_send_the_update_and_a_concentrated_window_cannot_veto_it
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_broad_window_installs_only_after_a_real_rebuild_and_the_grace_period

## CLAIM-REL-02: Release-authority handover triggers deterministically from on-chain sealed metrics: ≥10,000 distinct compute authors comprising half of daily work, zero single author >15%, and non-fading fees in every epoch across 30 consecutive days

- status: 🟢 active
- launch: 🔶 required
- proof: 🟥 attack
- doc: docs/UPGRADES.md | "**When it starts.**"
- doc: docs/WHITEPAPER.md | "**Software releases.** The release keys decide when an update can be sent."
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **3** | Self-updates |"
- test: crates/xcr-state/src/release_handover_attack_tests.rs::one_operator_splitting_its_work_across_many_addresses_is_not_counted
- test: crates/xcr-state/src/release_handover_attack_tests.rs::one_author_above_the_blocking_share_holds_the_keys
- test: crates/xcr-state/src/release_handover_attack_tests.rs::fading_fees_or_an_epoch_without_fees_hold_the_keys
- test: crates/xcr-state/src/release_handover_attack_tests.rs::a_gap_or_a_part_day_starts_the_measurement_again
- test: crates/xcr-state/src/release_handover_attack_tests.rs::the_keys_retire_at_the_end_of_two_windows_of_broad_compute_and_steady_fees
- test: crates/xcr-state/src/release_handover_attack_tests.rs::the_leaves_kept_seal_by_seal_match_a_rebuilt_tree
- test: crates/xcr-state/src/release_handover_attack_tests.rs::the_ledger_records_the_handover_and_a_snapshot_carries_it
- test: crates/xcr-node/src/mesh_node/reward_binding_tests.rs::a_seal_records_its_compute_for_the_release_handover
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::the_handover_comes_from_the_ledger_even_for_a_node_that_joined_from_a_snapshot
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::keys_send_the_update_and_a_concentrated_window_cannot_veto_it
- test: crates/xcr-cli/tests/release_authority.rs::a_miner_signals_a_build_with_its_node_key
- note: Replaced earlier off-chain heuristics (autonomous-system counts and external DEX liquidity) with strictly objective on-chain sealed metrics (December 2026). Tracked from genesis on Mainnet and local devnets (`records_release_handover`); disabled on the practice network.

## CLAIM-REL-03: Credits Desktop updates are cryptographically signed per platform and never install silently—applying strictly upon explicit user confirmation

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/GETTING_STARTED.md | "it shows **A new update is available.**"
- test: crates/xcr-cli/tests/release_authority.rs::one_manifest_signs_every_platform_and_each_build_verifies_only_as_itself
- note: Unlike headless nodes, Credits Desktop never auto-swaps binaries silently; on launch, when a newer signed manifest is detected, it prompts **A new update is available.** (**Update now** / **Later**, deferring 24 hours). UI prompt logic lives and is tested in `xcr-desktop` (`updater/prompt.rs`), backed by platform-bound manifests signed here.

## CLAIM-REL-04: Node and CLI install scripts fail closed on Mainnet, refusing to install or update any Mainnet binary lacking a verified release signature

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/RELEASE_AND_OPERATIONS.md | "**Mainnet fails closed:**"
- doc: README.md | "**A Mainnet release is never installed that way:**"
- test: crates/xcr-release/tests/install_scripts.rs::unsigned_mainnet_installs_are_refused

## CLAIM-REL-05: Mainnet node updaters and installers accept releases exclusively under a pinned k-of-n threshold authority, rejecting single-key or placeholder configurations

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/RELEASE_AND_OPERATIONS.md | "**Mainnet needs k of n.**"
- test: crates/xcr-release/src/release_authority.rs::mainnet_trusts_only_a_pinned_threshold_authority
- test: crates/xcr-node/src/self_update/tests.rs::a_mainnet_node_without_a_pinned_threshold_authority_refuses_every_release
- test: crates/xcr-release/tests/verifier_program.rs::on_mainnet_the_verifier_refuses_a_single_key_or_the_placeholder
- note: Verified end to end in CI by `scripts/test-install-scripts.sh` (accepting a 2-of-3 threshold Mainnet release while rejecting single-key signatures). Credits Desktop enforces the identical threshold check via `update_release_authority` in `xcr-desktop`.

## CLAIM-REL-06: Desktop installer scripts verify every downloaded binary against the release authority's signed update manifest for that exact tag

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/RELEASE_AND_OPERATIONS.md | "**What each check proves.**"
- test: crates/xcr-release/tests/verifier_program.rs::the_verifier_checks_a_desktop_build_against_its_signed_update_manifest
- note: Desktop installer scripts (`scripts/install-desktop.sh`, `.ps1`) live in `xcr-desktop`, where CI exercises `scripts/test-install-desktop.sh` against freshly packaged release artefacts.

## CLAIM-REL-07: Deterministic seed-to-key and address derivation is permanently frozen across client releases and guarded by golden test vectors

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/UPGRADES.md | "**Golden vectors guard it.**"
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::the_test_phrase_and_the_word_list_are_frozen
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::mainnet_keys_and_addresses_are_frozen
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::practice_network_keys_and_addresses_are_frozen
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::derivation_domain_strings_are_frozen
- note: Any future key scheme must introduce a distinct versioned domain-separation string rather than mutating existing paths. Companion multi-chain derivation vectors across seven external networks are similarly frozen in `xcr-ui` (`crates/xcr-multichain/tests/frozen_seed_derivation.rs`).

## CLAIM-REL-08: Release binaries build reproducibly byte-for-byte, and release signing scripts refuse to sign unless ≥3 listed independent builders attest matching hashes (normalising Windows Authenticode headers)

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/GOVERNANCE.md | "**Reproducible builds.**"
- test: crates/xcr-release/tests/reproducible_builds.rs::a_release_passes_only_when_three_listed_builders_reproduced_it
- test: crates/xcr-release/tests/reproducible_builds.rs::builders_who_disagree_stop_the_release
- test: crates/xcr-release/tests/reproducible_builds.rs::a_release_file_that_is_not_the_reproduced_build_is_refused
- test: crates/xcr-release/tests/reproducible_builds.rs::the_publishing_script_checks_the_builders_before_it_signs
- note: Determinism across independent runners is verified nightly and on every build-affecting commit by `.github/workflows/reproducible.yml` (docs/REPRODUCIBLE_BUILDS.md). Mainnet release signing additionally requires ≥3 independent builder keys populated in `contrib/repro/builders/allowed_signers` (currently empty pending builder onboarding).

# Upgrades

## CLAIM-UPG-01: Every node audits staged releases against immutable monetary rules (`--constitution-report`) prior to installation, rejecting violations regardless of signer authority or compute signalling

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/UPGRADES.md | "**What every node checks before it installs a release.**"
- doc: docs/UPGRADES.md | "| Upgrades that can't touch the money (§12)"
- test: crates/xcr-kernel/src/constitution.rs::a_release_that_changes_the_money_rules_is_refused
- test: crates/xcr-node/src/self_update/tests.rs::a_binary_that_reports_another_build_than_its_manifest_is_not_staged
- note: Specified in UPGRADES.md §12 (`self_update/safeguards.rs`), executing `--constitution-report` against the staged binary immediately following its self-check.

## CLAIM-UPG-02: Staged releases shadow-verify against the node's live ledger prior to cutover and abort immediately on any state divergence

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/UPGRADES.md | "### 2. Shadow run before switching"
- test: crates/xcr-node/src/self_update/shadow.rs::a_shadow_passes_on_agreeing_seals_and_is_rejected_on_one_difference
- test: crates/xcr-cli/tests/p2p_self_update_swarm.rs::p2p_merkle_swarm_distributes_multi_chunk_release_and_executes_live_binary_swap_with_zero_cdn
- note: Specified in UPGRADES.md §12. The candidate binary tails the live write-ahead log read-only via `xcr_storage::WalFollower` and verifies state checkpoints ahead of each epoch seal before the P2P swarm updater commits the binary swap.

## CLAIM-UPG-03: Coin holders exercise private veto consent via zero-knowledge proofs over pre-snapshot unspent balances—able to block contentious rule changes without the power to initiate upgrades

- status: 🟡 planned
- launch: 🔹 not required
- proof: ⬜ unit
- doc: docs/UPGRADES.md | "| Two-sided consent (§12 item 3)" | "being built"
- note: Specified in UPGRADES.md §12. Uses zero-knowledge proofs over notes unspent as of the proposal snapshot rather than capital timelocks, avoiding liquidity lockups or identity exposure.

## CLAIM-UPG-04: Nodes automatically roll back to the prior verified binary if epoch sealing or fast-path confirmation latency degrades significantly after an upgrade

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/UPGRADES.md | "### 4. Automatic rollback"
- test: crates/xcr-node/src/self_update/health.rs::a_clear_slowdown_after_a_switch_rolls_back_and_noise_does_not
- note: Specified in UPGRADES.md §12, distinguishing sustained post-cutover degradation from transient network jitter.

## CLAIM-UPG-05: Every release installation and fixed-epoch bug-fix activation enforces a mandatory advance notice window with a public countdown

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/UPGRADES.md | "### 5. A notice period with a public countdown"
- test: crates/xcr-node/src/self_update/notice_tests.rs::no_release_installs_without_its_notice_and_the_countdown_is_public
- test: crates/xcr-kernel/src/constitution.rs::a_release_that_changes_the_money_rules_is_refused
- note: Specified in UPGRADES.md §12.

## CLAIM-UPG-06: Consensus runtime and WAL startup checks strictly enforce the emission schedule, rejecting any over-issuance seal, duplicate epoch payout, or above-schedule Mainnet ledger

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/UPGRADES.md | "**Every node guards the money while it runs.**"
- test: crates/xcr-kernel/src/money.rs::a_settlement_never_mints_more_than_the_schedule_or_twice
- test: crates/xcr-kernel/src/money.rs::a_restated_ledger_is_held_to_the_schedule
- note: Specified in UPGRADES.md §12; enforced live inside `mesh_node/seal_apply.rs` prior to epoch settlement and inside `mesh_node/startup.rs` upon opening the WAL.

# Long-horizon safeguards

Tracks each of the 27 century-scale protocol risks documented in [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) §2 alongside crash-consistent WAL integrity ([SECURITY.md](SECURITY.md)).

## CLAIM-SAFE-01: Minimum share difficulty adapts dynamically from each preceding epoch seal and decays smoothly during quiet periods, preventing stalls under sudden hash-rate surges or drops

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **1** | PoNC scaling |"
- test: crates/xcr-node/src/mesh_node/share_work_tests.rs::stateless_q8_difficulty_scaling

## CLAIM-SAFE-02: Spent nullifiers and long-dormant Pockets compress out of active validator RAM into archival commitments

- status: 🟡 planned
- launch: 🔹 not required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **2** | State size |"
- note: Archival compression remains intentionally disabled at genesis while retaining tested foundational data structures for future growth.

## CLAIM-SAFE-03: Any initial single-key fallback sunsets hard after 10 years, interim k-of-n threshold authorities support cryptographic rotation, and 85% compute signalling assumes permanent control at handover

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **3** | Self-updates |"
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_single_founder_key_sunsets_and_the_policy_it_handed_to_outlives_it
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_replacement_policy_chain_is_checked_from_the_pinned_root
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::keys_send_the_update_and_a_concentrated_window_cannot_veto_it

## CLAIM-SAFE-04a: Accounts can migrate seamlessly to purely hash-based signatures should lattice assumptions behind ML-DSA-65 ever weaken

- status: 🟡 planned
- launch: 🔹 not required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **4** | Post-lattice signatures |" | "not active yet"
- doc: docs/GETTING_STARTED.md | "**Key rotation is built but not active yet.**"
- doc: docs/RELEASE_AND_OPERATIONS.md | "**Key rotation is built but not active yet, on Mainnet at launch or any other network.**"
- note: Built into nodes and gated dormant via CLAIM-SAFE-04b; activates through a signalled deployment of `KeyRotationRules::DEPLOYMENT` once the design parameters in docs/KEY_ROTATION_PLAN.md are finalised.

## CLAIM-SAFE-04b: Dormant key-rotation infrastructure ships in every node and rejects rotation requests on all networks until activated by compute signalling, after which only an account's current key is authorised

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/KEY_ROTATION_PLAN.md | "**The dormant switch is active on every node.**"
- test: crates/xcr-consensus/src/rules.rs::key_rotation_is_off_everywhere_until_a_signalled_deployment_activates_it
- test: crates/xcr-node/src/key_rotation_tests.rs::every_network_refuses_key_rotation_until_a_signalled_upgrade_switches_it_on
- test: crates/xcr-node/src/key_rotation_tests.rs::an_activated_key_change_hands_the_account_to_the_new_key_in_one_seal
- test: crates/xcr-node/src/key_rotation_tests.rs::escape_signed_only_accounts_take_key_changes_from_the_escape_key_alone
- test: crates/xcr-node/src/key_rotation_tests.rs::multisig_and_archived_accounts_cannot_change_their_key
- test: crates/xcr-node/src/key_rotation_inventory_tests.rs::no_node_handler_matches_an_account_to_a_key_by_hashing_the_key
- test: crates/xcr-storage/src/state_tests/key_records.rs::a_key_record_moves_the_pocket_bundle_and_handles_to_the_new_key_and_travels
- test: crates/xcr-storage/src/state_tests/key_records.rs::a_rotated_account_survives_archiving_and_never_returns_to_its_first_key
- test: crates/xcr-cli/tests/key_change_daemon.rs::the_wallet_builds_a_key_change_and_a_devnet_node_refuses_it_until_switched_on

## CLAIM-SAFE-05: Minimum base fees step down dynamically to a single bit (`0.000001 XCR`) under low network utilisation

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **5** | Fee floor |"

## CLAIM-SAFE-06: Long-term purchasing-power references anchor to verified PoNC compute cost rather than sovereign fiat currencies

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **6** | Price references |"

## CLAIM-SAFE-07: Nodes peer natively over IPv6 and bridge seamlessly across dual-stack IPv4/IPv6 topologies

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **7** | Networking |" | "not yet active"
- note: Implemented alongside `crates/xcr-node/tests/ipv6_peers.rs::nodes_peer_over_ipv6_and_dial_no_unreachable_address` (requiring IPv6 loopback, enforced in CI via `XCR_REQUIRE_IPV6=1` on `ubuntu-latest`). Ready for promotion to `active` once CI IPv6 runs are confirmed green.

## CLAIM-SAFE-07b: Nodes support censorship-resistant overlay transports, packet radio meshes, and delay-tolerant bundle links

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **7** | Networking |" | "library only"
- note: `TransportLocator` and `LocalityBridgeCommit` exist at the library layer; hardware/OS link drivers for LoRa, BLE, and DTN bundle protocols are not yet wired into `xcr-node`.

## CLAIM-SAFE-08: Custodial proof-of-reserves attestations use curve-free, post-quantum STARKs binding individual customer balances to total liabilities

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **8** | Proof of reserves |"
- note: Flagged in audit review XCR-AUD-01 (December 2026): while `PqSolvencyAir` binds `customer_tree_root` into the Fiat-Shamir transcript, the underlying structure is currently a plain Merkle tree rather than a Merkle sum tree—lacking an algebraic constraint tying `total_liabilities` to leaf balances. Must enforce sum-tree balance conservation before promotion to `active`.

## CLAIM-SAFE-09a: Nodes prune spent stealth announcements and encrypted memos automatically on startup

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **9** | Namespaces |" | "active"
- test: crates/xcr-node/src/mesh_node/stealth_page_tests.rs::start_up_drops_announcements_and_memos_of_claimed_stealth_outputs

## CLAIM-SAFE-09b: Registered `@name.xcr` handles remain permanently bound while funded or active, recycling only when a wallet sits completely empty with zero signed activity for five years plus a grace window

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **9** | Namespaces |" | "Active"
- test: crates/xcr-node/src/exchange_and_polls/handle_expiry_tests.rs::a_funded_dormant_wallet_keeps_its_handle_and_an_empty_one_frees_it_after_five_years_and_grace
- test: crates/xcr-node/src/exchange_and_polls/handle_expiry_tests.rs::an_empty_wallet_with_recent_signed_activity_keeps_its_handle
- test: crates/xcr-node/src/exchange_and_polls/handle_expiry_tests.rs::an_owner_can_release_its_handle_and_nobody_else_can
- note: Also supports explicit owner release (`ReleaseHandle`), while `owner_since_epoch` in lookup responses enables clients to warn users when a handle recently changed hands. Active from genesis on Mainnet and from `PRACTICE_SUPPLY_FLOOR_EPOCH` (rule version 2) on testnet.

## CLAIM-SAFE-10: Each epoch seal advances consensus time monotonically by at least 1 second and at most 3 epoch intervals

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **10** | Timekeeping |" | "active"
- test: crates/xcr-node/src/mesh_node/seal_agreement/tests.rs::consensus_time_moves_at_least_a_second_and_at_most_three_epochs_per_seal
- note: Controlled by `seal_time_cap` (`SEAL_TIME_CAP_EPOCHS = 3`): active from genesis on Mainnet and devnets, and from `PRACTICE_SUPPLY_FLOOR_EPOCH` on testnet, allowing consensus clocks to catch up smoothly after network halts without unbounded time jumps (CONSENSUS_PONC.md §4.2.5).

## CLAIM-SAFE-10b: Consensus seal timestamps derive from a compute-weighted median-time-past validator clock

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **10** | Timekeeping |" | "library only"
- note: Requires extending precommit votes and seal certificates to carry signed validator clock readings (a wire/certificate schema update specified in CONSENSUS_PONC.md §4.2.5).

## CLAIM-SAFE-11: Outdated node protocol versions decay out of the upgrade-signalling denominator so abandoned miners cannot deadlock governance

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **11** | Governance |"
- test: crates/xcr-kernel/tests/signal_tally.rs::stale_releases_are_discounted_in_the_signalling_tally_and_recent_ones_are_not

## CLAIM-SAFE-12: Epochs seal strictly under committee quorum, and unresponsive validators rotate out automatically at the next seal

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **12** | Committee liveness |" | "by design"
- test: crates/xcr-consensus/src/seal_bft_tests.rs::survivors_below_quorum_never_seal

## CLAIM-SAFE-13: Off-chain payment channels settle fractional sub-bit (`10^-12 XCR`) micro-vouchers deterministically on close

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **13** | Divisibility |"
- test: crates/xcr-node/src/contracts/paychan_subbit_tests.rs::sub_bit_close_pays_the_rounded_down_amount_and_returns_the_rest_to_the_payer

## CLAIM-SAFE-14: Ledger state commitments support seamless widening to 384-bit and 512-bit cryptographic digests

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **14** | Digest width |"

## CLAIM-SAFE-15: Language-independent Reed-Solomon century paper/metal backups reconstruct wallet seeds bit-exactly

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **15** | Archival and seeds |"
- test: crates/xcr-cli/tests/canonical_century_vectors.rs::canonical_century_reimplementation_vectors_are_bit_exact

## CLAIM-SAFE-16: Fee burns automatically redirect into the reward pool whenever circulating supply reaches the one-year fee floor

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **16** | Supply deflation |"
- test: crates/xcr-node/src/mesh_node/supply_floor_tests.rs::the_seal_burns_fees_above_the_supply_floor_and_pools_the_burn_below_it
- test: crates/xcr-node/src/mesh_node/supply_floor_tests.rs::every_charge_path_leaves_its_whole_fee_for_the_seal_under_a_supply_floor

## CLAIM-SAFE-17: Shielded-pool Merkle trees roll over seamlessly into new note-tree eras upon reaching capacity without stranding prior notes

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **17** | Shielded pool |" | "active"
- test: crates/xcr-node/src/pq_pool.rs::a_full_note_tree_starts_a_new_era_whose_notes_are_spendable
- test: crates/xcr-node/src/pq_pool.rs::a_spend_claiming_a_later_era_for_an_era_0_root_is_refused
- test: crates/xcr-stark/tests/pool_tx.rs::the_same_commitment_at_the_same_index_in_two_eras_is_two_notes
- note: Governed by `pool_note_eras` (active from genesis on Mainnet and from `PRACTICE_SUPPLY_FLOOR_EPOCH` on testnet). Nullifiers and clean-origin leaves bind to global coordinates `era * 2^32 + index`, keeping Era 0 bit-identical. Multi-era wallet scanning is tracked separately as planned client work.

## CLAIM-SAFE-17b: Wallets bypass trial decryption on unrelated shielded notes via a lightweight 1-byte view tag

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **17** | Shielded pool |" | "library only"
- note: Currently `note_view_tag` derives from the `ML-KEM-768` shared secret, which still requires running KEM decapsulation first. Achieving true scan acceleration requires pairing a lightweight pre-filter key exchange in a revised note format.

## CLAIM-SAFE-18: Next-epoch randomness seeds bind to a sequential-delay proof so share withholding cannot bias committee election

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **18** | Seed grinding |"

## CLAIM-SAFE-19a: Mainnet on-chain inheritance plans support configurable owner inactivity windows of up to 25 years

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **19** | Inheritance |" | "active"
- test: crates/xcr-node/src/vault_and_legacy/tests.rs::mainnet_legacy_plans_allow_a_25_year_window_and_no_longer

## CLAIM-SAFE-19b: Unclaimed inheritance allocations cascade proportionally to responsive surviving heirs once the claim window closes

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **19** | Inheritance |" | "Active"
- test: crates/xcr-node/src/vault_and_legacy/estate_cascade_tests.rs::unclaimed_estate_shares_go_to_the_heirs_who_claimed_when_the_window_closes
- test: crates/xcr-node/src/vault_and_legacy/estate_cascade_tests.rs::shares_stay_where_they_were_paid_when_nobody_claims_or_the_rules_have_no_window
- note: Governed by `heir_claim_window_epochs` (2 years; active from genesis on Mainnet and from `PRACTICE_SUPPLY_FLOOR_EPOCH` on testnet). Applies to native XCR balances; custom tokens and deeds settle in a single pass.

## CLAIM-SAFE-20: Vault withdrawal cancellations and inheritance vetoes accept stateless hybrid post-quantum guardian keys

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **20** | Guardian keys |" | "Active"
- test: crates/xcr-node/src/vault_and_legacy/stateless_guardian_tests.rs::a_stateless_guardian_key_cancels_a_vault_withdrawal_and_a_wrong_key_or_replay_does_not
- test: crates/xcr-node/src/vault_and_legacy/stateless_guardian_tests.rs::a_stateless_guardian_key_vetoes_a_legacy_claim_and_a_wrong_key_or_replay_does_not

## CLAIM-SAFE-21: Zero-knowledge proving rewards and committee weight are capped at 30% on Mainnet so CPU miners retain majority control

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **21** | Work balance |"
- test: crates/xcr-kernel/tests/rules_in_force.rs::mainnet_caps_proving_work_at_thirty_percent_from_genesis

## CLAIM-SAFE-22: Embedded RAID-6 parity blocks detect and self-heal dual-sector storage bit rot inside the write-ahead log

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **22** | Log bit rot |"
- test: crates/xcr-storage/src/wal_scrub.rs::raid6_wal_parity_scrub_detects_and_heals_dual_sector_ssd_bit_rot

## CLAIM-SAFE-23: Post-quantum public-key bundles of dormant Pockets evict alongside archival state and restore seamlessly upon revival

- status: 🟡 planned
- launch: 🔹 not required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **23** | Key bundles |"
- note: Paired with CLAIM-SAFE-02; state archival remains intentionally disabled at launch while keeping foundational structures tested.

## CLAIM-SAFE-24: The sealed work-per-credit rate steps by at most 1% in one epoch

- status: 🟡 planned
- launch: 🔹 not required
- proof: ⬜ unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **24** | Work-rate spike |"
- test: crates/xcr-consensus/src/work_credit.rs::a_work_spike_moves_the_rate_by_at_most_one_percent
- note: The nine-pillar basket and the reserve vault are withdrawn. The rate is a measure in the lifecycle library. The node ledger does not store it yet. People do not lend credits to each other.

## CLAIM-SAFE-25: Stale Pocket daily spending limits never trap funds—owners can always sweep full balances into their own Safety Vault

- status: 🟢 active
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **25** | Daily-limit trap |"
- test: crates/xcr-node/src/mesh_node/stale_limit_rescue_tests.rs::a_stale_daily_limit_sweeps_to_the_owners_own_vault_and_nowhere_else

## CLAIM-SAFE-26: Extended network partitions reconcile deterministically upon healing by merging bounded offline payment allowances

- status: 🟡 planned
- launch: 🔶 required
- proof: 🟦 wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **26** | Network partition |"

## CLAIM-SAFE-27: Hybrid signature generation mixes fresh OS entropy with deterministic secret hedging so VM snapshot rollbacks never reuse nonces

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **27** | Randomness and VM replay |"
- test: crates/xcr-crypto/tests/hybrid_signatures.rs::hedged_signing_differs_per_call_but_always_verifies

## CLAIM-SAFE-28: Mid-log WAL corruption halts node startup loudly rather than silently truncating subsequent committed records

- status: 🟢 active
- launch: 🔶 required
- proof: ⬜ unit
- doc: docs/SECURITY.md | "| **Power loss or torn WAL writes** |"
- test: crates/xcr-storage/src/wal_damage_tests.rs::every_damaged_byte_of_a_middle_record_stops_the_node_and_cuts_nothing
- test: crates/xcr-storage/src/wal_damage_tests.rs::cut_wal_at_damage_keeps_a_copy_and_cuts_at_the_damage
