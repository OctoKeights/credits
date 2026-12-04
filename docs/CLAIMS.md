<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) claims ledger

This ledger lists what the Credits documents promise and, for each promise, whether the code does it today and which tests prove it. It is layer 1 of the testing specification ([TESTING.md](TESTING.md) §1). `cargo test --workspace` checks it (`crates/xcr-claims`), so a document cannot promise more than the tests prove.

**How to read an entry.**

- **status:** `active` (the code does it and the named tests prove it), `planned` (agreed, not built or not switched on yet), `reserved` (room is kept, with no plan yet to switch it on), or `open` (a known weakness; its attack test is ignored and expected to fail until it is fixed).
- **launch:** `required` if Mainnet may not launch until the claim is active.
- **proof:** the weakest kind of test that counts: `unit`, `wiring` (drives the node, or the consensus kernel it seals with), `network` (several real nodes), `attack`, or `simulation` (long horizon).
- **doc:** where a document makes the claim: a path, a phrase from the paragraph, list item or table row that makes it, and optionally the status wording that block must contain.
- **test:** `file::function` for each test that proves the claim. Each test names the claim's ID in the comment above it.

**The check fails when** an active claim has no test, or none of the kind it needs; a named test is missing, ignored or does not name the claim; a test or document names a claim that is not in this ledger; or a document's status wording disagrees with the entry. So a claim's status changes only in the commit that changes the document too and, for `active`, adds the passing tests. `cargo run -p xcr-claims -- report` prints the launch-readiness report.

The ledger is being filled in document by document. It starts with the long-horizon safeguards, the workspace guarantees, and the promises that the December 2026 review found the code did not yet keep.

---

# Workspace

## CLAIM-INV-01: The money supply fits in 64-bit amounts for millennia, and money is conserved to the bit through issuance, fees, burning and the Security Endurance Pool

- status: active
- launch: required
- proof: simulation
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **Fixed-point monetary supply (`Amount(u64)`)** |"
- test: crates/xcr-sim/tests/money.rs::a_thousand_years_of_money_is_conserved_and_never_overflows

## CLAIM-INV-05: Every crate in xcr-core builds with no third-party Rust crate

- status: active
- launch: required
- proof: unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **No external Rust dependencies** |"
- doc: README.md | "compile with **zero external Rust dependencies**"
- doc: docs/SECURITY.md | "**No external dependencies in the node or the gateway.**"
- test: crates/xcr-claims/tests/workspace.rs::the_workspace_has_no_third_party_crates_and_the_documents_count_it_right

## CLAIM-INV-06: Unsafe code is forbidden everywhere except in the two crates that call the operating system and one Windows module in xcr-secrets

- status: active
- launch: required
- proof: unit
- doc: README.md | "`unsafe` code is forbidden in"
- test: crates/xcr-claims/tests/workspace.rs::only_the_two_operating_system_crates_may_use_unsafe_code

# Mining

## CLAIM-MINE-01: Phones don't mine: every network refuses earn-only work, so only work done by a node earns

- status: active
- launch: required
- proof: wiring
- doc: docs/CONSENSUS_PONC.md | "This class was once for phones"
- doc: docs/WHITEPAPER.md | "Phones don't mine: only nodes do."
- test: crates/xcr-node/src/mesh_node/share_work_tests.rs::no_network_accepts_earn_only_work

## CLAIM-MINE-02: Nodes are paid for forwarding other nodes' traffic, proven by checked receipts, with collusion limits, square-root returns and a self-adjusting forwarding share never above one half

- status: planned
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "- **Status:** specified, being built; not active on any network." | "being built"
- doc: docs/WHITEPAPER.md | "**Forwarding traffic (specified, not yet active).**"
- note: Specification: CONSENSUS_PONC.md §2.3 and UPGRADES.md §5 item 4. Needs attack tests (forged and colluding receipts, deliberate slowing) and 1,000-year simulations before activation.

## CLAIM-MINE-03: OpenCL GPU drivers run in a separate worker process, never in the node; a worker that crashes, hangs or lies cannot stop the node or earn a share the CPU did not check

- status: active
- launch: not required
- proof: wiring
- doc: docs/CONSENSUS_PONC.md | "**OpenCL runs outside the node.**"
- test: crates/xcr-node/src/mesh_node/gpu_prover.rs::a_gpu_worker_that_crashes_is_stopped_restarted_after_a_pause_then_given_up
- test: crates/xcr-node/src/mesh_node/gpu_prover.rs::a_gpu_worker_that_hangs_or_answers_nonsense_is_stopped
- test: crates/xcr-node/src/mesh_node/gpu_prover.rs::a_nonce_from_the_gpu_earns_only_if_the_cpu_finds_the_work_in_it

# Privacy

## CLAIM-PRIV-01: Ordinary payments are private by default: they hide sender, recipient and amount, and only the user can open their own payments to an auditor through viewing keys and receipts

- status: active
- launch: not required
- proof: network
- doc: docs/ZK_COMPLIANCE.md | "**Private by default (active where the pool takes deposits).**"
- test: crates/xcr-testnet/tests/network.rs::an_ordinary_payment_is_private_by_default_and_final_in_one_round_trip
- test: crates/xcr-wallet/src/private_default.rs::payments_are_private_by_default_once_the_pool_opens
- note: Decided by Sam on 2026-12-04: private by default from pool activation. Shielded-pool deposits stay closed at Mainnet launch and open by a signed epoch activation after an external audit of xcr-stark, so this claim does not block launch. The pool fast path it builds on is CLAIM-PRIV-10 and CLAIM-PRIV-11.

## CLAIM-PRIV-02: Proof of Innocence is zero-knowledge: wallets attach the STARK clean-origin proof and recipients verify it

- status: active
- launch: required
- proof: wiring
- doc: docs/ZK_COMPLIANCE.md | "**Zero-knowledge proof** (`xcr_stark::CleanOriginProof`)" | "active"
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_proof_about_clean_note_a_cannot_vouch_for_a_spend_of_note_b
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_proof_of_innocence_cannot_be_replayed_or_reused
- test: crates/xcr-wallet/src/pq_wallet.rs::the_wallet_attaches_the_clean_origin_proof_and_the_recipient_verifies_it
- test: crates/xcr-stark/tests/pool_innocence.rs::the_recipient_learns_no_leaf_path_or_commitment
- test: crates/xcr-stark/src/clean_origin.rs::the_proof_is_bound_to_the_spend_nullifier_of_the_proven_note
- note: Each proof is bound to the pool spend nullifier of the note it vouches for (ZK_COMPLIANCE.md §4). Validators do not check it. Public Pocket payments carry none. Extending clean sets to payment outputs is not built yet.

## CLAIM-PRIV-03: Proofs of Innocence carry forward: a clean-set publisher adds the outputs of a payment whose every input proved clean against its set, learning nothing beyond what is public

- status: active
- launch: required
- proof: attack
- doc: docs/ZK_COMPLIANCE.md | "**Carry-forward.**" | "Active"
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_publisher_carries_a_proven_payment_forward_to_its_outputs
- test: crates/xcr-node/src/pq_pool_innocence_attack_tests.rs::a_publisher_refuses_foreign_partial_replayed_and_duplicated_proofs
- test: crates/xcr-stark/src/clean_origin.rs::a_clean_leaf_names_a_note_at_its_pool_position
- note: ZK_COMPLIANCE.md §4 items 1 and 6: leaves are a note at its pool position, H(cm, position); the publisher checks proofs against its own roots, the network's acceptance of the payment, and unambiguous output positions. No consensus change.

## CLAIM-PRIV-04: On Mainnet the shielded pool stays closed from genesis until a signed release activates it at an announced epoch, after an external audit of the zero-knowledge code

- status: active
- launch: required
- proof: wiring
- doc: docs/ZK_COMPLIANCE.md | "**Closed on Mainnet until audited (decided December 2026).**"
- test: crates/xcr-consensus/src/rules.rs::shielded_pool_deposits_are_closed_on_mainnet_until_a_later_entry_opens_them
- test: crates/xcr-cli/src/commands/shielded_pool.rs::pool_shield_says_deposits_open_after_the_audit_on_mainnet
- test: crates/xcr-node/src/pq_pool_turnstile_attack_tests.rs::a_deposit_before_the_pool_opens_is_refused_but_spends_and_withdrawals_are_not
- note: Decided by Sam on 4 December 2026. The rule is `ProtocolRules::shielded_pool_deposits`: false in Mainnet's genesis rules, true on the practice network and local devnets. Every node checks it in `xcr_ops::pq_pool::transact_decoded`, the one path that runs a pool transaction (the contract path through `transact`, and the pool fast path at the seal, which also refuses a deposit outright: `crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_deposit_cannot_enter_the_pool_through_the_fast_path`), and `xcr-cli pool-shield` refuses on Mainnet before proving. Spends and withdrawals are never gated. Stealth payments are on from day one. The opening is a signalled entry (UPGRADES.md §3 and §9). The signalling tally is a ledger record from the first seal of a window, so a restart or a catch-up keeps it.

## CLAIM-PRIV-05: The shielded pool's turnstile holds on every node: its total is exact and in the state root, no withdrawal it cannot cover is applied whatever the proof, and pool operations conserve money to the bit across restarts

- status: active
- launch: required
- proof: attack
- doc: docs/ZK_COMPLIANCE.md | "**Turnstile.** The pool's public balance limits every withdrawal"
- test: crates/xcr-node/src/pq_pool_turnstile_attack_tests.rs::a_withdrawal_the_pool_cannot_cover_is_refused_by_every_node
- test: crates/xcr-node/src/pq_pool_turnstile_attack_tests.rs::pool_operations_conserve_money_and_the_pool_total_survives_restart
- note: The ledger's own check (`xcr-state/src/pq_pool_check.rs`, E18) refuses a pool record that creates money on append and on WAL replay (`crates/xcr-storage/src/tests.rs::shielded_pool_records_that_create_money_are_refused_on_append_and_replay`). A catching-up node adopts the pool total only inside a certified state root.

## CLAIM-PRIV-10: A shielded-pool spend is final when the committee certifies its nullifiers in one round trip, and the epoch seal applies every certified spend even if its proposer leaves it out

- status: active
- launch: required
- proof: wiring
- doc: docs/CONSENSUS_PONC.md | "in the node, under the rule `fast_pool_spends`"
- doc: docs/ZK_COMPLIANCE.md | "**Fast confirmation (active).**"
- test: crates/xcr-node/src/mesh_node/pool_spend_tests.rs::a_certified_pool_spend_is_final_and_the_seal_applies_it
- test: crates/xcr-node/src/mesh_node/pool_spend_tests.rs::a_conflicting_second_spend_is_refused
- test: crates/xcr-node/src/mesh_node/pool_spend_tests.rs::a_seal_that_omits_a_certified_spend_is_refused_and_the_spend_still_applies

## CLAIM-PRIV-11: No pool note is spent twice through the fast path: a double spend raced across the committee settles at most once, a stale root is refused, and a certificate proves nothing on another network or genesis

- status: active
- launch: required
- proof: attack
- doc: docs/CONSENSUS_PONC.md | "**The conflict rule.**"
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_double_spend_raced_across_two_halves_of_a_committee_settles_at_most_once
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_spend_against_a_stale_root_is_refused_at_the_vote_and_at_the_seal
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_certificate_replayed_on_another_network_or_genesis_proves_nothing
- test: crates/xcr-node/src/mesh_node/pool_spend_attack_tests.rs::a_deposit_cannot_enter_the_pool_through_the_fast_path

## CLAIM-PRIV-12: Only the holder of a payment's viewing key opens it: the recipient's incoming or full viewing key shows what a private payment paid them, and no other key shows anything

- status: active
- launch: required
- proof: unit
- doc: docs/ZK_COMPLIANCE.md | "**Disclosure is the user's choice, and only theirs.**"
- test: crates/xcr-wallet/src/pq_wallet.rs::only_the_recipients_viewing_key_opens_what_a_payment_paid

# Consensus

## CLAIM-CONS-01: Shared multi-party state (such as Reserve Vault positions) is ordered by a certified BFT DAG, with sharded fast paths and the epoch lifecycle in the node

- status: planned
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "**Status: library only.** The engine is implemented in `xcr-consensus`"
- note: Any DAG path must be certified: certified epoch seals replaced the uncertified DAG as the XCR-02 fix.

# Network

Proven on a private network of real nodes (`crates/xcr-testnet`, [TESTING.md](TESTING.md) §3).

## CLAIM-NET-01: A payment sent through any node becomes final across the network: every node applies it and all agree on one state, and a payment its sender cannot cover is applied by none

- status: active
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "A final payment is never dropped."
- test: crates/xcr-testnet/tests/network.rs::payments_confirm_across_the_network

## CLAIM-NET-02: Epochs are sealed one after another and every node applies the same seal, which pays the miners and mints for nobody else

- status: active
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "An epoch closes when its **seal** is applied."
- test: crates/xcr-testnet/tests/network.rs::epochs_seal_and_every_miner_is_paid

## CLAIM-NET-03: A node that crashes and misses many seals starts again from its data folder and catches up, through certified seals, to the same state as the network

- status: active
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "A node that falls behind, or joins late, never takes a peer's word"
- test: crates/xcr-testnet/tests/network.rs::a_crashed_node_rejoins_through_catch_up_sync

## CLAIM-NET-04: A side of a split network without a quorum of the committee seals nothing, and when the split heals every node ends on one state and sealing goes on

- status: active
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "**There is no fallback.**"
- test: crates/xcr-testnet/tests/network.rs::a_partition_heals_into_one_network

## CLAIM-NET-05: Nodes that start a network at the same moment all agree on one Epoch 0

- status: active
- launch: required
- proof: network
- doc: docs/CONSENSUS_PONC.md | "**Nodes that start together seal one Epoch 0**"
- doc: docs/SECURITY.md | "**Nodes that start a network together end on one Epoch 0.**"
- test: crates/xcr-testnet/tests/network.rs::seven_nodes_started_together_agree_on_one_epoch_0
- note: Found by the network harness in December 2026: seven nodes started together on one machine left two to four of them at Epoch 1 on an Epoch 0 of their own, every time. Fixed by Sam's decision of 2026-12-04: Epoch 0 runs its full time and is judged like any seal, and a node on a provisional Epoch 0 joins the certified chain that more than a third of its own committee signed. The twenty-node variant (`twenty_nodes_started_together_agree_on_one_epoch_0`) runs nightly because of CLAIM-NET-07.

## CLAIM-NET-06: Only the node's own user can read its admin cookie, on Unix and on Windows

- status: active
- launch: required
- proof: unit
- doc: docs/SECURITY.md | "**Loopback operator IPC authentication (`admin.cookie`).**"
- test: crates/xcr-secrets/src/admin_cookie.rs::a_new_cookie_is_owner_only_and_leaves_no_temporary_file
- test: crates/xcr-secrets/src/admin_cookie.rs::a_cookie_others_can_read_or_behind_a_link_is_ignored
- test: crates/xcr-secrets/src/admin_cookie.rs::on_windows_the_cookie_has_an_owner_only_list
- note: Sam's decision (December 2026): on Windows through one small reviewed Windows API module (`owner_only::windows_acl`, the only `unsafe` code in `xcr-secrets`), not `icacls`. The Windows test runs on the CI's Windows job.

## CLAIM-NET-07: Twenty nodes on one machine keep sealing epoch after epoch

- status: open
- launch: required
- proof: network
- doc: docs/SECURITY.md | "twenty nodes on one machine stop sealing after a few epochs" | "known weakness"
- test: crates/xcr-testnet/tests/network.rs::open_weakness_twenty_nodes_keep_sealing
- note: Found while fixing CLAIM-NET-05 (December 2026), and present on main before that fix: twenty nodes (three founders, the rest joining) in a debug build on a four-core machine stall within about ten epochs. Every node finds each round's proposal valid and the committee's key bundles are all known, yet no round gathers a quorum of votes before it times out. Not yet known whether it is load (vote verification falling behind the round timeouts) or a vote-propagation fault.

# Attacks

Each known weakness attempted against real nodes ([TESTING.md](TESTING.md) §4). The three from the external audit of December 2026 are fixed, and so is the fourth, found by the network harness.

## CLAIM-ATK-01: Catch-up sync never adopts a peer's ledger without certified seals: a forged snapshot for a later epoch is refused whole

- status: active
- launch: required
- proof: attack
- doc: docs/CONSENSUS_PONC.md | "A node that falls behind, or joins late, never takes a peer's word"
- test: crates/xcr-testnet/tests/attacks.rs::catch_up_sync_refuses_a_ledger_without_a_seal_certificate

## CLAIM-ATK-02: A handshake from a source that has not proven it receives packets at its address gets no answer, so spoofed handshakes cost a node no ML-KEM or X25519 work

- status: active
- launch: required
- proof: attack
- doc: docs/SECURITY.md | "**Return-routability before any work**"
- test: crates/xcr-testnet/tests/attacks.rs::spoofed_handshakes_force_no_key_exchange

## CLAIM-ATK-03: Free transfers cannot be farmed: a free transfer must leave 1 XCR behind, only a Pocket's own key opens it, and it runs only in a seal of the day it was signed for

- status: active
- launch: required
- proof: attack
- doc: docs/CONSENSUS_PONC.md | "**Free transfers.** Three transfers a day from a Pocket pay no fee"
- doc: docs/CONSENSUS_PONC.md | "**Only a Pocket's own key opens it.**"
- doc: docs/SECURITY.md | "| **Fee-free transfers farmed from empty Pockets** |"
- doc: docs/CONSENSUS_PONC.md | "The three free transfers a day are counted the same way"
- test: crates/xcr-testnet/tests/attacks.rs::hopping_one_coin_through_new_pockets_earns_no_free_transfers
- test: crates/xcr-node/src/mesh_node/seal_clock_tests.rs::a_free_transfer_runs_only_in_a_seal_of_its_own_day

## CLAIM-ATK-04: A minority that seals an Epoch 0 of its own cannot pull honest nodes onto it: a node leaves its Epoch 0 only for a chain more than a third of its own committee signed

- status: active
- launch: required
- proof: attack
- doc: docs/CONSENSUS_PONC.md | "**The one exception: a provisional Epoch 0**"
- test: crates/xcr-testnet/tests/attacks.rs::a_minority_that_seals_its_own_epoch_0_cannot_pull_honest_nodes_onto_it
- test: crates/xcr-kernel/src/seal_chain_tests.rs::a_minority_epoch_0_cannot_pull_a_node_off_its_own
- test: crates/xcr-kernel/src/seal_chain_tests.rs::handover_signatures_of_the_own_committee_back_a_rival_epoch_0

# Wallets

## CLAIM-WAL-01: Every wallet file names its format version; older versions open and migrate with a backup kept, a file from a newer version is refused, never written over, and making a wallet never writes over an existing file

- status: active
- launch: required
- proof: unit
- doc: docs/SECURITY.md | "**Wallet file versions.**"
- doc: docs/UPGRADES.md | "**Every wallet file says its format.**"
- test: crates/xcr-sdk/tests/wallet_file_formats.rs::every_wallet_file_version_ever_written_still_opens
- test: crates/xcr-sdk/tests/wallet_file_formats.rs::a_wallet_file_from_a_newer_version_is_refused
- test: crates/xcr-sdk/src/duress.rs::the_current_wallet_file_format_has_not_changed
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::an_older_wallet_file_is_migrated_with_a_backup_kept_until_the_next_open
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::a_wallet_file_from_a_newer_version_is_never_opened_or_written_over
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::the_plain_wallet_format_has_not_changed
- test: crates/xcr-wallet/tests/wallet_file_versions.rs::making_a_wallet_never_writes_over_an_existing_one
- note: From Sam's audit findings (December 2026): a client update that overwrites an unversioned keystore loses funds for anyone without their recovery words. The fixtures in `crates/xcr-sdk/tests/vectors/wallet_files/` are one file of every version ever written (XCRSEED1 and XCRENC01 from 7eba071, XCRENC02 a7eef5a, XCRENC03 7cd32aa, XCRENC04 119e73f, XCRENC05/06 a7a5d5d) and are never regenerated.

# Swaps

## CLAIM-SWAP-01: Wallets refuse to answer a cross-chain swap lock whose timeout leaves less than the safe gap, or that is not yet final on its chain

- status: planned
- launch: required
- proof: unit
- doc: docs/BITCOIN_ETHEREUM_XRP.md | "**Where it is enforced.**" | "planned"

## CLAIM-SWAP-02: Mainnet lists no swap that needs the EVM swap contract until that contract has had its independent audit; Bitcoin and Lightning swaps are open

- status: active
- launch: required
- proof: wiring
- doc: docs/BITCOIN_ETHEREUM_XRP.md | "**The EVM contract opens after its audit**"
- test: crates/xcr-node/src/contracts/tests.rs::mainnet_refuses_evm_swap_offers_until_the_contract_is_audited

# Releases

## CLAIM-REL-01: The node installs releases signed by k of n keyholders, follows replacement policies they sign (with Shamir succession) from its pinned authority, and once the handover starts retires the keys for good and installs only builds 85% of compute signalled for, after a grace period

- status: active
- launch: required
- proof: wiring
- doc: docs/UPGRADES.md | "**Status:** active in the node updater and in the ledger."
- doc: docs/WHITEPAPER.md | "**Software releases:** at the same thresholds the release keyholders retire"
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_release_signed_by_too_few_keyholders_is_refused
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_replacement_policy_chain_is_checked_from_the_pinned_root
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::after_the_handover_only_an_85_percent_backed_release_installs_after_the_grace_period

## CLAIM-REL-02: The release handover starts by itself at the Phase 2 thresholds, each measured from sealed data and recorded in the ledger: 10,000 authors counted to half of each day's compute, none above 15%, and fees in every epoch not fading, for 30 days

- status: active
- launch: required
- proof: attack
- doc: docs/UPGRADES.md | "**When it starts.**"
- doc: docs/WHITEPAPER.md | "**When it starts:** once the network's own seals show"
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
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::after_the_handover_only_an_85_percent_backed_release_installs_after_the_grace_period
- test: crates/xcr-cli/tests/release_authority.rs::a_miner_signals_a_build_with_its_node_key
- note: Decided by Sam Keightley on 2026-12-04, replacing 500 autonomous systems and deep liquidity, which nothing on chain can measure. Recorded from genesis on Mainnet and the local development network (`records_release_handover`); the practice network does not record it.

## CLAIM-REL-03: Desktop updates are signed for every desktop platform, and the app installs one only when its user chooses to

- status: active
- launch: required
- proof: unit
- doc: docs/GETTING_STARTED.md | "it shows **A new update is available.**"
- test: crates/xcr-cli/tests/release_authority.rs::one_manifest_signs_every_platform_and_each_build_verifies_only_as_itself
- note: Sam's decisions (December 2026): the desktop app never updates itself silently; when opened and a newer signed release exists it shows **A new update is available.** with **Update now** and **Later**, and **Later** asks again after 24 hours. Only nodes update automatically. The prompt is in `xcr-desktop` (`updater/prompt.rs`, tested there); the manifest it checks is signed here.

## CLAIM-REL-04: The install scripts never install or update a Mainnet node without a verified release signature

- status: active
- launch: required
- proof: unit
- doc: docs/RELEASE_AND_OPERATIONS.md | "**Mainnet fails closed:**"
- doc: README.md | "**A Mainnet release is never installed that way:**"
- test: crates/xcr-release/tests/install_scripts.rs::unsigned_mainnet_installs_are_refused

## CLAIM-REL-05: On Mainnet, the node updater and the install scripts accept a release only under a pinned k-of-n release authority, with no unsigned fallback

- status: active
- launch: required
- proof: unit
- doc: docs/RELEASE_AND_OPERATIONS.md | "**Mainnet needs k of n.**"
- test: crates/xcr-release/src/release_authority.rs::mainnet_trusts_only_a_pinned_threshold_authority
- test: crates/xcr-node/src/self_update/tests.rs::a_mainnet_node_without_a_pinned_threshold_authority_refuses_every_release
- test: crates/xcr-release/tests/verifier_program.rs::on_mainnet_the_verifier_refuses_a_single_key_or_the_placeholder
- note: CI also runs `scripts/test-install-scripts.sh`, which installs a Mainnet release signed by 2 of 3 members of a policy and refuses one signed by a single key. Credits Desktop takes the same rule in `xcr-desktop` (`update_release_authority`, tested there).

## CLAIM-REL-06: The desktop installers install only a build that the release authority's signed update manifest names for that tag

- status: active
- launch: required
- proof: unit
- doc: docs/RELEASE_AND_OPERATIONS.md | "**What each check proves.**"
- test: crates/xcr-release/tests/verifier_program.rs::the_verifier_checks_a_desktop_build_against_its_signed_update_manifest
- note: the installers are in `xcr-desktop` (`scripts/install-desktop.sh`, `.ps1`); its CI runs `scripts/test-install-desktop.sh` against a release made in the job.

## CLAIM-REL-07: A client release never changes which keys and addresses a recovery phrase gives

- status: active
- launch: required
- proof: unit
- doc: docs/UPGRADES.md | "**Golden vectors guard it.**"
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::the_test_phrase_and_the_word_list_are_frozen
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::mainnet_keys_and_addresses_are_frozen
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::practice_network_keys_and_addresses_are_frozen
- test: crates/xcr-wallet/tests/frozen_seed_derivation.rs::derivation_domain_strings_are_frozen
- note: Sam's decision (December 2026): derivation is frozen; a new key type gets a new versioned domain string. The seven other chains are frozen in `xcr-ui` (`crates/xcr-multichain/tests/frozen_seed_derivation.rs`, run by that repository's CI).

## CLAIM-REL-08: Release binaries are reproducible, and the keyholders' scripts sign a release only when at least three listed independent builders signed hashes that match its files, Windows executables compared without their Authenticode signature

- status: active
- launch: required
- proof: unit
- doc: docs/GOVERNANCE.md | "**Reproducible builds.**"
- test: crates/xcr-release/tests/reproducible_builds.rs::a_release_passes_only_when_three_listed_builders_reproduced_it
- test: crates/xcr-release/tests/reproducible_builds.rs::builders_who_disagree_stop_the_release
- test: crates/xcr-release/tests/reproducible_builds.rs::a_release_file_that_is_not_the_reproduced_build_is_refused
- test: crates/xcr-release/tests/reproducible_builds.rs::the_publishing_script_checks_the_builders_before_it_signs
- note: that two builds give the same bytes is shown by `.github/workflows/reproducible.yml`, which builds every release binary twice on separate runners after each change to the build and every night (docs/REPRODUCIBLE_BUILDS.md). Mainnet also needs three real builders listed in `contrib/repro/builders/allowed_signers`; the list is empty until they are chosen.

# Upgrades

## CLAIM-UPG-01: Before installing any release, a node checks it against the money rules and refuses one that changes them, whoever signed it and however compute signalled

- status: active
- launch: required
- proof: wiring
- doc: docs/UPGRADES.md | "**What every node checks before it installs a release.**"
- doc: docs/UPGRADES.md | "| Upgrades that can't touch the money (§12)"
- test: crates/xcr-kernel/src/constitution.rs::a_release_that_changes_the_money_rules_is_refused
- test: crates/xcr-node/src/self_update/tests.rs::a_binary_that_reports_another_build_than_its_manifest_is_not_staged
- note: Sam's decision (4 December 2026), UPGRADES.md §12. The node runs the staged binary with `--constitution-report` after its self-check (`self_update/safeguards.rs`).

## CLAIM-UPG-02: A release runs in a shadow beside the running node on its own live ledger and is refused on any difference before its new rules activate

- status: active
- launch: required
- proof: wiring
- doc: docs/UPGRADES.md | "### 2. Shadow run before switching"
- test: crates/xcr-node/src/self_update/shadow.rs::a_shadow_passes_on_agreeing_seals_and_is_rejected_on_one_difference
- test: crates/xcr-cli/tests/p2p_self_update_swarm.rs::p2p_merkle_swarm_distributes_multi_chunk_release_and_executes_live_binary_swap_with_zero_cdn
- note: Sam's decision (4 December 2026), UPGRADES.md §12. The release replays the node's write-ahead log read-only (`xcr_storage::WalFollower`) and checkpoints before each seal; the three-node swarm test installs only after it passes.

## CLAIM-UPG-03: Holders consent privately, with zero-knowledge proofs over coins held before the snapshot, and can refuse a rule change but never start one

- status: planned
- launch: not required
- proof: unit
- doc: docs/UPGRADES.md | "| Two-sided consent (§12 item 3)" | "being built"
- note: Sam's decision (4 December 2026), UPGRADES.md §12. The signing note must have been unspent at the snapshot, proven in zero knowledge (Sam chose this over locking coins, 4 December 2026).

## CLAIM-UPG-04: A node goes back to its previous release by itself if seals or confirmations get clearly slower after a switch

- status: active
- launch: required
- proof: wiring
- doc: docs/UPGRADES.md | "### 4. Automatic rollback"
- test: crates/xcr-node/src/self_update/health.rs::a_clear_slowdown_after_a_switch_rolls_back_and_noise_does_not
- note: Sam's decision (4 December 2026), UPGRADES.md §12.

## CLAIM-UPG-05: No release installs, and no fixed-epoch fix activates, without a notice period and a public countdown

- status: active
- launch: required
- proof: wiring
- doc: docs/UPGRADES.md | "### 5. A notice period with a public countdown"
- test: crates/xcr-node/src/self_update/notice_tests.rs::no_release_installs_without_its_notice_and_the_countdown_is_public
- test: crates/xcr-kernel/src/constitution.rs::a_release_that_changes_the_money_rules_is_refused
- note: Sam's decision (4 December 2026), UPGRADES.md §12.

## CLAIM-UPG-06: Issuance never exceeds the emission schedule: a seal that mints more than its epoch's emission, or mints for an epoch already settled, is refused, and a Mainnet ledger above the schedule does not start

- status: active
- launch: required
- proof: unit
- doc: docs/UPGRADES.md | "**Every node guards the money while it runs.**"
- test: crates/xcr-kernel/src/money.rs::a_settlement_never_mints_more_than_the_schedule_or_twice
- test: crates/xcr-kernel/src/money.rs::a_restated_ledger_is_held_to_the_schedule
- note: Sam's decision (4 December 2026), UPGRADES.md §12. Applied in `mesh_node/seal_apply.rs` before a seal's settlement and in `mesh_node/startup.rs` when the log opens.

# Long-horizon safeguards

One entry for each of the 27 risks in [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) §2.

## CLAIM-SAFE-01: Each epoch's minimum share difficulty follows the previous seal and falls under silence, so too many or too few miners cannot stall epochs

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **1** | PoNC scaling |"
- test: crates/xcr-node/src/mesh_node/share_work_tests.rs::stateless_q8_difficulty_scaling

## CLAIM-SAFE-02: Spent nullifiers and dormant Pockets are archived out of validator memory

- status: planned
- launch: not required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **2** | State size |"
- note: Archiving stays off by Sam's decision (December 2026); the code is kept as groundwork.

## CLAIM-SAFE-03: A single founder release key sunsets after ten years, the k-of-n signers that replace it are themselves replaceable, and compute-signalled releases take over at the handover

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **3** | Self-updates |"
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_single_founder_key_sunsets_and_the_policy_it_handed_to_outlives_it
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::a_replacement_policy_chain_is_checked_from_the_pinned_root
- test: crates/xcr-node/src/self_update/release_authority_attack_tests.rs::after_the_handover_only_an_85_percent_backed_release_installs_after_the_grace_period

## CLAIM-SAFE-04a: Accounts can rotate to hash-only keys if ML-DSA-65 is broken

- status: planned
- launch: not required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **4** | Post-lattice signatures |" | "not active yet"
- doc: docs/GETTING_STARTED.md | "**Key rotation is built but not active yet.**"
- doc: docs/RELEASE_AND_OPERATIONS.md | "**Key rotation is built but not active yet, on Mainnet at launch or any other network.**"
- note: Built and dormant (CLAIM-SAFE-04b). It becomes active with the signalled deployment of `KeyRotationRules::DEPLOYMENT`, after the questions in docs/KEY_ROTATION_PLAN.md are settled.

## CLAIM-SAFE-04b: Key rotation is built into every node and refused on every network until a signalled upgrade switches it on; once on, only an account's current key acts for it

- status: active
- launch: required
- proof: wiring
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

## CLAIM-SAFE-05: The base fee steps down to one bit when the network is quiet

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **5** | Fee floor |"

## CLAIM-SAFE-06: Purchasing power is referenced to verified PoNC work instead of national currencies

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **6** | Price references |"

## CLAIM-SAFE-07: Nodes peer over IPv6, and dual-stack nodes with IPv4 ones

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **7** | Networking |" | "not yet active"
- note: Built, with its wiring test `crates/xcr-node/tests/ipv6_peers.rs::nodes_peer_over_ipv6_and_dial_no_unreachable_address`, which needs IPv6 loopback (CI sets `XCR_REQUIRE_IPV6=1` on ubuntu-latest, so there it cannot skip). Promote once CI shows the IPv6 test passing.

## CLAIM-SAFE-07b: Nodes run over overlay routes, radio meshes and delay-tolerant links

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **7** | Networking |" | "library only"
- note: `TransportLocator` and `LocalityBridgeCommit` are library code; the node has no LoRa, BLE or bundle-protocol driver.

## CLAIM-SAFE-08: Proof of reserves uses a curve-free, quantum-safe STARK

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **8** | Proof of reserves |"
- note: Found in the XCR-AUD-01 review (December 2026): `PqSolvencyAir` binds `customer_tree_root` into the transcript, but no constraint ties the committed `total_liabilities` to the balances under that root (a plain Merkle tree, not a sum tree), so a custodian can prove solvency for any liability total up to its assets. That link must be proven before this claim can be active.

## CLAIM-SAFE-09a: Spent stealth announcements and memos are pruned when a node starts

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **9** | Namespaces |" | "active"
- test: crates/xcr-node/src/mesh_node/stealth_page_tests.rs::start_up_drops_announcements_and_memos_of_claimed_stealth_outputs

## CLAIM-SAFE-09b: A handle stays with its wallet until released, and is freed only from an empty wallet with no signed activity for five years plus a grace period

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **9** | Namespaces |" | "Active"
- note: Plus a voluntary release request (`ReleaseHandle`); the lookup reply's `owner_since_epoch` lets apps warn when a handle changed owner recently. On the practice network from `PRACTICE_SUPPLY_FLOOR_EPOCH` (its rule version 2).
- test: crates/xcr-node/src/exchange_and_polls/handle_expiry_tests.rs::a_funded_dormant_wallet_keeps_its_handle_and_an_empty_one_frees_it_after_five_years_and_grace
- test: crates/xcr-node/src/exchange_and_polls/handle_expiry_tests.rs::an_empty_wallet_with_recent_signed_activity_keeps_its_handle
- test: crates/xcr-node/src/exchange_and_polls/handle_expiry_tests.rs::an_owner_can_release_its_handle_and_nobody_else_can

## CLAIM-SAFE-10: Each seal moves consensus time by at least a second and at most three epochs

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **10** | Timekeeping |" | "active"
- test: crates/xcr-node/src/mesh_node/seal_agreement/tests.rs::consensus_time_moves_at_least_a_second_and_at_most_three_epochs_per_seal
- note: `seal_time_cap` in the rule table: Mainnet and local devnets from genesis, the practice network from `PRACTICE_SUPPLY_FLOOR_EPOCH`. The cap is `SEAL_TIME_CAP_EPOCHS` (3) epoch lengths; a seal dated exactly at it may lag the clocks, so consensus time catches up after a halt (CONSENSUS_PONC §4.2.5).

## CLAIM-SAFE-10b: Seal times come from a compute-weighted median-time-past clock

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **10** | Timekeeping |" | "library only"
- note: Needs each precommit to carry a signed clock reading and the certificate to keep them (CONSENSUS_PONC §4.2.5, "The median clock"), a vote and certificate format change.

## CLAIM-SAFE-11: Stale protocol versions are discounted in the upgrade-signalling denominator

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **11** | Governance |"
- test: crates/xcr-kernel/tests/signal_tally.rs::stale_releases_are_discounted_in_the_signalling_tally_and_recent_ones_are_not

## CLAIM-SAFE-12: An epoch is sealed only by its committee's quorum, and absent members drop out at the next seal

- status: active
- launch: required
- proof: unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **12** | Committee liveness |" | "by design"
- test: crates/xcr-consensus/src/seal_bft_tests.rs::survivors_below_quorum_never_seal

## CLAIM-SAFE-13: Payment channels settle sub-bit (10^-12 XCR) vouchers through the node

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **13** | Divisibility |"
- test: crates/xcr-node/src/contracts/paychan_subbit_tests.rs::sub_bit_close_pays_the_rounded_down_amount_and_returns_the_rest_to_the_payer

## CLAIM-SAFE-14: State commitments can move to 384- and 512-bit digests

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **14** | Digest width |"

## CLAIM-SAFE-15: A language-neutral Reed-Solomon century backup recovers seeds bit-exactly

- status: active
- launch: required
- proof: unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **15** | Archival and seeds |"
- test: crates/xcr-cli/tests/canonical_century_vectors.rs::canonical_century_reimplementation_vectors_are_bit_exact

## CLAIM-SAFE-16: Fee burns never take supply below the supply line, one year of the fees the network pays

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **16** | Supply deflation |"
- test: crates/xcr-node/src/mesh_node/supply_floor_tests.rs::the_seal_burns_fees_above_the_supply_floor_and_pools_the_burn_below_it
- test: crates/xcr-node/src/mesh_node/supply_floor_tests.rs::every_charge_path_leaves_its_whole_fee_for_the_seal_under_a_supply_floor

## CLAIM-SAFE-17: The shielded pool rolls over to a new note-tree era when its tree is full

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **17** | Shielded pool |" | "active"
- test: crates/xcr-node/src/pq_pool.rs::a_full_note_tree_starts_a_new_era_whose_notes_are_spendable
- test: crates/xcr-node/src/pq_pool.rs::a_spend_claiming_a_later_era_for_an_era_0_root_is_refused
- test: crates/xcr-stark/tests/pool_tx.rs::the_same_commitment_at_the_same_index_in_two_eras_is_two_notes
- note: `pool_note_eras` in the rule table: Mainnet from genesis, the practice network from `PRACTICE_SUPPLY_FLOOR_EPOCH`. Nullifiers and clean-set leaves hash the global position `era * 2^32 + index`; era 0 is unchanged. Wallets following a second era is planned.

## CLAIM-SAFE-17b: Wallets skip most note decryptions with a one-byte view tag

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **17** | Shielded pool |" | "library only"
- note: As built, `note_view_tag` comes from the `ML-KEM-768` shared secret, so computing it costs the decapsulation it was meant to skip. It needs a cheap per-note key exchange first (a note-format change).

## CLAIM-SAFE-18: The next epoch seed is bound to a sequential-delay proof, so withholding shares cannot bias it

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **18** | Seed grinding |"

## CLAIM-SAFE-19a: Mainnet legacy plans allow an inactivity window of up to 25 years

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **19** | Inheritance |" | "active"
- test: crates/xcr-node/src/vault_and_legacy/tests.rs::mainnet_legacy_plans_allow_a_25_year_window_and_no_longer

## CLAIM-SAFE-19b: Unclaimed estate shares cascade to surviving heirs

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **19** | Inheritance |" | "Active"
- test: crates/xcr-node/src/vault_and_legacy/estate_cascade_tests.rs::unclaimed_estate_shares_go_to_the_heirs_who_claimed_when_the_window_closes
- test: crates/xcr-node/src/vault_and_legacy/estate_cascade_tests.rs::shares_stay_where_they_were_paid_when_nobody_claims_or_the_rules_have_no_window
- note: The window is `heir_claim_window_epochs` (two years) on Mainnet from genesis and on the practice network from `PRACTICE_SUPPLY_FLOOR_EPOCH` (its rule version 2). XCR only: tokens and deeds are paid out once.

## CLAIM-SAFE-20: Stateless hybrid guardian keys are accepted by the node's vault and legacy handlers

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **20** | Guardian keys |" | "Active"
- test: crates/xcr-node/src/vault_and_legacy/stateless_guardian_tests.rs::a_stateless_guardian_key_cancels_a_vault_withdrawal_and_a_wrong_key_or_replay_does_not
- test: crates/xcr-node/src/vault_and_legacy/stateless_guardian_tests.rs::a_stateless_guardian_key_vetoes_a_legacy_claim_and_a_wrong_key_or_replay_does_not

## CLAIM-SAFE-21: Proving work is capped at 30% of settlement and committee weight on Mainnet

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **21** | Work balance |"
- test: crates/xcr-kernel/tests/rules_in_force.rs::mainnet_caps_proving_work_at_thirty_percent_from_genesis

## CLAIM-SAFE-22: RAID-6 parity repairs bit rot in the write-ahead log

- status: active
- launch: required
- proof: unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **22** | Log bit rot |"
- test: crates/xcr-storage/src/wal_scrub.rs::raid6_wal_parity_scrub_detects_and_heals_dual_sector_ssd_bit_rot

## CLAIM-SAFE-23: Key bundles of dormant Pockets are evicted with them and restored on revival

- status: planned
- launch: not required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **23** | Key bundles |"
- note: Archiving stays off by Sam's decision (December 2026); the code is kept as groundwork.

## CLAIM-SAFE-24: Basket weights glide by at most one basis point a day

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **24** | Basket drift |"

## CLAIM-SAFE-25: A stale daily limit never stops an owner sweeping to their own Savings Vault

- status: active
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **25** | Daily-limit trap |"
- test: crates/xcr-node/src/mesh_node/stale_limit_rescue_tests.rs::a_stale_daily_limit_sweeps_to_the_owners_own_vault_and_nowhere_else

## CLAIM-SAFE-26: A long network split heals by merging both sides' offline allowances

- status: planned
- launch: required
- proof: wiring
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **26** | Network partition |"

## CLAIM-SAFE-27: Signatures use hedged randomness, so a replayed VM snapshot cannot reuse a nonce

- status: active
- launch: required
- proof: unit
- doc: docs/LONG_TERM_SUSTAINABILITY.md | "| **27** | Randomness and VM replay |"
- test: crates/xcr-crypto/tests/hybrid_signatures.rs::hedged_signing_differs_per_call_but_always_verifies

## CLAIM-SAFE-28: A damaged record in the middle of the log stops the node instead of silently cutting off the records after it

- status: active
- launch: required
- proof: unit
- doc: docs/SECURITY.md | "| **Power loss or torn WAL writes** |"
- test: crates/xcr-storage/src/wal_damage_tests.rs::every_damaged_byte_of_a_middle_record_stops_the_node_and_cuts_nothing
- test: crates/xcr-storage/src/wal_damage_tests.rs::cut_wal_at_damage_keeps_a_copy_and_cuts_at_the_damage
