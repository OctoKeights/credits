# Key rotation: built, dormant, and what activation needs

**Applies to:** `core-0.5.5` · **Last updated:** 4 December 2026

## Status

**Key rotation is built, dormant until a signalled upgrade, and not available on any network until then.** Every node carries the whole feature: the rule, the ledger record, the requests, the handler changes in §2, and the answers to the design problems in §4. It is switched off by one rule-table field, and a node refuses every key change with a message that says so (`xcr_ops::key_rotation::NOT_ACTIVE`). While it is off, no account has a key record, so behaviour, state roots and wire formats are byte for byte what they were before it was built: `aux_commitment` is zero on every Pocket, and every check of "may this key act for this account" answers exactly "the key hashes to the address".

**Until it activates, an exposed key cannot be retired.** Mainnet launches without rotation. A user or operator whose key may have been seen by someone else must move the funds to a new wallet, which shows on the ledger that the old wallet was emptied at that moment. The steps, what the move reveals and how to reveal less are in [GETTING_STARTED.md](GETTING_STARTED.md) §6 (for users) and [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §4, item 5 (for node, gateway and release operators).

### The switch

**The dormant switch is active on every node.** `ProtocolRules::key_rotation: KeyRotationRules` (`crates/xcr-consensus/src/rules.rs`) holds `KeyRotationRules::OFF` in every entry of every network's rule table, and a test fails if one does not (`key_rotation_is_off_everywhere_until_a_signalled_deployment_activates_it`). Activation is a release that adds one `RuleEntry` to each network's table, with `Activation::Signalled { bit, start_epoch, window_epochs, grace_epochs }` and the previous entry's rules plus `key_rotation: KeyRotationRules::DEPLOYMENT` ([UPGRADES.md](UPGRADES.md) §3). Once 85% of compute signals the bit within the window, the rules switch at the end of the grace period, on every node at the same epoch. Nothing else changes: the ledger format, the write-ahead-log record and the messages are already in place.

- `KeyRotationRules::DEPLOYMENT`: key changes signed by the outgoing key or by the escape key; a certificate runs from 60 epochs (one hour) before the epoch it names to 1,440 epochs (one day) after it.
- `KeyRotationRules::ESCAPE_SIGNED_ONLY`: the same, but a change signed by the outgoing key is refused (problem 7). A later signalled entry switches to it if hybrid signatures are found forgeable.

### What exists in the code

| Item | Where |
| :--- | :--- |
| The rule: `KeyRecord`, `authorised_spend_key`, `may_act`, `verify_account_sig_in`, `check_key_rotation`, `check_escape_root_registration`, `key_record_commitment` | `crates/xcr-contracts/src/key_rotation.rs`, specified in [FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md) §8.5 |
| Ledger-aware forms of every helper in §2.1 (`verify_pocket_sig_in`, `DigitalCheck::from_bytes_in`, …); the stateless forms stay for wallets | `crates/xcr-contracts` |
| The record in the ledger, `LedgerState::key_records`, and its write-ahead-log record `SetKeyRecord` (tag 57) | `crates/xcr-state/src/key_records.rs` |
| The requests `RotateAccountKey` (213), `RegisterEscapeKey` (214), `GetKeyRecord` (215) and the reply `KeyRecordInfo` (126) | `crates/xcr-wire/src/rpc_key_rotation.rs`, `crates/xcr-ops/src/key_rotation.rs` |
| The payment path, vote pruning, catch-up sync and reward crediting | `crates/xcr-node/src/mesh_node/` (`payment_verify.rs`, `payment_guards.rs`, `sync_handlers.rs`, `seal_apply.rs`) |
| Wallet and command line: `key-change`, `escape-key-register [--escape-only]`, `key-record` | `crates/xcr-sdk/src/key_rotation.rs`, `crates/xcr-wallet/src/key_change.rs`, `crates/xcr-cli/src/commands/key_change.rs` |
| Tests: dormant on every network; an activated change hands every power to the new key in one seal; escape-signed only; multisig and archived accounts refused; the record travels through the log, a restart, a compaction, a snapshot, an archive and a revival; the command line against a devnet node; the inventory scan | `crates/xcr-node/src/key_rotation_tests.rs`, `crates/xcr-storage/src/state_tests/key_records.rs`, `crates/xcr-cli/tests/key_change_daemon.rs`, `crates/xcr-node/src/key_rotation_inventory_tests.rs` |

### Questions to settle before activation

1. **Replacing the escape root** (problem 8). It is set once. Replacement signed by the current escape key, with a count of escape signatures, is the candidate; it changes the record and its commitment.
2. **The deployment's bit, start epoch, window and grace**, per network, and whether `DEPLOYMENT`'s limits (60 epochs ahead, 1,440 behind) are right for each network.
3. **The fee for a key change.** It charges the network's base fee today, like most contract operations.
4. **Wallets after a change.** The signing helpers in `xcr-sdk` name the actor as the hash of the wallet's key. A wallet whose account has changed key must name its account instead; `key-change` does, the other commands do not yet. That has to be done before activation, or a changed account can only use `key-change` and `key-record` from the command line.
5. **The stealth meta-address** (§3). A key change does not touch it. After a seed theft the wallet must also publish a new one and point its handle at it; no command does that in one step yet.
6. **Multisig accounts** (problem 12) are refused. Changing a multisig policy in place needs its own design.
7. **Light clients** (problem 1). `MobileLightClient::verify_my_account` proves a balance and nonce against an `xcr_zk::StateLeaf`, which has no field for the key record's commitment. Carrying the record needs that leaf to change (`xcr-zk`), so stateless verifiers still say "valid if the account has not rotated".

This document lists every place that decides "may this key act for this address", and the design problems found while listing them, with what was built for each. A missed place would be a back door: after an account rotates away from a stolen key, any handler that still accepted "the key hashes to the address" would still accept the stolen key. A test now keeps the list (§2).

Places are given as a file and a function name. Paths under `xcr-contracts/`, `xcr-node/`, `xcr-ops/`, `xcr-storage/` and `xcr-sdk/` are relative to `crates/`.

## 1. The rule in one paragraph

Under the rule, the ledger keeps `KeyRecord { generation, active_pubkey, escape_root, escape_signed_only }` for an account that has rotated or registered an escape root, and the account's Pocket commits to it in its reserved slot (`aux_commitment = key_record_commitment(account, record)`, zero with no record). Every handler replaces its hash comparison with `authorised_spend_key(account, key_record, presented_pubkey)`: true iff there is no record and the key hashes to the account, or there is a record and the key is its active key. `verify_account_sig(account, key_record, pubkey, digest, sig)` is that predicate plus the signature check, a drop-in for the `verify_*_sig(pubkey, actor, digest, sig)` helpers below. `check_key_rotation` gives the record to store when a `KeyRotationCert` runs in a seal. A node asks through its ledger: `may_act(ledger, account, key)` and the `_in` form of each helper.

## 2. Inventory: where a key was matched to an address

**Done.** Every place below now asks the ledger: the helpers in §2.1 have `_in` forms that take the ledger's key records, and every handler calls them or `may_act`. `no_node_handler_matches_an_account_to_a_key_by_hashing_the_key` (`xcr-node/src/key_rotation_inventory_tests.rs`) scans the non-test sources of `xcr-ops`, `xcr-node`, `xcr-state` and `xcr-storage` and fails on any `to_address()`, any stateless helper from §2.1, or any raw signature check by an actor's key without `may_act` next to it, outside a listed exception with its reason. The exceptions are opening an account (an address is born from its first key; `account_ops::register` asks `may_act` too, which is the same thing for an account with no record), delegated keys (limited, restricted and trade keys, co-pilots, stored and looked up under their own hash), and node identities (share authors, validator key bundles, reward keys). The tables below are the inventory as it stood before the change.

### 2.1 The helpers in `xcr-contracts` that hide the comparison

Each of these is `pubkey.to_address() == actor && pubkey.verify(digest, sig)`. They are stateless and are also called by wallets, so they cannot simply start reading the ledger: each needs a twin that takes `Option<&KeyRecord>` (or the handlers call `verify_account_sig` directly), and the stateless form stays for wallets (§4, problem 1).

| File | Function |
| :--- | :--- |
| `xcr-contracts/src/keys.rs` | `verify_pocket_sig` |
| `xcr-contracts/src/lanes_and_bundles.rs` | `verify_bundle_or_lane_sig` |
| `xcr-contracts/src/held_payments_and_drops.rs` | `verify_gift_or_burn_sig` |
| `xcr-contracts/src/polls_and_deposit_filter.rs` | `verify_gov_or_shield_sig` |
| `xcr-contracts/src/free_transfers.rs` | `verify_free_transfer_sig` |
| `xcr-contracts/src/deeds_and_endorsements.rs` | `verify_deed_or_endorsement_sig` |
| `xcr-contracts/src/onchain_names.rs` | `verify_handle_sig` |
| `xcr-contracts/src/price_feeds.rs` | `verify_price_sig` |
| `xcr-contracts/src/liquidity_pools.rs` | `verify_pool_sig` |
| `xcr-contracts/src/legacy_and_vault.rs` | `verify_owner_or_guardian_sig` (the owner branch; the guardian branch compares a WOTS+ root, §3) |
| `xcr-contracts/src/offline_allowance.rs` | `verify_owner_sig` (used by `verify_allowance_open` and `OfflinePayment::verify_signature`) |
| `xcr-contracts/src/checks.rs` | `DigitalCheck::verify` (drawer key; reached through `from_bytes`) |
| `xcr-contracts/src/metered_checks.rs` | the metered cheque's own verification (drawer key hashes to drawer), `check_metered_cash` (payee key) and `check_metered_cancel` (drawer key) |
| `xcr-contracts/src/order_book.rs` | `LimitOrder::verify` (maker key) |
| `xcr-contracts/src/tokens.rs` | `TokenIssue::verify` (issuer key) |
| `xcr-contracts/src/limited_keys.rs` | `LimitedKeyGrant::verify_grant` (owner key; reached through `from_bytes`) and `verify_limited_key_adjust_sig` |
| `xcr-contracts/src/htlc_offers.rs` | `AtomicSwapOffer::verify` (maker key; reached through `from_bytes`) |
| `xcr-contracts/src/guardian_keys.rs` | `verify_guardian_registration_sig` |
| `xcr-contracts/src/restricted_keys.rs` | `verify_restricted_key_sig`, `verify_trade_key_bind` |
| `xcr-contracts/src/cancel_copilot.rs` | `SignedCopilotRegistration::verify` |

### 2.2 Contract operations: `xcr-ops/src/` (and the node's swap offer book)

| File | Function | What is compared |
| :--- | :--- | :--- |
| `xcr-ops/src/htlc.rs` | `htlc::lock` | `sender_pubkey.to_address() != *sender` |
| `xcr-ops/src/paychan.rs` | `paychan::open` | `payer_pubkey.to_address() != *payer`; the key is then stored on the channel (§3) |
| `xcr-ops/src/paychan.rs` | `paychan::close`, `paychan::close_sub_bit` | voucher signature against the stored `ch.payer_pubkey` (no hash comparison; §3) |
| `xcr-ops/src/checks.rs` | `checks::cash_or_cancel` | `DigitalCheck::from_bytes` (drawer key hashes to drawer); cancel: `actor_pubkey.to_address() != chk.drawer`; cash: `actor_pubkey.to_address() != chk.payee` |
| `xcr-node/src/contracts/checks_and_swaps.rs` | `handle_post_swap_offer` | `AtomicSwapOffer::from_bytes` (maker key hashes to maker) |
| `xcr-ops/src/metered_checks.rs` | `metered_checks::cash_or_cancel` | `check_metered_cash`, `check_metered_cancel` (§2.1) |
| `xcr-ops/src/script_vaults.rs` | `script_vaults::lock` | `depositor_pubkey.to_address() != *depositor` |
| `xcr-ops/src/limited_keys.rs` | `limited_keys::execute` | `LimitedKeyGrant::from_bytes` (owner key hashes to owner, and the owner key is inside the grant id); revoke: `actor_pubkey.to_address() != grant.owner`; fee sponsor: `sp_pk.to_address() != *sp_addr`. The spend itself compares `*actor_pubkey != grant.session_pubkey`, a delegated key that rotation does not affect |
| `xcr-ops/src/tokens.rs` | `tokens::issue` | `TokenIssue::verify` |
| `xcr-ops/src/tokens.rs` | `tokens::send` | `sender_pubkey.to_address() != *sender` |
| `xcr-ops/src/group_pledges.rs` | `group_pledges::create` | `creator_pubkey.to_address() != *creator` |
| `xcr-ops/src/group_pledges.rs` | `group_pledges::join` | `backer_pubkey.to_address() != *backer` |
| `xcr-ops/src/milestone_pledges.rs` | `milestone_pledges::create` | `creator_pubkey.to_address() != *creator` |
| `xcr-ops/src/milestone_pledges.rs` | `milestone_pledges::join`, `milestone_pledges::veto` | `backer_pubkey.to_address() != *backer` |

No account key is checked by `htlc::claim`, `htlc::refund` (a preimage or the expiry decides), `script_vaults::spend` (the script's witness decides) or `group_pledges::finalize`.

### 2.3 Exchange, identity and polls: `xcr-ops/src/`

| File | Function | Helper |
| :--- | :--- | :--- |
| `xcr-ops/src/orders.rs` | `orders::place` | `LimitOrder::verify` |
| `xcr-ops/src/orders.rs` | `orders::cancel` | `verify_bundle_or_lane_sig` |
| `xcr-ops/src/token_payments.rs` | `token_payments::converting_payment`, `token_payments::token_fee_transfer` | `verify_bundle_or_lane_sig` |
| `xcr-ops/src/handles.rs` | `handles::register_or_transfer`, `handles::release` | `verify_handle_sig`; the register and transfer operation stores `owner_pubkey` on the handle (§3) |
| `xcr-ops/src/lanes_and_bundles.rs` | `lanes_and_bundles::lane_pay`, `lanes_and_bundles::lane_advance`, `lanes_and_bundles::bundle` | `verify_bundle_or_lane_sig` |
| `xcr-ops/src/deeds_and_endorsements.rs` | `deeds_and_endorsements::issue_or_transfer_deed`, `deeds_and_endorsements::issue_or_revoke_endorsement` | `verify_deed_or_endorsement_sig` |
| `xcr-ops/src/polls.rs` | `polls::action` | `verify_gov_or_shield_sig` |
| `xcr-ops/src/deposit_filter.rs` | `deposit_filter::set` | `verify_gov_or_shield_sig` |

### 2.4 Pools and onboarding: `xcr-ops/src/`

| File | Function | Helper or comparison |
| :--- | :--- | :--- |
| `xcr-ops/src/liquidity_pools.rs` | `liquidity_pools::pool_liquidity` | `verify_pool_sig` |
| `xcr-ops/src/best_price_swap.rs` | `best_price_swap::swap` | `verify_pool_sig` |
| `xcr-ops/src/prices.rs` | `prices::submit_report`, `prices::local_currency_payment` | `verify_price_sig` |
| `xcr-ops/src/free_transfers.rs` | `free_transfers::transfer` | `verify_free_transfer_sig` |
| `xcr-ops/src/held_payments.rs` | `held_payments::create`, `held_payments::claim_or_reclaim` | `verify_gift_or_burn_sig` |
| `xcr-ops/src/drops.rs` | `drops::create` | `verify_gift_or_burn_sig` |
| `xcr-ops/src/drops.rs` | `drops::claim`, `drops::reclaim` | `actor_pubkey.to_address() != *actor` |
| `xcr-ops/src/burns.rs` | `burns::burn_with_receipt` | `verify_gift_or_burn_sig` (two accepted forms) |
| `xcr-ops/src/restricted_keys.rs` | `restricted_keys::bind_or_use` | bind: `actor_pubkey.to_address() != *owner` with `verify_restricted_key_sig`. Use: the delegate is looked up by `actor_pubkey.to_address()` in `role_proxies` and compared with the bound key (a delegated key that rotation does not affect, but see §3) |
| `xcr-ops/src/restricted_keys.rs` | `restricted_keys::bind_trade_key` | `verify_trade_key_bind` |

### 2.5 Other `xcr-node` files

| File | Function | What is compared |
| :--- | :--- | :--- |
| `xcr-ops/src/cancellable_sends.rs` | `cancellable_sends::create`, `cancellable_sends::cancel` | `verify_gift_or_burn_sig` |
| `xcr-ops/src/cancel_copilot.rs` | `cancel_copilot::register` | `verify_gift_or_burn_sig` (owner key). The co-pilot's `cancel_copilot::cancel` is checked against the key stored on the send, which rotation does not affect (§3) |
| `xcr-ops/src/vault.rs` | `vault::deposit`, `vault::queue_withdrawal` | `verify_owner_or_guardian_sig` (owner) |
| `xcr-ops/src/vault.rs` | `vault::emergency_cancel` | `verify_owner_or_guardian_sig` (owner or guardian root) |
| `xcr-ops/src/legacy_policy.rs` | `legacy_policy::set_policy`, `legacy_policy::heartbeat` | `verify_owner_or_guardian_sig` (owner) |
| `xcr-ops/src/legacy_policy.rs` | `legacy_policy::cancel_claim` | `verify_owner_or_guardian_sig` (owner or guardian root) |
| `xcr-ops/src/guardian_and_family.rs` | `register_guardian_key` (through `guardian_and_family::execute`) | `verify_guardian_registration_sig` |
| `xcr-ops/src/guardian_and_family.rs` | `adjust_limited_key` (through `guardian_and_family::execute`) | `verify_limited_key_adjust_sig` |
| `xcr-ops/src/offline_allowance.rs` | `offline_allowance::open` | `verify_allowance_open`; the handler stores `owner_pubkey` on the allowance (§3) |
| `xcr-ops/src/offline_allowance.rs` | `offline_allowance::claim` | `OfflinePayment::verify_signature` and `p.terms.owner_pubkey != a.owner_pubkey`; also `recipient_pubkey ... to_address() == p.recipient`, which opens the recipient's Pocket with that key |
| `xcr-ops/src/pq_pool.rs` | `pq_pool::transact` | `verify_pocket_sig` on a deposit |
| `xcr-ops/src/account_ops.rs` | `account_ops::register` | `public_key.to_address() != address` (opening a Pocket: stays as it is, an address is still born from its first key) |
| `xcr-ops/src/account_ops.rs` | `account_ops::claim_stealth` | `claimant_pubkey.to_address() != claimant_pocket` |
| `xcr-node/src/mesh_node/payment_verify.rs` | `SenderKey::of` | **The payment path.** A `FastTransfer` is checked against `ledger.pockets[from].public_key` and `ledger.key_bundles[from]`, copied for a worker thread. The comment says "An address is the hash of its key, so neither changes while the check runs", which rotation makes false |
| `xcr-node/src/mesh_node/fast_pay.rs` | `check_fast_transfer_signature` | `verify_account_spend` with that copied key |
| `xcr-node/src/mesh_node/sync_handlers.rs` | `on_sync_chunk_response` | **State sync.** Refuses a peer's whole state if any Pocket has `public_key.to_address() != addr`. A node catching up would refuse every honest peer once one account has rotated |

Not account keys, and not affected: miner and validator identity (a share's author is the hash of the node key that signed it; `xcr-kernel/src/epoch.rs`, `xcr-kernel/src/seal.rs`) and reward keys (the reward address is the hash of the reward key, `share_reward_key_allowed` in `xcr-kernel/src/epoch.rs`; see problem 6).

### 2.6 `xcr-storage`

| File | Function or type | What it assumes |
| :--- | :--- | :--- |
| `records.rs`, `wal_record.rs` | `StoredPocket`, `WalRecord::UpsertPocket` | a Pocket stores its `public_key`; nothing lets it change |
| `ledger.rs` | `spenders_of` | treats an `UpsertPocket` that keeps the held `public_key` and `aux_commitment` and only raises the balance as a credit. A record that changed either counts as spending, which is right, but the seal must then reserve the Pocket ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.2 already refuses a record that would "change how such a Pocket may spend") |
| `ledger_apply.rs`, `ledger_queries.rs` | `PublishKeyBundle`, `key_bundle_fits`, `key_bundle_matches` | one key bundle per address, recorded once (`or_insert`), and only if it hashes to the Pocket's key. After a rotation the old bundle must be replaced by the new key's |
| `ledger_apply.rs` | `apply_in_memory` (`UpsertRestrictedKey`) | restricted keys are stored under `(owner, proxy_pubkey.to_address())` |
| `archival.rs` | `revive_archived_pocket` | refuses a leaf with `public_key.to_address() != address` |
| `archival.rs` | `archive_pockets`, `apply_archive_mem` | an archived leaf carries the Pocket's `public_key` and its `aux_commitment`; a revived Pocket gets the leaf's key and keeps the commitment |
| `state_leaves.rs` | `pocket_leaf_hash` | the Pocket's state leaf commits to address, balance, nonce, daily limit, daily spend, current day and `aux_commitment`. It does **not** commit to the key: today the address pins it (the address is the key's hash), which stops holding once a key can rotate. Until a key record is committed, through the reserved slot or through a leaf of its own, two nodes could disagree about who may spend and still agree on the root |

## 3. What else hangs off an account's key, and what rotation should do to it

| Thing | Where the key is | Should rotation change it? | Why |
| :--- | :--- | :--- | :--- |
| **Payments (`FastTransfer`)** | `StoredPocket.public_key`, `key_bundles` | **Yes, at once.** | This is the point of rotating. The old key's payments must be refused from the seal that runs the rotation. A payment signed with the old key and not yet final is dropped. |
| **Pre-signed instruments signed by the old key** (lane payments and subscription schedules, cheques, limit orders not yet placed, bundles) | Verified when they are sent | **Yes: they stop working.** | If the old key was stolen, the thief may have pre-signed anything. The owner signs again with the new key. A subscription must be handed over again. |
| **Open pay channels** | `StoredPayChannel.payer_pubkey` (`records.rs`), set at open | **No.** | A voucher is checked against the key stored on the channel. The payee holds vouchers signed by that key and must be able to close with them. The cost: a thief with the old key can sign vouchers on channels the owner already opened, up to each deposit, and only to each channel's own payee. An owner rotating after a theft should expect open channels to be spent. |
| **Offline allowances** | `StoredOfflineAllowance.owner_pubkey` (`offline_allowances.rs`), compared at claim | **No.** | Same reasoning: payments already handed over offline must stay claimable; the allowance bounds the loss. |
| **Limited keys (family, app, agent)** | The owner's key is inside the grant (`LimitedKeyGrant.owner_pubkey`, part of the grant id). The grant is not stored: it is presented with every spend and checked again (`xcr_ops::limited_keys::execute`, `LimitedKeyGrant::verify_grant`) | **Yes: grants signed by the old key stop working**, once that check uses the predicate. The owner issues new grants with the new key. | Keeping old grants alive would mean accepting the old key's signature for ever, including on grants a thief issued before the rotation, and nobody can list those because grants are not on the ledger until first used. The cost is that a child's or an app's key stops working at the rotation until the owner re-issues it; the wallet should do that in the same step. Left as it is today, the check would be wrong in both directions after a rotation: it would accept grants signed by the first key and refuse grants signed by the new one. |
| **Restricted keys (poll, trade)** | `role_proxies[(owner, hash(proxy key))]` | **No.** | They are separate keys with their own limits. Binding and revoking move to the new key. Same caveat: a thief may have bound one before the rotation; the wallet should list and revoke. |
| **Co-pilot** | `StoredCopilot` (`cancel_copilots.rs`); a send's `copilot_at_creation` | **No.** | A separate person's key. Registering moves to the new key. |
| **Vault guardian key** | `StoredGuardianKey` (WOTS+ root, with its own 24-hour rotation delay, `GUARDIAN_ROTATION_DELAY_SECS`) | **No.** | It exists to outlive a stolen account key. Registering a new one moves to the new account key and keeps its delay. |
| **Savings Vault** | Owner-signed operations; `pq_guardian_root` copied at deposit | **Owner operations move to the new key.** Queued withdrawals stay queued. | A thief who queued a withdrawal before the rotation is stopped by the emergency cancel, as today. |
| **Legacy (inheritance) plans** | Owner-signed policy and heartbeat | **Move to the new key; the plan stays.** | The plan is about the account, not the key. A rotation should count as a sign of life (it is the owner acting). |
| **`@name.xcr` handles** | `StoredOnchainHandle.owner_pubkey` (`records.rs`), committed in the state root (`state_leaves.rs`); a resolver is given the owner's address and stealth address, not the key | **The stored key should be rewritten by the rotation, or no longer stored.** Transfers and releases are signed with the new key. | Nothing reads the stored key to authorise today (`verify_handle_sig` takes the key from the request), but a field in the state root that names a key the account has left invites a later check against it. The stealth address a handle resolves to is the part that matters after a theft: see the next row. |
| **Stealth meta-address** | Derived from the wallet seed (`XCR.WALLET.STEALTH_KEY.V1`), not from the account key | **Rotation does not and cannot change it; the wallet must publish a new one.** | If the seed was stolen, the thief still holds the stealth keys: they can find and claim every payment sent to the old meta-address, into any Pocket. Rotating the account key protects the Pocket's balance only. After a theft the owner must also publish a new meta-address (and update the handle), and payers who use the old one are still exposed. |
| **Cancellable sends in flight** | Cancel checked against the sender's key at cancel time | **Move to the new key.** | Only the current owner should be able to cancel. |
| **Deeds, endorsements, tokens issued** | Owned by address | **No.** | They belong to the address. |
| **Mining rewards** | The reward address is the hash of the reward key | **No change to crediting.** | Rewards are credits. See problem 6 for the one trap. |

**As built.** The table is implemented as stated. A key change runs in a seal that reserves the Pocket; the payment path reads the current key (`SenderKey::of`) and old-key payments not yet final are dropped (problem 3). Pre-signed instruments, cheques, swap offers and limited-key grants signed by the old key stop verifying, because the node checks them through the ledger. Pay channels, offline allowances (checked against the key stored on the allowance), restricted keys, co-pilots and guardian keys are unchanged. Vault, plan, cancellable-send and handle operations take the new key. The key change rewrites `owner_pubkey` on the account's handles, and counts as a sign of life for its inheritance plan, as a heartbeat does. The old key bundle is removed (problem 5). The stealth meta-address is the wallet's to republish (question 5 above).

## 4. Design problems found

Each problem is followed by what was built for it.

1. **Anything that checks "the key hashes to the address" without the ledger breaks or lies after a rotation.** The stateless `verify()` methods in §2.1 are used by wallets and merchants before or without the chain: a merchant checking a `DigitalCheck`, a counterparty checking an `AtomicSwapOffer`, `LimitedKeyGrant::verify_grant`, `OfflinePayment::verify_signature` (offline by design), ownership proofs (`verify_ownership`, `xcr-sdk/src/ownership.rs`) and cold signing (`xcr-sdk/src/cold_sign.rs`). After a rotation they (a) refuse instruments honestly signed by the new key, and (b) still accept instruments signed by the old key, which the chain will refuse. (b) matters most offline: a thief with a rotated-away key can still hand a merchant an offline payment or a cheque that verifies on the merchant's device. A stateless check can only be made right by giving the verifier the account's `KeyRecord` with a proof against a state root it trusts. That needs the record to be committed in the state root and `MobileLightClient` to carry inclusion proofs for it (`verify_my_account` in `xcr-sdk/src/light_client.rs` verifies balance and nonce only). Until then, stateless verifiers must say "valid if the account has not rotated".

    **Built:** every stateless form now says "valid if the account has not rotated" and has a ledger-aware `_in` twin, which every node handler uses. Carrying the key record to a light client is not built: `xcr_zk::StateLeaf`, which `verify_my_account` proves, has no field for it, and the light client's proof format belongs to `xcr-zk` (question 7).
2. **State sync refuses rotated accounts** (`on_sync_chunk_response`). It must check each synced Pocket through the key record instead, and the record must be part of what is synced and of the state root. The Pocket leaf has a reserved slot for a commitment (`aux_commitment`), and sync already carries it, but nothing is committed there yet.

    **Built:** the record is in the ledger, in the write-ahead log (`SetKeyRecord`) and in catch-up sync, and the Pocket's slot commits to it. Sync checks each synced Pocket with `authorised_spend_key` against the synced records, and its slot against `key_record_commitment`.
3. **The payment path copies the key out of the ledger** (`SenderKey::of`) on the assumption that it never changes. A rotation is a contract operation that runs at a seal, so the seal must reserve the Pocket ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.2) so that no payment signed by the old key is voted on across the rotation, and votes already given for old-key payments at or after the reserved number must not be completed.

    **Built:** a key change writes a record that spends from the Pocket (`spenders_of`), so the seal reserves it. `SenderKey::of` takes the key from the record. Votes locked on payments that no longer verify under the account's current key are dropped with their non-equivocation locks (`forget_applied_payment_votes`).
4. **Archiving loses the rotation unless the record goes with the Pocket.** `archive_pockets` stores the Pocket's key in the leaf and `revive_archived_pocket` requires that key to hash to the address. A rotated account could not be revived at all; and if the key record were dropped at archiving, the revived Pocket would answer to its first key again. The archived leaf already carries the Pocket's `aux_commitment`. It must also carry, or be able to prove, the `KeyRecord` (generation, active key, escape root), and the revival check must use it.

    **Built:** the key record stays in the ledger when the Pocket is archived. Revival checks a rotated leaf's bundle against the record's key instead of the address, and the revived Pocket answers to the record's key and slot, never to its first key.
5. **One key bundle per address, recorded once** (`PublishKeyBundle` in `ledger_apply.rs`, `key_bundle_fits` in `ledger_queries.rs`). The first hybrid payment publishes the 5 kB bundle and later ones rely on it. A rotation must remove the old bundle so the new key can publish its own; otherwise the new key's first payment is checked against the old bundle.

    **Built:** applying `SetKeyRecord` drops a bundle that is not the new key's; the new key publishes its own on its first payment.
6. **A Pocket created later under the first key.** Reward crediting at a seal, offline claims (`offline_allowance::claim` in `xcr-ops`) and Pocket registration (`register_pocket` in `account_ops.rs`) create a Pocket from a key when the address has none. If a rotated account's Pocket ever stops existing while its key record is gone too (archiving, problem 4), any of these would re-create it under the first key. The key record must outlive the Pocket.

    **Built:** the record outlives the Pocket (problem 4), applying any Pocket record keeps the record's key and slot, reward crediting uses the record's key, and registration and offline claims ask `may_act`.
7. **In the scenario the escape root exists for, the ordinary rotation path is the attack.** If hybrid signatures can be forged, a forger makes a routine certificate (outgoing-key signature and proof of possession both forged) before the owner uses the escape key. The escape root only helps if the network can switch routine rotation off (a rule-table flag that makes `RotationAuth::OutgoingSpendKey` invalid from an epoch on), or if owners can opt into "escape-signed rotations only". Neither exists. The pure rule is ready for it: the handler would refuse the `OutgoingSpendKey` form when the flag is set.

    **Built:** both. `KeyRotationRules::escape_signed_only` (off by default, switched on by a later signalled entry, `KeyRotationRules::ESCAPE_SIGNED_ONLY`) and a per-account opt-in, `KeyRecord::escape_signed_only`, set when the escape key is registered with `--escape-only` (signed under its own digest). Either one refuses the `OutgoingSpendKey` form (`OutgoingKeyNotAccepted`).
8. **The escape root is set once** in the rule as written (`check_escape_root_registration`). The reason is problem 7: if the ordinary key could replace the root, a forger would replace it first. The cost: a lost or leaked escape key can never be replaced, and FORS is a few-time signature (each use reveals 32 of 8,192 secrets; forging stays out of reach for a handful of uses but not for hundreds). If replacement is wanted it must be signed by the *current escape key*, and the record should then count escape signatures. This needs a decision before activation.

    **Kept:** set once. Replacement is question 1 above.
9. **The escape key comes from the same seed as the account key** (`escape_keypair`). It protects against broken algorithms, not against a stolen seed. For a stolen seed the only protection is rotating first, to a key from a new seed; the thief can do the same, and whoever's certificate reaches a seal first keeps the account. Rotation is not a recovery mechanism against a thief who is watching.

    **Unchanged:** a property of the design. The escape key is a defence against a broken algorithm, not against a stolen seed.
10. **`effective_epoch` names a window, not a moment.** `KeyRotationCert` has one epoch field and the rule applies the rotation in the seal that runs it, within `[effective_epoch - max_future, effective_epoch + max_age]`. A rotation scheduled for a later date is not supported; it would need a pending record like the guardian key's.

    **Kept:** no scheduled rotations. A change takes effect in the seal that runs it.
11. **Certificates do not name the network.** Other signed messages rely on per-network keys (`network_seed`) for that. A wallet that derives keys the standard way is safe. A key imported from outside and used on two networks could have a rotation replayed from one to the other when account, generation and both keys coincide.

    **Already resolved:** the certificate's digest is `chain_domain_hash("XCR.ACCOUNT.KEY_ROTATION.V2", chain, …)`, which binds the network's `ChainDomain`, like every other signed message.
12. **Multisig accounts.** A k-of-n account's address is the hash of its policy key (`xcr-sdk/src/multisig.rs`). Rotating it means changing the policy; the certificate's "outgoing key signed" is then a threshold signature. Not examined further here.

    **Built:** refused. A multisig account (`HybridMultisig` key) can neither change its key nor register an escape key (question 6).
