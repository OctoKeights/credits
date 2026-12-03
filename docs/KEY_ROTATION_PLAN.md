# Key rotation: what the node must change

**Status.** The rule is written and tested (`crates/xcr-contracts/src/key_rotation.rs`, specified in [FORMAL_SPECIFICATION.md](FORMAL_SPECIFICATION.md) §8.5). Nothing in `xcr-node` or `xcr-storage` calls it. This document lists every place that today decides "may this key act for this address", so the change can be made without missing one, and the design problems found while listing them. Line numbers are against commit `79e6005`.

A missed place is a back door: after an account rotates away from a stolen key, any handler that still accepts "the key hashes to the address" still accepts the stolen key.

## 1. The rule in one paragraph

The ledger keeps `KeyRecord { generation, active_pubkey, escape_root }` for an account that has rotated or registered an escape root. Every handler replaces its hash comparison with `authorised_spend_key(account, key_record, presented_pubkey)`: true iff there is no record and the key hashes to the account, or there is a record and the key is its active key. `verify_account_sig(account, key_record, pubkey, digest, sig)` is that predicate plus the signature check, a drop-in for the `verify_*_sig(pubkey, actor, digest, sig)` helpers below. `check_key_rotation` gives the record to store when a `KeyRotationCert` runs in a seal.

## 2. Inventory: where a key is matched to an address today

### 2.1 The helpers in `xcr-contracts` that hide the comparison

Each of these is `pubkey.to_address() == actor && pubkey.verify(digest, sig)`. They are stateless and are also called by wallets, so they cannot simply start reading the ledger: each needs a twin that takes `Option<&KeyRecord>` (or the handlers call `verify_account_sig` directly), and the stateless form stays for wallets (§4, problem 1).

| File:line | Function |
| :--- | :--- |
| `xcr-contracts/src/keys.rs:52` | `verify_pocket_sig` |
| `xcr-contracts/src/lanes_and_bundles.rs:245` (line 460 on this branch) | `verify_bundle_or_lane_sig` |
| `xcr-contracts/src/held_payments_and_drops.rs:286` | `verify_gift_or_burn_sig` |
| `xcr-contracts/src/polls_and_deposit_filter.rs:183` | `verify_gov_or_shield_sig` |
| `xcr-contracts/src/free_transfers.rs:61` | `verify_free_transfer_sig` |
| `xcr-contracts/src/deeds_and_endorsements.rs:179` | `verify_deed_or_endorsement_sig` |
| `xcr-contracts/src/onchain_names.rs:135` | `verify_handle_sig` |
| `xcr-contracts/src/price_feeds.rs:145` | `verify_price_sig` |
| `xcr-contracts/src/liquidity_pools.rs:144` | `verify_pool_sig` |
| `xcr-contracts/src/legacy_and_vault.rs:344` | `verify_owner_or_guardian_sig` (the owner branch; the guardian branch compares a WOTS+ root, §3) |
| `xcr-contracts/src/offline_allowance.rs:161` | `verify_owner_sig` (used by `verify_allowance_open`:157 and `OfflinePayment::verify_signature`:215) |
| `xcr-contracts/src/checks.rs:97` | `DigitalCheck::verify` (drawer key; reached through `from_bytes`:158) |
| `xcr-contracts/src/order_book.rs:117` | `LimitOrder::verify` (maker key) |
| `xcr-contracts/src/tokens.rs:92` | `TokenIssue::verify` (issuer key) |
| `xcr-contracts/src/limited_keys.rs:129` | `LimitedKeyGrant::verify_grant` (owner key; reached through `from_bytes`:247) |
| `xcr-contracts/src/htlc_offers.rs:183` | `AtomicSwapOffer::verify` (maker key; reached through `from_bytes`:275) |
| `xcr-sdk/src/guardian_keys.rs:247` | `verify_guardian_registration_sig` (in `xcr-sdk`, called by the node) |
| `xcr-sdk/src/family_pockets.rs:250` | `verify_limited_key_adjust_sig` (in `xcr-sdk`, called by the node) |

Added on this branch, to move to the predicate with the rest: `restricted_keys.rs` `verify_trade_key_bind`, `cancel_copilot.rs` `SignedCopilotRegistration::verify`.

### 2.2 `xcr-node/src/contracts.rs`

| Line | Function | What is compared |
| :--- | :--- | :--- |
| 349 | `handle_lock_htlc` | `sender_pubkey.to_address() != *sender` |
| 606 | `handle_open_pay_channel` | `payer_pubkey.to_address() != *payer`; the key is then stored on the channel (§3) |
| 743 | `handle_close_pay_channel` | voucher signature against the stored `ch.payer_pubkey` (no hash comparison; §3) |
| 858, 879 | `handle_cash_or_cancel_check` | `DigitalCheck::from_bytes` (drawer key hashes to drawer); cancel: `actor_pubkey.to_address() != chk.drawer` |
| 913 | `handle_cash_or_cancel_check` | cash: `actor_pubkey.to_address() != chk.payee` |
| 1012 | `handle_post_swap_offer` | `AtomicSwapOffer::from_bytes` (maker key hashes to maker) |
| 1097 | `handle_lock_script_vault` | `depositor_pubkey.to_address() != *depositor` |
| 1351 | `handle_execute_limited_key` | `LimitedKeyGrant::from_bytes` (owner key hashes to owner, and the owner key is inside the grant id) |
| 1387 | `handle_execute_limited_key` | revoke: `actor_pubkey.to_address() != grant.owner` |
| 1453 | `handle_execute_limited_key` | spend: `*actor_pubkey != grant.session_pubkey` (a delegated key, not an account key; unaffected) |
| 1507 | `handle_execute_limited_key` | fee sponsor: `sp_pk.to_address() != *sp_addr` |
| 1649 | `handle_issue_token` | `TokenIssue::verify` |
| 1730 | `handle_send_token` | `sender_pubkey.to_address() != *sender` |
| 1834 | `handle_create_group_pledge` | `creator_pubkey.to_address() != *creator` |
| 1927 | `handle_join_group_pledge` | `backer_pubkey.to_address() != *backer` |

No account key is checked by `handle_claim_htlc`, `handle_refund_htlc` (a preimage or the expiry decides), `handle_spend_script_vault` (the script's witness decides) or `handle_finalize_group_pledge`.

### 2.3 `xcr-node/src/exchange_and_polls.rs`

| Line | Function | Helper |
| :--- | :--- | :--- |
| 470 | `handle_place_order` | `LimitOrder::verify` |
| 627 | `handle_cancel_order` | `verify_bundle_or_lane_sig` |
| 713 | `handle_converting_payment` | `verify_bundle_or_lane_sig` |
| 848 | `handle_token_fee_transfer` | `verify_bundle_or_lane_sig` |
| 968, 989 | `handle_register_or_transfer_handle` | `verify_handle_sig`; line 1015 stores `owner_pubkey` on the handle (§3) |
| 1134 | `handle_parallel_lane_pay` | `verify_bundle_or_lane_sig` |
| 1347 | `handle_execute_bundle` | `verify_bundle_or_lane_sig` |
| 1559, 1578 | `handle_issue_or_transfer_deed` | `verify_deed_or_endorsement_sig` |
| 1672, 1714 | `handle_issue_or_revoke_endorsement` | `verify_deed_or_endorsement_sig` |
| 1816, 1861, 1898 | `handle_poll_action` | `verify_gov_or_shield_sig` |
| 1973 | `handle_set_deposit_filter` | `verify_gov_or_shield_sig` |

### 2.4 `xcr-node/src/pools_and_onboarding.rs`

| Line | Function | Helper or comparison |
| :--- | :--- | :--- |
| 204 | `handle_pool_liquidity` | `verify_pool_sig` |
| 408 | `handle_best_price_swap` | `verify_pool_sig` |
| 739 | `handle_submit_price_report` | `verify_price_sig` |
| 863 | `handle_local_currency_payment` | `verify_price_sig` |
| 976 | `handle_free_transfer` | `verify_free_transfer_sig` |
| 1093 | `handle_create_held_payment` | `verify_gift_or_burn_sig` |
| 1175 | `handle_claim_or_reclaim_held_payment` | `verify_gift_or_burn_sig` |
| 1285 | `handle_create_drop` | `verify_gift_or_burn_sig` |
| 1373 | `handle_claim_or_reclaim_drop` | `actor_pubkey.to_address() != *actor` |
| 1496, 1497 | `handle_burn_with_receipt` | `verify_gift_or_burn_sig` (two accepted forms) |
| 1640–1642 | `handle_bind_or_use_restricted_key` | bind: `actor_pubkey.to_address() != *owner` with `verify_restricted_key_sig` |
| 1693–1716 | `handle_bind_or_use_restricted_key` | use: the delegate is looked up by `actor_pubkey.to_address()` in `role_proxies` and compared with the bound key (a delegated key; unaffected, but see §3) |

### 2.5 Other `xcr-node` files

| File:line | Function | What is compared |
| :--- | :--- | :--- |
| `cancellable_sends.rs:135` | `create` | `verify_gift_or_burn_sig` |
| `cancellable_sends.rs:236` | `cancel` | `verify_gift_or_burn_sig` |
| `vault_and_legacy.rs:196` | `handle_vault_deposit` | `verify_owner_or_guardian_sig` (owner) |
| `vault_and_legacy.rs:362` | `handle_vault_queue_withdrawal` | `verify_owner_or_guardian_sig` (owner) |
| `vault_and_legacy.rs:507` | `handle_vault_emergency_cancel` | `verify_owner_or_guardian_sig` (owner or guardian root) |
| `vault_and_legacy.rs:707` | `handle_set_legacy_policy` | `verify_owner_or_guardian_sig` (owner) |
| `vault_and_legacy.rs:865` | `handle_heartbeat_ping` | `verify_owner_or_guardian_sig` (owner) |
| `vault_and_legacy.rs:1024` | `handle_cancel_legacy_claim` | `verify_owner_or_guardian_sig` (owner or guardian root) |
| `guardian_and_family.rs:128` | `register_guardian_key` | `verify_guardian_registration_sig` |
| `guardian_and_family.rs:190` | `adjust_limited_key` | `verify_limited_key_adjust_sig` |
| `offline_allowance.rs:156` | `open` | `verify_allowance_open`; line 150/198 store `owner_pubkey` on the allowance (§3) |
| `offline_allowance.rs:266` | `claim` | `OfflinePayment::verify_signature` and `p.terms.owner_pubkey != a.owner_pubkey` |
| `offline_allowance.rs:313` | `claim` | `recipient_pubkey ... to_address() == p.recipient` (opens the recipient's Pocket with that key) |
| `pq_pool.rs:221` | `apply_pool_tx` | `verify_pocket_sig` on a deposit |
| `account_ops.rs:119` | `register_pocket` | `public_key.to_address() != address` (opening a Pocket: stays as it is, an address is still born from its first key) |
| `account_ops.rs:184` | `apply_verified_stealth_claim` | `claimant_pubkey.to_address() != claimant_pocket` |
| `mesh_node.rs:684–698` | `SenderKey::of` | **the payment path**: a `FastTransfer` is checked against `ledger.pockets[from].public_key` and `ledger.key_bundles[from]`, copied for a worker thread. The comment says "An address is the hash of its key, so neither changes while the check runs", which rotation makes false |
| `mesh_node.rs:7012` | `check_fast_transfer_signature` | `verify_account_spend` with that copied key |
| `mesh_node.rs:4182` | `on_sync_chunk_response` | **state sync**: refuses a peer's whole state if any Pocket has `public_key.to_address() != addr`. A node catching up would refuse every honest peer once one account has rotated |

Not account keys, and not affected: miner and validator identity (`mesh_node.rs` 3994, 4341, 5080, 5878, 6013, 6308: a share's author is the hash of the node key that signed it) and reward keys (5840, 5854, 6489: the reward address is the hash of the reward key; see problem 6).

### 2.6 `xcr-storage`

| File:line | Function | What it assumes |
| :--- | :--- | :--- |
| `records.rs:11` / `wal_record.rs:79` | `StoredPocket`, `WalRecord::UpsertPocket` | a Pocket stores its `public_key`; nothing lets it change |
| `ledger.rs:448` | `spenders_of` | treats an `UpsertPocket` whose `public_key` equals the held one and only raises the balance as a credit; a record that changed the key counts as spending, which is right, but the seal must then reserve the Pocket (`CONSENSUS_PONC.md` §4.2.2 already refuses a record that would "change how such a Pocket may spend") |
| `ledger_apply.rs:149–152`, `ledger_queries.rs:76–88` | `PublishKeyBundle`, `key_bundle_fits`, `key_bundle_matches` | one key bundle per address, recorded once (`or_insert`), and only if it hashes to the Pocket's key. After a rotation the old bundle must be replaced by the new key's |
| `ledger_apply.rs:826` | `apply_in_memory` (`UpsertRestrictedKey`) | restricted keys are stored under `(owner, proxy_pubkey.to_address())` |
| `archival.rs:546` | `revive_archived_pocket` | refuses a leaf with `public_key.to_address() != address` |
| `archival.rs:490–495`, `676` | `archive_pockets`, `apply_archive_mem` | an archived leaf carries the Pocket's `public_key`; a revived Pocket gets the leaf's key |
| `state_leaves.rs:365` | `pocket_leaf_hash` | the Pocket's state leaf commits to address, balance and nonce, **not** to the key. The key record needs its own leaf in the state root, or two nodes could disagree about who may spend and still agree on the root |

## 3. What else hangs off an account's key, and what rotation should do to it

| Thing | Where the key is | Should rotation change it? | Why |
| :--- | :--- | :--- | :--- |
| **Payments (`FastTransfer`)** | `StoredPocket.public_key`, `key_bundles` | **Yes, at once.** | This is the point of rotating. The old key's payments must be refused from the seal that runs the rotation. A payment signed with the old key and not yet final is dropped. |
| **Pre-signed instruments signed by the old key** (lane payments and subscription schedules, checks, limit orders not yet placed, bundles) | Verified when they are sent | **Yes: they stop working.** | If the old key was stolen, the thief may have pre-signed anything. The owner signs again with the new key. A subscription must be handed over again. |
| **Open pay channels** | `StoredPayChannel.payer_pubkey` (`records.rs:34`), set at open | **No.** | A voucher is checked against the key stored on the channel. The payee holds vouchers signed by that key and must be able to close with them. The cost: a thief with the old key can sign vouchers on channels the owner already opened, up to each deposit, and only to each channel's own payee. An owner rotating after a theft should expect open channels to be spent. |
| **Offline allowances** | `StoredOfflineAllowance.owner_pubkey` (`offline_allowances.rs:52`), compared at claim | **No.** | Same reasoning: payments already handed over offline must stay claimable; the allowance bounds the loss. |
| **Limited keys (family, app, agent)** | The owner's key is inside the grant (`LimitedKeyGrant.owner_pubkey`, part of the grant id). The grant is not stored: it is presented with every spend and re-checked (`contracts.rs:1351`, `limited_keys.rs:129`) | **Yes: grants signed by the old key stop working**, once that check uses the predicate. The owner issues new grants with the new key. | Keeping old grants alive would mean accepting the old key's signature for ever, including on grants a thief issued before the rotation, and nobody can list those because grants are not on the ledger until first used. The cost is that a child's or an app's key stops working at the rotation until the owner re-issues it; the wallet should do that in the same step. Left as it is today, the check is wrong in both directions after a rotation: it accepts grants signed by the first key and refuses grants signed by the new one. |
| **Restricted keys (poll, trade)** | `role_proxies[(owner, hash(proxy key))]` | **No.** | They are separate keys with their own limits. Binding and revoking move to the new key. Same caveat: a thief may have bound one before the rotation; the wallet should list and revoke. |
| **Co-pilot** | `CopilotRecord` (this branch) | **No.** | A separate person's key. Registering moves to the new key. |
| **Vault guardian key** | `StoredGuardianKey` (WOTS+ root, with its own 7-day rotation delay, `vault_and_legacy.rs:67`) | **No.** | It exists to outlive a stolen account key. Registering a new one moves to the new account key and keeps its delay. |
| **Savings Vault** | Owner-signed operations; `pq_guardian_root` copied at deposit | **Owner operations move to the new key.** Queued withdrawals stay queued. | A thief who queued a withdrawal before the rotation is stopped by the emergency cancel, as today. |
| **Legacy (inheritance) plans** | Owner-signed policy and heartbeat | **Move to the new key; the plan stays.** | The plan is about the account, not the key. A rotation should count as a sign of life (it is the owner acting). |
| **`@name.xcr` handles** | `StoredOnchainHandle.owner_pubkey` (`records.rs:117`), committed in the state root (`state_leaves.rs:114`); a resolver is given the owner's address and stealth address, not the key | **The stored key should be rewritten by the rotation, or no longer stored.** Transfers and renewals move to the new key. | Nothing reads the stored key to authorise today (`verify_handle_sig` takes the key from the request), but a field in the state root that names a key the account has left invites a later check against it. The stealth address a handle resolves to is the part that matters after a theft: see the next row. |
| **Stealth meta-address** | Derived from the wallet seed (`XCR.WALLET.STEALTH_KEY.V1`), not from the account key | **Rotation does not and cannot change it; the wallet must publish a new one.** | If the seed was stolen, the thief still holds the stealth keys: they can find and claim every payment sent to the old meta-address, into any Pocket. Rotating the account key protects the Pocket's balance only. After a theft the owner must also publish a new meta-address (and update the handle), and payers who use the old one are still exposed. |
| **Cancellable sends in flight** | Cancel checked against the sender's key at cancel time | **Move to the new key.** | Only the current owner should be able to cancel. |
| **Deeds, endorsements, tokens issued** | Owned by address | **No.** | They belong to the address. |
| **Mining rewards** | The reward address is the hash of the reward key | **No change to crediting.** | Rewards are credits. See problem 6 for the one trap. |

## 4. Design problems found

1. **Anything that checks "the key hashes to the address" without the ledger breaks or lies after a rotation.** The stateless `verify()` methods in §2.1 are used by wallets and merchants before or without the chain: a merchant checking a `DigitalCheck`, a counterparty checking an `AtomicSwapOffer`, `LimitedKeyGrant::verify_grant`, `OfflinePayment::verify_signature` (offline by design), ownership proofs (`xcr-sdk/src/ownership.rs:153`), cold signing (`xcr-sdk/src/cold_sign.rs:229, 389`). After a rotation they (a) refuse instruments honestly signed by the new key, and (b) still accept instruments signed by the old key, which the chain will refuse. (b) matters most offline: a thief with a rotated-away key can still hand a merchant an offline payment or a check that verifies on the merchant's device. A stateless check can only be made right by giving the verifier the account's `KeyRecord` with a proof against a state root it trusts. That needs the record to be a leaf of the state root and `MobileLightClient` to carry inclusion proofs for it (`xcr-sdk/src/light_client.rs:100` verifies balance and nonce only). Until then, stateless verifiers must say "valid if the account has not rotated".
2. **State sync refuses rotated accounts** (`mesh_node.rs:4182`). It must check each synced Pocket through the key record instead, and the record must be part of what is synced and of the state root (`state_leaves.rs:365` does not cover the key at all today).
3. **The payment path copies the key out of the ledger** (`mesh_node.rs:684`) on the assumption that it never changes. A rotation is a contract operation that runs at a seal, so it must be listed among the seal's reserved Pockets (§4.2.2) so that no payment signed by the old key is voted on across the rotation, and votes already given for old-key payments at or after the reserved number must not be completed.
4. **Archiving loses the rotation unless the record goes with the Pocket.** `archive_pockets` stores the Pocket's key in the leaf and `revive_archived_pocket` requires that key to hash to the address (`archival.rs:546`). A rotated account could not be revived at all; and if the key record were dropped at archiving, the revived Pocket would answer to its first key again. The archived leaf must carry the `KeyRecord` (generation, active key, escape root).
5. **One key bundle per address, recorded once** (`ledger_apply.rs:151`, `ledger_queries.rs:76`). The first hybrid payment publishes the 5 kB bundle and later ones rely on it. A rotation must remove the old bundle so the new key can publish its own; otherwise the new key's first payment is checked against the old bundle.
6. **A Pocket created later under the first key.** Rewards (`mesh_node.rs:6489`), offline claims (`offline_allowance.rs:313`) and Pocket registration (`account_ops.rs:119`) create a Pocket from a key when the address has none. If a rotated account's Pocket ever stops existing while its key record is gone too (archiving, problem 4), any of these would re-create it under the first key. The key record must outlive the Pocket.
7. **In the scenario the escape root exists for, the ordinary rotation path is the attack.** If hybrid signatures can be forged, a forger makes a routine certificate (outgoing-key signature and proof of possession both forged) before the owner uses the escape key. The escape root only helps if the network can switch routine rotation off (a rule-table flag that makes `RotationAuth::OutgoingSpendKey` invalid from an epoch on), or if owners can opt into "escape-signed rotations only". Neither exists. The pure rule is ready for it: the handler would refuse the `OutgoingSpendKey` form when the flag is set.
8. **The escape root is set once** in the rule as written (`check_escape_root_registration`). The reason is problem 7: if the ordinary key could replace the root, a forger would replace it first. The cost: a lost or leaked escape key can never be replaced, and FORS is a few-time signature (each use reveals 32 of 8,192 secrets; forging stays out of reach for a handful of uses but not for hundreds). If replacement is wanted it must be signed by the *current escape key*, and the record should then count escape signatures. This needs a decision before genesis.
9. **The escape key comes from the same seed as the account key** (`escape_keypair`). It protects against broken algorithms, not against a stolen seed. For a stolen seed the only protection is rotating first, to a key from a new seed; the thief can do the same, and whoever's certificate reaches a seal first keeps the account. Rotation is not a recovery mechanism against a thief who is watching.
10. **`effective_epoch` names a window, not a moment.** `KeyRotationCert` has one epoch field and the rule applies the rotation in the seal that runs it, within `[effective_epoch - max_future, effective_epoch + max_age]`. A rotation scheduled for a later date is not supported; it would need a pending record like the guardian key's.
11. **Certificates do not name the network.** Other signed messages rely on per-network keys (`network_seed`) for that. A wallet that derives keys the standard way is safe. A key imported from outside and used on two networks could have a rotation replayed from one to the other when account, generation and both keys coincide.
12. **Multisig accounts.** A k-of-n account's address is the hash of its policy key (`xcr-sdk/src/multisig.rs:80`). Rotating it means changing the policy; the certificate's "outgoing key signed" is then a threshold signature. Not examined further here.
