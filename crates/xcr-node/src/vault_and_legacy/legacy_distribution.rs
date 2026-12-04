// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Legacy distribution: splitting an estate between its allocations, finalizing a claim, the status query and the per-epoch advance.

use super::*;

/// Credits `payout_amount` across `allocations` by exact `share_bps` (`sum == 10,000`), recording
/// stealth UTXOs + announcements for stealth-blinded recipients and Pocket/HeldPayment credits for
/// direct recipients. Preserves `total_live_accounted_bits` to the single micro-credit.
pub fn distribute_amount_to_legacy_allocations(
    tx_anchor: Hash32,
    deceased_owner: Address,
    allocations: &[LegacyAllocation],
    splits: Vec<(Address, Amount)>,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<Vec<(Address, StealthAnnouncement)>> {
    let mut new_announcements = Vec::new();
    let mut direct_pocket_credits: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut held_onboards: Vec<(Hash32, StoredHeldPayment)> = Vec::new();

    for (idx, (alloc, (_dest_addr, share_amt))) in allocations.iter().zip(splits).enumerate() {
        if share_amt.is_zero() {
            continue;
        }
        if alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES {
            new_announcements.push(pay_stealth_share(
                tx_anchor,
                idx,
                alloc,
                share_amt,
                ledger,
                stealth_announcements,
                data_dir,
            )?);
        } else if let Some(cur) = direct_pocket_credits
            .get(&alloc.destination)
            .copied()
            .or_else(|| {
                ledger
                    .pockets
                    .get(&alloc.destination)
                    .map(|p| p.state.balance)
            })
        {
            direct_pocket_credits.insert(alloc.destination, cur.saturating_add(share_amt));
        } else {
            let claim_id = domain_hash(
                "XCR.LEGACY.HELD_PAYOUT.V1",
                &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
            );
            held_onboards.push((
                claim_id,
                StoredHeldPayment {
                    claim_id,
                    sender: deceased_owner,
                    recipient: alloc.destination,
                    amount: share_amt,
                    expiry_unix: u64::MAX,
                    closed: false,
                },
            ));
        }
    }

    let _ = allocations;
    if !direct_pocket_credits.is_empty() {
        let credit_tx = domain_hash("XCR.LEGACY.DIRECT_POCKETS.V1", &[tx_anchor.as_bytes()]);
        ledger.append_nosync(WalRecord::UpsertPriceOrFreeTransfer {
            tx_id: credit_tx,
            oracle_report: None,
            free_slot: None,
            pocket_updates: direct_pocket_credits.into_iter().collect(),
            fee_burned: Amount::ZERO,
        })?;
    }
    for (claim_id, hp) in held_onboards {
        ledger.append_nosync(held_share_record(claim_id, hp))?;
    }

    Ok(new_announcements)
}

/// Pays `share` of an estate into allocation `idx`'s one-time stealth output and announces it.
pub(super) fn pay_stealth_share(
    tx_anchor: Hash32,
    idx: usize,
    alloc: &LegacyAllocation,
    share: Amount,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<(Address, StealthAnnouncement)> {
    let sub_tx = domain_hash(
        "XCR.LEGACY.STEALTH_PAYOUT.V1",
        &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
    );
    ledger.append_nosync(WalRecord::RecordFastFinality {
        tx_id: sub_tx,
        sender: Address::from_bytes([0u8; 32]),
        new_nonce: 0,
        new_balance: Amount::ZERO,
        new_daily_spent: Amount::ZERO,
        day_index: 0,
        recipient_stealth: alloc.destination,
        stealth_amount: share,
        fee_worker: Amount::ZERO,
        fee_burned: Amount::ZERO,
        nullifier: None,
        epoch: xcr_types::EpochId(0),
    })?;
    let ann = (
        alloc.ephemeral_pub,
        alloc.view_tag,
        alloc.kem_ciphertext.clone(),
    );
    stealth_announcements.insert(alloc.destination, ann.clone());
    if let Some(dir) = data_dir {
        append_stealth_announcement(
            dir,
            &alloc.destination,
            &alloc.ephemeral_pub,
            alloc.view_tag,
            &alloc.kem_ciphertext,
        );
    }
    Ok((alloc.destination, ann))
}

/// The record that writes `held` (an estate share waiting for its heir, or taken back) under
/// `tx_id`.
pub(super) fn held_share_record(tx_id: Hash32, held: StoredHeldPayment) -> WalRecord {
    WalRecord::UpsertHeldGiftOrBurn {
        tx_id,
        held_payment: Some(held),
        drop_entry: None,
        auto_onboard_pocket: None,
        asset_supply_update: None,
        asset_updates: Vec::new(),
        pocket_updates: Vec::new(),
        total_burned_delta: Amount::ZERO,
    }
}

pub(super) fn handle_finalize_legacy_distribution(
    rules: &ProtocolRules,
    target_owner: &Address,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    active_epoch: EpochId,
) -> io::Result<VaultLegacyRpcOutcome> {
    let Some(mut st) = ledger.legacy_states.get(target_owner).cloned() else {
        let id = domain_hash("XCR.LEGACY.FINALIZE.V1", &[target_owner.as_bytes()]);
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "no Legacy Split state found for account".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    };
    let Some(policy) = st.policy.clone() else {
        let id = domain_hash("XCR.LEGACY.FINALIZE.V1", &[target_owner.as_bytes()]);
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "account has no active LegacySplitPolicy".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    };

    // Allow both initial finalization (once `grace_epochs` completes) AND late-inflow sweeps if
    // already finalized and new XCR arrived in `target_owner`'s Pocket!
    let pocket_bal = ledger
        .pockets
        .get(target_owner)
        .map_or(Amount::ZERO, |p| p.state.balance);
    let vault_total = ledger.vaults.get(target_owner).map_or(Amount::ZERO, |v| {
        v.pending
            .iter()
            .fold(v.balance, |acc, w| acc.saturating_add(w.amount))
    });
    let total_xcr = pocket_bal.saturating_add(vault_total);

    if st.is_finalized() && total_xcr.is_zero() {
        let id = domain_hash(
            "XCR.LEGACY.FINALIZE.V1",
            &[
                target_owner.as_bytes(),
                &st.finalized_epoch.unwrap_or(0).to_le_bytes(),
            ],
        );
        return Ok((
            receipt(
                ledger,
                true,
                id,
                Amount::ZERO,
                "Legacy Split distribution already finalized".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    }
    if !st.is_finalized() && !st.can_finalize(active_epoch.0) {
        let id = domain_hash("XCR.LEGACY.FINALIZE.V1", &[target_owner.as_bytes()]);
        return Ok((
            receipt(
                ledger,
                false,
                id,
                Amount::ZERO,
                "grace window has not completed yet".to_owned(),
            ),
            false,
            Vec::new(),
        ));
    }

    let first_finalization = !st.is_finalized();

    let dist_tx_id = domain_hash(
        "XCR.LEGACY.FINALIZE_EXEC.V1",
        &[
            target_owner.as_bytes(),
            &active_epoch.0.to_le_bytes(),
            &total_xcr.bits().to_le_bytes(),
        ],
    );

    // 1. Zero out deceased owner's Pocket and Safety Vault (including any queued withdrawals).
    // Both are cleared in one vault record: clearing an owner's own Pocket together with its
    // own vault is not a spend against the Pocket's daily limit (`xcr_storage::pocket_spending`),
    // so an estate larger than one day's limit is still distributed whole.
    if ledger.vaults.contains_key(target_owner) || !pocket_bal.is_zero() {
        let tl = ledger.vaults.get(target_owner).map_or(0, |v| v.timelock_ms);
        let cleared_vault = VaultState::new(Amount::ZERO, tl, 0, Hash32::ZERO);
        let pocket_updates = if ledger.pockets.contains_key(target_owner) {
            vec![(*target_owner, Amount::ZERO)]
        } else {
            Vec::new()
        };
        ledger.append_nosync(WalRecord::UpsertVaultState {
            tx_id: Some(dist_tx_id),
            owner: *target_owner,
            vault: cleared_vault,
            pocket_updates,
            fee_burned: Amount::ZERO,
        })?;
    }
    // Recorded after the record that empties the owner's Pocket, so that record is the first
    // this operation writes: it is the one a seal must have reserved the Pocket for.
    if first_finalization {
        st.finalized_epoch = Some(active_epoch.0);
        ledger.append_nosync(WalRecord::UpsertLegacyState {
            owner: *target_owner,
            state: st.clone(),
        })?;
        // The heirs' claim window opens with the first distribution (#19).
        open_estate_escrow(rules, ledger, target_owner, &policy, active_epoch)?;
    }

    // 2. Distribute 100% of divisible XCR (`Pocket + Safety Vault`) by exact basis points, or,
    // once the heirs' claim window has closed, between the heirs who claimed.
    let mut new_announcements = Vec::new();
    if !total_xcr.is_zero() {
        new_announcements = pay_estate(
            dist_tx_id,
            *target_owner,
            &policy,
            total_xcr,
            ledger,
            stealth_announcements,
            data_dir,
        )?;
    }

    // 3. Distribute 100% of native Token balances (`asset_balances`) by exact basis points.
    let bps_vec: Vec<u16> = policy.allocations.iter().map(|a| a.share_bps).collect();
    let owned_assets: Vec<(Hash32, u64)> = ledger
        .asset_balances
        .iter()
        .filter(|&(&(owner, _), &units)| owner == *target_owner && units > 0)
        .map(|(&(_, asset_id), &units)| (asset_id, units))
        .collect();
    for (asset_id, units) in owned_assets {
        let Some(shares) = split_bits_by_bps(units, &bps_vec) else {
            continue;
        };
        let mut updates_map: BTreeMap<Address, u64> = BTreeMap::from([(*target_owner, 0)]);
        for (alloc, share_units) in policy.allocations.iter().zip(shares) {
            if share_units == 0 {
                continue;
            }
            let cur = updates_map
                .get(&alloc.destination)
                .copied()
                .or_else(|| {
                    ledger
                        .asset_balances
                        .get(&(alloc.destination, asset_id))
                        .copied()
                })
                .unwrap_or(0);
            updates_map.insert(alloc.destination, cur.saturating_add(share_units));
        }
        let balance_updates: Vec<(Address, Hash32, u64)> = updates_map
            .into_iter()
            .map(|(addr, u)| (addr, asset_id, u))
            .collect();
        let tok_tx = domain_hash(
            "XCR.LEGACY.TOKEN_SPLIT.V1",
            &[dist_tx_id.as_bytes(), asset_id.as_bytes()],
        );
        ledger.append_nosync(WalRecord::UpsertToken {
            tx_id: tok_tx,
            asset: None,
            balance_updates,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
    }

    // 4. Transfer indivisible 1-of-1 `Deed`s to `policy.deeds_recipient_index`.
    if first_finalization
        && let Some(deed_recipient) = policy
            .allocations
            .get(policy.deeds_recipient_index as usize)
            .map(|a| a.destination)
    {
        let owned_deeds: Vec<_> = ledger
            .deeds
            .values()
            .filter(|d| d.owner == *target_owner)
            .cloned()
            .collect();
        for mut deed in owned_deeds {
            deed.owner = deed_recipient;
            let deed_tx = domain_hash(
                "XCR.LEGACY.DEED_TRANSFER.V1",
                &[dist_tx_id.as_bytes(), deed.deed_id.as_bytes()],
            );
            ledger.append_nosync(WalRecord::UpsertDeedOrEndorsement {
                tx_id: deed_tx,
                deed: Some(deed),
                endorsement: None,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
    }

    Ok((
        receipt(
            ledger,
            true,
            dist_tx_id,
            total_xcr,
            format!(
                "finalized Legacy Split distribution of {} across {} recipient(s)",
                total_xcr.format_symbolic(),
                policy.allocations.len()
            ),
        ),
        true,
        new_announcements,
    ))
}

/// The status of the asker's own plan. The query must be signed by the owner over
/// `(network, epoch, owner)`, for an epoch within [`LEGACY_STATUS_QUERY_EPOCH_SLACK`] of this
/// node's, so nobody but the owner learns whether a living account has a plan, or how far its
/// countdown has run ("Never Inform While Alive").
pub(super) fn handle_get_own_legacy_status(
    chain: &ChainDomain,
    q: &LegacyStatusQueryWire,
    ledger: &PersistentLedger,
    active_epoch: EpochId,
) -> NodeRpcResponse {
    if q.epoch.0.abs_diff(active_epoch.0) > LEGACY_STATUS_QUERY_EPOCH_SLACK {
        return NodeRpcResponse::Error(format!(
            "Legacy status query for epoch {}, this node is at epoch {}: sign it again",
            q.epoch.0, active_epoch.0
        ));
    }
    let digest = legacy_status_query_digest(chain, &q.owner, q.epoch);
    if !verify_owner_or_guardian_sig(&q.owner, &q.owner_pubkey, false, None, &digest, &q.sig) {
        return NodeRpcResponse::Error(
            "Legacy status is answered only to its owner: invalid signature".to_owned(),
        );
    }
    let owner_addr = q.owner;
    let status = match ledger.legacy_states.get(&owner_addr) {
        Some(st) => LegacyOwnerStatusWire {
            owner: owner_addr,
            has_policy: st.policy.is_some(),
            recipient_count: st.policy.as_ref().map_or(0, |p| p.allocations.len() as u8),
            inactivity_epochs: st.policy.as_ref().map_or(0, |p| p.inactivity_epochs),
            grace_epochs: st.policy.as_ref().map_or(0, |p| p.grace_epochs),
            last_active_epoch: st.last_active_epoch,
            claim_started_epoch: st.claim_started_epoch,
            finalized_epoch: st.finalized_epoch,
            active_epoch: active_epoch.0,
        },
        None => LegacyOwnerStatusWire {
            owner: owner_addr,
            active_epoch: active_epoch.0,
            ..LegacyOwnerStatusWire::default()
        },
    };
    NodeRpcResponse::LegacyOwnerStatus(status)
}

/// A page of finalized plans from `start_index`. Strict "Never Inform While Alive" rule: only
/// plans with `finalized_epoch.is_some()` are ever listed.
pub(super) fn handle_get_finalized_legacies(
    start_index: u32,
    ledger: &PersistentLedger,
) -> NodeRpcResponse {
    let finalized = ledger.finalized_legacies();
    let total_finalized = finalized.len().min(u32::MAX as usize) as u32;
    let start = (start_index as usize).min(finalized.len());
    let entries = finalized_legacy_page(finalized.into_iter().skip(start).filter_map(|st| {
        let (Some(fin_ep), Some(pol)) = (st.finalized_epoch, &st.policy) else {
            return None;
        };
        Some(FinalizedLegacyEntryWire {
            deceased_owner: pol.owner,
            finalized_epoch: fin_ep,
            pool_owner_commitment: pol.pool_owner_commitment,
            allocations: pol.allocations.clone(),
        })
    }));
    NodeRpcResponse::FinalizedLegacyPage {
        total_finalized,
        start_index: start as u32,
        entries,
    }
}

/// One page of finalized legacies, taken from the front of `entries`: at most
/// [`MAX_FINALIZED_LEGACY_PAGE`] of them and at most [`MAX_FINALIZED_LEGACY_PAGE_BYTES`], so
/// the reply always fits one packet. A page always holds its first entry, so a reader that
/// asks again from where the page ended always moves forward.
pub(super) fn finalized_legacy_page(
    entries: impl Iterator<Item = FinalizedLegacyEntryWire>,
) -> Vec<FinalizedLegacyEntryWire> {
    let mut page = Vec::new();
    let mut used = 0usize;
    for entry in entries.take(MAX_FINALIZED_LEGACY_PAGE) {
        used += entry.wire_len();
        if !page.is_empty() && used > MAX_FINALIZED_LEGACY_PAGE_BYTES {
            break;
        }
        page.push(entry);
    }
    page
}

/// Whether `owner` holds XCR in its Pocket or Safety Vault.
fn holds_xcr(ledger: &PersistentLedger, owner: &Address) -> bool {
    ledger
        .pockets
        .get(owner)
        .is_some_and(|p| !p.state.balance.is_zero())
        || ledger
            .vaults
            .get(owner)
            .is_some_and(|v| !v.balance.is_zero() || v.pending.iter().any(|w| !w.amount.is_zero()))
}

/// The owners whose estates the seal opening `next_epoch` pays out: plans whose grace window
/// has ended, and finalized estates that have received XCR since. A seal pays an estate out
/// only if it reserves the owner's Pocket (see [`advance_legacy_policies_at_epoch`]), so the
/// proposer reserves the Pockets of these owners.
pub fn estates_due_at(ledger: &PersistentLedger, next_epoch: EpochId) -> Vec<Address> {
    ledger
        .legacy_states
        .iter()
        .filter(|(owner, st)| {
            st.can_finalize(next_epoch.0)
                || (st.is_finalized() && st.policy.is_some() && holds_xcr(ledger, owner))
        })
        .map(|(&owner, _)| owner)
        .collect()
}

/// Deterministically advances due `StoredLegacyState` timers at epoch boundary `next_epoch`.
///
/// Called inside `apply_epoch_seal` on every peer so that even if an owner left 100% to charities,
/// foundations, or friends who had zero prior knowledge of the plan, the grace window begins and
/// finalizes automatically once `inactivity_epochs + grace_epochs` elapses!
///
/// Paying an estate out empties the owner's Pocket, so it is a spend like a seal's operations,
/// and payments are not ordered by seals: a payment from that Pocket final at the same moment
/// would be applied before the payout on some nodes and after it on others, and they would
/// pay the heirs different sums. An estate is therefore paid out only by a seal that reserves
/// the owner's Pocket (`reserved`, CONSENSUS_PONC §4.2.2): every node then applies exactly the
/// payments the seal counted before it, and none that could race it. An owner without a
/// Pocket has nothing a payment could take. A due estate the seal did not reserve waits for a
/// later seal, on every node alike.
///
/// `rules` are those of the seal; under them a first distribution opens the heirs' claim
/// window, and every due window closes here ([`close_due_estate_windows`]).
pub fn advance_legacy_policies_at_epoch(
    chain: &ChainDomain,
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    next_epoch: EpochId,
    reserved: &BTreeSet<Address>,
) -> io::Result<()> {
    let due_claims: Vec<Address> = ledger
        .legacy_states
        .iter()
        .filter(|(_, st)| st.can_start_claim(next_epoch.0))
        .map(|(&owner, _)| owner)
        .collect();
    for owner in due_claims {
        let _ = handle_begin_legacy_claim(&owner, ledger, next_epoch)?;
    }

    // Due finalizations, and finalized estates that have received XCR since: what reaches a
    // finalized account is paid out to the plan's recipients at the next seal. (Anyone could
    // once ask for either with an unsigned, free RPC; the seal now does both on every node.)
    let due_finalizations: Vec<Address> = estates_due_at(ledger, next_epoch)
        .into_iter()
        .filter(|owner| reserved.contains(owner) || !ledger.pockets.contains_key(owner))
        .collect();
    for owner in due_finalizations {
        let _ = handle_finalize_legacy_distribution(
            rules,
            &owner,
            ledger,
            stealth_announcements,
            data_dir,
            next_epoch,
        )?;
    }
    close_due_estate_windows(chain, ledger, stealth_announcements, data_dir, next_epoch)
}
