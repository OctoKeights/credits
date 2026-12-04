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

//! Heirs' claim windows (`docs/LONG_TERM_SUSTAINABILITY.md` #19): paying an estate through its
//! [`CascadingEstateEscrow`], and closing the window at the seal, when what was paid to heirs who
//! never claimed goes to those who did.
//!
//! While an estate's window is open, each heir's share waits where only that heir can take it:
//! - an heir named by a one-time stealth address finds it in that stealth output, as before;
//! - any other heir gets a held payment from the estate ([`heir_escrow_claim_id`], wave 0) that
//!   later payouts top up until the heir claims it, even if the heir already has a Pocket. After
//!   that, later payouts go to the next wave. No payout writes a Pocket's balance, so none can
//!   race a payment from it.
//!
//! Taking it is the heir's proof of life, and the ledger keeps it for good: the stealth claim's
//! first nullifier, or the claim of the first wave ([`held_payment_claim_digest`]). When the
//! window closes, the seal takes back from each heir who never claimed what the estate paid
//! them (only that: a stranger's payment into the same stealth output stays there), and splits
//! it between the heirs who did, pro rata to their shares. Everything the estate receives after
//! that goes to them alone. If nobody claimed, nothing moves and every share stays claimable.

use super::*;
use xcr_contracts::held_payments_and_drops::held_payment_claim_digest;
pub use xcr_contracts::legacy_and_vault::heir_escrow_claim_id;
use xcr_storage::CascadingEstateEscrow;
use xcr_types::LegacySplitPolicy;

fn is_stealth(alloc: &LegacyAllocation) -> bool {
    alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
}

/// Whether heir `idx` of `owner`'s plan has taken what the estate paid them.
fn heir_has_claimed(
    chain: &ChainDomain,
    ledger: &PersistentLedger,
    owner: &Address,
    idx: usize,
    alloc: &LegacyAllocation,
) -> bool {
    let proof = if is_stealth(alloc) {
        domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[alloc.destination.as_bytes()])
    } else {
        held_payment_claim_digest(
            chain,
            &heir_escrow_claim_id(owner, idx, 0),
            &alloc.destination,
        )
    };
    ledger.spent_nullifiers.contains(&proof)
}

/// Opens the heirs' claim window of `owner`'s estate, first distributed at `epoch`, if the rules
/// have one and it has none yet.
pub(super) fn open_estate_escrow(
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    owner: &Address,
    policy: &LegacySplitPolicy,
    epoch: EpochId,
) -> io::Result<()> {
    if rules.heir_claim_window_epochs == 0 || ledger.estate_escrows.contains_key(owner) {
        return Ok(());
    }
    let shares = policy.allocations.iter().map(|a| a.share_bps).collect();
    if let Some(escrow) =
        CascadingEstateEscrow::new(epoch.0, rules.heir_claim_window_epochs, shares)
    {
        ledger.append_nosync(WalRecord::UpsertEstateEscrow {
            owner: *owner,
            escrow,
        })?;
    }
    Ok(())
}

/// Pays `amount` of `owner`'s estate to the heirs of `policy`. An estate without a claim window
/// pays as it always has ([`distribute_amount_to_legacy_allocations`]). One with a window pays
/// each heir's share where only that heir can take it while the window is open, and after it
/// has closed pays only the heirs who claimed, pro rata (all heirs, if nobody did).
#[allow(clippy::too_many_arguments)]
pub fn pay_estate(
    tx_anchor: Hash32,
    owner: Address,
    policy: &LegacySplitPolicy,
    amount: Amount,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
) -> io::Result<Vec<(Address, StealthAnnouncement)>> {
    let Some(mut escrow) = ledger.estate_escrows.get(&owner).cloned() else {
        let Some(splits) = policy.split_amount(amount) else {
            return Ok(Vec::new());
        };
        return distribute_amount_to_legacy_allocations(
            tx_anchor,
            owner,
            &policy.allocations,
            splits,
            ledger,
            stealth_announcements,
            data_dir,
        );
    };
    let survivors = if escrow.cascaded {
        escrow.survivor_split(amount)
    } else {
        None
    };
    let shares: Vec<Amount> = match survivors {
        Some(shares) => shares,
        None => match policy.split_amount(amount) {
            Some(splits) => splits.into_iter().map(|(_, a)| a).collect(),
            None => return Ok(Vec::new()),
        },
    };
    let before = escrow.clone();
    let mut new_announcements = Vec::new();
    for (idx, (alloc, share)) in policy.allocations.iter().zip(shares).enumerate() {
        if share.is_zero() {
            continue;
        }
        if is_stealth(alloc) {
            new_announcements.push(pay_stealth_share(
                tx_anchor,
                idx,
                alloc,
                share,
                ledger,
                stealth_announcements,
                data_dir,
            )?);
            escrow.record_stealth_payment(idx, share.bits());
            continue;
        }
        // The first wave the heir has not claimed: topped up if it waits, else made.
        let mut wave = 0u32;
        let record = loop {
            let id = heir_escrow_claim_id(&owner, idx, wave);
            if let Some(mut held) = ledger.held_payments.get(&id).filter(|h| !h.closed).cloned() {
                held.amount = held.amount.saturating_add(share);
                break held_share_record(
                    domain_hash(
                        "XCR.LEGACY.HEIR_ESCROW_TOPUP.V1",
                        &[tx_anchor.as_bytes(), &(idx as u32).to_le_bytes()],
                    ),
                    held,
                );
            }
            // A wave's id is spent by the record that made it, so a spent id is a wave that
            // existed and has been claimed (or taken back at the close).
            if !ledger.spent_nullifiers.contains(&id) {
                break held_share_record(
                    id,
                    StoredHeldPayment {
                        claim_id: id,
                        sender: owner,
                        recipient: alloc.destination,
                        amount: share,
                        expiry_unix: u64::MAX,
                        closed: false,
                    },
                );
            }
            wave += 1;
        };
        ledger.append_nosync(record)?;
    }
    if escrow != before {
        ledger.append_nosync(WalRecord::UpsertEstateEscrow { owner, escrow })?;
    }
    Ok(new_announcements)
}

/// Closes every heirs' claim window due at `epoch`: takes back what the estate paid each heir who
/// never claimed and pays it to those who did, pro rata to their shares. Run at every seal, after
/// the seal's operations, so a claim in the same seal counts.
pub fn close_due_estate_windows(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    epoch: EpochId,
) -> io::Result<()> {
    let due: Vec<Address> = ledger
        .estate_escrows
        .iter()
        .filter(|(_, e)| e.is_due(epoch.0))
        .map(|(&owner, _)| owner)
        .collect();
    for owner in due {
        let mut escrow = ledger.estate_escrows[&owner].clone();
        let Some(policy) = ledger
            .legacy_states
            .get(&owner)
            .and_then(|st| st.policy.clone())
            .filter(|p| p.allocations.len() == escrow.shares_bps.len())
        else {
            let nobody = vec![false; escrow.shares_bps.len()];
            escrow.close_window(epoch.0, &nobody);
            ledger.append_nosync(WalRecord::UpsertEstateEscrow { owner, escrow })?;
            continue;
        };
        let claimed: Vec<bool> = policy
            .allocations
            .iter()
            .enumerate()
            .map(|(idx, alloc)| heir_has_claimed(chain, ledger, &owner, idx, alloc))
            .collect();
        escrow.close_window(epoch.0, &claimed);
        let anyone_claimed = claimed.iter().any(|&c| c);
        let mut unclaimed = Amount::ZERO;
        if anyone_claimed {
            for (idx, alloc) in policy.allocations.iter().enumerate() {
                if claimed[idx] {
                    continue;
                }
                let taken = take_back_unclaimed_share(
                    &owner,
                    idx,
                    alloc,
                    escrow.stealth_paid_bits[idx],
                    ledger,
                    stealth_announcements,
                )?;
                unclaimed = unclaimed.saturating_add(taken);
            }
        }
        ledger.append_nosync(WalRecord::UpsertEstateEscrow { owner, escrow })?;
        if !unclaimed.is_zero() {
            let anchor = domain_hash("XCR.LEGACY.CASCADE.V1", &[owner.as_bytes()]);
            pay_estate(
                anchor,
                owner,
                &policy,
                unclaimed,
                ledger,
                stealth_announcements,
                data_dir,
            )?;
        }
    }
    Ok(())
}

/// Takes back what `owner`'s estate paid heir `idx`, who never claimed it, and returns how much.
fn take_back_unclaimed_share(
    owner: &Address,
    idx: usize,
    alloc: &LegacyAllocation,
    stealth_paid_bits: u64,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
) -> io::Result<Amount> {
    let tx_id = domain_hash(
        "XCR.LEGACY.CASCADE_TAKE_BACK.V1",
        &[owner.as_bytes(), &(idx as u32).to_le_bytes()],
    );
    if is_stealth(alloc) {
        let held = ledger
            .stealth_utxos
            .get(&alloc.destination)
            .copied()
            .unwrap_or(Amount::ZERO);
        let taken = Amount::from_bits(stealth_paid_bits.min(held.bits()));
        if taken.is_zero() {
            return Ok(Amount::ZERO);
        }
        // The output is emptied into no Pocket (the zero address has none), under a nullifier
        // of its own, so the heir's own claim stays possible for anything else paid into it.
        ledger.append_nosync(WalRecord::ClaimStealthUtxo {
            tx_id,
            one_time_address: alloc.destination,
            claimant_pocket: Address::from_bytes([0u8; 32]),
            new_pocket_balance: Amount::ZERO,
            fee_burned: Amount::ZERO,
            claim_nullifier: domain_hash(
                "XCR.LEGACY.CASCADE_TAKE_BACK_NULL.V1",
                &[owner.as_bytes(), &(idx as u32).to_le_bytes()],
            ),
        })?;
        let rest = held.checked_sub(taken).unwrap_or(Amount::ZERO);
        if rest.is_zero() {
            stealth_announcements.remove(&alloc.destination);
        } else {
            ledger.append_nosync(WalRecord::KeepStealthRemainder {
                one_time_address: alloc.destination,
                amount: rest,
            })?;
        }
        return Ok(taken);
    }
    // An heir who never claimed has only their first wave.
    let escrow_id = heir_escrow_claim_id(owner, idx, 0);
    let Some(mut held) = ledger
        .held_payments
        .get(&escrow_id)
        .filter(|h| !h.closed)
        .cloned()
    else {
        return Ok(Amount::ZERO);
    };
    let taken = held.amount;
    held.closed = true;
    ledger.append_nosync(held_share_record(tx_id, held))?;
    Ok(taken)
}
