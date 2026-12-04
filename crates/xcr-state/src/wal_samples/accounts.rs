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

//! Builders for the records of accounts and payments, and of the features with their own
//! modules: offline allowances, guardian and limited keys, cancellable sends, legacy splits,
//! vaults and the archive.

use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_types::{
    EpochId, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES, LegacyAllocation, LegacySplitPolicy,
    MAX_LEGACY_RECIPIENTS, PendingWithdrawal, VaultState,
};

use super::Maker;
use crate::archival::{ArchiveRecord, ArchivedPocketLeaf, ArchivedPocketStub, MAX_ARCHIVE_BATCH};
use crate::cancel_copilots::StoredCopilot;
use crate::cancellable_sends::StoredCancellableSend;
use crate::guardian_and_family::{
    StoredGuardianKey, StoredLimitedKeyLimits, StoredLimitedKeySpend,
};
use crate::legacy_splits::StoredLegacyState;
use crate::offline_allowances::{
    MAX_STORED_OFFLINE_CLAIMS, StoredOfflineAllowance, StoredOfflineClaim,
};
use crate::wal_record::WalRecord;

pub(super) fn key_bundle(m: &mut Maker) -> WalRecord {
    let keypair = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, m.arr());
    WalRecord::PublishKeyBundle {
        address: m.addr(),
        bundle: keypair.hybrid_key_bundle().expect("hybrid key").clone(),
    }
}

pub(super) fn pocket(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertPocket {
        address: m.addr(),
        public_key: m.pubkey(),
        state: m.pocket_state(),
    }
}

pub(super) fn fast_finality(m: &mut Maker) -> WalRecord {
    WalRecord::RecordFastFinality {
        tx_id: m.hash(),
        sender: m.addr(),
        new_nonce: m.u64(),
        new_balance: m.amt(),
        new_daily_spent: m.amt(),
        day_index: m.u64(),
        recipient_stealth: m.addr(),
        stealth_amount: m.amt(),
        fee_worker: m.amt(),
        fee_burned: m.amt(),
        nullifier: m.opt(Maker::hash),
        epoch: EpochId(m.u64()),
    }
}

pub(super) fn open_seal(m: &mut Maker) -> WalRecord {
    WalRecord::OpenSeal {
        epoch: EpochId(m.u64()),
        time_unix: m.u64(),
    }
}

pub(super) fn seal_compute(m: &mut Maker) -> WalRecord {
    let epoch = EpochId(m.u64());
    let settled_fees = m.amt();
    let n = m.many();
    WalRecord::RecordSealCompute {
        epoch,
        settled_fees,
        authors: (0..n).map(|_| (m.addr(), m.u64())).collect(),
    }
}

pub(super) fn restore_release_handover(m: &mut Maker) -> WalRecord {
    let keys_retired_at_epoch = m.opt(Maker::u64);
    let last_epoch = m.opt(Maker::u64);
    let summary = crate::release_handover::HandoverSummary {
        keys_retired_at_epoch,
        last_epoch,
        day: m.u64(),
        day_seals: m.u64(),
        day_fee_bits: m.u64(),
        qualifying_days: m.u64(),
        fee_run_epochs: m.u64(),
        fee_days: {
            let n = m.many();
            (0..n).map(|_| m.u64()).collect()
        },
    };
    let n = m.many();
    WalRecord::RestoreReleaseHandover {
        summary,
        day_compute: (0..n).map(|_| (m.addr(), m.u64())).collect(),
    }
}

pub(super) fn signal_tally(m: &mut Maker) -> WalRecord {
    let n = m.pick(0, 2, 8);
    WalRecord::SetSignalTally {
        last_epoch: m.opt(Maker::u64).map(EpochId),
        rows: (0..n)
            .map(|i| {
                (
                    m.u64() as u16 ^ i as u16,
                    (m.u64() as u128) << 64 | m.u64() as u128,
                    m.u64() as u128,
                    m.opt(Maker::u64),
                    m.opt(Maker::u64),
                )
            })
            .collect(),
    }
}

pub(super) fn pool_fast_state(m: &mut Maker) -> WalRecord {
    WalRecord::SetPqPoolFastState {
        anchors: vec![m.hash(), m.hash()],
        frozen: vec![(m.hash(), EpochId(m.u64()), m.hash())],
    }
}

pub(super) fn epoch_settlement(m: &mut Maker) -> WalRecord {
    WalRecord::RecordEpochSettlement {
        epoch: EpochId(m.u64()),
        minted_emission: m.amt(),
        worker_fees: m.amt(),
        burned_fees: m.amt(),
        payouts: m.pockets(m.many()),
    }
}

pub(super) fn vault(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertVault {
        owner: m.addr(),
        timelock_ms: m.u64(),
        balance: m.amt(),
        guardian_threshold: m.u8(),
        pq_guardian_root: m.hash(),
    }
}

pub(super) fn claim_stealth(m: &mut Maker) -> WalRecord {
    WalRecord::ClaimStealthUtxo {
        tx_id: m.hash(),
        one_time_address: m.addr(),
        claimant_pocket: m.addr(),
        new_pocket_balance: m.amt(),
        fee_burned: m.amt(),
        claim_nullifier: m.hash(),
    }
}

pub(super) fn keep_remainder(m: &mut Maker) -> WalRecord {
    WalRecord::KeepStealthRemainder {
        one_time_address: m.addr(),
        amount: m.amt(),
    }
}

/// Claims in the order the decoder requires: by payment id, no two alike.
pub(super) fn claims(m: &mut Maker, n: usize) -> Vec<StoredOfflineClaim> {
    let mut claims: Vec<StoredOfflineClaim> = (0..n)
        .map(|_| StoredOfflineClaim {
            payment_id: m.hash(),
            recipient: m.addr(),
            counter: m.u64() as u32,
            slice_start: m.amt(),
            amount: m.amt(),
            status: m.u8() % 3,
            paid: m.amt(),
        })
        .collect();
    claims.sort_by_key(|c| c.payment_id);
    claims
}

pub(super) fn offline_allowance(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertOfflineAllowance {
        tx_id: m.hash(),
        allowance: StoredOfflineAllowance {
            allowance_id: m.hash(),
            owner: m.addr(),
            owner_pubkey: m.pubkey(),
            amount: m.amt(),
            pay_until_unix: m.u64(),
            claims_until_unix: m.u64(),
            paid_out: m.amt(),
            double_spent: m.flag(),
            closed: m.flag(),
            claims: claims(m, m.pick(0, 3, MAX_STORED_OFFLINE_CLAIMS)),
        },
        auto_onboard_pocket: m.opt(Maker::onboard),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn guardian_key(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGuardianKey {
        tx_id: m.hash(),
        key: StoredGuardianKey {
            owner: m.addr(),
            generation: m.u64() as u32,
            root: m.hash(),
            active_from_unix: m.u64(),
            previous_root: m.hash(),
        },
    }
}

pub(super) fn limited_key_limits(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLimitedKeyLimits {
        tx_id: m.hash(),
        limits: StoredLimitedKeyLimits {
            session_id: m.hash(),
            max_spend: m.amt(),
            expiry_unix: m.u64(),
            version: m.u64() as u32,
        },
    }
}

pub(super) fn limited_key_spend(m: &mut Maker) -> WalRecord {
    WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
        session_id: m.hash(),
        spend_id: m.hash(),
        recipient: m.addr(),
        amount: m.amt(),
        fee: m.amt(),
        unix: m.u64(),
    })
}

pub(super) fn cancellable_send(m: &mut Maker) -> WalRecord {
    let tx_id = m.hash();
    // The co-pilot key is made from the record's id and takes nothing from the sampler, so the
    // samples built after this one are the ones they were before sends carried a co-pilot.
    let copilot_at_creation = m.opt(|_| PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: xcr_types::Hash32::from_bytes(tx_id.as_bytes().map(|b| !b)),
    });
    WalRecord::UpsertCancellableSend {
        tx_id,
        send: StoredCancellableSend {
            send_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            cancel_until_unix: m.u64(),
            status: m.u8() % 3,
            copilot_at_creation,
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn copilot(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertCopilot {
        tx_id: m.hash(),
        copilot: StoredCopilot {
            owner: m.addr(),
            current: m.opt(Maker::pubkey),
            pending: m.opt(|m| (m.opt(Maker::pubkey), m.u64())),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn allocation(m: &mut Maker, share_bps: u16, with_kem: bool) -> LegacyAllocation {
    let kem_len = if with_kem { LEGACY_KEM_CT_BYTES } else { 0 };
    LegacyAllocation {
        destination: m.addr(),
        share_bps,
        ephemeral_pub: m.arr(),
        view_tag: m.u8(),
        kem_ciphertext: m.s.bytes(kem_len),
        sealed_note: m.arr::<LEGACY_NOTE_SEALED_BYTES>(),
    }
}

pub(super) fn legacy_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLegacyState {
        owner: m.addr(),
        state: StoredLegacyState {
            last_active_epoch: m.u64(),
            claim_started_epoch: m.opt(Maker::u64),
            finalized_epoch: m.opt(Maker::u64),
            policy: m.opt(|m| {
                let count = m.pick(1, 3, MAX_LEGACY_RECIPIENTS);
                let each = 10_000 / count as u16;
                let last = 10_000 - each * (count as u16 - 1);
                LegacySplitPolicy {
                    owner: m.addr(),
                    allocations: (0..count)
                        .map(|i| {
                            let share = if i + 1 == count { last } else { each };
                            let with_kem = m.pick(0, i % 2, 1) == 1;
                            allocation(m, share, with_kem)
                        })
                        .collect(),
                    inactivity_epochs: m.u64(),
                    grace_epochs: m.u64(),
                    deeds_recipient_index: (m.u64() % count as u64) as u8,
                    pool_owner_commitment: m.hash(),
                }
            }),
        },
    }
}

pub(super) fn estate_escrow(m: &mut Maker) -> WalRecord {
    let count = m.pick(1, 3, MAX_LEGACY_RECIPIENTS);
    let each = 10_000 / count as u16;
    let mut shares = vec![each; count];
    shares[count - 1] = 10_000 - each * (count as u16 - 1);
    let mut escrow =
        crate::legacy_splits::CascadingEstateEscrow::new(m.u64(), m.u64().max(1), shares)
            .expect("shares add up");
    for i in 0..count {
        escrow.claimed[i] = m.flag();
        escrow.stealth_paid_bits[i] = m.u64();
    }
    escrow.cascaded = m.flag();
    WalRecord::UpsertEstateEscrow {
        owner: m.addr(),
        escrow,
    }
}

pub(super) fn pending(m: &mut Maker) -> PendingWithdrawal {
    PendingWithdrawal {
        id: m.u64(),
        destination: m.addr(),
        amount: m.amt(),
        unlock_at_ms: m.u64(),
    }
}

pub(super) fn vault_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertVaultState {
        tx_id: m.opt(Maker::hash),
        owner: m.addr(),
        vault: VaultState {
            balance: m.amt(),
            timelock_ms: m.u64(),
            guardian_threshold: m.u8(),
            pq_guardian_root: m.hash(),
            next_withdrawal_id: m.u64(),
            pending: (0..m.few()).map(|_| pending(m)).collect(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn archive_batch(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Archive {
        archive_root: m.hash(),
        evict_key_bundles: m.pick(0, 1, 1) == 1,
        addresses: m.addrs(m.pick(1, 3, MAX_ARCHIVE_BATCH)),
    })
}

pub(super) fn archive_revive(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Revive {
        archive_root: m.hash(),
        leaf: ArchivedPocketLeaf {
            address: m.addr(),
            public_key: m.pubkey(),
            balance: m.amt(),
            nonce: m.u64(),
            daily_limit: m.amt(),
            archived_at_epoch: EpochId(m.u64()),
            aux_commitment: xcr_types::Hash32::ZERO,
        },
    })
}

pub(super) fn archive_snapshot(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Snapshot {
        roots: (0..m.pick(0, 2, 800))
            .map(|_| (m.hash(), m.u64() as u32))
            .collect(),
        stubs: (0..m.pick(0, 3, 800))
            .map(|_| {
                let stub = ArchivedPocketStub {
                    nonce_floor: m.u64(),
                    outstanding: m.u64() as u32,
                    archived_bits: m.u64(),
                };
                (m.addr(), stub)
            })
            .collect(),
    })
}

pub(super) fn key_record(m: &mut Maker) -> WalRecord {
    WalRecord::SetKeyRecord {
        tx_id: m.opt(Maker::hash),
        address: m.addr(),
        record: xcr_contracts::key_rotation::KeyRecord {
            generation: m.u64() as u32,
            active_pubkey: m.pubkey(),
            escape_root: m.opt(Maker::hash),
            escape_signed_only: m.flag(),
        },
        fee_burned: m.amt(),
        pocket_updates: m.pockets(m.many()),
    }
}
