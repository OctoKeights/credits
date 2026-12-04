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

//! Shared pieces of the record format: list counts, the record MAC, and which tags a record may
//! carry. The layout of each record is in `wal_table`; the log file around them is
//! `xcr-storage`.

use xcr_crypto::domain_hash;

use crate::archival::TAG_ARCHIVE;
use crate::legacy_splits::TAG_UPSERT_LEGACY_STATE;
use crate::offline_allowances;
use crate::wal_record::{
    TAG_KEEP_STEALTH_REMAINDER, TAG_RECORD_SPENT_NULLIFIERS, TAG_RETIRED_SHIELDED_POOL,
    TAG_UPSERT_CANCELLABLE_SEND, TAG_UPSERT_POCKET, TAG_UPSERT_TRADE_KEY, TAG_UPSERT_VAULT_STATE,
};

#[inline]
pub const fn encoded_var_count_len(len: usize) -> usize {
    if len < 0xFF { 1 } else { 5 }
}

#[inline]
pub fn encode_var_count(out: &mut Vec<u8>, len: usize) {
    if len < 0xFF {
        out.push(len as u8);
    } else {
        out.push(0xFF);
        let n = u32::try_from(len).unwrap_or(u32::MAX);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

#[inline]
pub fn decode_var_count(
    bytes: &[u8],
    pos: &mut usize,
    item_bytes: usize,
    max_items: usize,
) -> Option<usize> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    let count = if first < 0xFF {
        first as usize
    } else {
        let end = pos.checked_add(4)?;
        let raw = u32::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?) as usize;
        if raw < 0xFF {
            return None;
        }
        *pos = end;
        raw
    };
    let needed = count.checked_mul(item_bytes)?;
    let rem = bytes.len().checked_sub(*pos)?;
    if count > max_items || needed > rem {
        return None;
    }
    Some(count)
}

pub fn record_mac_16(seq: u64, tag: u8, payload: &[u8]) -> [u8; 16] {
    let h = domain_hash(
        "XCR.STORAGE.WAL_MAC.V1",
        &[&seq.to_le_bytes(), &[tag], payload],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.0[..16]);
    out
}

pub const MAX_WAL_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Whether WAL record `tag` belonged to a kind of record that has been removed. Its number stays
/// reserved and is never given to a new record (`docs/UPGRADES.md` §8).
#[must_use]
pub const fn is_retired_wal_tag(tag: u8) -> bool {
    tag == TAG_RETIRED_SHIELDED_POOL
}

/// Whether this build has a decoder for WAL record `tag`. Tags are assigned in sequence, so this
/// is the range from the first tag to the newest one, less the retired ones; extend it when a tag
/// is added.
pub const fn is_known_wal_tag(tag: u8) -> bool {
    (matches!(tag, TAG_UPSERT_POCKET..=TAG_RECORD_SPENT_NULLIFIERS) && !is_retired_wal_tag(tag))
        || matches!(tag, 32..=34)
        || tag == offline_allowances::TAG_UPSERT_OFFLINE_ALLOWANCE
        || tag == TAG_UPSERT_CANCELLABLE_SEND
        || tag == TAG_UPSERT_LEGACY_STATE
        || tag == TAG_UPSERT_VAULT_STATE
        || tag == TAG_KEEP_STEALTH_REMAINDER
        || tag == TAG_UPSERT_TRADE_KEY
        || tag == TAG_ARCHIVE
        || tag == crate::cancel_copilots::TAG_UPSERT_COPILOT
        || tag == crate::milestone_pledges::TAG_UPSERT_MILESTONE_PLEDGE
        || tag == crate::wal_record::TAG_OPEN_SEAL
        || tag == crate::wal_record::TAG_RELEASE_HANDLE
        || tag == crate::legacy_splits::TAG_UPSERT_ESTATE_ESCROW
        || tag == crate::key_records::TAG_SET_KEY_RECORD
        || tag == crate::release_handover::TAG_RECORD_SEAL_COMPUTE
        || tag == crate::release_handover::TAG_RESTORE_RELEASE_HANDOVER
        || tag == crate::wal_record::TAG_SET_PQ_POOL_FAST_STATE
        || tag == crate::wal_record::TAG_SET_SIGNAL_TALLY
}
