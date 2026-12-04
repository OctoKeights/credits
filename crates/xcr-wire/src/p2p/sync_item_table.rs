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

//! Every catch-up sync item: its tag and the layout of its fields, one line each.
//!
//! Tags 10 to 12 were never given to an item this release reads. Tag 15 (`EpochProof`) is
//! retired: it carried a peer's word for the state root and its claimed work, with no
//! certificate behind either (audit finding XCR-04). An item from a newer release
//! is kept as [`SyncItem::Unrecognized`] by its frame (`SyncItem::decode_framed`) and never
//! reaches this table.
//!
//! To add an item, add its variant to [`SyncItem`] and one line here with a new tag.

use xcr_codec::wire_table;
use xcr_consensus::COMMITTEE_DECODE_BOUND;
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Epoch, Hash, I64, List32, NonEmptyBytes, Pubkey, U64, Unique32,
};

use super::fields::{HandoverCert, Header, Pocket, Reserves, SEAT, SealCert, SealShares, Share};
use super::*;

wire_table! {
    SyncItem, delegates(encode_unrecognized, decode_unrecognized, unrecognized_len);
    1 => Header {
        active_epoch: Epoch, settled_epoch: Epoch, active_epoch_seed: Hash,
        circulating_supply: Amt, total_burned: Amt, endurance_balance: Amt,
        unsettled_fee_bits: I64, seal_time_unix: U64,
    },
    2 => CommitteeMember { address: Addr, public_key: Pubkey, weight: U64 },
    3 => ActiveShare { share: Share, author_pubkey: Pubkey, reward_pubkey: Pubkey },
    4 => Pocket { address: Addr, public_key: Pubkey, state: Pocket },
    5 => StealthUtxo { address: Addr, amount: Amt },
    6 => SpentNullifier(nullifier: Hash),
    7 => FinalizedTx(tx_id: Hash),
    8 => KeyBundle { address: Addr, bundle: Bundle },
    9 => ValidatorKeyBundle(bundle: Bundle),
    13 => ContractRecord(record: NonEmptyBytes(MAX_SYNC_CONTRACT_RECORD_BYTES)),
    14 => MinerBalance { address: Addr, amount: Amt },
    16 => GenesisSealLink {
        header: Header, shares: SealShares,
        next_committee: List32(0..=COMMITTEE_DECODE_BOUND, SEAT),
    },
    17 => SealLink {
        header: Header, certificate: SealCert,
        next_committee: List32(0..=COMMITTEE_DECODE_BOUND, SEAT),
    },
    18 => SealBody {
        epoch: Epoch, ops: Unique32(0..=MAX_SEAL_OPS, Hash), reserves: Reserves,
        settled_fees: Amt, shares: SealShares,
    },
    19 => HandoverSealLink {
        header: Header, handover: HandoverCert,
        next_committee: List32(0..=COMMITTEE_DECODE_BOUND, SEAT),
    },
    // An unrecognised item has no tag of its own: it is the bytes it arrived as. `0` is
    // never read here, because a frame with an unknown tag is kept before the table is asked.
    0 => [Unrecognized] via super::sync_item_table::unrecognized,
}

/// The item kept from a newer release, written back exactly as it arrived.
pub(super) mod unrecognized {
    use super::SyncItem;

    pub(crate) fn unrecognized_len(item: &SyncItem) -> usize {
        match item {
            SyncItem::Unrecognized { body, .. } => body.len(),
            _ => 0,
        }
    }

    pub(crate) fn encode_unrecognized(item: &SyncItem, out: &mut Vec<u8>) {
        if let SyncItem::Unrecognized { body, .. } = item {
            out.extend_from_slice(body);
        }
    }

    pub(crate) fn decode_unrecognized(_tag: u8, _bytes: &[u8]) -> Option<SyncItem> {
        None
    }
}

/// Whether this release reads items with tag `tag`. A frame starting with one of these that
/// fails to decode is corrupt, not new.
pub(super) fn is_known_tag(tag: u8) -> bool {
    TAGS.iter().any(|&(known, _)| known == tag)
}

impl SyncItem {
    /// Appends the item: its tag and its fields.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        encode_into(self, out);
    }

    /// Exact length of [`Self::encode_into`]. Paging budgets rely on it.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        size_hint(self)
    }

    /// Reads one item starting at `pos` and moves `pos` past it.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        decode_from(bytes, pos)
    }
}
