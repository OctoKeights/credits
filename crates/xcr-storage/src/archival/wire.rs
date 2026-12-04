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

//! How an archive record is stored: a kind byte, then the fields of that kind, one line each.

use xcr_codec::{struct_codec, wire_table};
use xcr_contracts::wire::{Addr, Codec, Flag01, Hash, List32, Sampler, U32, U64};

use super::{
    ArchiveRecord, ArchivedPocketLeaf, ArchivedPocketStub, MAX_ARCHIVE_BATCH, SNAPSHOT_CHUNK,
};

/// An archived pocket, in the bytes of [`ArchivedPocketLeaf::to_bytes`].
struct Leaf;
impl Codec<ArchivedPocketLeaf> for Leaf {
    fn put(&self, value: &ArchivedPocketLeaf, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.to_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ArchivedPocketLeaf> {
        let end = pos.checked_add(LEAF_BYTES)?;
        let leaf = ArchivedPocketLeaf::from_bytes(bytes.get(*pos..end)?)?;
        *pos = end;
        Some(leaf)
    }
    fn len(&self, _: &ArchivedPocketLeaf) -> usize {
        LEAF_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> ArchivedPocketLeaf {
        use xcr_contracts::wire::{Amt, Epoch, Pubkey};
        ArchivedPocketLeaf {
            address: Addr.sample(s),
            public_key: Pubkey.sample(s),
            balance: Amt.sample(s),
            nonce: U64.sample(s),
            daily_limit: Amt.sample(s),
            archived_at_epoch: Epoch.sample(s),
            aux_commitment: match s.mode {
                xcr_contracts::wire::SampleMode::Smallest => xcr_types::Hash32::ZERO,
                _ => Hash.sample(s),
            },
        }
    }
}

const LEAF_BYTES: usize = super::ARCHIVED_POCKET_LEAF_BYTES;

struct_codec! {
    Stub for ArchivedPocketStub { nonce_floor: U64, outstanding: U32, archived_bits: U64 }
}

wire_table! {
    ArchiveRecord, delegates(none, none, none);
    0 => Archive {
        archive_root: Hash, evict_key_bundles: Flag01,
        addresses: List32(1..=MAX_ARCHIVE_BATCH, Addr),
    },
    1 => Revive { archive_root: Hash, leaf: Leaf },
    2 => Snapshot {
        roots: List32(0..=SNAPSHOT_CHUNK, (Hash, U32)),
        stubs: List32(0..=SNAPSHOT_CHUNK, (Addr, Stub)),
    },
}

/// An archive record as the whole of a log record's payload.
pub(crate) struct ArchivePayload;
impl Codec<ArchiveRecord> for ArchivePayload {
    fn put(&self, value: &ArchiveRecord, out: &mut Vec<u8>) {
        encode_into(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ArchiveRecord> {
        let record = decode(bytes.get(*pos..)?)?;
        *pos = bytes.len();
        Some(record)
    }
    fn len(&self, value: &ArchiveRecord) -> usize {
        size_hint(value)
    }
    fn sample(&self, s: &mut Sampler) -> ArchiveRecord {
        let mut all = samples(s.mode);
        all.swap_remove(s.next() as usize % all.len())
    }
}
