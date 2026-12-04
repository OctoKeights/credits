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

//! What one epoch seal may carry: its limits, and the reserves its contract operations spend from.

use super::*;

/// Most contract operations one seal may put in order. Operations a seal has no room for wait
/// for the next one.
pub const MAX_SEAL_OPS: usize = 256;

/// Most Pockets one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_POCKETS: usize = 192;
/// Most stealth outputs one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_STEALTH: usize = 64;
/// Most stealth outputs one [`P2pMessage::RequestStealthFunding`] may ask about.
pub const MAX_REQUESTED_STEALTH_FUNDING: usize = 64;

/// What a seal gives its contract operations to spend.
///
/// Instant payments are not ordered by seals: a payment is final when the committee certifies
/// it, and it reaches each node when it reaches it. So at the moment a seal's operations run,
/// two honest nodes may differ in which payments they have applied. An operation that took
/// money from a Pocket, or claimed a stealth output, would then find different amounts on
/// different nodes. A seal therefore says exactly what its operations start from:
///
/// - `pockets`: each Pocket the operations may take money from, with the number of payments the
///   Pocket has made. A node runs the seal only when the Pocket stands at exactly that number
///   on its own ledger, and the operations may lower the balance of no other Pocket.
/// - `stealth`: each stealth output the operations may claim, with the amount claimed from
///   it. A node runs the seal only when it holds at least that much in the output, and a claim
///   takes exactly that much.
///
/// Both lists are in address order and name an address once, so the same reserves always have
/// the same bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealReserves {
    pub pockets: Vec<(Address, u64)>,
    pub stealth: Vec<(Address, Amount)>,
}

impl SealReserves {
    pub fn is_empty(&self) -> bool {
        self.pockets.is_empty() && self.stealth.is_empty()
    }

    pub fn encoded_len(&self) -> usize {
        4 + self.pockets.len() * 40 + 4 + self.stealth.len() * 40
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.pockets.len() as u32).to_le_bytes());
        for (address, payments_made) in &self.pockets {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&payments_made.to_le_bytes());
        }
        out.extend_from_slice(&(self.stealth.len() as u32).to_le_bytes());
        for (address, amount) in &self.stealth {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&amount.bits().to_le_bytes());
        }
    }

    /// Reads reserves, refusing lists that are too long, out of address order, or that name an
    /// address twice.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        fn list(bytes: &[u8], pos: &mut usize, max: usize) -> Option<Vec<(Address, u64)>> {
            let count = take_u32(bytes, pos)? as usize;
            if count > max || count > bytes.get(*pos..)?.len() / 40 {
                return None;
            }
            let mut out: Vec<(Address, u64)> = Vec::with_capacity(count);
            for _ in 0..count {
                let address = Address::from_bytes(take32(bytes, pos)?);
                let value = take_u64(bytes, pos)?;
                if out.last().is_some_and(|(last, _)| *last >= address) {
                    return None;
                }
                out.push((address, value));
            }
            Some(out)
        }
        let pockets = list(bytes, pos, MAX_SEAL_RESERVED_POCKETS)?;
        let stealth = list(bytes, pos, MAX_SEAL_RESERVED_STEALTH)?
            .into_iter()
            .map(|(address, bits)| (address, Amount::from_bits(bits)))
            .collect();
        Some(Self { pockets, stealth })
    }
}

/// What a seal's id commits to: the epoch it closes, where it sits in the chain of seals, its
/// contents, and what applying it leads to. Every field is either fixed before the vote or
/// computed by each validator from the seal itself, so a certificate on the seal's id proves
/// all of them (`xcr_kernel::seal::seal_header_id`, `docs/CONSENSUS_PONC.md` §4.2.3).
///
/// A node that catches up checks a chain of these, each certified by the committee the one
/// before it elected, instead of trusting a peer's word for the epoch, its seed or its
/// committee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealHeader {
    /// The epoch the seal closes.
    pub epoch: EpochId,
    /// That epoch's seed.
    pub epoch_seed: Hash32,
    /// The id of the seal that closed the epoch before (zero for Epoch 0).
    pub prev_seal_id: Hash32,
    /// The time the seal carries.
    pub time_unix: u64,
    /// The seal's contents: its contract operations, their reserves, the fees it settles and
    /// the shares it pays (`xcr_kernel::seal::seal_body_digest`).
    pub body_digest: Hash32,
    /// The seed of the next epoch, derived from the seal.
    pub next_epoch_seed: Hash32,
    /// The committee the seal elects for the next epoch (`xcr_kernel::seal::committee_root`).
    pub next_committee_root: Hash32,
    /// The Security Endurance Pool's balance once the seal is applied.
    pub endurance_after: Amount,
}

impl SealHeader {
    /// Bytes of an encoded header.
    pub const ENCODED_LEN: usize = 8 + 32 + 32 + 8 + 32 + 32 + 32 + 8;

    /// `epoch (8) ‖ epoch seed (32) ‖ previous seal id (32) ‖ time (8) ‖ body digest (32) ‖
    /// next epoch seed (32) ‖ next committee root (32) ‖ endurance pool after (8)`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(self.epoch_seed.as_bytes());
        out.extend_from_slice(self.prev_seal_id.as_bytes());
        out.extend_from_slice(&self.time_unix.to_le_bytes());
        out.extend_from_slice(self.body_digest.as_bytes());
        out.extend_from_slice(self.next_epoch_seed.as_bytes());
        out.extend_from_slice(self.next_committee_root.as_bytes());
        out.extend_from_slice(&self.endurance_after.bits().to_le_bytes());
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        Some(Self {
            epoch: EpochId(take_u64(bytes, pos)?),
            epoch_seed: Hash32::from_bytes(take32(bytes, pos)?),
            prev_seal_id: Hash32::from_bytes(take32(bytes, pos)?),
            time_unix: take_u64(bytes, pos)?,
            body_digest: Hash32::from_bytes(take32(bytes, pos)?),
            next_epoch_seed: Hash32::from_bytes(take32(bytes, pos)?),
            next_committee_root: Hash32::from_bytes(take32(bytes, pos)?),
            endurance_after: Amount::from_bits(take_u64(bytes, pos)?),
        })
    }
}

/// Most contract operation ids one [`P2pMessage::RequestContractOps`] may ask for.
pub const MAX_REQUESTED_CONTRACT_OPS: usize = MAX_SEAL_OPS;

/// Most bytes the shares of one seal may take on the wire, so a seal proposal (shares,
/// operation ids, header and a quantum-safe proposer signature) always fits one transport
/// packet.
pub const MAX_SEAL_SHARES_WIRE_BYTES: usize = 100 * 1024;
const _: () = assert!(
    MAX_SEAL_SHARES_WIRE_BYTES
        + 4
        + MAX_SEAL_OPS * 32
        + 8
        + (MAX_SEAL_RESERVED_POCKETS + MAX_SEAL_RESERVED_STEALTH) * 40
        + 4 * 1024
        + xcr_consensus::MAX_SEAL_SIGNATURE_BYTES
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);

/// The wire size of a seal's `shares`, as counted against [`MAX_SEAL_SHARES_WIRE_BYTES`].
pub fn seal_shares_wire_bytes(shares: &[(ComputeShare, PublicKey, PublicKey)]) -> usize {
    shares
        .iter()
        .map(|(sh, _, _)| share_encoded_len(sh) + 66)
        .sum()
}
