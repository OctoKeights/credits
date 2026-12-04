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

//! **Handover certificates**: a checkpoint committee vouching for the next checkpoint seal.
//!
//! Every seal is certified by the committee of its own epoch, and that committee was elected by
//! the seal before it, so a node that checks a chain of seals must otherwise walk every one of
//! them. At checkpoint epochs (every `checkpoint_interval` epochs, `xcr_kernel::seal_chain`) the
//! members of the committee that the previous checkpoint seal elected sign one more message:
//! that the checkpoint seal `to_seal_id` follows the checkpoint seal `from_seal_id`. Signatures
//! from members holding a quorum of that committee's weight form a [`HandoverCertificate`], and
//! a joiner that trusts the earlier checkpoint learns the later one, and the committee it
//! elects, from that certificate alone, without the seals in between.
//!
//! An honest member signs only a checkpoint seal it applied itself, which a certificate of its
//! own committee had decided. Two handovers from one checkpoint to different seals therefore
//! need members holding more than a third of the weight to sign twice, the same bound as two
//! certified seals for one epoch.

use super::messages::{take_array, take_signature, take_u16, take_u64};
use super::*;

const HANDOVER_TAG: &str = "XCR.CONSENSUS.SEAL_HANDOVER.V1";

/// The message a checkpoint committee member signs: the checkpoint seal `to_seal_id` of epoch
/// `to_epoch` follows the checkpoint seal `from_seal_id` of epoch `from_epoch`, on this network
/// and run.
pub fn seal_handover_message(
    chain: &ChainDomain,
    from_epoch: EpochId,
    from_seal_id: &Hash32,
    to_epoch: EpochId,
    to_seal_id: &Hash32,
) -> Hash32 {
    chain_domain_hash(
        HANDOVER_TAG,
        chain,
        &[
            &from_epoch.0.to_le_bytes(),
            from_seal_id.as_bytes(),
            &to_epoch.0.to_le_bytes(),
            to_seal_id.as_bytes(),
        ],
    )
}

/// One member's signed handover from checkpoint `from_epoch` to checkpoint `to_epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverVote {
    pub from_epoch: EpochId,
    pub from_seal_id: Hash32,
    pub to_epoch: EpochId,
    pub to_seal_id: Hash32,
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl HandoverVote {
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        seal_handover_message(
            chain,
            self.from_epoch,
            &self.from_seal_id,
            self.to_epoch,
            &self.to_seal_id,
        )
    }

    /// The signer's weight if it is a member of `committee`, the committee the seal of
    /// `from_epoch` elected, and signed this vote.
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<u64> {
        if committee.epoch.0 != self.from_epoch.0.checked_add(1)?
            || self.to_epoch <= self.from_epoch
        {
            return None;
        }
        verify_member_signature(
            committee,
            &self.validator,
            &self.signing_message(chain),
            &self.signature,
        )
    }

    /// `from epoch (8) ‖ from seal id (32) ‖ to epoch (8) ‖ to seal id (32) ‖ validator (32) ‖
    /// signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.from_epoch.0.to_le_bytes());
        out.extend_from_slice(self.from_seal_id.as_bytes());
        out.extend_from_slice(&self.to_epoch.0.to_le_bytes());
        out.extend_from_slice(self.to_seal_id.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 32 + 8 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let from_epoch = EpochId(take_u64(bytes, pos)?);
        let from_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let to_epoch = EpochId(take_u64(bytes, pos)?);
        let to_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        (to_epoch > from_epoch).then_some(Self {
            from_epoch,
            from_seal_id,
            to_epoch,
            to_seal_id,
            validator,
            signature,
        })
    }
}

/// One member's signature inside a [`HandoverCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverSignature {
    pub validator: Address,
    pub signature: Vec<u8>,
}

/// Proof that the committee elected by the checkpoint seal of `from_epoch` vouches for the
/// checkpoint seal of `to_epoch`: handover signatures from distinct members whose weight reaches
/// that committee's quorum threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverCertificate {
    pub from_epoch: EpochId,
    pub from_seal_id: Hash32,
    pub to_epoch: EpochId,
    pub to_seal_id: Hash32,
    pub signatures: Vec<HandoverSignature>,
}

impl HandoverCertificate {
    /// The certificate `votes` form, if they all name the same handover and come from distinct
    /// members of `committee` whose weight reaches its quorum threshold. Votes that do not
    /// verify are left out.
    pub fn from_votes(
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        votes: &[HandoverVote],
    ) -> Option<Self> {
        let first = votes.first()?;
        let mut signatures: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
        for vote in votes {
            if (
                vote.from_epoch,
                vote.from_seal_id,
                vote.to_epoch,
                vote.to_seal_id,
            ) == (
                first.from_epoch,
                first.from_seal_id,
                first.to_epoch,
                first.to_seal_id,
            ) && vote.verify(chain, committee).is_some()
            {
                signatures.insert(vote.validator, vote.signature.clone());
            }
        }
        let certificate = Self {
            from_epoch: first.from_epoch,
            from_seal_id: first.from_seal_id,
            to_epoch: first.to_epoch,
            to_seal_id: first.to_seal_id,
            signatures: signatures
                .into_iter()
                .map(|(validator, signature)| HandoverSignature {
                    validator,
                    signature,
                })
                .collect(),
        };
        certificate.verify(chain, committee).then_some(certificate)
    }

    /// `true` if `committee` is the committee the seal of `from_epoch` elected, every signature
    /// comes from a distinct member of it and verifies, and the signers' weight reaches
    /// [`QuorumCommittee::quorum_threshold`].
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        if self.from_epoch.0.checked_add(1) != Some(committee.epoch.0)
            || self.to_epoch <= self.from_epoch
            || self.signatures.is_empty()
            || self.signatures.len() > committee.members().len()
        {
            return false;
        }
        let message = seal_handover_message(
            chain,
            self.from_epoch,
            &self.from_seal_id,
            self.to_epoch,
            &self.to_seal_id,
        );
        let mut seen = BTreeSet::new();
        let mut weight = 0u64;
        for signed in &self.signatures {
            if !seen.insert(signed.validator) {
                return false;
            }
            match verify_member_signature(committee, &signed.validator, &message, &signed.signature)
            {
                Some(w) => weight = weight.saturating_add(w),
                None => return false,
            }
        }
        weight >= committee.quorum_threshold()
    }

    /// The members of `committee` whose handover signatures verify against their keys in it,
    /// each with its weight there. `committee` may be any committee, as for
    /// [`SealCertificate::signers_in`].
    pub fn signers_in(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> BTreeMap<Address, u64> {
        let message = seal_handover_message(
            chain,
            self.from_epoch,
            &self.from_seal_id,
            self.to_epoch,
            &self.to_seal_id,
        );
        let mut signers = BTreeMap::new();
        for signed in &self.signatures {
            if signers.contains_key(&signed.validator) {
                continue;
            }
            if let Some(weight) =
                verify_member_signature(committee, &signed.validator, &message, &signed.signature)
            {
                signers.insert(signed.validator, weight);
            }
        }
        signers
    }

    /// `from epoch (8) ‖ from seal id (32) ‖ to epoch (8) ‖ to seal id (32) ‖ count (2) ‖
    /// signatures`, each `validator (32) ‖ signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.from_epoch.0.to_le_bytes());
        out.extend_from_slice(self.from_seal_id.as_bytes());
        out.extend_from_slice(&self.to_epoch.0.to_le_bytes());
        out.extend_from_slice(self.to_seal_id.as_bytes());
        out.extend_from_slice(&(self.signatures.len() as u16).to_le_bytes());
        for signed in &self.signatures {
            out.extend_from_slice(signed.validator.as_bytes());
            out.extend_from_slice(&(signed.signature.len() as u16).to_le_bytes());
            out.extend_from_slice(&signed.signature);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 32
            + 8
            + 32
            + 2
            + self
                .signatures
                .iter()
                .map(|s| 32 + 2 + s.signature.len())
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let from_epoch = EpochId(take_u64(bytes, pos)?);
        let from_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let to_epoch = EpochId(take_u64(bytes, pos)?);
        let to_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        if to_epoch <= from_epoch {
            return None;
        }
        let count = take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::MAX_COMMITTEE_MEMBERS {
            return None;
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let signature = take_signature(bytes, pos)?;
            signatures.push(HandoverSignature {
                validator,
                signature,
            });
        }
        Some(Self {
            from_epoch,
            from_seal_id,
            to_epoch,
            to_seal_id,
            signatures,
        })
    }
}
