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

//! What the committee sends: proposals, votes, the certificate of a decision, and proof that a
//! member voted twice. Each checks its own signature and has one byte layout.

use super::*;

/// A proposer's signed nomination of one seal for one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealProposal {
    pub epoch: EpochId,
    pub round: u32,
    /// The earlier round in which this seal gathered a prevote quorum, when it is re-proposed.
    pub valid_round: Option<u32>,
    pub seal_id: Hash32,
    pub proposer: Address,
    pub signature: Vec<u8>,
}

impl SealProposal {
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        seal_proposal_message(
            chain,
            self.epoch,
            self.round,
            self.valid_round,
            &self.seal_id,
        )
    }

    /// `true` if the proposer is a member of `committee` and signed this proposal.
    pub fn verify_signature(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        committee.epoch == self.epoch
            && verify_member_signature(
                committee,
                &self.proposer,
                &self.signing_message(chain),
                &self.signature,
            )
            .is_some()
    }

    /// `epoch (8) ‖ round (4) ‖ has valid round (1) ‖ valid round (4) ‖ seal id (32) ‖
    /// proposer (32) ‖ signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(u8::from(self.valid_round.is_some()));
        out.extend_from_slice(&self.valid_round.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(self.proposer.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4 + 1 + 4 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let has_valid_round = take_flag(bytes, pos)?;
        let raw_valid_round = take_u32(bytes, pos)?;
        if !has_valid_round && raw_valid_round != 0 {
            return None;
        }
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let proposer = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            round,
            valid_round: has_valid_round.then_some(raw_valid_round),
            seal_id,
            proposer,
            signature,
        })
    }
}

/// One validator's signed prevote or precommit. `seal_id` is `None` for a nil vote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealVote {
    pub epoch: EpochId,
    pub round: u32,
    pub kind: SealVoteKind,
    pub seal_id: Option<Hash32>,
    /// The state root the validator's ledger had right after it applied the previous seal
    /// (zero if it holds none). See [`seal_vote_message`].
    pub state_root: Hash32,
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl SealVote {
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        seal_vote_message(
            chain,
            self.epoch,
            self.round,
            self.kind,
            self.seal_id.as_ref(),
            &self.state_root,
        )
    }

    /// The validator's weight if it is a member of `committee` and signed this vote.
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<u64> {
        if committee.epoch != self.epoch {
            return None;
        }
        verify_member_signature(
            committee,
            &self.validator,
            &self.signing_message(chain),
            &self.signature,
        )
    }

    /// `epoch (8) ‖ round (4) ‖ kind (1) ‖ has seal id (1) ‖ seal id (32) ‖ state root (32) ‖
    /// validator (32) ‖ signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(self.kind as u8);
        encode_optional_id(self.seal_id.as_ref(), out);
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4 + 1 + 1 + 32 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let kind = SealVoteKind::from_u8(take_array::<1>(bytes, pos)?[0])?;
        let seal_id = decode_optional_id(bytes, pos)?;
        let state_root = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            round,
            kind,
            seal_id,
            state_root,
            validator,
            signature,
        })
    }
}

/// One member's precommit inside a [`SealCertificate`]: its signature, and the state root it
/// signed with ([`SealVote::state_root`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealPrecommit {
    pub validator: Address,
    pub state_root: Hash32,
    pub signature: Vec<u8>,
}

/// Proof that the epoch committee decided one seal: precommits for `seal_id` in one `round`
/// from distinct members whose weight reaches the quorum threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealCertificate {
    pub epoch: EpochId,
    pub round: u32,
    pub seal_id: Hash32,
    pub precommits: Vec<SealPrecommit>,
}

impl SealCertificate {
    /// `true` if every precommit comes from a distinct member of `committee` (which must be the
    /// committee of the certificate's epoch), every signature verifies, and the signers' weight
    /// reaches [`QuorumCommittee::quorum_threshold`].
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        if committee.epoch != self.epoch
            || self.precommits.is_empty()
            || self.precommits.len() > committee.members().len()
        {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut weight = 0u64;
        for precommit in &self.precommits {
            if !seen.insert(precommit.validator) {
                return false;
            }
            let message = seal_vote_message(
                chain,
                self.epoch,
                self.round,
                SealVoteKind::Precommit,
                Some(&self.seal_id),
                &precommit.state_root,
            );
            match verify_member_signature(
                committee,
                &precommit.validator,
                &message,
                &precommit.signature,
            ) {
                Some(w) => weight = weight.saturating_add(w),
                None => return false,
            }
        }
        weight >= committee.quorum_threshold()
    }

    /// Whether precommits in this certificate holding more than a third of `committee`'s
    /// weight name `state_root`. Members with less than a third of the weight may be faulty,
    /// so then at least one honest member held exactly that state when the epoch opened. Only
    /// meaningful for a certificate that [`Self::verify`] accepts against `committee`.
    pub fn attests_state_root(&self, committee: &QuorumCommittee, state_root: &Hash32) -> bool {
        if *state_root == Hash32::from_bytes([0u8; 32]) {
            return false;
        }
        let weight: u128 = self
            .precommits
            .iter()
            .filter(|p| p.state_root == *state_root)
            .filter_map(|p| committee.get_member(&p.validator))
            .map(|m| u128::from(m.weight))
            .sum();
        weight * 3 > u128::from(committee.total_weight())
    }

    /// The members of `committee` whose precommits in this certificate verify against their
    /// keys in it, each with its weight there, in address order. Unlike [`Self::verify`],
    /// `committee` may be any committee: a node that still waits on its own Epoch 0 asks which
    /// members of the committee that seal elected have signed seals of another chain
    /// (`xcr_kernel::seal_chain::backs_rival_genesis`). Precommits from anyone else, and ones
    /// that do not verify, are left out.
    pub fn signers_in(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> BTreeMap<Address, u64> {
        let mut signers = BTreeMap::new();
        for precommit in &self.precommits {
            if signers.contains_key(&precommit.validator) {
                continue;
            }
            let message = seal_vote_message(
                chain,
                self.epoch,
                self.round,
                SealVoteKind::Precommit,
                Some(&self.seal_id),
                &precommit.state_root,
            );
            if let Some(weight) = verify_member_signature(
                committee,
                &precommit.validator,
                &message,
                &precommit.signature,
            ) {
                signers.insert(precommit.validator, weight);
            }
        }
        signers
    }

    /// `epoch (8) ‖ round (4) ‖ seal id (32) ‖ count (2) ‖ precommits`, each `validator (32) ‖
    /// state root (32) ‖ signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(&(self.precommits.len() as u16).to_le_bytes());
        for p in &self.precommits {
            out.extend_from_slice(p.validator.as_bytes());
            out.extend_from_slice(p.state_root.as_bytes());
            out.extend_from_slice(&(p.signature.len() as u16).to_le_bytes());
            out.extend_from_slice(&p.signature);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4
            + 32
            + 2
            + self
                .precommits
                .iter()
                .map(|p| 32 + 32 + 2 + p.signature.len())
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let count = take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::MAX_COMMITTEE_MEMBERS {
            return None;
        }
        let mut precommits = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let state_root = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
            let signature = take_signature(bytes, pos)?;
            precommits.push(SealPrecommit {
                validator,
                state_root,
                signature,
            });
        }
        Some(Self {
            epoch,
            round,
            seal_id,
            precommits,
        })
    }
}

/// Two conflicting messages signed by one committee member for the same round: proof that the
/// member is faulty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealEquivocation {
    Proposal {
        first: SealProposal,
        second: SealProposal,
    },
    Vote {
        first: SealVote,
        second: SealVote,
    },
}

impl SealEquivocation {
    /// The faulty member, if both messages verify against `committee` and really conflict.
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<Address> {
        match self {
            Self::Proposal { first, second } => {
                let conflicting = first.epoch == second.epoch
                    && first.round == second.round
                    && first.proposer == second.proposer
                    && (first.seal_id != second.seal_id || first.valid_round != second.valid_round);
                (conflicting
                    && first.verify_signature(chain, committee)
                    && second.verify_signature(chain, committee))
                .then_some(first.proposer)
            }
            Self::Vote { first, second } => {
                let conflicting = first.epoch == second.epoch
                    && first.round == second.round
                    && first.kind == second.kind
                    && first.validator == second.validator
                    && first.seal_id != second.seal_id;
                (conflicting
                    && first.verify(chain, committee).is_some()
                    && second.verify(chain, committee).is_some())
                .then_some(first.validator)
            }
        }
    }
}

pub(super) fn encode_optional_id(id: Option<&Hash32>, out: &mut Vec<u8>) {
    match id {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(id.as_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
}

pub(super) fn decode_optional_id(bytes: &[u8], pos: &mut usize) -> Option<Option<Hash32>> {
    let present = take_flag(bytes, pos)?;
    let raw = take_array::<32>(bytes, pos)?;
    if !present && raw != [0u8; 32] {
        return None;
    }
    Some(present.then_some(Hash32::from_bytes(raw)))
}

pub(super) fn take_flag(bytes: &[u8], pos: &mut usize) -> Option<bool> {
    match take_array::<1>(bytes, pos)?[0] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

pub(super) fn take_signature(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u16(bytes, pos)? as usize;
    if len == 0 || len > MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let signature = bytes.get(*pos..pos.checked_add(len)?)?.to_vec();
    *pos += len;
    Some(signature)
}

pub(super) fn take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let arr = bytes.get(*pos..pos.checked_add(N)?)?.try_into().ok()?;
    *pos += N;
    Some(arr)
}

pub(super) fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

pub(super) fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

pub(super) fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}
