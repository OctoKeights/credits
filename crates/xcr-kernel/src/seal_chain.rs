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

//! The chain of certified seals, and how a node that catches up checks it.
//!
//! A node that falls behind must not take a peer's word for the epoch, its seed or its
//! committee, nor for the ledger it would adopt (audit finding XCR-04). It checks instead a
//! chain of seal headers from a point it already trusts: Epoch 0's seal, valid by its work, or
//! the latest seal it applied itself. Each later seal must carry the certificate of the
//! committee the seal before it elected, and names in its header the committee it elects in
//! turn, so trust is handed from committee to committee and never taken from the peer.
//!
//! A ledger snapshot is taken right after one of those seals. The ledger's state root cannot be
//! in a seal's id (instant payments are not ordered by seals), so it is attested by the next
//! seal's certificate: its precommits name the state root each signer held when it applied the
//! seal, and a snapshot is adopted only when precommits holding more than a third of that
//! committee's weight name its root ([`check_certified_snapshot`]). Members holding less than a
//! third may be faulty, so at least one honest member held exactly that state.
//!
//! **Checkpoints.** Walking every seal from Epoch 0 grows without bound (each certificate holds
//! up to 21 hybrid signatures, about 50 KB). Every [`checkpoint_interval`] epochs, the members of
//! the committee that the previous checkpoint seal elected also sign a handover to the new
//! checkpoint seal ([`HandoverCertificate`]). A chain may then go from one checkpoint to the
//! next with a single link proven by that handover ([`SealProof::Handover`]), so a joiner checks
//! one link per checkpoint interval plus the seals since the last checkpoint, and a node keeps
//! only those. Trust still passes only from a committee to the committee it elected or vouched
//! for, starting from a seal the joiner already trusts.

use std::collections::BTreeMap;

use xcr_consensus::{
    HandoverCertificate, NetworkProfile, QuorumCommittee, QuorumMember, RuleSchedule,
    SealCertificate,
};
use xcr_crypto::{HybridKeyBundle, PublicKey};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32, SecurityEndurancePool};
use xcr_wire::p2p::{SealHeader, SealReserves};

use crate::seal::{
    SealShares, SupplyBeforeSeal, committee_root, seal_body_digest, seal_header_id, seal_outcome,
    verify_seal_shares,
};

/// Why a chain of seals was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRejected(pub &'static str);

impl core::fmt::Display for ChainRejected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// Epochs between two checkpoints: a checkpoint seal is the seal of an epoch that is a
/// multiple of this (Epoch 0's seal is the first). About a day on the public networks (one
/// epoch a minute) and a few seconds on a development network.
pub const fn checkpoint_interval(network: NetworkProfile) -> u64 {
    match network {
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta => 1_440,
        NetworkProfile::LocalDevnet => 8,
    }
}

/// Whether the seal of `epoch` is a checkpoint seal on `network`.
pub const fn is_checkpoint(network: NetworkProfile, epoch: EpochId) -> bool {
    epoch.0.is_multiple_of(checkpoint_interval(network))
}

/// What proves one seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealProof {
    /// Epoch 0's seal, valid by the work of its shares (no committee exists before it).
    Genesis(SealShares),
    /// A later seal: precommits of its epoch's committee worth a quorum.
    Certified(SealCertificate),
    /// A checkpoint seal, vouched for by the committee the previous checkpoint seal elected
    /// (see the module documentation). It follows that previous checkpoint seal directly.
    Handover(HandoverCertificate),
}

/// One seal in the chain: its header, what proves it, and the committee it elects for the next
/// epoch (address, key, voting weight, in address order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealLink {
    pub header: SealHeader,
    pub proof: SealProof,
    pub next_committee: Vec<(Address, PublicKey, u64)>,
}

impl SealLink {
    /// The seal's id on `chain`.
    pub fn seal_id(&self, chain: &ChainDomain) -> Hash32 {
        seal_header_id(chain, &self.header)
    }

    /// The committee this seal elects, as a [`QuorumCommittee`] (without key bundles).
    pub fn elected_committee(&self) -> QuorumCommittee {
        QuorumCommittee::new(
            EpochId(self.header.epoch.0 + 1),
            self.next_committee
                .iter()
                .map(|&(address, public_key, weight)| QuorumMember {
                    address,
                    public_key,
                    weight,
                    wan_rtt_ms: 165,
                })
                .collect(),
        )
    }

    /// The seats of `committee`, as a link lists them.
    pub fn seats_of(committee: &QuorumCommittee) -> Vec<(Address, PublicKey, u64)> {
        committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect()
    }
}

/// Where a chain of seals has got to: the last seal checked and what it leads to.
#[derive(Clone, Debug)]
pub struct ChainTip {
    /// The epoch the last seal opened (Epoch 0 before any seal).
    pub next_epoch: EpochId,
    /// The last seal's id (zero before any seal).
    pub seal_id: Hash32,
    /// The seed of `next_epoch`.
    pub next_epoch_seed: Hash32,
    /// The committee of `next_epoch` (none before Epoch 0 is sealed).
    pub committee: Option<QuorumCommittee>,
    /// The time the last seal carries (zero before any seal).
    pub time_unix: u64,
    /// The Security Endurance Pool after the last seal.
    pub endurance: Amount,
}

impl ChainTip {
    /// The start of the chain: nothing sealed yet, Epoch 0 with seed `epoch0_seed`.
    pub fn genesis(epoch0_seed: Hash32) -> Self {
        Self {
            next_epoch: EpochId(0),
            seal_id: Hash32::ZERO,
            next_epoch_seed: epoch0_seed,
            committee: None,
            time_unix: 0,
            endurance: Amount::ZERO,
        }
    }

    /// The tip after `link`, which must already have been checked against this tip.
    pub fn after(chain: &ChainDomain, link: &SealLink) -> Self {
        Self {
            next_epoch: EpochId(link.header.epoch.0 + 1),
            seal_id: link.seal_id(chain),
            next_epoch_seed: link.header.next_epoch_seed,
            committee: Some(link.elected_committee()),
            time_unix: link.header.time_unix,
            endurance: link.header.endurance_after,
        }
    }
}

/// Attaches every bundle in `bundles` that belongs to a member of `committee`.
fn attach_bundles(committee: &mut QuorumCommittee, bundles: &BTreeMap<Address, HybridKeyBundle>) {
    for member in committee.members_missing_key_bundles() {
        if let Some(bundle) = bundles.get(&member) {
            committee.attach_key_bundle(bundle);
        }
    }
}

/// Checks `link` against `tip` and returns the tip after it. `bundles` holds the hybrid
/// validator key bundles the certificate's signers need; `min_genesis_authors` is how many
/// distinct authors Epoch 0's seal needs (`min_quorum_peers`).
pub fn check_seal_link(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    tip: &ChainTip,
    link: &SealLink,
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<ChainTip, ChainRejected> {
    let header = &link.header;
    if let SealProof::Handover(_) = &link.proof {
        // A skip link: from the checkpoint seal the tip is at to the next checkpoint seal. Its
        // previous seal and seed belong to seals it skips, so the handover vouches for them.
        let interval = checkpoint_interval(rules.network());
        let Some(from) = tip.next_epoch.0.checked_sub(1) else {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        };
        if !from.is_multiple_of(interval) || Some(header.epoch.0) != from.checked_add(interval) {
            return Err(ChainRejected(
                "a handover does not lead from one checkpoint to the next",
            ));
        }
    } else {
        if header.epoch != tip.next_epoch {
            return Err(ChainRejected("a seal is missing from the chain"));
        }
        if header.prev_seal_id != tip.seal_id {
            return Err(ChainRejected("a seal does not follow the seal before it"));
        }
        if header.epoch_seed != tip.next_epoch_seed {
            return Err(ChainRejected("a seal names the wrong epoch seed"));
        }
    }
    if header.time_unix < tip.time_unix {
        return Err(ChainRejected("a seal is dated before the seal before it"));
    }
    let elected = link.elected_committee();
    let max_members = rules
        .rules_at(EpochId(header.epoch.0 + 1))
        .max_committee_members;
    if elected.members().len() != link.next_committee.len()
        || elected.members().is_empty()
        || elected.members().len() > max_members
        || link
            .next_committee
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
        || link
            .next_committee
            .iter()
            .any(|(address, public_key, _)| public_key.to_address() != *address)
    {
        return Err(ChainRejected("a seal elects a malformed committee"));
    }
    if committee_root(&elected) != header.next_committee_root {
        return Err(ChainRejected(
            "the committee a seal elects is not the one its header names",
        ));
    }
    let id = link.seal_id(chain);
    match (&link.proof, &tip.committee) {
        (SealProof::Genesis(shares), None) => {
            if header.epoch != EpochId(0) || tip.seal_id != Hash32::ZERO {
                return Err(ChainRejected("only Epoch 0's seal is proven by work"));
            }
            let verified = verify_seal_shares(rules, EpochId(0), &header.epoch_seed, &[], shares)
                .map_err(|rejected| ChainRejected(rejected.0))?;
            if verified.voting_author_count() < min_genesis_authors.max(1) {
                return Err(ChainRejected(
                    "Epoch 0's seal carries work from too few authors",
                ));
            }
            if header.body_digest
                != seal_body_digest(&[], &SealReserves::default(), Amount::ZERO, shares)
            {
                return Err(ChainRejected(
                    "Epoch 0's seal is not the one its header names",
                ));
            }
            let outcome = seal_outcome(
                rules,
                EpochId(0),
                &header.epoch_seed,
                Amount::ZERO,
                SupplyBeforeSeal::default(),
                &verified,
                SecurityEndurancePool {
                    balance: tip.endurance,
                },
            );
            if outcome.next_epoch_seed != header.next_epoch_seed
                || committee_root(&outcome.next_committee) != header.next_committee_root
                || outcome.endurance_after.balance != header.endurance_after
            {
                return Err(ChainRejected(
                    "Epoch 0's seal does not lead where its header says",
                ));
            }
        }
        (SealProof::Certified(certificate), Some(committee)) => {
            if committee.epoch != header.epoch
                || certificate.epoch != header.epoch
                || certificate.seal_id != id
            {
                return Err(ChainRejected("a certificate is for another seal"));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            if !certificate.verify(chain, &committee) {
                return Err(ChainRejected(
                    "a seal's certificate is not signed by a quorum of its committee",
                ));
            }
        }
        (SealProof::Handover(handover), Some(committee)) => {
            if handover.from_epoch.0 + 1 != tip.next_epoch.0
                || handover.from_seal_id != tip.seal_id
                || handover.to_epoch != header.epoch
                || handover.to_seal_id != id
            {
                return Err(ChainRejected("a handover is for another seal"));
            }
            let mut committee = committee.clone();
            attach_bundles(&mut committee, bundles);
            if !handover.verify(chain, &committee) {
                return Err(ChainRejected(
                    "a handover is not signed by a quorum of the checkpoint committee",
                ));
            }
        }
        (SealProof::Genesis(_), Some(_)) => {
            return Err(ChainRejected("only Epoch 0's seal is proven by work"));
        }
        (SealProof::Certified(_) | SealProof::Handover(_), None) => {
            return Err(ChainRejected("Epoch 0's seal must be proven by its work"));
        }
    }
    Ok(ChainTip::after(chain, link))
}

/// Whether a node whose only seal is an Epoch 0 that no certificate has followed yet may leave
/// it for the chain `links`, which starts from a different Epoch 0.
///
/// Epoch 0's seal is valid by work alone, so nodes that start a network together can each seal
/// one, and a seal elects the next committee from the authors it credits. `own` is the committee
/// the node's own Epoch 0 seal elected. While no certificate of `own` follows that seal, the node
/// holds it provisionally: it leaves it only for a chain that members of `own` holding **more
/// than a third** of its weight have signed, by a precommit in one of the chain's certificates or
/// a signature in one of its handovers. Members holding a third or less may be faulty, so at
/// least one honest member of the node's own committee follows that chain; and once that much of
/// `own` follows another chain, `own` can no longer certify a seal of the node's chain without
/// some of them signing twice. A minority that seals an Epoch 0 of its own, and certifies seals
/// after it among itself, therefore cannot pull the node over. The chain itself must still be
/// checked from Epoch 0 ([`check_seal_chain`]): this only decides whether the node may start
/// from Epoch 0 rather than from its own seal. "More work" plays no part.
pub fn backs_rival_genesis(chain: &ChainDomain, own: &QuorumCommittee, links: &[SealLink]) -> bool {
    let mut signers: BTreeMap<Address, u64> = BTreeMap::new();
    for link in links {
        let signed = match &link.proof {
            SealProof::Genesis(_) => continue,
            SealProof::Certified(certificate) => certificate.signers_in(chain, own),
            SealProof::Handover(handover) => handover.signers_in(chain, own),
        };
        signers.extend(signed);
    }
    let weight: u128 = signers.values().map(|w| u128::from(*w)).sum();
    weight * 3 > u128::from(own.total_weight())
}

/// Checks a chain of seals from a point this node already trusts, and returns the tips after
/// each seal it had not yet reached.
///
/// `trusted` lists the points this node trusts, latest first: the last seal it applied, the
/// last checkpoint seal it holds, and Epoch 0 ([`ChainTip::genesis`]). The chain is checked
/// from the latest of them it reaches: the link that opened that tip's epoch must have the
/// tip's seal id (a different one is a fork, which refuses the whole chain). A chain that keeps
/// only checkpoints and recent seals may skip a node's last seal; it must then reach the node's
/// last checkpoint seal instead. A gap, a link out of order or a fork refuses the whole chain.
pub fn check_seal_chain(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
) -> Result<Vec<ChainTip>, ChainRejected> {
    let mut start = None;
    for from in trusted {
        if from.next_epoch == EpochId(0) {
            start = Some((0, from));
            break;
        }
        let Some(joined) = links
            .iter()
            .position(|link| link.header.epoch.0 + 1 == from.next_epoch.0)
        else {
            continue;
        };
        if links[joined].seal_id(chain) != from.seal_id {
            return Err(ChainRejected(
                "the chain forks from the seals this node has applied",
            ));
        }
        start = Some((joined + 1, from));
        break;
    }
    let Some((start, from)) = start else {
        return Err(ChainRejected(
            "the chain does not reach the last seal this node trusts",
        ));
    };
    let mut tip = from.clone();
    let mut tips = Vec::with_capacity(links.len() - start);
    for link in &links[start..] {
        tip = check_seal_link(chain, rules, min_genesis_authors, &tip, link, bundles)?;
        tips.push(tip.clone());
    }
    Ok(tips)
}

/// Checks a peer's catch-up snapshot: `links` from a point this node trusts (`trusted`, as for
/// [`check_seal_chain`]), through the seal the snapshot was taken right after and one more seal,
/// whose certificate attests the snapshot's state root. `staged_root` is the root this node computed itself from the
/// snapshot's state. Returns the tip at the snapshot (the seal it was taken after) and the
/// tips after every seal this node had not reached.
///
/// The snapshot is refused unless every link checks out and the last seal's certificate has
/// precommits holding more than a third of its committee's weight that name `staged_root`.
pub fn check_certified_snapshot(
    chain: &ChainDomain,
    rules: &RuleSchedule,
    min_genesis_authors: usize,
    trusted: &[ChainTip],
    links: &[SealLink],
    bundles: &BTreeMap<Address, HybridKeyBundle>,
    staged_root: &Hash32,
) -> Result<(ChainTip, Vec<ChainTip>), ChainRejected> {
    let tips = check_seal_chain(chain, rules, min_genesis_authors, trusted, links, bundles)?;
    let (Some(last), true) = (links.last(), tips.len() >= 2) else {
        return Err(ChainRejected(
            "the chain does not reach past the seals this node has applied",
        ));
    };
    let at = &tips[tips.len() - 2];
    let SealProof::Certified(certificate) = &last.proof else {
        return Err(ChainRejected("no certificate attests the snapshot"));
    };
    let Some(committee) = at.committee.as_ref() else {
        return Err(ChainRejected("no committee attests the snapshot"));
    };
    if !certificate.attests_state_root(committee, staged_root) {
        return Err(ChainRejected(
            "the snapshot's state root is not the one the committee attests",
        ));
    }
    Ok((at.clone(), tips))
}
