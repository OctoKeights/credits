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

//! Sealing Epoch 0, which has no committee: authors that run a node take turns, and the seal is
//! valid by the work it carries.
//!
//! Nodes that start a network together must end on one Epoch 0 (`docs/CONSENSUS_PONC.md` §4.2,
//! "Epoch 0"). Three rules see to it:
//!
//! - **Epoch 0 runs its full time.** No node seals it before its own Epoch 0 interval is up, so
//!   by then every miner that started with it has been heard, and every node knows the same
//!   authors; and not while a miner it has only just heard of is still new to it. The author
//!   first in address order seals; the next only after a pause, and only if no seal has
//!   reached it.
//! - **Epoch 0 is judged like any seal.** A node still in Epoch 0 follows a peer's seal only if
//!   it credits every author the node has known of for a while and is dated close to its clock
//!   ([`judge_genesis_seal`]), unless it was made before the node's Epoch 0 opened.
//! - **An Epoch 0 is provisional until a certificate follows it.** A node that sealed or
//!   followed an Epoch 0 that the rest of the network did not leaves it for the other chain
//!   once members of its own committee holding more than a third of its weight have signed
//!   that chain's seals (`xcr_kernel::seal_chain::backs_rival_genesis`), and syncs to it through
//!   certified seals as any node that falls behind does.

use super::*;

/// `author`'s place in the order in which authors take their turn to seal Epoch 0: address
/// order among the share authors, each of which runs a node.
pub(in crate::mesh_node) fn genesis_seal_rank(
    author: &Address,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Option<usize> {
    share_meta.keys().position(|a| a == author)
}

impl NodeState {
    /// Whether it is this node's turn to seal Epoch 0. Epoch 0 runs its full time first, like
    /// every epoch, so that every miner that started with this node has been heard; then
    /// authors take turns in address order, a few seconds apart, so that one seal is made and
    /// passed on before a second.
    ///
    /// A node that runs a network alone (`xcr-node daemon`: Epoch 0 needs its own work only,
    /// and it has no peers and no seeds) has nobody to agree with, so it seals at once: a
    /// development node confirms within a second (`docs/CONSENSUS_PONC.md` §4.2.1).
    pub(super) fn genesis_seal_turn(&self) -> bool {
        let Some(rank) = genesis_seal_rank(&self.local_address, &self.share_meta) else {
            return false;
        };
        if self.runs_alone() {
            return true;
        }
        self.epoch_started_at.elapsed()
            >= self.cfg.epoch_interval
                + Duration::from_secs((rank as u64).saturating_mul(GENESIS_TURN_STAGGER_SECS))
    }

    /// Seals Epoch 0 once this node holds work from enough distinct authors and its turn has
    /// come, unless a peer has already proven that the network sealed it. Epoch 0 settles no
    /// fees.
    pub(super) fn try_genesis_seal(&mut self) -> io::Result<()> {
        let needed = self.cfg.min_quorum_peers.max(1);
        if self.share_meta.len() < needed
            || !self.genesis_seal_turn()
            || !(self.runs_alone() || self.seal.known_work.all_settled())
            || self.seal.proven_behind.is_some()
            || self.wan_sync.peer.is_some()
        {
            return Ok(());
        }
        let shares = select_seal_shares(&self.share_dag, &self.share_meta);
        let verified = match verify_seal_shares(
            &self.rules,
            EpochId(0),
            &self.active_epoch_seed,
            &self.last_seal_shares,
            &shares,
        ) {
            Ok(verified) if verified.voting_author_count() >= needed => verified,
            _ => return Ok(()),
        };
        let time_unix = current_unix_secs();
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &message);
        Ok(())
    }

    pub(super) fn apply_genesis_seal(
        &mut self,
        time_unix: u64,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        verified: &VerifiedSeal,
        message: P2pMessage,
    ) -> io::Result<()> {
        let (header, next_committee) = header_of(
            &self.seal_place(),
            time_unix,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            shares,
            verified,
        );
        let id = seal_header_id(&self.chain, &header);
        let link = SealLink {
            header,
            proof: SealProof::Genesis(shares.to_vec()),
            next_committee: SealLink::seats_of(&next_committee),
        };
        // Epoch 0 runs no contract operations: no committee exists yet to order them.
        self.apply_seal(
            EpochId(0),
            Amount::ZERO,
            time_unix,
            &[],
            &SealReserves::default(),
            shares,
            verified,
            link,
        )?;
        self.seal.remember(DecidedSeal {
            epoch: EpochId(0),
            seal_id: id,
            body: message,
            commit: None,
        });
        Ok(())
    }

    /// Epoch 0's seal from a peer. Taken only by a node that is itself still at Epoch 0 with no
    /// committee, only with work from the configured number of distinct authors (there is no
    /// smaller number it steps down to), and only if it passes [`judge_genesis_seal`].
    pub(in crate::mesh_node) fn on_genesis_seal(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GenesisSeal { time_unix, shares } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || self.wan_sync.peer.is_some()
            || self.active_epoch != EpochId(0)
            || self.committee.is_some()
            || time_unix > current_unix_secs().saturating_add(SEAL_TIME_MAX_AHEAD_SECS)
        {
            return Ok(Flow::Continue);
        }
        let needed = self.cfg.min_quorum_peers.max(1);
        let Ok(verified) = verify_seal_shares(
            &self.rules,
            EpochId(0),
            &self.active_epoch_seed,
            &self.last_seal_shares,
            &shares,
        ) else {
            return Ok(Flow::Continue);
        };
        if verified.voting_author_count() < needed {
            return Ok(Flow::Continue);
        }
        let now_unix = current_unix_secs();
        let opened_unix = now_unix.saturating_sub(self.epoch_started_at.elapsed().as_secs());
        let authors = author_shares(&shares, |author| verified.author_weight(author));
        if judge_genesis_seal(
            time_unix,
            &verified,
            &authors,
            now_unix,
            opened_unix,
            &self.seal.known_work,
            &self.share_dag,
            &self.share_meta,
        ) != Verdict::Valid
        {
            return Ok(Flow::Continue);
        }
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, Some(src), &message);
        Ok(Flow::Continue)
    }
}

impl NodeState {
    /// Whether this node runs a network by itself: Epoch 0 needs work from one author only,
    /// and it has no seed peers and no peer sessions.
    pub(in crate::mesh_node) fn runs_alone(&self) -> bool {
        self.cfg.min_quorum_peers <= 1 && self.cfg.seed_peers.is_empty() && self.sessions.is_empty()
    }

    /// Whether this node holds an Epoch 0 seal that no certificate has followed yet: its only
    /// seal is Epoch 0's, and it is in Epoch 1.
    pub(in crate::mesh_node) fn holds_provisional_genesis(&self) -> bool {
        self.active_epoch == EpochId(1)
            && self
                .seal_chain
                .last()
                .is_some_and(|link| link.header.epoch == EpochId(0))
    }

    /// The committee this node's own Epoch 0 seal elected, with every key bundle this node
    /// holds for its members and those in `extra`.
    pub(in crate::mesh_node) fn provisional_committee(
        &self,
        extra: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Option<QuorumCommittee> {
        if !self.holds_provisional_genesis() {
            return None;
        }
        let mut committee = self.committee.clone()?;
        for member in committee.members_missing_key_bundles() {
            if let Some(bundle) = self
                .validator_bundles
                .get(&member)
                .or_else(|| self.seal_chain.bundles.get(&member))
                .or_else(|| extra.get(&member))
            {
                committee.attach_key_bundle(bundle);
            }
        }
        Some(committee)
    }

    /// A seal of epoch 1 or later that does not follow this node's provisional Epoch 0
    /// arrived from `src`, proven by `proof`. If members of this node's own committee signed
    /// it, the network may have gone on from another Epoch 0: sync from `src`. One proof holds
    /// the signatures of only some members, so whether the node may take that chain is decided
    /// on the whole chain the peer sends with its snapshot (`backs_rival_genesis`, in
    /// `adopt_certified_snapshot`): more than a third of this node's committee must have signed
    /// it. A peer whose chain falls short is set aside like any peer whose snapshot is refused.
    pub(in crate::mesh_node) fn on_rival_genesis_seal(
        &mut self,
        src: SocketAddr,
        proof: &SealProof,
    ) {
        let Some(committee) = self.provisional_committee(&BTreeMap::new()) else {
            return;
        };
        let signers = match proof {
            SealProof::Genesis(_) => return,
            SealProof::Certified(certificate) => certificate.signers_in(&self.chain, &committee),
            SealProof::Handover(handover) => handover.signers_in(&self.chain, &committee),
        };
        if !signers.is_empty() && self.start_catch_up_sync(src) {
            eprintln!(
                "[seal] members of this node's Epoch 1 committee signed seals that follow another Epoch 0; checking that chain"
            );
        }
    }
}
