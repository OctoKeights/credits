// SPDX-License-Identifier: Apache-2.0

//! Sealing Epoch 0, which has no committee: authors that run a node take turns, and the seal is
//! valid by the work it carries.

use super::*;

/// `author`'s place in the order in which authors take their turn to seal Epoch 0: address
/// order among the authors that run a node. Earn-only authors (phones) have no turn.
pub(in crate::mesh_node) fn genesis_seal_rank(
    author: &Address,
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Option<usize> {
    share_meta
        .keys()
        .filter(|a| !dag.is_earn_only_author(a))
        .position(|a| a == author)
}

impl NodeState {
    /// Whether it is this node's turn to seal Epoch 0: authors take turns in address order, a
    /// few seconds apart, so that one seal is usually made and passed on before a second.
    pub(super) fn genesis_seal_turn(&self) -> bool {
        let Some(rank) = genesis_seal_rank(&self.local_address, &self.share_dag, &self.share_meta)
        else {
            return false;
        };
        self.epoch_started_at.elapsed()
            >= Duration::from_secs((rank as u64).saturating_mul(GENESIS_TURN_STAGGER_SECS))
    }

    /// Seals Epoch 0 once this node holds work from enough distinct authors and its turn has
    /// come. Epoch 0 settles no fees.
    pub(super) fn try_genesis_seal(&mut self) -> io::Result<()> {
        let needed = self.cfg.min_quorum_peers.max(1);
        if voting_author_count(&self.share_dag, &self.share_meta) < needed
            || !self.genesis_seal_turn()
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
        let id = seal_id(
            self.cfg.network.chain_id(),
            EpochId(0),
            &self.active_epoch_seed,
            time_unix,
            &[],
            &SealReserves::default(),
            Amount::ZERO,
            shares,
        );
        // Epoch 0 runs no contract operations: no committee exists yet to order them.
        self.apply_seal(
            EpochId(0),
            Amount::ZERO,
            time_unix,
            &[],
            &SealReserves::default(),
            shares,
            verified,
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
    /// committee, and only with work from the configured number of distinct authors: there is
    /// no smaller number it steps down to.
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
        let message = P2pMessage::GenesisSeal {
            time_unix,
            shares: shares.clone(),
        };
        self.apply_genesis_seal(time_unix, &shares, &verified, message.clone())?;
        broadcast_encrypted(&mut self.endpoint, &mut self.sessions, Some(src), &message);
        Ok(Flow::Continue)
    }
}
