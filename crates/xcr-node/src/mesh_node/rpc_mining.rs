// SPDX-License-Identifier: Apache-2.0

//! Mining RPCs: handing out a job and taking an earn-only share.

use super::*;

thread_local! {
    /// Scratchpad reused to recompute wallet-submitted earn-only shares (one per node thread).
    static EARN_ONLY_PAD: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl NodeState {
    pub(super) fn rpc_get_mining_job(&mut self, src: SocketAddr) -> io::Result<Flow> {
        let r = self.rules.rules_at(self.active_epoch);
        let ms_left = self
            .cfg
            .epoch_interval
            .saturating_sub(self.epoch_started_at.elapsed())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        let resp = NodeRpcResponse::MiningJob {
            epoch: self.active_epoch,
            epoch_seed: self.active_epoch_seed,
            min_cpu_zero_bits: r.min_cpu_zero_bits,
            scratchpad_words: r.ponc_vm.scratchpad_words.min(u32::MAX as usize) as u32,
            rounds: r.ponc_vm.rounds,
            ms_left_in_epoch: ms_left,
            mining_open: self.mining_open(),
        };
        let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
        Ok(Flow::Continue)
    }

    /// Accepts one nonce of earn-only work from a wallet. The node recomputes the share (one VM
    /// run), so the wallet can't claim more weight than its work gives, and gossips it with the
    /// author's own key as the reward key, so nobody along the way can redirect the reward.
    pub(super) fn rpc_submit_earn_only_share(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitEarnOnlyShare {
            epoch,
            nonce,
            signal_bits,
            author_pubkey,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let author = author_pubkey.to_address();
        let refuse = |this: &mut Self, why: &str| {
            let _ = send_rpc_reply(
                &mut this.endpoint,
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: this.ledger.state_merkle_root(),
                    message: why.to_owned(),
                },
            );
            Ok(Flow::Continue)
        };
        // Each submission costs this node one VM run, so each sender gets a bounded number.
        if !earn_only_submission_allowed(src.ip(), Instant::now()) {
            return refuse(
                self,
                "too many shares from this address; try again in a minute",
            );
        }
        if !self.mining_open() {
            return refuse(self, "this node isn't taking shares right now");
        }
        if epoch != self.active_epoch {
            return refuse(self, "that epoch has ended; fetch the current mining job");
        }
        // Rewards are paid to this key's Pocket, which must be a quantum-safe account on mainnet.
        if self.rules.rules_at(self.active_epoch).hybrid_accounts_only
            && !author_pubkey.scheme.is_quantum_safe_account()
        {
            return refuse(self, "rewards need a hybrid (quantum-safe) account key");
        }
        let r = self.rules.rules_at(self.active_epoch);
        let share = EARN_ONLY_PAD.with(|pad| {
            ComputeShare::try_earn_only_share_at_nonce(
                self.active_epoch,
                &self.active_epoch_seed,
                author,
                nonce,
                signal_bits,
                r.min_cpu_zero_bits,
                &r.ponc_vm,
                &mut pad.borrow_mut(),
            )
        });
        let Some(share) = share else {
            return refuse(self, "that nonce doesn't meet the difficulty");
        };
        if self.share_dag.upsert_best_cpu_share(share.clone()) != Ok(true) {
            return refuse(self, "not better than your best shares this epoch");
        }
        self.share_meta
            .insert(author, (author_pubkey, author_pubkey));
        let id = share.id;
        let weight = share.verified_weight;
        broadcast_encrypted(
            &mut self.endpoint,
            &mut self.sessions,
            None,
            &P2pMessage::GossipShare {
                share,
                author_pubkey,
                reward_pubkey: author_pubkey,
            },
        );
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: id,
                amount: Amount::ZERO,
                new_state_root: self.ledger.state_merkle_root(),
                message: format!("share accepted (weight {weight})"),
            },
        );
        Ok(Flow::Continue)
    }
}
