// SPDX-License-Identifier: Apache-2.0

//! Contract operations: held until a seal lists them, then run in the seal's order
//! (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! A contract operation is any request that changes contract state: an HTLC, a pool swap, an
//! order, a handle, a vault withdrawal and so on. Running one where and when it happens to
//! arrive gives every node its own result: two swaps on one pool reach two nodes in opposite
//! orders, or an expiry falls between two nodes' clocks. So a node never runs an operation on
//! arrival. It holds the operation and passes it on, the committee's seal for the epoch lists
//! the operations it runs by id, in order, and every node runs exactly that list at the time
//! the seal carries. The seal is certified by the committee, so there is one list and one time.
//!
//! A node asked for an operation first checks whether it would change anything as the ledger
//! stands ([`xcr_storage::PersistentLedger::check_only`]). One that would not (a bad signature,
//! an expired lock, a repeat of something already done) is answered at once and goes no
//! further, so it cannot take up room in a seal.

use super::*;

/// Most operations a node holds while they wait for a seal.
const MAX_HELD_OPS: usize = 4_096;
/// Most bytes of held operations.
const MAX_HELD_OP_BYTES: usize = 64 * 1024 * 1024;
/// How long an operation waits for a seal before the node forgets it. The sender can send it
/// again.
const HELD_OP_LIFETIME: Duration = Duration::from_secs(600);
/// How often a waiting operation is sent to peers again.
const HELD_OP_RESEND_EVERY: Duration = Duration::from_secs(20);
/// Receipts kept for clients that ask again.
const MAX_RECEIPTS: usize = 8_192;
/// Epochs for which the operations a seal ran are kept for peers that missed the seal.
const SEALED_OPS_EPOCHS: u64 = 8;
/// The least time between two requests for operations this node lacks.
const OP_REQUEST_EVERY: Duration = Duration::from_millis(200);

struct HeldOp {
    encoded: Vec<u8>,
    /// Where this operation stands in the order this node received them.
    arrival: u64,
    since: Instant,
    /// Whether the operation would have changed the ledger when this node checked it. Only
    /// those are passed on and proposed; the others are kept in case a seal lists them.
    wanted: bool,
    last_sent: Instant,
}

/// The contract operations a node holds, and the receipts of those that have run.
#[derive(Default)]
pub(crate) struct ContractOps {
    held: BTreeMap<Hash32, HeldOp>,
    held_bytes: usize,
    next_arrival: u64,
    receipts: BTreeMap<Hash32, NodeRpcResponse>,
    receipt_order: VecDeque<Hash32>,
    /// The operations recent seals ran, for peers catching up.
    sealed: VecDeque<(EpochId, Hash32, Vec<u8>)>,
    last_request: Option<Instant>,
}

impl ContractOps {
    fn body(&self, id: &Hash32) -> Option<&[u8]> {
        self.held
            .get(id)
            .map(|op| op.encoded.as_slice())
            .or_else(|| {
                self.sealed
                    .iter()
                    .find(|(_, sealed, _)| sealed == id)
                    .map(|(_, _, encoded)| encoded.as_slice())
            })
    }

    /// The ids among `ids` whose operations this node does not hold.
    pub(crate) fn missing(&self, ids: &[Hash32]) -> Vec<Hash32> {
        ids.iter()
            .filter(|id| self.body(id).is_none())
            .copied()
            .collect()
    }

    /// Takes in an operation. Returns whether it is new here, or newly wanted.
    fn hold(&mut self, id: Hash32, encoded: Vec<u8>, wanted: bool, now: Instant) -> bool {
        if let Some(op) = self.held.get_mut(&id) {
            let newly_wanted = wanted && !op.wanted;
            op.wanted |= wanted;
            return newly_wanted;
        }
        while self.held.len() >= MAX_HELD_OPS
            || self.held_bytes.saturating_add(encoded.len()) > MAX_HELD_OP_BYTES
        {
            // Make room: an operation nobody wanted goes first, then the one held longest.
            let Some(evict) = self
                .held
                .iter()
                .min_by_key(|(_, op)| (op.wanted, op.arrival))
                .map(|(held, _)| *held)
            else {
                return false;
            };
            self.forget(&evict);
        }
        self.held_bytes += encoded.len();
        self.held.insert(
            id,
            HeldOp {
                encoded,
                arrival: self.next_arrival,
                since: now,
                wanted,
                last_sent: now,
            },
        );
        self.next_arrival += 1;
        true
    }

    fn forget(&mut self, id: &Hash32) -> Option<Vec<u8>> {
        let op = self.held.remove(id)?;
        self.held_bytes -= op.encoded.len();
        Some(op.encoded)
    }

    /// The operations to put in the next seal: the wanted ones, in the order they came.
    pub(crate) fn choose_for_seal(&self) -> Vec<Hash32> {
        let mut wanted: Vec<(u64, Hash32)> = self
            .held
            .iter()
            .filter(|(_, op)| op.wanted)
            .map(|(id, op)| (op.arrival, *id))
            .collect();
        wanted.sort_unstable();
        wanted.truncate(xcr_net::p2p::MAX_SEAL_OPS);
        wanted.into_iter().map(|(_, id)| id).collect()
    }

    fn record(&mut self, epoch: EpochId, id: Hash32, encoded: Vec<u8>, receipt: NodeRpcResponse) {
        if self.receipts.insert(id, receipt).is_none() {
            self.receipt_order.push_back(id);
        }
        while self.receipt_order.len() > MAX_RECEIPTS {
            if let Some(oldest) = self.receipt_order.pop_front() {
                self.receipts.remove(&oldest);
            }
        }
        self.sealed.push_back((epoch, id, encoded));
        while self
            .sealed
            .front()
            .is_some_and(|(sealed, _, _)| sealed.0.saturating_add(SEALED_OPS_EPOCHS) < epoch.0)
        {
            self.sealed.pop_front();
        }
    }

    pub(crate) fn receipt(&self, id: &Hash32) -> Option<&NodeRpcResponse> {
        self.receipts.get(id)
    }
}

/// The request inside `encoded`, if it is a contract operation: something a seal may list.
fn decode_contract_op(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

impl NodeState {
    /// The time a contract operation would run at if the next seal were made now.
    fn next_seal_time_estimate(&self) -> u64 {
        current_unix_secs().max(self.seal.last_seal_time_unix)
    }

    /// What `req` would do as the ledger stands, without doing it: `None` if it would change
    /// something, and otherwise the answer the client gets.
    fn check_contract_op(&mut self, req: &NodeRpcRequest) -> io::Result<Option<NodeRpcResponse>> {
        let rules_now = *self.rules.rules_at(self.active_epoch);
        let now_unix = self.next_seal_time_estimate();
        let active_epoch = self.active_epoch;
        // Whatever the operation touches besides the ledger is given a copy.
        let mut fee_bits = self.unsettled_fee_bits;
        let mut swap_offers = self.swap_offers.clone();
        let mut announcements = BTreeMap::new();
        let (outcome, stopped) = self.ledger.check_only(|ledger| {
            run_contract_request(
                req,
                ledger,
                &mut announcements,
                None,
                &mut fee_bits,
                &mut swap_offers,
                active_epoch,
                &rules_now,
                now_unix,
            )
        });
        match outcome {
            // The handler stopped at the first thing it tried to write.
            Err(e) if stopped && xcr_storage::is_check_only_stop(&e) => Ok(None),
            Err(e) => Err(e),
            Ok((_, mutated, _)) if mutated || stopped => Ok(None),
            Ok((resp, _, _)) => Ok(Some(resp)),
        }
    }

    /// A contract operation from a client. One that would change nothing as the ledger stands
    /// is answered with the reason; any other is held for the next seal and passed on, and the
    /// client is told to ask for its result ([`Self::rpc_contract_receipt`]).
    pub(super) fn submit_contract_op(
        &mut self,
        src: SocketAddr,
        req: &NodeRpcRequest,
    ) -> io::Result<Flow> {
        let encoded = req.encode();
        let id = xcr_net::contract_op_id(&encoded);
        if !self.contract_ops.held.get(&id).is_some_and(|op| op.wanted) {
            if let Some(resp) = self.check_contract_op(req)? {
                let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                return Ok(Flow::Continue);
            }
            // Sent again after it ran, and it would run again: its old result is out of date.
            self.contract_ops.receipts.remove(&id);
            if self
                .contract_ops
                .hold(id, encoded.clone(), true, Instant::now())
            {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::ContractOp {
                        encoded_rpc: encoded,
                    },
                );
            }
        }
        self.reply_contract_pending(src, id);
        Ok(Flow::Continue)
    }

    fn reply_contract_pending(&mut self, src: SocketAddr, op_id: Hash32) {
        let until_seal = self
            .cfg
            .epoch_interval
            .saturating_sub(self.epoch_started_at.elapsed());
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::ContractPending {
                op_id,
                retry_after_ms: (until_seal.as_millis() as u32).clamp(50, 1_000),
            },
        );
    }

    /// A client asks for the result of an operation it sent: the result if the operation has
    /// run, and word that it is still pending if this node holds it.
    pub(super) fn rpc_contract_receipt(&mut self, src: SocketAddr, op_id: Hash32) {
        if let Some(receipt) = self.contract_ops.receipt(&op_id) {
            let _ = send_rpc_reply(&mut self.endpoint, src, receipt);
        } else if self.contract_ops.held.contains_key(&op_id) {
            self.reply_contract_pending(src, op_id);
        } else {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "this node does not know that operation: it waited too long for a seal, or \
                     the node restarted. Check the result and send it again if it did not run"
                        .to_owned(),
                ),
            );
        }
    }

    /// A contract operation from a peer. It is kept, and passed on if it is new here and would
    /// change something as this node's ledger stands. It is not run.
    pub(super) fn on_contract_op(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::ContractOp { encoded_rpc } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        let id = xcr_net::contract_op_id(&encoded_rpc);
        if self.contract_ops.held.contains_key(&id) {
            return Ok(Flow::Continue);
        }
        let Some(req) = decode_contract_op(&encoded_rpc) else {
            return Ok(Flow::Continue);
        };
        let wanted = matches!(self.check_contract_op(&req), Ok(None));
        if wanted {
            // If it ran before, it would run again: its old result is out of date.
            self.contract_ops.receipts.remove(&id);
        }
        if self
            .contract_ops
            .hold(id, encoded_rpc.clone(), wanted, Instant::now())
            && wanted
        {
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                Some(src),
                &P2pMessage::ContractOp { encoded_rpc },
            );
        }
        Ok(Flow::Continue)
    }

    /// A peer asks for operations a seal names: send the ones held here.
    pub(super) fn on_request_contract_ops(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestContractOps { ids } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        for id in ids {
            if let Some(encoded) = self.contract_ops.body(&id) {
                let reply = P2pMessage::ContractOp {
                    encoded_rpc: encoded.to_vec(),
                };
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
            }
        }
        Ok(Flow::Continue)
    }

    /// Asks for the operations in `ids` this node lacks: `from` if it is known who has them,
    /// every peer otherwise. Returns whether any are lacking.
    pub(super) fn request_missing_ops(&mut self, ids: &[Hash32], from: Option<SocketAddr>) -> bool {
        let missing = self.contract_ops.missing(ids);
        if missing.is_empty() {
            return false;
        }
        let now = Instant::now();
        if self
            .contract_ops
            .last_request
            .is_some_and(|at| now.saturating_duration_since(at) < OP_REQUEST_EVERY)
        {
            return true;
        }
        self.contract_ops.last_request = Some(now);
        let request = P2pMessage::RequestContractOps { ids: missing };
        match from {
            Some(peer) => {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &request);
            }
            None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &request),
        }
        true
    }

    /// Runs the operations a seal lists, in its order and at its time, then pays out whatever
    /// fell due by that time. Every node that applies the seal does exactly this.
    pub(super) fn run_sealed_contract_ops(
        &mut self,
        epoch: EpochId,
        time_unix: u64,
        ops: &[Hash32],
    ) -> io::Result<()> {
        for id in ops {
            let Some(encoded) = self
                .contract_ops
                .forget(id)
                .or_else(|| self.contract_ops.body(id).map(<[u8]>::to_vec))
            else {
                // The seal is applied only once every operation it lists is held.
                return Err(io::Error::other(format!(
                    "seal of epoch {} lists a contract operation this node does not hold",
                    epoch.0
                )));
            };
            let receipt = match decode_contract_op(&encoded) {
                Some(req) => self.execute_unified_contract_rpc(&req, time_unix)?.0,
                // Not an operation at all: it does nothing, on every node alike.
                None => NodeRpcResponse::Error("not a contract operation".to_owned()),
            };
            self.contract_ops.record(epoch, *id, encoded, receipt);
        }
        self.settle_due_contracts(time_unix)?;
        self.ledger.flush_wal()
    }

    /// Forgets operations that waited too long, and sends the others to peers again now and
    /// then: a peer that was away, or whose ledger was a step behind when it first saw one,
    /// gets another chance to hold it.
    pub(super) fn tend_contract_ops(&mut self) {
        let now = Instant::now();
        let expired: Vec<Hash32> = self
            .contract_ops
            .held
            .iter()
            .filter(|(_, op)| now.saturating_duration_since(op.since) >= HELD_OP_LIFETIME)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.contract_ops.forget(&id);
        }
        let mut resend = Vec::new();
        for op in self.contract_ops.held.values_mut() {
            if op.wanted && now.saturating_duration_since(op.last_sent) >= HELD_OP_RESEND_EVERY {
                op.last_sent = now;
                resend.push(op.encoded.clone());
            }
        }
        for encoded_rpc in resend {
            broadcast_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                None,
                &P2pMessage::ContractOp { encoded_rpc },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    #[test]
    fn a_seal_takes_wanted_operations_in_the_order_they_came() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        assert!(ops.hold(id(9), vec![1], true, now));
        assert!(ops.hold(id(3), vec![2], false, now));
        assert!(ops.hold(id(1), vec![3], true, now));
        assert_eq!(ops.choose_for_seal(), vec![id(9), id(1)]);
        // An operation this node did not want is still there for a seal that lists it.
        assert!(ops.missing(&[id(3), id(9)]).is_empty());
        assert_eq!(ops.missing(&[id(7)]), vec![id(7)]);
        // Wanting it later puts it in line where it first arrived.
        assert!(ops.hold(id(3), vec![2], true, now));
        assert!(!ops.hold(id(3), vec![2], true, now));
        assert_eq!(ops.choose_for_seal(), vec![id(9), id(3), id(1)]);
    }

    #[test]
    fn a_seal_never_lists_more_operations_than_fit() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        for n in 0..(xcr_net::p2p::MAX_SEAL_OPS as u32 + 10) {
            let op_id = domain_hash("test.op", &[&n.to_le_bytes()]);
            ops.hold(op_id, vec![0], true, now);
        }
        assert_eq!(ops.choose_for_seal().len(), xcr_net::p2p::MAX_SEAL_OPS);
    }

    #[test]
    fn an_operation_that_ran_stays_available_to_peers_and_answers_its_client() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        ops.hold(id(1), vec![7, 7], true, now);
        let encoded = ops.forget(&id(1)).unwrap();
        assert_eq!(ops.held_bytes, 0);
        ops.record(
            EpochId(4),
            id(1),
            encoded,
            NodeRpcResponse::Error("ran".to_owned()),
        );
        assert!(ops.receipt(&id(1)).is_some());
        assert_eq!(ops.body(&id(1)), Some(&[7u8, 7][..]));
        assert!(ops.choose_for_seal().is_empty());
        // Bodies go once the seal is too old to be asked for; the receipt stays.
        ops.record(
            EpochId(4 + SEALED_OPS_EPOCHS + 1),
            id(2),
            vec![1],
            NodeRpcResponse::Error("ran".to_owned()),
        );
        assert_eq!(ops.body(&id(1)), None);
        assert!(ops.receipt(&id(1)).is_some());
    }

    #[test]
    fn a_full_store_drops_unwanted_operations_first() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        ops.hold(id(1), vec![0; 8], true, now);
        ops.hold(id(2), vec![0; 8], false, now);
        for n in 0..MAX_HELD_OPS as u32 {
            let op_id = domain_hash("test.op", &[&n.to_le_bytes()]);
            ops.hold(op_id, vec![0], true, now);
        }
        assert!(ops.held.len() <= MAX_HELD_OPS);
        assert!(!ops.held.contains_key(&id(2)));
    }
}
