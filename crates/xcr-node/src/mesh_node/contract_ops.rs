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
//!
//! Instant payments are not ordered by seals: a payment is final as soon as a quorum of the
//! committee has voted for it, and nodes apply it when they hear so. An operation that takes
//! money from a Pocket therefore has to run on the same balance everywhere, whichever of that
//! Pocket's payments a node has heard of. So a seal names the Pockets its operations spend
//! from, each with the number of payments it has made ([`xcr_net::SealReserves`]); a node runs
//! the seal's operations only once those Pockets stand at exactly those numbers, and an
//! operation may take money from no other Pocket. `payment_guards` holds the voting rules that
//! stop a payment and a seal from both taking the same money.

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
/// The file beside the WAL that keeps the receipts across a restart (E3).
pub(super) const RECEIPTS_FILE: &str = "contract_receipts.bin";
const RECEIPTS_MAGIC: [u8; 8] = *b"XCRRCP01";
const RECEIPTS_DOMAIN: &str = "XCR.NODE.CONTRACT_RECEIPTS.V1";
/// A record that keeps a receipt, and one that drops it.
const RECEIPT_KEEP: u8 = 1;
const RECEIPT_DROP: u8 = 0;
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
    /// Where the receipts are kept across a restart; none in tests that run no node.
    receipt_log: Option<side_log::SideLog>,
    /// The operations recent seals ran, for peers catching up.
    sealed: VecDeque<(EpochId, Hash32, Vec<u8>)>,
    last_request: Option<Instant>,
}

impl ContractOps {
    /// The operations of a node whose data directory is `data_dir`, with the receipts it kept
    /// before it last stopped: a client that sent an operation before a restart still gets
    /// its result.
    pub(crate) fn open(data_dir: &Path) -> Self {
        let (log, bodies) = side_log::SideLog::open(
            data_dir.join(RECEIPTS_FILE),
            RECEIPTS_MAGIC,
            RECEIPTS_DOMAIN,
        );
        let mut ops = Self::default();
        for body in &bodies {
            let (Some(&kind), Some(id)) = (
                body.first(),
                body.get(1..33)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .map(Hash32::from_bytes),
            ) else {
                continue;
            };
            match kind {
                RECEIPT_KEEP => {
                    if let Some(receipt) = body.get(33..).and_then(NodeRpcResponse::decode) {
                        ops.keep_receipt(id, receipt);
                    }
                }
                _ => ops.drop_receipt_in_memory(&id),
            }
        }
        ops.receipt_log = Some(log);
        ops.compact_receipts();
        ops
    }

    fn keep_receipt(&mut self, id: Hash32, receipt: NodeRpcResponse) {
        if self.receipts.insert(id, receipt).is_none() {
            self.receipt_order.push_back(id);
        }
        while self.receipt_order.len() > MAX_RECEIPTS {
            if let Some(oldest) = self.receipt_order.pop_front() {
                self.receipts.remove(&oldest);
            }
        }
    }

    fn drop_receipt_in_memory(&mut self, id: &Hash32) {
        if self.receipts.remove(id).is_some() {
            self.receipt_order.retain(|kept| kept != id);
        }
    }

    /// Forgets the receipt of `id`: the operation will run again, so its old result is out
    /// of date.
    pub(crate) fn drop_receipt(&mut self, id: &Hash32) {
        if !self.receipts.contains_key(id) {
            return;
        }
        self.drop_receipt_in_memory(id);
        if let Some(log) = &mut self.receipt_log {
            let mut body = vec![RECEIPT_DROP];
            body.extend_from_slice(id.as_bytes());
            log.append(&body);
        }
        self.compact_receipts();
    }

    /// Rewrites the receipts file once most of its records are no longer needed.
    fn compact_receipts(&mut self) {
        let Some(log) = &mut self.receipt_log else {
            return;
        };
        if log.records <= 2 * self.receipts.len().max(MAX_RECEIPTS / 4) {
            return;
        }
        let bodies: Vec<Vec<u8>> = self
            .receipt_order
            .iter()
            .filter_map(|id| self.receipts.get(id).map(|r| receipt_record(id, r)))
            .collect();
        log.rewrite(bodies.iter().map(Vec::as_slice));
    }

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

    /// The wanted operations, in the order they came: the ones a seal may list.
    pub(crate) fn wanted_in_order(&self) -> Vec<Hash32> {
        let mut wanted: Vec<(u64, Hash32)> = self
            .held
            .iter()
            .filter(|(_, op)| op.wanted)
            .map(|(id, op)| (op.arrival, *id))
            .collect();
        wanted.sort_unstable();
        wanted.into_iter().map(|(_, id)| id).collect()
    }

    fn record(&mut self, epoch: EpochId, id: Hash32, encoded: Vec<u8>, receipt: NodeRpcResponse) {
        if let Some(log) = &mut self.receipt_log {
            log.append(&receipt_record(&id, &receipt));
        }
        self.keep_receipt(id, receipt);
        self.compact_receipts();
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

fn receipt_record(id: &Hash32, receipt: &NodeRpcResponse) -> Vec<u8> {
    let mut body = vec![RECEIPT_KEEP];
    body.extend_from_slice(id.as_bytes());
    receipt.encode_into(&mut body);
    body
}

/// What an operation would do as the ledger stands.
enum OpCheck {
    /// Nothing: this is the answer its client gets.
    Answer(NodeRpcResponse),
    /// It would change the ledger, and the first thing it writes takes money from these
    /// Pockets.
    WouldRun { spenders: BTreeSet<Address> },
}

/// The seal's reserves while a proposer is choosing its operations.
#[derive(Default)]
struct ReservesInProgress {
    pockets: BTreeMap<Address, u64>,
    stealth: BTreeMap<Address, Amount>,
}

impl ReservesInProgress {
    fn finish(self) -> xcr_net::SealReserves {
        xcr_net::SealReserves {
            pockets: self.pockets.into_iter().collect(),
            stealth: self.stealth.into_iter().collect(),
            pool: None,
        }
    }
}

/// The request inside `encoded`, if it is a contract operation: something a seal may list.
fn decode_contract_op(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

impl NodeState {
    /// The time a contract operation would run at if the next seal were made now.
    fn next_seal_time_estimate(&self) -> u64 {
        xcr_kernel::seal::proposed_seal_time(
            current_unix_secs(),
            self.seal.last_seal_time_unix,
            self.seal_time_cap_epoch()
                .map(super::seal_agreement::epoch_interval_ms),
        )
    }

    /// What `req` would do as the ledger stands, without doing it.
    fn check_contract_op(&mut self, req: &NodeRpcRequest) -> io::Result<OpCheck> {
        let rules_now = *self.rules.rules_at(self.active_epoch);
        let now_unix = self.next_seal_time_estimate();
        let active_epoch = self.active_epoch;
        let network = self.cfg.network;
        // Whatever the operation touches besides the ledger is given a copy.
        let mut fee_bits = self.unsettled_fee_bits;
        let mut swap_offers = self.swap_offers.clone();
        let mut announcements = BTreeMap::new();
        self.ledger.watch_spenders();
        // As if the next seal were opened now: spends are charged to its day.
        let (outcome, stopped) = self
            .ledger
            .with_seal_clock(active_epoch, now_unix, |ledger| {
                ledger.check_only(|ledger| {
                    run_contract_request(
                        &self.chain,
                        req,
                        ledger,
                        &mut announcements,
                        None,
                        &mut fee_bits,
                        &mut swap_offers,
                        active_epoch,
                        &rules_now,
                        network,
                        None,
                        now_unix,
                    )
                })
            });
        let spenders = self.ledger.end_spend_guard();
        match outcome {
            // The handler stopped at the first thing it tried to write.
            Err(e) if stopped && xcr_storage::is_check_only_stop(&e) => {
                Ok(OpCheck::WouldRun { spenders })
            }
            // The ledger refused its first record: it would take more than a Pocket may
            // still spend today, or it is a free transfer for another day than the seal's.
            Err(e)
                if xcr_storage::over_daily_limit(&e).is_some()
                    || xcr_storage::free_transfer_off_seal_day(&e).is_some() =>
            {
                Ok(OpCheck::Answer(NodeRpcResponse::Error(format!(
                    "this operation cannot run: {e}"
                ))))
            }
            Err(e) => Err(e),
            Ok((_, mutated, _)) if mutated || stopped => Ok(OpCheck::WouldRun { spenders }),
            Ok((resp, _, _)) => Ok(OpCheck::Answer(resp)),
        }
    }

    /// The operations this node would put in a seal now, with the Pockets and stealth outputs
    /// the seal reserves for them.
    ///
    /// Operations are taken in the order they came. One that would no longer change anything
    /// is dropped. One is left for a later seal when this validator has voted for a payment
    /// from a Pocket it spends from and has not seen that payment applied (the payment may
    /// already be final, so the operation must not run ahead of it), or when the seal has no
    /// room left to reserve what it needs.
    pub(super) fn choose_seal_ops(&mut self) -> (Vec<Hash32>, xcr_net::SealReserves) {
        let mut ops = Vec::new();
        let mut reserves = ReservesInProgress::default();
        for id in self.contract_ops.wanted_in_order() {
            if ops.len() >= xcr_net::p2p::MAX_SEAL_OPS {
                break;
            }
            let Some(req) = self.contract_ops.body(&id).and_then(decode_contract_op) else {
                self.contract_ops.forget(&id);
                continue;
            };
            let spenders = match self.check_contract_op(&req) {
                Ok(OpCheck::WouldRun { spenders }) => spenders,
                Ok(OpCheck::Answer(_)) => {
                    // Something that ran since it arrived left it nothing to do.
                    if let Some(op) = self.contract_ops.held.get_mut(&id) {
                        op.wanted = false;
                    }
                    continue;
                }
                Err(_) => continue,
            };
            if self.reserve_for_op(&req, &spenders, &mut reserves) {
                ops.push(id);
            }
        }
        self.reserve_due_estates(&mut reserves);
        (ops, reserves.finish())
    }

    /// Reserves the Pocket of each owner whose estate the seal will pay out
    /// ([`crate::vault_and_legacy::advance_legacy_policies_at_epoch`] pays out only estates
    /// whose Pocket the seal reserves), as for an operation spending from it. An estate left
    /// out (a payment from it still unapplied here, or no room) is paid out by a later seal.
    fn reserve_due_estates(&mut self, reserves: &mut ReservesInProgress) {
        let next_epoch = EpochId(self.active_epoch.0.saturating_add(1));
        for owner in crate::vault_and_legacy::estates_due_at(&self.ledger, next_epoch) {
            if reserves.pockets.contains_key(&owner) {
                continue;
            }
            if reserves.pockets.len() >= xcr_net::p2p::MAX_SEAL_RESERVED_POCKETS {
                break;
            }
            let Some(payments_made) = self.ledger.pockets.get(&owner).map(|p| p.state.nonce) else {
                continue;
            };
            if let Some((number, _)) = self.unapplied_payment_vote(owner, payments_made) {
                self.adopt_unfinished_payment(owner, number);
                continue;
            }
            reserves.pockets.insert(owner, payments_made);
        }
    }

    /// Adds to `reserves` what one operation needs. Returns whether the seal can take the
    /// operation; if not, `reserves` is unchanged.
    fn reserve_for_op(
        &mut self,
        req: &NodeRpcRequest,
        spenders: &BTreeSet<Address>,
        reserves: &mut ReservesInProgress,
    ) -> bool {
        let mut pockets = Vec::with_capacity(spenders.len());
        for pocket in spenders {
            let Some(payments_made) = self.ledger.pockets.get(pocket).map(|p| p.state.nonce) else {
                return false;
            };
            if let Some((number, _)) = self.unapplied_payment_vote(*pocket, payments_made) {
                self.adopt_unfinished_payment(*pocket, number);
                return false;
            }
            pockets.push((*pocket, payments_made));
        }
        let new_pockets = pockets
            .iter()
            .filter(|(pocket, _)| !reserves.pockets.contains_key(pocket))
            .count();
        if reserves.pockets.len() + new_pockets > xcr_net::p2p::MAX_SEAL_RESERVED_POCKETS {
            return false;
        }
        if let NodeRpcRequest::ClaimStealthUtxo {
            one_time_address, ..
        } = req
        {
            let amount = self
                .ledger
                .stealth_utxos
                .get(one_time_address)
                .copied()
                .unwrap_or(Amount::ZERO);
            // Each output is claimed once in a seal, for the amount it holds here.
            if amount.is_zero()
                || reserves.stealth.contains_key(one_time_address)
                || reserves.stealth.len() >= xcr_net::p2p::MAX_SEAL_RESERVED_STEALTH
            {
                return false;
            }
            reserves.stealth.insert(*one_time_address, amount);
        }
        reserves.pockets.extend(pockets);
        true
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
            if let OpCheck::Answer(resp) = self.check_contract_op(req)? {
                let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                return Ok(Flow::Continue);
            }
            // Sent again after it ran, and it would run again: its old result is out of date.
            self.contract_ops.drop_receipt(&id);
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
        let wanted = matches!(self.check_contract_op(&req), Ok(OpCheck::WouldRun { .. }));
        if wanted {
            // If it ran before, it would run again: its old result is out of date.
            self.contract_ops.drop_receipt(&id);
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
    ///
    /// The caller has made sure the Pockets and stealth outputs in `reserves` stand here as the
    /// seal says. An operation may take money from those Pockets only: any other Pocket may
    /// have a payment on its way that some nodes have applied and others have not. An
    /// operation that tries is refused whole, on every node alike, and its client is told to
    /// send it again.
    pub(super) fn run_sealed_contract_ops(
        &mut self,
        epoch: EpochId,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &xcr_net::SealReserves,
    ) -> io::Result<()> {
        // A release in its shadow run replays this log and states the ledger at this same point,
        // just before the seal opens; the two must agree (docs/UPGRADES.md §12).
        if self.swarm_updater.shadow_running() {
            self.swarm_updater
                .expect_shadow_checkpoint(epoch.0, &self.ledger);
        }
        // Everything the seal does from here runs at its epoch and time (`pocket_spending`).
        self.ledger
            .append_nosync(WalRecord::OpenSeal { epoch, time_unix })?;
        self.ledger
            .allow_spenders(reserves.pockets.iter().map(|(pocket, _)| *pocket).collect());
        self.sealed_stealth = Some(reserves.stealth.iter().copied().collect());
        let ran = self.run_listed_ops(epoch, time_unix, ops);
        self.ledger.end_spend_guard();
        self.sealed_stealth = None;
        ran?;
        self.settle_due_contracts(time_unix)?;
        self.ledger.flush_wal()
    }

    fn run_listed_ops(&mut self, epoch: EpochId, time_unix: u64, ops: &[Hash32]) -> io::Result<()> {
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
                Some(req) => self.run_one_sealed_op(&req, time_unix)?,
                // Not an operation at all: it does nothing, on every node alike.
                None => NodeRpcResponse::Error("not a contract operation".to_owned()),
            };
            self.contract_ops.record(epoch, *id, encoded, receipt);
        }
        Ok(())
    }

    /// Runs one operation of a seal. If it is refused for spending from a Pocket the seal did
    /// not reserve, everything it touched outside the ledger is put back and the refusal is
    /// its result.
    fn run_one_sealed_op(
        &mut self,
        req: &NodeRpcRequest,
        time_unix: u64,
    ) -> io::Result<NodeRpcResponse> {
        let fee_bits = self.unsettled_fee_bits;
        let swap_offers = self.swap_offers.clone();
        let stealth = self.sealed_stealth.clone();
        let records_before = self.ledger.record_count();
        match self.execute_unified_contract_rpc(req, time_unix) {
            Ok((receipt, _)) => Ok(receipt),
            Err(e) if xcr_storage::undeclared_spender(&e).is_some() => {
                if self.ledger.record_count() != records_before {
                    // Every operation's first record names all the Pockets it spends from
                    // (the dry run relies on it). One that does not is a bug in its handler.
                    eprintln!(
                        "[seal] BUG: an operation was refused part-way for spending from a \
                         Pocket its first record did not ({e})"
                    );
                }
                self.unsettled_fee_bits = fee_bits;
                self.swap_offers = swap_offers;
                self.sealed_stealth = stealth;
                Ok(NodeRpcResponse::Error(
                    "this operation was not run: it spends from a Pocket its seal had not set \
                     aside for it. Send it again"
                        .to_owned(),
                ))
            }
            Err(e)
                if (xcr_storage::unknown_pocket(&e).is_some()
                    || xcr_storage::over_daily_limit(&e).is_some()
                    || xcr_storage::free_transfer_off_seal_day(&e).is_some())
                    && self.ledger.record_count() == records_before =>
            {
                // The ledger refused the operation's first record because it would pay an
                // address that has no Pocket, take more from a Pocket than its daily limit
                // still allows on the seal's day, or use a free transfer of another day.
                // Nothing was written, so the refusal is the operation's result on every node,
                // and nothing is lost.
                self.unsettled_fee_bits = fee_bits;
                self.swap_offers = swap_offers;
                self.sealed_stealth = stealth;
                Ok(NodeRpcResponse::Error(format!(
                    "this operation was not run: {e}"
                )))
            }
            Err(e) => Err(e),
        }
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
        assert_eq!(ops.wanted_in_order(), vec![id(9), id(1)]);
        // An operation this node did not want is still there for a seal that lists it.
        assert!(ops.missing(&[id(3), id(9)]).is_empty());
        assert_eq!(ops.missing(&[id(7)]), vec![id(7)]);
        // Wanting it later puts it in line where it first arrived.
        assert!(ops.hold(id(3), vec![2], true, now));
        assert!(!ops.hold(id(3), vec![2], true, now));
        assert_eq!(ops.wanted_in_order(), vec![id(9), id(3), id(1)]);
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
        assert!(ops.wanted_in_order().is_empty());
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

    /// Receipts are kept on disk: a node opened again on the same directory answers a client
    /// that asks for the result of an operation it ran before it stopped, and forgets one it
    /// dropped (E3).
    #[test]
    fn receipts_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("xcr_receipts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ran = NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: id(1),
            amount: Amount::from_bits(5),
            new_state_root: id(9),
            message: "ran".to_owned(),
        };
        {
            let mut ops = ContractOps::open(&dir);
            ops.record(EpochId(1), id(1), vec![1], ran.clone());
            ops.record(EpochId(1), id(2), vec![2], ran.clone());
            ops.drop_receipt(&id(2));
        }
        let ops = ContractOps::open(&dir);
        assert_eq!(ops.receipt(&id(1)), Some(&ran));
        assert_eq!(ops.receipt(&id(2)), None);
        // A torn last record is dropped, and what came before it is kept.
        let path = dir.join(RECEIPTS_FILE);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&[200, 0, 0, 0, 1, 2]);
        fs::write(&path, &bytes).unwrap();
        let ops = ContractOps::open(&dir);
        assert_eq!(ops.receipt(&id(1)), Some(&ran));
        let _ = fs::remove_dir_all(&dir);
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
