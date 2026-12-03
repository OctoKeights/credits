// SPDX-License-Identifier: Apache-2.0

//! Layer-1 **Zero-Custody Programmable Settlement Contracts** (`HTLC`, `PayChan`, `Check`, `SwapOffer`).
//!
//! Every node runs these handlers on the same operations, in the same order and at the same
//! time: the order and the time come from the epoch's seal (`contract_ops`,
//! `docs/CONSENSUS_PONC.md` §4.2.1). A handler must therefore decide everything from the
//! request, the ledger and the `now_unix` it is given, and never from the node's own clock.
//! Handlers do not change `PocketState::nonce`, so payment nonces never wait on a contract.

use std::collections::BTreeMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::ProtocolRules;
use xcr_crypto::Signature;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    AtomicSwapOffer, CredEvalContext, CredScript, DigitalCheck, LimitedKeyGrant, PayChanVoucher,
    TokenIssue, check_cancel_digest, check_cash_digest, covered_fee_digest, decode_witness_stack,
    group_pledge_create_digest, group_pledge_join_digest, htlc_lock_signing_digest,
    limited_key_revoke_digest, limited_key_spend_digest, paychan_open_signing_digest,
    script_vault_lock_digest, script_vault_spend_digest, token_send_digest, verify_htlc_preimage,
};
use xcr_storage::{
    PersistentLedger, StoredGroupPledge, StoredHtlc, StoredPayChannel, StoredScriptVault,
    StoredSessionState, StoredToken, WalRecord,
};
#[cfg(test)]
use xcr_types::MIN_BASE_FEE_BITS;
use xcr_types::{Amount, FeeSplit, Hash32, PocketState};

/// Values each request handler may need, computed once per request.
#[derive(Clone, Copy)]
struct HandlerCtx {
    now_unix: u64,
    min_fee: Amount,
    hybrid_accounts_only: bool,
    demo_fiat_mediator_enabled: bool,
}

/// [`execute_contract_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_contract_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_contract_rpc_with_rules(
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

/// Applies a contract RPC under `rules` (the rules in force at the node's current epoch).
/// Returns `(response, newly_mutated)`.
pub fn execute_contract_rpc_with_rules(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_contract_rpc_at(
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Applies a contract RPC at `now_unix`: the time of the seal that lists the operation, so
/// every node judges expiries and deadlines at the same moment.
pub fn execute_contract_rpc_at(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let min_fee = Amount::from_bits(rules.min_base_fee_bits);

    let ctx = HandlerCtx {
        now_unix,
        min_fee,
        hybrid_accounts_only: rules.hybrid_accounts_only,
        demo_fiat_mediator_enabled: rules.demo_fiat_mediator_enabled,
    };
    match req {
        req @ NodeRpcRequest::LockHtlc { .. } => {
            handle_lock_htlc(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClaimHtlc { .. } => {
            handle_claim_htlc(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::RefundHtlc { .. } => {
            handle_refund_htlc(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetHtlcs => {
            let escrows = ledger
                .htlcs
                .values()
                .rev()
                .take(32)
                .map(|h| {
                    (
                        h.escrow_id,
                        h.sender,
                        h.recipient,
                        h.amount,
                        h.hashlock,
                        h.expiry_unix,
                        h.status,
                        h.revealed_preimage,
                    )
                })
                .collect();
            Ok((NodeRpcResponse::HtlcList { escrows }, false))
        }

        NodeRpcRequest::GetHtlcById { escrow_id } => {
            let escrows = ledger
                .htlcs
                .get(escrow_id)
                .map(|h| {
                    vec![(
                        h.escrow_id,
                        h.sender,
                        h.recipient,
                        h.amount,
                        h.hashlock,
                        h.expiry_unix,
                        h.status,
                        h.revealed_preimage,
                    )]
                })
                .unwrap_or_default();
            Ok((NodeRpcResponse::HtlcList { escrows }, false))
        }

        req @ NodeRpcRequest::OpenPayChannel { .. } => {
            handle_open_pay_channel(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClosePayChannel { .. } => {
            handle_close_pay_channel(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetPayChannels => {
            let channels = ledger
                .pay_channels
                .values()
                .rev()
                .take(32)
                .map(|c| {
                    (
                        c.channel_id,
                        c.payer,
                        c.payer_pubkey,
                        c.payee,
                        c.deposit,
                        c.expiry_unix,
                        c.closed,
                        c.settled_amount,
                    )
                })
                .collect();
            Ok((NodeRpcResponse::PayChannelList { channels }, false))
        }

        req @ NodeRpcRequest::CashOrCancelCheck { .. } => {
            handle_cash_or_cancel_check(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::PostSwapOffer { .. } => {
            handle_post_swap_offer(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetSwapOffers => {
            let offers: Vec<Vec<u8>> = swap_offers
                .values()
                .filter(|(expiry_unix, _)| *expiry_unix > now_unix)
                .take(32)
                .map(|(_, raw)| raw.clone())
                .collect();
            Ok((NodeRpcResponse::SwapOfferList { offers }, false))
        }

        req @ NodeRpcRequest::LockScriptVault { .. } => {
            handle_lock_script_vault(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::SpendScriptVault { .. } => {
            handle_spend_script_vault(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ (NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::GetGuardianKey { .. }
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::GetFamilyPocket { .. }) => {
            crate::guardian_and_family::execute_guardian_and_family_rpc_at(req, ledger, now_unix)
        }

        req @ NodeRpcRequest::ExecuteLimitedKey { .. } => {
            handle_execute_limited_key(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::IssueToken { .. } => {
            handle_issue_token(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::SendToken { .. } => {
            handle_send_token(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetTokenBalances { owner } => {
            let assets = ledger
                .tokens
                .values()
                .take(32)
                .map(|a| {
                    let bal = owner
                        .and_then(|o| ledger.asset_balances.get(&(o, a.asset_id)).copied())
                        .unwrap_or(a.total_supply);
                    (
                        a.asset_id,
                        a.ticker.clone(),
                        a.total_supply,
                        a.decimals,
                        bal,
                    )
                })
                .collect();
            Ok((NodeRpcResponse::AssetPortfolio { assets }, false))
        }

        req @ NodeRpcRequest::CreateGroupPledge { .. } => {
            handle_create_group_pledge(req, ledger, swap_offers, unsettled_fee_bits)
        }

        req @ NodeRpcRequest::JoinGroupPledge { .. } => {
            handle_join_group_pledge(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::FinalizeGroupPledge { .. } => {
            handle_finalize_group_pledge(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::GetSupplyAndContractsSummary => {
            handle_get_supply_and_contracts_summary(req, ledger, swap_offers, unsettled_fee_bits)
        }

        req @ (NodeRpcRequest::OpenOfflineAllowance { .. }
        | NodeRpcRequest::ClaimOfflinePayment { .. }
        | NodeRpcRequest::CloseOfflineAllowance { .. }) => {
            crate::offline_allowance::execute_at(req, ledger, unsettled_fee_bits, rules, now_unix)
                .map(|out| {
                    out.unwrap_or((
                        NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
                        false,
                    ))
                })
        }

        req @ (NodeRpcRequest::CreateCancellableSend { .. }
        | NodeRpcRequest::CancelCancellableSend { .. }) => {
            crate::cancellable_sends::execute_cancellable_send_rpc(
                req,
                ledger,
                unsettled_fee_bits,
                rules,
                now_unix,
            )
        }

        _ => crate::exchange_and_polls::execute_exchange_and_polls_rpc_at(
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        ),
    }
}

fn handle_lock_htlc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix, min_fee, ..
    } = *ctx;
    let NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.htlcs.contains_key(escrow_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *escrow_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "HTLC already locked (idempotent)".to_owned(),
                },
                false,
            ));
        }
        let expected_id = htlc_lock_signing_digest(
            sender,
            recipient,
            *amount,
            *fee,
            hashlock,
            *expiry_unix,
            salt,
        );
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| sender_pubkey.verify(expected_id.as_bytes(), &s));
        if sender_pubkey.to_address() != *sender || expected_id != *escrow_id || !sig_ok {
            return Ok((
                reject(ledger, *escrow_id, "invalid HTLC lock signature or digest"),
                false,
            ));
        }
        if amount.is_zero() || *fee < min_fee || *expiry_unix <= now_unix {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "invalid HTLC amount, fee, or past expiry",
                ),
                false,
            ));
        }
        if !ledger.pockets.contains_key(recipient) {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "recipient Pocket must be registered first",
                ),
                false,
            ));
        }
        let Some(total_debit) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *escrow_id, "HTLC amount overflow"), false));
        };
        let Some(sender_sp) = ledger.pockets.get(sender) else {
            return Ok((reject(ledger, *escrow_id, "sender Pocket not found"), false));
        };
        let Some(new_sender_bal) = sender_sp.state.balance.checked_sub(total_debit) else {
            return Ok((
                reject(ledger, *escrow_id, "insufficient Pocket balance for HTLC"),
                false,
            ));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let htlc = StoredHtlc {
            escrow_id: *escrow_id,
            sender: *sender,
            recipient: *recipient,
            amount: *amount,
            hashlock: *hashlock,
            expiry_unix: *expiry_unix,
            status: 0,
            revealed_preimage: None,
        };
        ledger.append_nosync(WalRecord::UpsertHtlc {
            htlc,
            pocket_updates: vec![(*sender, new_sender_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *escrow_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: "HTLC conditional escrow locked on-chain".to_owned(),
            },
            true,
        ))
    }
}

fn handle_claim_htlc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(existing) = ledger.htlcs.get(escrow_id).cloned() else {
            return Ok((
                reject(ledger, *escrow_id, "HTLC escrow_id not found"),
                false,
            ));
        };
        if existing.status == 1 {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *escrow_id,
                    amount: existing.amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "HTLC already claimed".to_owned(),
                },
                false,
            ));
        }
        if now_unix >= existing.expiry_unix {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "HTLC timelock has expired; only refund is allowed",
                ),
                false,
            ));
        }
        if existing.status != 0 || !verify_htlc_preimage(preimage, &existing.hashlock) {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "HTLC not open or SHA-256 preimage mismatch",
                ),
                false,
            ));
        }
        let Some(rcv_sp) = ledger.pockets.get(&existing.recipient) else {
            return Ok((
                reject(ledger, *escrow_id, "recipient Pocket missing"),
                false,
            ));
        };
        let new_rcv_bal = rcv_sp.state.balance.saturating_add(existing.amount);
        let mut updated = existing.clone();
        updated.status = 1;
        updated.revealed_preimage = Some(*preimage);
        ledger.append_nosync(WalRecord::UpsertHtlc {
            htlc: updated,
            pocket_updates: vec![(existing.recipient, new_rcv_bal)],
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *escrow_id,
                amount: existing.amount,
                new_state_root: ledger.state_merkle_root(),
                message: "HTLC claimed via SHA-256 preimage (atomic swap preimage revealed)"
                    .to_owned(),
            },
            true,
        ))
    }
}

fn handle_refund_htlc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::RefundHtlc { escrow_id } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(existing) = ledger.htlcs.get(escrow_id).cloned() else {
            return Ok((
                reject(ledger, *escrow_id, "HTLC escrow_id not found"),
                false,
            ));
        };
        if existing.status == 2 {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *escrow_id,
                    amount: existing.amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "HTLC already refunded".to_owned(),
                },
                false,
            ));
        }
        if existing.status != 0 || now_unix < existing.expiry_unix {
            return Ok((
                reject(
                    ledger,
                    *escrow_id,
                    "HTLC not open or timelock has not expired yet",
                ),
                false,
            ));
        }
        let Some(snd_sp) = ledger.pockets.get(&existing.sender) else {
            return Ok((reject(ledger, *escrow_id, "sender Pocket missing"), false));
        };
        let new_snd_bal = snd_sp.state.balance.saturating_add(existing.amount);
        let mut updated = existing.clone();
        updated.status = 2;
        ledger.append_nosync(WalRecord::UpsertHtlc {
            htlc: updated,
            pocket_updates: vec![(existing.sender, new_snd_bal)],
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *escrow_id,
                amount: existing.amount,
                new_state_root: ledger.state_merkle_root(),
                message: "expired HTLC refunded 100% to sender Pocket".to_owned(),
            },
            true,
        ))
    }
}

fn handle_open_pay_channel(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer,
        payer_pubkey,
        payee,
        deposit,
        fee,
        expiry_unix,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.pay_channels.contains_key(channel_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *channel_id,
                    amount: *deposit,
                    new_state_root: ledger.state_merkle_root(),
                    message: "PayChan already open".to_owned(),
                },
                false,
            ));
        }
        if ledger.spent_nullifiers.contains(&opened_marker(channel_id)) {
            return Ok((
                reject(
                    ledger,
                    *channel_id,
                    "this channel was opened before and has since closed",
                ),
                false,
            ));
        }
        let expected_id =
            paychan_open_signing_digest(payer, payee, *deposit, *fee, *expiry_unix, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| payer_pubkey.verify(expected_id.as_bytes(), &s));
        if payer_pubkey.to_address() != *payer
            || expected_id != *channel_id
            || !sig_ok
            || deposit.is_zero()
            || *fee < min_fee
        {
            return Ok((
                reject(
                    ledger,
                    *channel_id,
                    "invalid PayChan open signature or params",
                ),
                false,
            ));
        }
        if !ledger.pockets.contains_key(payee) {
            return Ok((
                reject(ledger, *channel_id, "payee Pocket must be registered first"),
                false,
            ));
        }
        let Some(total_debit) = deposit.checked_add(*fee) else {
            return Ok((
                reject(ledger, *channel_id, "PayChan deposit overflow"),
                false,
            ));
        };
        let Some(payer_sp) = ledger.pockets.get(payer) else {
            return Ok((reject(ledger, *channel_id, "payer Pocket not found"), false));
        };
        let Some(new_payer_bal) = payer_sp.state.balance.checked_sub(total_debit) else {
            return Ok((
                reject(
                    ledger,
                    *channel_id,
                    "insufficient Pocket balance for PayChan",
                ),
                false,
            ));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        let channel = StoredPayChannel {
            channel_id: *channel_id,
            payer: *payer,
            payer_pubkey: *payer_pubkey,
            payee: *payee,
            deposit: *deposit,
            expiry_unix: *expiry_unix,
            closed: false,
            settled_amount: Amount::ZERO,
        };
        ledger.append_nosync(WalRecord::UpsertPayChan {
            channel,
            pocket_updates: vec![(*payer, new_payer_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.append_nosync(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![opened_marker(channel_id)],
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *channel_id,
                amount: *deposit,
                new_state_root: ledger.state_merkle_root(),
                message: "streaming PayChan opened on-chain".to_owned(),
            },
            true,
        ))
    }
}

/// What stays on record once a payment channel or script vault has been opened under `id`.
/// A closed channel and a spent vault are cleared away in time; without this the signed
/// request that opened one could be sent again to open it, and take the money, a second time,
/// and the voucher or witness that emptied it could then be sent again too.
fn opened_marker(id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OPENED.V1", &[id.as_bytes()])
}

fn handle_close_pay_channel(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount,
        voucher_sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(ch) = ledger.pay_channels.get(channel_id).cloned() else {
            return Ok((reject(ledger, *channel_id, "PayChan not found"), false));
        };
        if ch.closed {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *channel_id,
                    amount: ch.settled_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "PayChan already closed".to_owned(),
                },
                false,
            ));
        }
        let Some(total_capacity) = ch.deposit.checked_add(ch.settled_amount) else {
            return Ok((
                reject(ledger, *channel_id, "PayChan capacity overflow"),
                false,
            ));
        };
        if *cumulative_amount > total_capacity {
            return Ok((
                reject(
                    ledger,
                    *channel_id,
                    "cumulative voucher exceeds channel deposit",
                ),
                false,
            ));
        }
        let expired = now_unix >= ch.expiry_unix;
        if cumulative_amount.is_zero() {
            if !expired {
                return Ok((
                    reject(
                        ledger,
                        *channel_id,
                        "0-value channel close requires expiry_unix reached",
                    ),
                    false,
                ));
            }
        } else {
            let v = PayChanVoucher {
                channel_id: *channel_id,
                cumulative_amount: *cumulative_amount,
                signature_65: voucher_sig65.clone(),
            };
            if !v.verify_signature(&ch.payer_pubkey) {
                return Ok((
                    reject(ledger, *channel_id, "invalid PayChan voucher signature"),
                    false,
                ));
            }
            if *cumulative_amount < ch.settled_amount
                || (!expired && *cumulative_amount == ch.settled_amount)
            {
                return Ok((
                    reject(
                        ledger,
                        *channel_id,
                        "stale PayChan voucher does not advance settled amount",
                    ),
                    false,
                ));
            }
        }
        let target_settled = (*cumulative_amount).max(ch.settled_amount);
        let payee_delta = target_settled
            .checked_sub(ch.settled_amount)
            .unwrap_or(Amount::ZERO);
        let remaining_escrow = ch.deposit.checked_sub(payee_delta).unwrap_or(Amount::ZERO);
        let finalize_close = expired || remaining_escrow.is_zero() || ch.payer == ch.payee;
        let refund = if finalize_close {
            remaining_escrow
        } else {
            Amount::ZERO
        };
        // Money leaving the channel must have a Pocket to land in: a credit to a missing Pocket
        // would vanish. The channel stays as it is until both parties have one.
        if (!payee_delta.is_zero() && !ledger.pockets.contains_key(&ch.payee))
            || ((finalize_close || !refund.is_zero()) && !ledger.pockets.contains_key(&ch.payer))
        {
            return Ok((
                reject(
                    ledger,
                    *channel_id,
                    "a party to this channel has no Pocket to be paid into",
                ),
                false,
            ));
        }
        let mut updates = Vec::new();
        if ch.payer == ch.payee {
            if finalize_close && let Some(sp) = ledger.pockets.get(&ch.payer) {
                updates.push((ch.payer, sp.state.balance.saturating_add(ch.deposit)));
            }
        } else {
            if !payee_delta.is_zero()
                && let Some(sp) = ledger.pockets.get(&ch.payee)
            {
                updates.push((ch.payee, sp.state.balance.saturating_add(payee_delta)));
            }
            if !refund.is_zero()
                && let Some(sp) = ledger.pockets.get(&ch.payer)
            {
                updates.push((ch.payer, sp.state.balance.saturating_add(refund)));
            }
        }
        let mut updated_ch = ch;
        updated_ch.settled_amount = target_settled;
        updated_ch.closed = finalize_close;
        updated_ch.deposit = if finalize_close {
            Amount::ZERO
        } else {
            remaining_escrow
        };
        ledger.append_nosync(WalRecord::UpsertPayChan {
            channel: updated_ch,
            pocket_updates: updates,
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *channel_id,
                amount: *cumulative_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "PayChan settled (paid {}, auto-refunded {})",
                    cumulative_amount.format_symbolic(),
                    refund.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_cash_or_cancel_check(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix,
        min_fee,
        hybrid_accounts_only,
        ..
    } = *ctx;
    let NodeRpcRequest::CashOrCancelCheck {
        is_cancel,
        check_bytes,
        check_id,
        actor_pubkey,
        actual_amount,
        actor_sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(check_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *check_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "digital check already cashed or cancelled".to_owned(),
                },
                false,
            ));
        }
        let Some(chk) = DigitalCheck::from_bytes(check_bytes) else {
            return Ok((
                reject(
                    ledger,
                    *check_id,
                    "invalid or tampered DigitalCheck signature",
                ),
                false,
            ));
        };
        if chk.check_id != *check_id {
            return Ok((reject(ledger, *check_id, "check_id mismatch"), false));
        }
        let Some(actor_sig) = Signature::from_bytes(actor_sig65) else {
            return Ok((
                reject(ledger, *check_id, "malformed actor signature"),
                false,
            ));
        };

        if *is_cancel {
            if actor_pubkey.to_address() != chk.drawer
                || !actor_pubkey.verify(check_cancel_digest(check_id).as_bytes(), &actor_sig)
            {
                return Ok((
                    reject(ledger, *check_id, "only check drawer can cancel check"),
                    false,
                ));
            }
            ledger.append_nosync(WalRecord::SettleCheck {
                check_id: *check_id,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *check_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "digital check cancelled on-chain (0 XCR debited)".to_owned(),
                },
                true,
            ));
        }

        if now_unix > chk.expiry_unix {
            return Ok((
                reject(ledger, *check_id, "digital check has expired"),
                false,
            ));
        }
        if actual_amount.is_zero()
            || *actual_amount > chk.max_amount
            || actor_pubkey.to_address() != chk.payee
            || !actor_pubkey.verify(
                check_cash_digest(check_id, *actual_amount).as_bytes(),
                &actor_sig,
            )
        {
            return Ok((
                reject(
                    ledger,
                    *check_id,
                    "invalid payee signature or actual_amount exceeds check max_amount",
                ),
                false,
            ));
        }
        let Some(total_debit) = actual_amount.checked_add(min_fee) else {
            return Ok((reject(ledger, *check_id, "check amount overflow"), false));
        };
        let Some(drawer_cur_bal) = ledger.pockets.get(&chk.drawer).map(|sp| sp.state.balance)
        else {
            return Ok((reject(ledger, *check_id, "drawer Pocket not found"), false));
        };
        let Some(new_drawer_bal) = drawer_cur_bal.checked_sub(total_debit) else {
            return Ok((
                reject(ledger, *check_id, "insufficient drawer Pocket balance"),
                false,
            ));
        };
        let payee_is_new = !ledger.pockets.contains_key(&chk.payee);
        if payee_is_new && hybrid_accounts_only && !actor_pubkey.scheme.is_quantum_safe_account() {
            return Ok((
                reject(
                    ledger,
                    *check_id,
                    "mainnet accounts must use quantum-safe hybrid keys",
                ),
                false,
            ));
        }
        let mut updates = Vec::new();
        if chk.drawer == chk.payee {
            let net = drawer_cur_bal.checked_sub(min_fee).unwrap_or(Amount::ZERO);
            updates.push((chk.drawer, net));
        } else {
            updates.push((chk.drawer, new_drawer_bal));
            if let Some(payee) = ledger.pockets.get(&chk.payee) {
                updates.push((
                    chk.payee,
                    payee.state.balance.saturating_add(*actual_amount),
                ));
            }
        }
        let fs = FeeSplit::compute(min_fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::SettleCheck {
            check_id: *check_id,
            pocket_updates: updates,
            fee_burned: fs.burned,
        })?;
        // The record that takes the drawer's money comes first: it is the one a seal must have
        // reserved the drawer's Pocket for. A payee with no Pocket is given one holding the
        // amount.
        if payee_is_new {
            ledger.append_nosync(WalRecord::UpsertPocket {
                address: chk.payee,
                public_key: *actor_pubkey,
                state: PocketState::new(*actual_amount, Amount::from_credits(25).unwrap()),
            })?;
        }
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *check_id,
                amount: *actual_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "digital check cashed for {} (authorized max {})",
                    actual_amount.format_symbolic(),
                    chk.max_amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_post_swap_offer(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::PostSwapOffer { offer_bytes } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(offer) = AtomicSwapOffer::from_bytes(offer_bytes) else {
            return Ok((
                reject(ledger, Hash32::ZERO, "invalid signed AtomicSwapOffer"),
                false,
            ));
        };
        if offer.expiry_unix <= now_unix {
            return Ok((
                reject(ledger, offer.offer_id, "swap offer expiry is in the past"),
                false,
            ));
        }
        if swap_offers.contains_key(&offer.offer_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: offer.offer_id,
                    amount: offer.xcr_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "swap offer already published".to_owned(),
                },
                false,
            ));
        }
        if swap_offers.len() >= 256
            && let Some(&first_key) = swap_offers.keys().next()
        {
            swap_offers.remove(&first_key);
        }
        swap_offers.insert(offer.offer_id, (offer.expiry_unix, offer_bytes.clone()));
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: offer.offer_id,
                amount: offer.xcr_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "published signed P2P atomic swap offer ({} <-> {} {})",
                    offer.xcr_amount.format_symbolic(),
                    offer.counter_amount,
                    offer.counter_asset
                ),
            },
            true,
        ))
    }
}

fn handle_lock_script_vault(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::LockScriptVault {
        vault_id,
        depositor,
        depositor_pubkey,
        script_hash,
        amount,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.script_vaults.contains_key(vault_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *vault_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "CredScript vault already locked".to_owned(),
                },
                false,
            ));
        }
        if ledger.spent_nullifiers.contains(&opened_marker(vault_id)) {
            return Ok((
                reject(
                    ledger,
                    *vault_id,
                    "this vault was locked before and has since been spent",
                ),
                false,
            ));
        }
        let expected_id = script_vault_lock_digest(depositor, script_hash, *amount, *fee, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| depositor_pubkey.verify(expected_id.as_bytes(), &s));
        if depositor_pubkey.to_address() != *depositor
            || expected_id != *vault_id
            || !sig_ok
            || amount.is_zero()
            || *fee < min_fee
        {
            return Ok((
                reject(ledger, *vault_id, "invalid CredScript vault lock signature"),
                false,
            ));
        }
        let Some(total_debit) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *vault_id, "amount overflow"), false));
        };
        let Some(dep_bal) = ledger.pockets.get(depositor).map(|p| p.state.balance) else {
            return Ok((
                reject(ledger, *vault_id, "depositor Pocket not found"),
                false,
            ));
        };
        let Some(new_dep_bal) = dep_bal.checked_sub(total_debit) else {
            return Ok((
                reject(ledger, *vault_id, "insufficient Pocket balance"),
                false,
            ));
        };
        let before_bits = ledger.total_live_accounted_bits();
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertScriptVault {
            vault: StoredScriptVault {
                vault_id: *vault_id,
                depositor: *depositor,
                script_hash: *script_hash,
                amount: *amount,
                spent: false,
            },
            pocket_updates: vec![(*depositor, new_dep_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.append_nosync(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![opened_marker(vault_id)],
        })?;
        debug_assert_eq!(
            before_bits.saturating_sub(ledger.total_live_accounted_bits()),
            fee.bits() as u128
        );
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *vault_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: "CredScript P2SH smart vault locked on-chain".to_owned(),
            },
            true,
        ))
    }
}

fn handle_spend_script_vault(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix,
        demo_fiat_mediator_enabled,
        ..
    } = *ctx;
    let NodeRpcRequest::SpendScriptVault {
        vault_id,
        script_bytes,
        witness_bytes,
        payouts,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if !demo_fiat_mediator_enabled {
            let demo_med_seed = xcr_crypto::domain_hash(
                "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1",
                &[b"xcr-mainnet-2027-bisq-mediator-council"],
            )
            .0;
            let demo_med_pk = xcr_crypto::Keypair::from_seed(
                xcr_crypto::SignatureScheme::PocketSchnorr25519,
                demo_med_seed,
            )
            .public_key();
            if script_bytes
                .windows(32)
                .any(|w| w == demo_med_pk.merkle_root.as_bytes())
            {
                return Ok((
                    reject(
                        ledger,
                        *vault_id,
                        "demo P2P fiat mediator key is disabled on Mainnet",
                    ),
                    false,
                ));
            }
        }
        let Some(existing) = ledger.script_vaults.get(vault_id).cloned() else {
            return Ok((
                reject(ledger, *vault_id, "CredScript vault not found"),
                false,
            ));
        };
        if existing.spent {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *vault_id,
                    amount: existing.amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "CredScript vault already spent".to_owned(),
                },
                false,
            ));
        }
        let Some(script) = CredScript::from_bytes(script_bytes) else {
            return Ok((
                reject(ledger, *vault_id, "malformed CredScript bytecode"),
                false,
            ));
        };
        if script.script_hash() != existing.script_hash {
            return Ok((
                reject(ledger, *vault_id, "script_hash mismatch against P2SH vault"),
                false,
            ));
        }
        let Some(witness) = decode_witness_stack(witness_bytes) else {
            return Ok((
                reject(ledger, *vault_id, "malformed CredScript witness"),
                false,
            ));
        };
        let mut sum_payout = Amount::ZERO;
        for (dest, amt) in payouts {
            if amt.is_zero() || !ledger.pockets.contains_key(dest) {
                return Ok((
                    reject(ledger, *vault_id, "unregistered or zero payout recipient"),
                    false,
                ));
            }
            let Some(next) = sum_payout.checked_add(*amt) else {
                return Ok((reject(ledger, *vault_id, "payout sum overflow"), false));
            };
            sum_payout = next;
        }
        if sum_payout != existing.amount {
            return Ok((
                reject(
                    ledger,
                    *vault_id,
                    "payout sum must equal exact vault balance",
                ),
                false,
            ));
        }
        let ctx = CredEvalContext {
            spend_digest: script_vault_spend_digest(vault_id, payouts),
            now_unix,
            primary_recipient: payouts[0].0,
        };
        if !script.evaluate(&witness, &ctx) {
            return Ok((
                reject(ledger, *vault_id, "CredScript predicate evaluated to false"),
                false,
            ));
        }
        let before_bits = ledger.total_live_accounted_bits();
        let mut bal_map: BTreeMap<xcr_types::Address, Amount> = BTreeMap::new();
        for (dest, amt) in payouts {
            let held = bal_map
                .get(dest)
                .copied()
                .or_else(|| ledger.pockets.get(dest).map(|p| p.state.balance));
            let Some(cur) = held else {
                return Ok((
                    reject(ledger, *vault_id, "a payout has no Pocket to be paid into"),
                    false,
                ));
            };
            bal_map.insert(*dest, cur.saturating_add(*amt));
        }
        let updates: Vec<_> = bal_map.into_iter().collect();
        let mut spent_vault = existing.clone();
        spent_vault.spent = true;
        ledger.append_nosync(WalRecord::UpsertScriptVault {
            vault: spent_vault,
            pocket_updates: updates,
            fee_burned: Amount::ZERO,
        })?;
        debug_assert_eq!(before_bits, ledger.total_live_accounted_bits());
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *vault_id,
                amount: existing.amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "CredScript smart vault spent across {} recipient(s)",
                    payouts.len()
                ),
            },
            true,
        ))
    }
}

/// Most an uncovered limited-key spend may pay in fees, as a multiple of the minimum fee.
const LIMITED_KEY_MAX_FEE_MULTIPLE: u64 = 4;

/// Answers `GetLimitedKeyStates`: how much of each limited key has been spent and whether it
/// was revoked. Read-only. A key the ledger has never seen reports nothing spent.
pub fn limited_key_states(ledger: &PersistentLedger, session_ids: &[Hash32]) -> NodeRpcResponse {
    let states = session_ids
        .iter()
        .take(xcr_net::MAX_LIMITED_KEY_QUERY)
        .map(|id| match ledger.session_states.get(id) {
            Some(s) => (*id, s.cumulative_spent, s.revoked),
            None => (*id, Amount::ZERO, false),
        })
        .collect();
    NodeRpcResponse::LimitedKeyStates { states }
}

fn handle_execute_limited_key(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx {
        now_unix, min_fee, ..
    } = *ctx;
    let NodeRpcRequest::ExecuteLimitedKey {
        is_revoke,
        grant_bytes,
        session_id,
        spend_id,
        recipient,
        amount,
        fee,
        spend_salt,
        actor_pubkey,
        actor_sig65,
        sponsor,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(grant) = LimitedKeyGrant::from_bytes(grant_bytes) else {
            return Ok((
                reject(ledger, *session_id, "invalid LimitedKeyGrant"),
                false,
            ));
        };
        if grant.session_id != *session_id {
            return Ok((reject(ledger, *session_id, "session_id mismatch"), false));
        }
        let Some(actor_sig) = Signature::from_bytes(actor_sig65) else {
            return Ok((reject(ledger, *session_id, "malformed signature"), false));
        };
        let cur_state =
            ledger
                .session_states
                .get(session_id)
                .cloned()
                .unwrap_or(StoredSessionState {
                    session_id: *session_id,
                    cumulative_spent: Amount::ZERO,
                    revoked: false,
                });

        if *is_revoke {
            if cur_state.revoked {
                return Ok((
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        contract_id: *session_id,
                        amount: Amount::ZERO,
                        new_state_root: ledger.state_merkle_root(),
                        message: "limited key already revoked".to_owned(),
                    },
                    false,
                ));
            }
            if actor_pubkey.to_address() != grant.owner
                || !actor_pubkey
                    .verify(limited_key_revoke_digest(session_id).as_bytes(), &actor_sig)
            {
                return Ok((
                    reject(
                        ledger,
                        *session_id,
                        "only Pocket owner can revoke limited key",
                    ),
                    false,
                ));
            }
            let mut rev = cur_state;
            rev.revoked = true;
            let rev_tx = limited_key_revoke_digest(session_id);
            ledger.append_nosync(WalRecord::UpsertSessionState {
                tx_id: rev_tx,
                state: rev,
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *session_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "limited key revoked in 1-RTT".to_owned(),
                },
                true,
            ));
        }

        if ledger.spent_nullifiers.contains(spend_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *spend_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "session spend already finalized".to_owned(),
                },
                false,
            ));
        }
        // The owner may have changed the cap and end date since issuing the key.
        let (max_spend, expiry_unix) = crate::guardian_and_family::effective_limits(ledger, &grant);
        if cur_state.revoked || now_unix > expiry_unix {
            return Ok((
                reject(ledger, *spend_id, "limited key revoked or expired"),
                false,
            ));
        }
        if let Some(allowed) = grant.allowed_recipient
            && allowed != *recipient
        {
            return Ok((
                reject(ledger, *spend_id, "recipient violates session policy"),
                false,
            ));
        }
        let expected_spend = limited_key_spend_digest(session_id, recipient, *amount, spend_salt);
        if amount.is_zero()
            || *fee < min_fee
            || *actor_pubkey != grant.session_pubkey
            || expected_spend != *spend_id
            || !actor_pubkey.verify(expected_spend.as_bytes(), &actor_sig)
        {
            return Ok((
                reject(ledger, *spend_id, "invalid limited key spend signature"),
                false,
            ));
        }
        // The key's signature doesn't cover the fee, so whoever relays a spend could pick it.
        // Unless someone covers it (their signature binds the fee), the fee comes out of the
        // key's limit and may be at most a few times the minimum. Otherwise a relayer could
        // charge the owner any fee, outside the limit they agreed to.
        if sponsor.is_none()
            && fee.bits() > min_fee.bits().saturating_mul(LIMITED_KEY_MAX_FEE_MULTIPLE)
        {
            return Ok((
                reject(ledger, *spend_id, "limited key spend fee too high"),
                false,
            ));
        }
        let charged = if sponsor.is_some() {
            Some(*amount)
        } else {
            amount.checked_add(*fee)
        };
        let Some(new_cum) = charged.and_then(|c| cur_state.cumulative_spent.checked_add(c)) else {
            return Ok((
                reject(ledger, *spend_id, "cumulative spend overflow"),
                false,
            ));
        };
        if new_cum > max_spend {
            return Ok((
                reject(ledger, *spend_id, "exceeds limited key max_spend allowance"),
                false,
            ));
        }
        if !ledger.pockets.contains_key(recipient) {
            return Ok((
                reject(ledger, *spend_id, "recipient Pocket not found"),
                false,
            ));
        }

        let mut bal_map: BTreeMap<xcr_types::Address, Amount> = BTreeMap::new();
        let Some(owner_cur) = ledger.pockets.get(&grant.owner).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *spend_id, "owner Pocket not found"), false));
        };

        if let Some((sp_addr, sp_pk, sp_sig_bytes)) = sponsor {
            let Some(sp_sig) = Signature::from_bytes(sp_sig_bytes) else {
                return Ok((reject(ledger, *spend_id, "malformed sponsor sig"), false));
            };
            if sp_pk.to_address() != *sp_addr
                || !sp_pk.verify(covered_fee_digest(spend_id, *fee).as_bytes(), &sp_sig)
            {
                return Ok((
                    reject(ledger, *spend_id, "invalid covered-fee signature"),
                    false,
                ));
            }
            let Some(new_owner_bal) = owner_cur.checked_sub(*amount) else {
                return Ok((
                    reject(ledger, *spend_id, "insufficient owner balance"),
                    false,
                ));
            };
            bal_map.insert(grant.owner, new_owner_bal);
            let sp_cur = bal_map
                .get(sp_addr)
                .copied()
                .or_else(|| ledger.pockets.get(sp_addr).map(|p| p.state.balance))
                .unwrap_or(Amount::ZERO);
            let Some(new_sp_bal) = sp_cur.checked_sub(*fee) else {
                return Ok((
                    reject(ledger, *spend_id, "fee coverer has insufficient balance"),
                    false,
                ));
            };
            bal_map.insert(*sp_addr, new_sp_bal);
        } else {
            let Some(tot) = amount.checked_add(*fee) else {
                return Ok((reject(ledger, *spend_id, "overflow"), false));
            };
            let Some(new_owner_bal) = owner_cur.checked_sub(tot) else {
                return Ok((
                    reject(ledger, *spend_id, "insufficient owner balance"),
                    false,
                ));
            };
            bal_map.insert(grant.owner, new_owner_bal);
        }

        let held = bal_map
            .get(recipient)
            .copied()
            .or_else(|| ledger.pockets.get(recipient).map(|p| p.state.balance));
        let Some(rcv_cur) = held else {
            return Ok((
                reject(
                    ledger,
                    *spend_id,
                    "the recipient has no Pocket to be paid into",
                ),
                false,
            ));
        };
        bal_map.insert(*recipient, rcv_cur.saturating_add(*amount));

        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertSessionState {
            tx_id: *spend_id,
            state: StoredSessionState {
                session_id: *session_id,
                cumulative_spent: new_cum,
                revoked: false,
            },
            pocket_updates: bal_map.into_iter().collect(),
            fee_burned: fs.burned,
        })?;
        // A note of the payment, so the key's owner can see what it was spent on.
        ledger.append_nosync(WalRecord::LimitedKeySpendNote(
            xcr_storage::StoredLimitedKeySpend {
                session_id: *session_id,
                spend_id: *spend_id,
                recipient: *recipient,
                amount: *amount,
                fee: if sponsor.is_some() {
                    Amount::ZERO
                } else {
                    *fee
                },
                unix: now_unix,
            },
        ))?;
        ledger.flush_wal()?;
        let sponsored_tag = if sponsor.is_some() {
            " [fee covered]"
        } else {
            ""
        };
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *spend_id,
                amount: *amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "scoped session spend settled ({} / {} used){sponsored_tag}",
                    new_cum.format_symbolic(),
                    max_spend.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_issue_token(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::IssueToken {
        asset_id,
        issuer,
        issuer_pubkey,
        ticker,
        total_supply,
        decimals,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.tokens.contains_key(asset_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *asset_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "token already issued".to_owned(),
                },
                false,
            ));
        }
        let mint = TokenIssue {
            asset_id: *asset_id,
            issuer: *issuer,
            issuer_pubkey: *issuer_pubkey,
            ticker: ticker.clone(),
            total_supply: *total_supply,
            decimals: *decimals,
            fee: *fee,
            salt: *salt,
            sig65: sig65.clone(),
        };
        if !mint.verify() || *fee < min_fee {
            return Ok((
                reject(ledger, *asset_id, "invalid TokenIssue signature or params"),
                false,
            ));
        }
        let Some(iss_bal) = ledger.pockets.get(issuer).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *asset_id, "issuer Pocket not found"), false));
        };
        let Some(new_iss_bal) = iss_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *asset_id, "insufficient fee balance"), false));
        };
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertToken {
            tx_id: *asset_id,
            asset: Some(StoredToken {
                asset_id: *asset_id,
                issuer: *issuer,
                ticker: ticker.clone(),
                total_supply: *total_supply,
                decimals: *decimals,
            }),
            balance_updates: vec![(*issuer, *asset_id, *total_supply)],
            pocket_updates: vec![(*issuer, new_iss_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *asset_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "minted fixed-supply native bearer asset `{ticker}` (supply={total_supply})"
                ),
            },
            true,
        ))
    }
}

fn handle_send_token(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::SendToken {
        xfer_id,
        asset_id,
        sender,
        sender_pubkey,
        recipient,
        units,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(xfer_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *xfer_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "asset transfer already finalized".to_owned(),
                },
                false,
            ));
        }
        let expected = token_send_digest(asset_id, sender, recipient, *units, *fee, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| sender_pubkey.verify(expected.as_bytes(), &s));
        if sender_pubkey.to_address() != *sender
            || expected != *xfer_id
            || !sig_ok
            || *units == 0
            || *fee < min_fee
            || !ledger.tokens.contains_key(asset_id)
            || !ledger.pockets.contains_key(recipient)
        {
            return Ok((reject(ledger, *xfer_id, "invalid token transfer"), false));
        }
        let cur_units = ledger
            .asset_balances
            .get(&(*sender, *asset_id))
            .copied()
            .unwrap_or(0);
        if cur_units < *units {
            return Ok((reject(ledger, *xfer_id, "insufficient token units"), false));
        }
        let Some(snd_bal) = ledger.pockets.get(sender).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *xfer_id, "sender Pocket not found"), false));
        };
        let Some(new_snd_bal) = snd_bal.checked_sub(*fee) else {
            return Ok((reject(ledger, *xfer_id, "insufficient fee balance"), false));
        };
        let bal_updates = if sender == recipient {
            vec![(*sender, *asset_id, cur_units)]
        } else {
            let rcv_units = ledger
                .asset_balances
                .get(&(*recipient, *asset_id))
                .copied()
                .unwrap_or(0);
            vec![
                (*sender, *asset_id, cur_units - *units),
                (*recipient, *asset_id, rcv_units.saturating_add(*units)),
            ]
        };
        let ticker = ledger.tokens[asset_id].ticker.clone();
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertToken {
            tx_id: *xfer_id,
            asset: None,
            balance_updates: bal_updates,
            pocket_updates: vec![(*sender, new_snd_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *xfer_id,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: format!("transferred {units} `{ticker}` bearer units"),
            },
            true,
        ))
    }
}

fn handle_create_group_pledge(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::CreateGroupPledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary,
        title,
        goal_amount,
        deadline_unix,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.group_pledges.contains_key(group_pledge_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: *goal_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "group pledge already created".to_owned(),
                },
                false,
            ));
        }
        // A finished pledge is cleared away in time; its id stays recorded so the signed
        // request that created it cannot create it again.
        if ledger.spent_nullifiers.contains(group_pledge_id) {
            return Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "this group pledge was created before and has since finished",
                ),
                false,
            ));
        }
        let expected = group_pledge_create_digest(
            creator,
            beneficiary,
            title,
            *goal_amount,
            *deadline_unix,
            salt,
        );
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| creator_pubkey.verify(expected.as_bytes(), &s));
        if creator_pubkey.to_address() != *creator
            || expected != *group_pledge_id
            || !sig_ok
            || goal_amount.is_zero()
            || title.is_empty()
            || title.len() > 48
            || !ledger.pockets.contains_key(beneficiary)
        {
            return Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "invalid group pledge signature or beneficiary",
                ),
                false,
            ));
        }
        ledger.append_nosync(WalRecord::UpsertGroupPledge {
            tx_id: *group_pledge_id,
            group_pledge: StoredGroupPledge {
                group_pledge_id: *group_pledge_id,
                creator: *creator,
                beneficiary: *beneficiary,
                title: title.clone(),
                goal_amount: *goal_amount,
                deadline_unix: *deadline_unix,
                status: 0,
                pledges: Vec::new(),
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *group_pledge_id,
                amount: *goal_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "created group pledge `{title}` (goal {})",
                    goal_amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_join_group_pledge(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { min_fee, .. } = *ctx;
    let NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id,
        backer,
        backer_pubkey,
        amount,
        fee,
        salt,
        sig65,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
    {
        if ledger.spent_nullifiers.contains(pledge_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: *pledge_id,
                    amount: *amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "pledge already recorded".to_owned(),
                },
                false,
            ));
        }
        let Some(mut camp) = ledger.group_pledges.get(group_pledge_id).cloned() else {
            return Ok((
                reject(ledger, *group_pledge_id, "group pledge not found"),
                false,
            ));
        };
        let expected = group_pledge_join_digest(group_pledge_id, backer, *amount, *fee, salt);
        let sig_ok = Signature::from_bytes(sig65)
            .is_some_and(|s| backer_pubkey.verify(expected.as_bytes(), &s));
        if camp.status != 0
            || backer_pubkey.to_address() != *backer
            || expected != *pledge_id
            || !sig_ok
            || amount.is_zero()
            || *fee < min_fee
            || camp.pledges.len() >= 500
        {
            return Ok((
                reject(ledger, *pledge_id, "invalid contribution to a group pledge"),
                false,
            ));
        }
        let Some(tot) = amount.checked_add(*fee) else {
            return Ok((reject(ledger, *pledge_id, "overflow"), false));
        };
        let Some(b_bal) = ledger.pockets.get(backer).map(|p| p.state.balance) else {
            return Ok((reject(ledger, *pledge_id, "backer Pocket not found"), false));
        };
        let Some(new_b_bal) = b_bal.checked_sub(tot) else {
            return Ok((
                reject(ledger, *pledge_id, "insufficient backer balance"),
                false,
            ));
        };
        camp.pledges.push((*backer, *amount));
        let total_now = camp
            .pledges
            .iter()
            .fold(Amount::ZERO, |s, (_, a)| s.saturating_add(*a));
        let fs = FeeSplit::compute(*fee);
        *unsettled_fee_bits = unsettled_fee_bits.saturating_add(fs.worker_reward.bits() as i64);
        ledger.append_nosync(WalRecord::UpsertGroupPledge {
            tx_id: *pledge_id,
            group_pledge: camp.clone(),
            pocket_updates: vec![(*backer, new_b_bal)],
            fee_burned: fs.burned,
        })?;
        ledger.flush_wal()?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: *group_pledge_id,
                amount: total_now,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "pledged {} -> `{}` ({} / {})",
                    amount.format_symbolic(),
                    camp.title,
                    total_now.format_symbolic(),
                    camp.goal_amount.format_symbolic()
                ),
            },
            true,
        ))
    }
}

fn handle_finalize_group_pledge(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(mut camp) = ledger.group_pledges.get(group_pledge_id).cloned() else {
            return Ok((
                reject(ledger, *group_pledge_id, "group pledge not found"),
                false,
            ));
        };
        if camp.status != 0 {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: Amount::ZERO,
                    new_state_root: ledger.state_merkle_root(),
                    message: "group pledge already finalized".to_owned(),
                },
                false,
            ));
        }
        let total_pledged = camp
            .pledges
            .iter()
            .fold(Amount::ZERO, |s, (_, a)| s.saturating_add(*a));
        let fin_tx = xcr_crypto::domain_hash(
            "XCR.GROUP_PLEDGE.FINALIZE.V1",
            &[group_pledge_id.as_bytes()],
        );
        if total_pledged >= camp.goal_amount {
            // The pledges stay locked until the beneficiary has a Pocket to receive them.
            let Some(ben_bal) = ledger
                .pockets
                .get(&camp.beneficiary)
                .map(|p| p.state.balance)
            else {
                return Ok((
                    reject(
                        ledger,
                        *group_pledge_id,
                        "the beneficiary has no Pocket to be paid into",
                    ),
                    false,
                ));
            };
            camp.status = 1;
            ledger.append_nosync(WalRecord::UpsertGroupPledge {
                tx_id: fin_tx,
                group_pledge: camp.clone(),
                pocket_updates: vec![(camp.beneficiary, ben_bal.saturating_add(total_pledged))],
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: total_pledged,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "group pledge `{}` FUNDED! Released {} to beneficiary",
                        camp.title,
                        total_pledged.format_symbolic()
                    ),
                },
                true,
            ))
        } else if now_unix >= camp.deadline_unix {
            camp.status = 2;
            let mut refund_map: BTreeMap<xcr_types::Address, Amount> = BTreeMap::new();
            for (backer, amt) in &camp.pledges {
                let held = refund_map
                    .get(backer)
                    .copied()
                    .or_else(|| ledger.pockets.get(backer).map(|p| p.state.balance));
                let Some(cur) = held else {
                    return Ok((
                        reject(
                            ledger,
                            *group_pledge_id,
                            "a backer has no Pocket to be refunded into",
                        ),
                        false,
                    ));
                };
                refund_map.insert(*backer, cur.saturating_add(*amt));
            }
            let updates: Vec<_> = refund_map.into_iter().collect();
            ledger.append_nosync(WalRecord::UpsertGroupPledge {
                tx_id: fin_tx,
                group_pledge: camp.clone(),
                pocket_updates: updates,
                fee_burned: Amount::ZERO,
            })?;
            ledger.flush_wal()?;
            Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: *group_pledge_id,
                    amount: total_pledged,
                    new_state_root: ledger.state_merkle_root(),
                    message: format!(
                        "group pledge `{}` missed goal — refunded 100% ({}) to all backers",
                        camp.title,
                        total_pledged.format_symbolic()
                    ),
                },
                true,
            ))
        } else {
            Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "goal not yet met and deadline has not expired",
                ),
                false,
            ))
        }
    }
}

fn handle_get_supply_and_contracts_summary(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetSupplyAndContractsSummary = req else {
        unreachable!("dispatched by request type")
    };
    {
        let audit = ledger.supply_check_report();
        let open_script_vaults = ledger.open_script_vaults_count();
        let group_pledges = ledger
            .group_pledges
            .values()
            .rev()
            .take(16)
            .map(|c| {
                let pl = c
                    .pledges
                    .iter()
                    .fold(Amount::ZERO, |s, (_, a)| s.saturating_add(*a));
                (
                    c.group_pledge_id,
                    c.title.clone(),
                    pl,
                    c.goal_amount,
                    c.deadline_unix,
                    c.status,
                )
            })
            .collect();
        Ok((
            NodeRpcResponse::SupplyAndContractsSummary {
                pockets_total: audit.pockets_total,
                stealth_utxos_total: audit.stealth_utxos_total,
                locked_contracts_total: audit.locked_contracts_total,
                circulating_supply: audit.circulating_supply,
                total_burned: audit.total_burned,
                delta_conserved: audit.delta_conservation_verified,
                open_script_vaults,
                group_pledges,
            },
            false,
        ))
    }
}

fn reject(ledger: &PersistentLedger, id: Hash32, msg: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: format!("rejected: {msg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;

    use xcr_sdk::{generate_htlc_secret, sign_check_cash, sign_htlc_lock, sign_paychan_open};

    /// A closed channel is cleared from the ledger in time. The signed request that opened it
    /// must not open it again afterwards: the payer's money would be locked a second time and
    /// the old voucher could then pay it out a second time.
    #[test]
    fn a_closed_channel_cannot_be_reopened_by_sending_its_request_again() {
        let mut wal_path = std::env::temp_dir();
        wal_path.push(format!("xcr_paychan_replay_{}.wal", std::process::id()));
        let _ = std::fs::remove_file(&wal_path);
        let (alice_master, bob_master) = ([0xA7u8; 32], [0xB7u8; 32]);
        let alice_kp = xcr_sdk::pocket_keypair(&alice_master);
        let bob_kp = xcr_sdk::pocket_keypair(&bob_master);
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_types::EpochId(1),
                minted_emission: Amount::from_credits(60).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        for (kp, credits) in [(&alice_kp, 50), (&bob_kp, 10)] {
            ledger
                .append(WalRecord::UpsertPocket {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: PocketState::new(
                        Amount::from_credits(credits).unwrap(),
                        Amount::from_credits(50).unwrap(),
                    ),
                })
                .unwrap();
        }
        let mut offers = BTreeMap::new();
        let mut fees = 0i64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let deposit = Amount::from_credits(5).unwrap();
        let (payer, payer_pk, cid, ch_sig) = sign_paychan_open(
            &alice_master,
            &bob_kp.address(),
            deposit,
            fee,
            now + 3600,
            [9u8; 16],
        );
        let open = NodeRpcRequest::OpenPayChannel {
            channel_id: cid,
            payer,
            payer_pubkey: payer_pk,
            payee: bob_kp.address(),
            deposit,
            fee,
            expiry_unix: now + 3600,
            salt: [9u8; 16],
            sig65: ch_sig,
        };
        let tick = PayChanVoucher::sign_tick(&alice_master, cid, deposit);
        let close = NodeRpcRequest::ClosePayChannel {
            channel_id: cid,
            cumulative_amount: tick.cumulative_amount,
            voucher_sig65: tick.signature_65,
        };
        let mut run = |req: &NodeRpcRequest, ledger: &mut PersistentLedger| {
            execute_contract_rpc(req, ledger, &mut offers, &mut fees).unwrap()
        };
        assert!(run(&open, &mut ledger).1);
        assert!(run(&close, &mut ledger).1);
        assert!(ledger.pay_channels[&cid].closed);
        let alice_after = ledger.pockets[&alice_kp.address()].state.balance;
        let bob_after = ledger.pockets[&bob_kp.address()].state.balance;
        assert_eq!(bob_after, Amount::from_credits(15).unwrap());

        // While the closed channel is still on record, the request is answered as done.
        assert!(!run(&open, &mut ledger).1);
        // Once it has been cleared away, the request is refused, and so is the voucher.
        ledger.prune_closed_contracts(now + 3_600 + 31 * 86_400, 3_600);
        assert!(!ledger.pay_channels.contains_key(&cid));
        let (answer, changed) = run(&open, &mut ledger);
        assert!(!changed);
        assert!(matches!(
            answer,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ));
        assert!(!run(&close, &mut ledger).1);
        assert_eq!(
            ledger.pockets[&alice_kp.address()].state.balance,
            alice_after
        );
        assert_eq!(ledger.pockets[&bob_kp.address()].state.balance, bob_after);
        // The record of it survives a restart.
        drop(ledger);
        let mut reopened = PersistentLedger::open(&wal_path).unwrap();
        assert!(!run(&open, &mut reopened).1);
        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn htlc_paychan_check_and_swap_offer_end_to_end_wal_persistence() {
        let dir = env::temp_dir().join("xcr_contracts_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("test.wal");

        let alice_master = [0xA1; 32];
        let bob_master = [0xB2; 32];
        let alice_kp = xcr_sdk::pocket_keypair(&alice_master);
        let bob_kp = xcr_sdk::pocket_keypair(&bob_master);

        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: xcr_types::EpochId(1),
                minted_emission: Amount::from_credits(100).unwrap(),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: alice_kp.address(),
                public_key: alice_kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();
        ledger
            .append(WalRecord::UpsertPocket {
                address: bob_kp.address(),
                public_key: bob_kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();

        let mut offers = BTreeMap::new();
        let mut fees = 0i64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. HTLC Lock + Preimage Claim:
        let (preimage, hashlock) = generate_htlc_secret(&[0x55; 32]);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (snd, snd_pk, eid, sig65) = sign_htlc_lock(
            &alice_master,
            &bob_kp.address(),
            Amount::from_credits(5).unwrap(),
            fee,
            &hashlock,
            now + 3600,
            [1u8; 16],
        );
        let (r1, m1) = execute_contract_rpc(
            &NodeRpcRequest::LockHtlc {
                escrow_id: eid,
                sender: snd,
                sender_pubkey: snd_pk,
                recipient: bob_kp.address(),
                amount: Amount::from_credits(5).unwrap(),
                fee,
                hashlock,
                expiry_unix: now + 3600,
                salt: [1u8; 16],
                sig65,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(m1 && matches!(r1, NodeRpcResponse::ContractReceipt { accepted: true, .. }));

        let (r2, m2) = execute_contract_rpc(
            &NodeRpcRequest::ClaimHtlc {
                escrow_id: eid,
                preimage,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(m2 && matches!(r2, NodeRpcResponse::ContractReceipt { accepted: true, .. }));
        assert_eq!(ledger.htlcs[&eid].revealed_preimage, Some(preimage));

        // 2. PayChan Open -> Off-Chain Tick -> Close (settles 1.25 XCR, refunds 3.75 XCR):
        let (payer, payer_pk, cid, ch_sig) = sign_paychan_open(
            &alice_master,
            &bob_kp.address(),
            Amount::from_credits(5).unwrap(),
            fee,
            now + 3600,
            [2u8; 16],
        );
        let (_, m3) = execute_contract_rpc(
            &NodeRpcRequest::OpenPayChannel {
                channel_id: cid,
                payer,
                payer_pubkey: payer_pk,
                payee: bob_kp.address(),
                deposit: Amount::from_credits(5).unwrap(),
                fee,
                expiry_unix: now + 3600,
                salt: [2u8; 16],
                sig65: ch_sig,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(m3);
        let tick = PayChanVoucher::sign_tick(&alice_master, cid, Amount::from_chips(125).unwrap());
        let (_, m4) = execute_contract_rpc(
            &NodeRpcRequest::ClosePayChannel {
                channel_id: cid,
                cumulative_amount: tick.cumulative_amount,
                voucher_sig65: tick.signature_65,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(m4);

        // 3. Up-To-Max Digital Check (max 10 XCR, cashed for 3.50 XCR):
        let chk = DigitalCheck::issue(
            &alice_master,
            bob_kp.address(),
            Amount::from_credits(10).unwrap(),
            now + 3600,
            [3u8; 16],
        )
        .unwrap();
        let (b_pk, b_sig) =
            sign_check_cash(&bob_master, &chk, Amount::from_chips(350).unwrap()).unwrap();
        let (_, m5) = execute_contract_rpc(
            &NodeRpcRequest::CashOrCancelCheck {
                is_cancel: false,
                check_bytes: chk.to_bytes().to_vec(),
                check_id: chk.check_id,
                actor_pubkey: b_pk,
                actual_amount: Amount::from_chips(350).unwrap(),
                actor_sig65: b_sig,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(m5);

        // Verify crash-safe WAL replay reproduces identical state_merkle_root()!
        let root_before = ledger.state_merkle_root();
        drop(ledger);
        let reopened = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reopened.state_merkle_root(), root_before);

        // 4. Expired HTLC rejects post-expiry ClaimHtlc and permits RefundHtlc:
        let mut reopened = reopened;
        let rules = crate::test_genesis_rules();
        let (exp_preimage, exp_hashlock) = generate_htlc_secret(&[0x77; 32]);
        let expiry = now + 60;
        let (snd2, snd_pk2, eid2, sig2) = sign_htlc_lock(
            &alice_master,
            &bob_kp.address(),
            Amount::from_credits(2).unwrap(),
            fee,
            &exp_hashlock,
            expiry,
            [9u8; 16],
        );
        let (lock_resp, locked) = execute_contract_rpc_at(
            &NodeRpcRequest::LockHtlc {
                escrow_id: eid2,
                sender: snd2,
                sender_pubkey: snd_pk2,
                recipient: bob_kp.address(),
                amount: Amount::from_credits(2).unwrap(),
                fee,
                hashlock: exp_hashlock,
                expiry_unix: expiry,
                salt: [9u8; 16],
                sig65: sig2,
            },
            &mut reopened,
            &mut offers,
            &mut fees,
            &rules,
            now,
        )
        .unwrap();
        assert!(
            locked
                && matches!(
                    lock_resp,
                    NodeRpcResponse::ContractReceipt { accepted: true, .. }
                )
        );

        let (late_claim, mutated_claim) = execute_contract_rpc_at(
            &NodeRpcRequest::ClaimHtlc {
                escrow_id: eid2,
                preimage: exp_preimage,
            },
            &mut reopened,
            &mut offers,
            &mut fees,
            &rules,
            expiry,
        )
        .unwrap();
        assert!(
            !mutated_claim
                && matches!(
                    late_claim,
                    NodeRpcResponse::ContractReceipt {
                        accepted: false,
                        ..
                    }
                )
        );

        let (refund_resp, mutated_refund) = execute_contract_rpc_at(
            &NodeRpcRequest::RefundHtlc { escrow_id: eid2 },
            &mut reopened,
            &mut offers,
            &mut fees,
            &rules,
            expiry,
        )
        .unwrap();
        assert!(
            mutated_refund
                && matches!(
                    refund_resp,
                    NodeRpcResponse::ContractReceipt { accepted: true, .. }
                )
        );

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }
}
