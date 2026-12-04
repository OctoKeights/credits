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

//! Payment channels: open and close, and the marker that stops an opening request being replayed.

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_open_pay_channel(
    chain: &ChainDomain,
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
            paychan_open_signing_digest(chain, payer, payee, *deposit, *fee, *expiry_unix, salt);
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
        let fs = crate::charge_split(ctx.supply_floor_bps, *fee);
        crate::add_unsettled_fee(unsettled_fee_bits, &fs);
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
pub(super) fn opened_marker(id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OPENED.V1", &[id.as_bytes()])
}

pub(super) fn handle_close_pay_channel(
    chain: &ChainDomain,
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
        let expired = now_unix >= ch.expiry_unix;
        let proof = ChannelCloseProof::WholeBit(PayChanVoucher {
            channel_id: *channel_id,
            cumulative_amount: *cumulative_amount,
            signature_65: voucher_sig65.clone(),
        });
        let target_settled = match proof.settle_amount_bits(
            chain,
            &ch.channel_id,
            &ch.payer_pubkey,
            ch.deposit,
            ch.settled_amount,
        ) {
            Ok(bits) => bits,
            Err(e) => return Ok((reject(ledger, *channel_id, &e.to_string()), false)),
        };
        settle_channel(ledger, ch, target_settled, expired, *cumulative_amount)
    }
}

/// The payer takes back what a channel still holds ([`NodeRpcRequest::ReclaimPayChannel`]):
/// only with the payer's signature, and only once the grace period after expiry has passed, so
/// until then the payee's voucher close always wins. The payee keeps everything already
/// settled.
pub(super) fn handle_reclaim_pay_channel(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::ReclaimPayChannel { channel_id, sig65 } = req else {
        unreachable!("dispatched by request type")
    };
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
    if !verify_paychan_reclaim(chain, channel_id, &ch.payer_pubkey, sig65) {
        return Ok((
            reject(ledger, *channel_id, "only the payer can reclaim a PayChan"),
            false,
        ));
    }
    if ctx.now_unix < paychan_reclaim_opens_at(ch.expiry_unix) {
        return Ok((
            reject(
                ledger,
                *channel_id,
                "the payee may still close this PayChan: reclaim opens after the grace period",
            ),
            false,
        ));
    }
    let settled = ch.settled_amount;
    settle_channel(ledger, ch, settled, true, Amount::ZERO)
}

/// Closes a channel with the payer's latest sub-bit voucher
/// ([`NodeRpcRequest::ClosePayChannelSubBit`]).
///
/// The pure rule decides what the voucher is worth
/// ([`ChannelCloseProof::settle_amount_bits`]): the signed pico-XCR total rounded down to whole
/// bits, and never more than the channel ever held. The fraction of a bit stays with the payer.
/// From there the close is the whole-bit close: the same payout, the same refund and the same
/// record ([`settle_channel`]).
pub(super) fn handle_close_pay_channel_sub_bit(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::ClosePayChannelSubBit {
        channel_id,
        cumulative_pico_xcr_le,
        voucher_sig,
    } = req
    else {
        unreachable!("dispatched by request type")
    };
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
    let expired = ctx.now_unix >= ch.expiry_unix;
    let proof = ChannelCloseProof::SubBit(SubBitPayChanVoucher {
        channel_id: *channel_id,
        cumulative_pico_xcr: u128::from_le_bytes(*cumulative_pico_xcr_le),
        signature: voucher_sig.clone(),
    });
    let target_settled = match proof.settle_amount_bits(
        chain,
        &ch.channel_id,
        &ch.payer_pubkey,
        ch.deposit,
        ch.settled_amount,
    ) {
        Ok(bits) => bits,
        Err(e) => return Ok((reject(ledger, *channel_id, &e.to_string()), false)),
    };
    settle_channel(ledger, ch, target_settled, expired, target_settled)
}

/// Pays a channel out up to `target_settled`, the new total the payee has been paid over the
/// channel's life, and records it. The caller has checked the voucher: `target_settled` is at
/// least what the channel has paid already and at most everything it ever held.
///
/// The payee gets the difference. If the channel has expired, is now empty, or pays its own
/// payer, it closes and whatever is left goes back to the payer; otherwise it stays open with
/// the rest. `reported` is the amount the receipt names.
fn settle_channel(
    ledger: &mut PersistentLedger,
    ch: StoredPayChannel,
    target_settled: Amount,
    expired: bool,
    reported: Amount,
) -> io::Result<(NodeRpcResponse, bool)> {
    let channel_id = ch.channel_id;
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
                channel_id,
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
            contract_id: channel_id,
            amount: reported,
            new_state_root: ledger.state_merkle_root(),
            message: format!(
                "PayChan settled (paid {}, auto-refunded {})",
                reported.format_symbolic(),
                refund.format_symbolic()
            ),
        },
        true,
    ))
}
