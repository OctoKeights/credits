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

//! Pre-signed transfers on payment lanes: preparing, cancelling and broadcasting one.

use super::*;

/// Lanes run from 1 to this; each pre-signed transfer gets a fresh one so it stays valid while
/// the wallet keeps paying on others.
pub(super) const MAX_LANE_ID: u32 = 10_000;

/// Reads a prepared (unsigned) transfer, for the signing screen.
pub fn read_presigned_unsigned(code: &str) -> Result<PresignedTransfer, String> {
    let t = code.trim();
    if t.contains(':') {
        return Err("This transfer is already signed. Send it instead.".into());
    }
    PresignedTransfer::from_uri(t)
        .ok_or_else(|| String::from("That isn't a prepared transfer (xcrpresigned1_…)."))
}

/// Reads a signed transfer and checks its signature, for the send screen.
pub fn read_presigned_signed(code: &str) -> Result<SignedPresignedTransfer, String> {
    let t = code.trim();
    if PresignedTransfer::from_uri(t).is_some() {
        return Err(
            "This transfer isn't signed yet. Sign it on the wallet it's from first.".into(),
        );
    }
    SignedPresignedTransfer::parse(&crate::cli_chain(), t).ok_or_else(|| {
        String::from("That isn't a signed transfer, or its signature doesn't match.")
    })
}

pub(super) fn prepare_presigned(
    ctx: &PaymentsCtx<'_>,
    from: &str,
    to: &str,
    amount: Amount,
) -> Result<PresignedTransfer, String> {
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let sender = cli_resolve_pocket_address(from, ctx.node)
        .map_err(|_| format!("Couldn't find `{}` on the network.", from.trim()))?;
    let recipient = cli_resolve_pocket_address(to, ctx.node).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A pre-signed transfer goes to a public address (address:…) or an @handle.",
            to.trim()
        )
    })?;
    // A fresh lane, so the transfer stays valid however the wallet pays in the meantime.
    let r = xcr_crypto::os_random_32();
    let lane_id = 1 + u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % MAX_LANE_ID;
    let lane_seq = match rpc_call(
        ctx.node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => next_lane_seq,
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    };
    Ok(PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    })
}

/// The transfer inside a prepared or signed code.
pub fn read_presigned_any(code: &str) -> Result<PresignedTransfer, String> {
    read_presigned_unsigned(code).or_else(|_| read_presigned_signed(code).map(|s| s.transfer))
}

pub(super) fn cancel_presigned(ctx: &PaymentsCtx<'_>, code: &str) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let t = read_presigned_any(code)?;
    let (me, pk, tx_id, sig65) = xcr_sdk::sign_parallel_lane_pay(
        &crate::cli_chain(),
        &seed,
        &t.sender,
        t.lane_id,
        t.lane_seq,
        Amount::from_bits(1),
        t.fee,
    )
    .map_err(str::to_owned)?;
    if me != t.sender {
        return Err("Only the wallet a transfer is from can cancel it.".into());
    }
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender: me,
            sender_pubkey: pk,
            recipient: me,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: Amount::from_bits(1),
            fee: t.fee,
            sig65,
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok(_) => Ok(format!(
            "Cancelled: the {} transfer to {} can no longer be sent.",
            t.amount.format_display(),
            t.recipient.short_hex()
        )),
        Err(e) if e.contains("lane sequence") => Err(
            "Too late to cancel: that transfer (or another on its lane) was already sent.".into(),
        ),
        Err(e) => Err(e),
    }
}

pub(super) fn broadcast_presigned(ctx: &PaymentsCtx<'_>, code: &str) -> Result<String, String> {
    let s = read_presigned_signed(code)?;
    let t = &s.transfer;
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: t.signing_digest(&crate::cli_chain()),
            sender: t.sender,
            sender_pubkey: s.pubkey,
            recipient: t.recipient,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: t.amount,
            fee: t.fee,
            sig65: s.sig.clone(),
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok(_) => Ok(format!(
            "Sent {} to {}.",
            t.amount.format_display(),
            t.recipient.short_hex()
        )),
        Err(e) if e.contains("already settled") => Err("This transfer was already sent.".into()),
        Err(e) if e.contains("lane sequence") => Err(
            "The network refused it: it was already sent, or its lane was used by another transfer."
                .into(),
        ),
        Err(e) => Err(e),
    }
}
