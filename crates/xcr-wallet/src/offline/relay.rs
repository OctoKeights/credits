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

//! Relayed payments: a signed request another device passes to the network for this one.

use super::*;

/// A signed request read from a relay code, checked before anyone passes it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRequest {
    pub request: NodeRpcRequest,
    pub tx_id: Hash32,
    pub from: Address,
    pub to: Address,
    pub amount: Amount,
    /// One line for the person passing it on.
    pub summary: String,
}

/// The code (`xcrrelay1_…`) for a signed request.
pub fn relay_code(req: &NodeRpcRequest) -> String {
    format!("{RELAY_PREFIX}{}", b64url_encode(&req.encode()))
}

/// Reads a code someone wants passed on: a relayed payment (`xcrrelay1_…`) or a payment made
/// offline (`xcroffline1_…`). Only complete, correctly signed payments are accepted, so a relay
/// never forwards anything it can't stand behind, and can't change what it forwards.
pub fn read_relay_code(code: &str) -> Result<RelayRequest, String> {
    let t = code.trim();
    if t.starts_with(OFFLINE_PAYMENT_PREFIX) {
        let p = OfflinePayment::from_text(t)
            .ok_or_else(|| String::from("That offline payment is incomplete or damaged."))?;
        return relay_offline_payment(&p, None);
    }
    let body = t.strip_prefix(RELAY_PREFIX).ok_or_else(|| {
        String::from("That isn't a payment to pass on (xcrrelay1_… or xcroffline1_…).")
    })?;
    let bytes =
        b64url_decode(body).ok_or_else(|| String::from("That code is incomplete or damaged."))?;
    let req = NodeRpcRequest::decode(&bytes)
        .ok_or_else(|| String::from("That code is incomplete or damaged."))?;
    match &req {
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            sig65,
        } => {
            let expected = parallel_lane_pay_digest(
                &crate::cli_chain(),
                sender,
                recipient,
                *lane_id,
                *lane_seq,
                *amount,
                *fee,
            );
            if expected != *tx_id || !verify_bundle_or_lane_sig(sender_pubkey, sender, tx_id, sig65)
            {
                return Err("That payment's signature doesn't check out.".into());
            }
            Ok(RelayRequest {
                tx_id: *tx_id,
                from: *sender,
                to: *recipient,
                amount: *amount,
                summary: format!(
                    "{} from {} to {} (network fee {})",
                    amount.format_symbolic(),
                    sender.short_hex(),
                    recipient.short_hex(),
                    fee.format_symbolic()
                ),
                request: req.clone(),
            })
        }
        NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes,
            recipient_pubkey,
        } => {
            let p = OfflinePayment::decode(payment_bytes)
                .ok_or_else(|| String::from("That offline payment is incomplete or damaged."))?;
            relay_offline_payment(&p, *recipient_pubkey)
        }
        _ => Err("That code isn't a payment this app passes on.".into()),
    }
}

pub(super) fn relay_offline_payment(
    p: &OfflinePayment,
    recipient_pubkey: Option<PublicKey>,
) -> Result<RelayRequest, String> {
    if !p.verify_signature(&crate::cli_chain()) || !p.is_within_allowance() {
        return Err("That offline payment's signature doesn't check out.".into());
    }
    if recipient_pubkey.is_some_and(|pk| pk.to_address() != p.recipient) {
        return Err("That code names the wrong recipient key.".into());
    }
    Ok(RelayRequest {
        request: NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes: p.encode(),
            recipient_pubkey,
        },
        tx_id: p.payment_id(&crate::cli_chain()),
        from: p.terms.owner,
        to: p.recipient,
        amount: p.amount,
        summary: format!(
            "Offline payment of {} from {} to {}",
            p.amount.format_symbolic(),
            p.terms.owner.short_hex(),
            p.recipient.short_hex()
        ),
    })
}

/// What happened when a relay passed a code on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayOutcome {
    Accepted {
        tx_id: Hash32,
        message: String,
    },
    Refused {
        tx_id: Hash32,
        message: String,
    },
    /// The network couldn't be reached: keep it and try again later.
    Unreachable {
        tx_id: Hash32,
    },
}

/// Submits a checked relay request.
pub fn submit_relay(node: SocketAddr, r: &RelayRequest, timeout: Duration) -> RelayOutcome {
    match rpc_call(node, &r.request, timeout) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => RelayOutcome::Accepted {
            tx_id: r.tx_id,
            message,
        },
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => RelayOutcome::Refused {
            tx_id: r.tx_id,
            message,
        },
        Ok(NodeRpcResponse::Error(message)) => RelayOutcome::Refused {
            tx_id: r.tx_id,
            message,
        },
        Ok(other) => RelayOutcome::Refused {
            tx_id: r.tx_id,
            message: format!("unexpected reply: {other:?}"),
        },
        Err(_) => RelayOutcome::Unreachable { tx_id: r.tx_id },
    }
}

pub(super) fn pass_on(node: SocketAddr, code: &str) -> Result<String, String> {
    let r = read_relay_code(code)?;
    match submit_relay(node, &r, RPC_TIMEOUT) {
        RelayOutcome::Accepted { message, .. } => {
            Ok(format!("Passed on: {}. {message}", r.summary))
        }
        RelayOutcome::Refused { message, .. } => Err(format!("The network refused it: {message}")),
        RelayOutcome::Unreachable { .. } => Err(
            "Couldn't reach the network from this phone either. Keep the code and try again later."
                .into(),
        ),
    }
}

pub(super) fn sign_for_relay(
    s: &mut Session<'_>,
    view: &mut OfflineView,
    to: &str,
    amount: Amount,
) -> Result<String, String> {
    let (recipient, _) = parse_offline_recipient(to)?;
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    crate::co_pilot::gate(
        &s.seed,
        &crate::co_pilot::ShieldTo::both(to, recipient),
        amount,
    )
    .map_err(|e| e.to_string())?;
    // A fresh payment lane, so this payment settles whatever else the wallet pays meanwhile and
    // in whatever order relayed payments arrive.
    let used: Vec<u32> = s.book.outbox.iter().map(|o| o.lane_id).collect();
    let r = xcr_crypto::os_random_32();
    let mut lane_id = 1 + u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % MAX_LANE_ID;
    while used.contains(&lane_id) {
        lane_id = lane_id % MAX_LANE_ID + 1;
    }
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let (sender, sender_pubkey, tx_id, sig65) = sign_parallel_lane_pay(
        &crate::cli_chain(),
        &s.seed,
        &recipient,
        lane_id,
        0,
        amount,
        fee,
    )
    .map_err(|e| format!("Couldn't sign: {e}."))?;
    let req = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq: 0,
        amount,
        fee,
        sig65,
    };
    let code = relay_code(&req);
    s.book.outbox.push(OutboxRecord {
        code: code.clone(),
        tx_id,
        to: recipient,
        amount,
        lane_id,
        made_unix: s.ctx.now_unix,
        via: String::new(),
        status: "waiting".into(),
    });
    s.save()?;
    view.relay_code = Some(ShowCode::new(tx_id, recipient, amount, code));
    Ok(String::from(
        "Signed. Hand the code to anyone who can reach the network: a nearby Credits app can \
         scan it, or text it to a Credits gateway. Nobody can change it on the way.",
    ))
}

pub(super) fn send_now(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let node = s.ctx.node;
    let o = outbox_item(&mut s.book, tx_id)?;
    let r = read_relay_code(&o.code)?;
    let msg = match submit_relay(node, &r, RPC_TIMEOUT) {
        RelayOutcome::Accepted { .. } => {
            o.status = "settled".into();
            Ok(String::from("Sent and settled."))
        }
        RelayOutcome::Refused { message, .. } => {
            if message.contains("already settled") {
                o.status = "settled".into();
                Ok(String::from(
                    "Someone already passed it on: it has settled.",
                ))
            } else {
                o.status = format!("refused:{}", message.trim_start_matches("rejected: "));
                Err(format!("The network refused it: {message}"))
            }
        }
        RelayOutcome::Unreachable { .. } => {
            Err("Couldn't reach the network. Check your connection and try again.".into())
        }
    };
    s.save()?;
    msg
}

pub(super) fn cancel_relayed(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let node = s.ctx.node;
    let me = s.me;
    let seed = s.seed;
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let o = outbox_item(&mut s.book, tx_id)?;
    if is_settled(node, tx_id) == Some(true) {
        o.status = "settled".into();
        let _ = s.save();
        return Err("Too late: it has already settled.".into());
    }
    // Use up its lane slot with the smallest payment to yourself.
    let (sender, sender_pubkey, cancel_id, sig65) = sign_parallel_lane_pay(
        &crate::cli_chain(),
        &seed,
        &me,
        o.lane_id,
        0,
        Amount::from_bits(1),
        fee,
    )
    .map_err(|e| format!("Couldn't sign: {e}."))?;
    let res = rpc_call(
        node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: cancel_id,
            sender,
            sender_pubkey,
            recipient: me,
            lane_id: o.lane_id,
            lane_seq: 0,
            amount: Amount::from_bits(1),
            fee,
            sig65,
        },
        RPC_TIMEOUT,
    );
    let out = match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            o.status = "cancelled".into();
            Ok(String::from(
                "Cancelled: that payment can never settle now. You paid only the network fee.",
            ))
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            if is_settled(node, tx_id) == Some(true) {
                o.status = "settled".into();
                Err("Too late: it settled first.".into())
            } else {
                Err(format!("Couldn't cancel: {message}"))
            }
        }
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    };
    s.save()?;
    out
}

/// A relay code for a payment this phone received offline, carrying this wallet's key so the
/// network can open an account for it: for handing it to a nearby phone that's online.
pub fn received_relay_code(ctx: &OfflineCtx<'_>, payment_id: &Hash32) -> Result<String, String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let kp = xcr_sdk::pocket_keypair(&seed);
    let path = offline_book_path(ctx.dir, &kp.address(), ctx.network);
    let BookLoad::Loaded(book) = OfflineBook::load(&path, &seed) else {
        return Err("No offline payments received yet.".into());
    };
    let r = book
        .received
        .iter()
        .find(|r| r.payment.payment_id(&crate::cli_chain()) == *payment_id)
        .ok_or_else(|| String::from("That payment isn't in your list any more."))?;
    Ok(relay_code(&NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes: r.payment.encode(),
        recipient_pubkey: Some(kp.public_key()),
    }))
}
