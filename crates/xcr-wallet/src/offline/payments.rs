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

//! Setting money aside, paying offline, and reading and accepting a payment someone hands over.

use super::*;

/// Reads who to pay offline: a full address (64 hex characters, with or without `xcr1_`) or a
/// payment link carrying one. An `@handle`, a short id or a private address needs the network
/// to look up, so it's refused here.
pub fn parse_offline_recipient(to: &str) -> Result<(Address, Option<Amount>), String> {
    let t = to.trim();
    let full = |s: &str| {
        let s = s.trim();
        let hex = s.strip_prefix("xcr1_").unwrap_or(s);
        hex_decode_array::<32>(hex).map(Address::from_bytes)
    };
    if let Some(a) = full(t) {
        return Ok((a, None));
    }
    if let Some(req) = PaymentRequestUri::parse(t)
        && let Some(a) = full(&req.recipient)
    {
        return Ok((a, req.amount));
    }
    Err(String::from(
        "Offline payments need the payee's full address. Scan the code on their Receive \
         offline screen, or ask for their full xcr1_ address.",
    ))
}

/// The payment link a receiver shows so a payer can pay it offline.
pub fn offline_receive_link(me: &Address, amount: Option<Amount>) -> String {
    let mut req = PaymentRequestUri::new(format!("xcr1_{}", hex_encode(me.as_bytes())));
    if let Some(a) = amount {
        req = req.with_amount(a);
    }
    req.to_uri()
}

pub(super) fn set_aside(s: &mut Session<'_>, amount: Amount, days: u64) -> Result<String, String> {
    let cap = s.cap();
    if cap.is_zero() {
        return Err("This network doesn't allow offline payments.".into());
    }
    if amount.is_zero() || amount > cap {
        return Err(format!(
            "Set aside more than 0 and at most {} at a time.",
            cap.format_symbolic()
        ));
    }
    let secs = days.saturating_mul(86_400);
    if !(MIN_OFFLINE_PAY_WINDOW_SECS..=MAX_OFFLINE_PAY_WINDOW_SECS).contains(&secs) {
        return Err("Choose between 1 and 30 days.".into());
    }
    // Money set aside can be paid offline to anyone, with no window to undo it.
    crate::co_pilot::gate(&s.seed, &crate::co_pilot::ShieldTo::nobody(), amount)
        .map_err(|e| e.to_string())?;
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let salt = xcr_sdk::random_salt16("XCR.OFFLINE.SALT.V1");
    let (terms, sig) = sign_allowance_open(
        &crate::cli_chain(),
        &s.seed,
        amount,
        s.ctx.now_unix + secs,
        fee,
        salt,
    );
    let res = rpc_call(
        s.ctx.node,
        &NodeRpcRequest::OpenOfflineAllowance {
            allowance_id: terms.id(&crate::cli_chain()),
            owner: terms.owner,
            owner_pubkey: terms.owner_pubkey,
            amount,
            pay_until_unix: terms.pay_until_unix,
            fee,
            salt,
            sig65: sig,
        },
        RPC_TIMEOUT,
    );
    match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {}
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => return Err(message),
        Ok(NodeRpcResponse::Error(m)) => return Err(m),
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    }
    s.book.allowances.push(terms);
    // The money is locked on-chain now; if the record can't be saved, the allowance is still
    // found again from the network (and closes as usual), it just can't pay offline.
    s.save()?;
    Ok(format!(
        "Set aside {} for offline payments until {}. Whatever you don't spend comes back from {}.",
        amount.format_symbolic(),
        xcr_sdk::history::format_utc_minute(terms.pay_until_unix),
        xcr_sdk::history::format_utc_minute(terms.closes_from_unix()),
    ))
}

pub(super) fn make_payment(
    s: &mut Session<'_>,
    view: &mut OfflineView,
    to: &str,
    amount: Amount,
) -> Result<String, String> {
    let (recipient, _) = parse_offline_recipient(to)?;
    if recipient == s.me {
        return Err("That's your own address.".into());
    }
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let now = s.ctx.now_unix;
    // Spend the allowance that ends soonest first, so less is left waiting to come back.
    let mut usable: Vec<OfflineAllowanceTerms> = s
        .book
        .allowances
        .iter()
        .filter(|t| {
            let (_, start) = s.book.position(&t.id(&crate::cli_chain()));
            now + OFFLINE_CLOCK_SLACK_SECS < t.pay_until_unix
                && t.amount
                    .checked_sub(start)
                    .is_some_and(|left| left >= amount)
        })
        .copied()
        .collect();
    usable.sort_by_key(|t| t.pay_until_unix);
    let Some(terms) = usable.first().copied() else {
        let most = s
            .book
            .allowances
            .iter()
            .filter(|t| now + OFFLINE_CLOCK_SLACK_SECS < t.pay_until_unix)
            .map(|t| {
                t.amount
                    .checked_sub(s.book.position(&t.id(&crate::cli_chain())).1)
                    .unwrap_or(Amount::ZERO)
            })
            .max()
            .unwrap_or(Amount::ZERO);
        return Err(format!(
            "Not enough set aside to pay this offline: one payment can be at most {}. Set more \
             aside while you're online.",
            most.format_symbolic()
        ));
    };
    let id = terms.id(&crate::cli_chain());
    let (counter, slice_start) = s.book.position(&id);
    let p = sign_offline_payment(
        &crate::cli_chain(),
        &s.seed,
        &terms,
        counter,
        slice_start,
        amount,
        &recipient,
        now,
    )
    .map_err(|e| format!("Couldn't sign: {e}."))?;
    // Save the new position before the payment leaves this phone.
    s.book.sent.push(SentRecord {
        allowance_id: id,
        counter,
        slice_start,
        amount,
        recipient,
        made_unix: now,
    });
    if let Err(e) = s.save() {
        s.book.sent.pop();
        return Err(e);
    }
    view.outgoing = Some(ShowCode::new(
        p.payment_id(&crate::cli_chain()),
        recipient,
        amount,
        p.to_text(),
    ));
    Ok(String::from(
        "Show these codes to the payee's phone until it says it has the payment.",
    ))
}

pub(super) fn read_incoming(s: &Session<'_>, text: &str) -> Result<IncomingReview, String> {
    let p = OfflinePayment::from_text(text).ok_or_else(|| {
        String::from("That isn't an offline payment, or part of it is missing. Scan it again.")
    })?;
    let held: Vec<OfflinePayment> = s.book.received.iter().map(|r| r.payment.clone()).collect();
    let verdict = check_offline_payment(
        &crate::cli_chain(),
        &p,
        &s.me,
        s.ctx.now_unix,
        s.cap(),
        Some(s.accept_limit()),
        &held,
    )
    .map_err(|e: OfflineRefusal| e.message());
    Ok(IncomingReview {
        text: p.to_text(),
        from: p.terms.owner,
        amount: p.amount,
        allowance_amount: p.terms.amount,
        pay_until_unix: p.terms.pay_until_unix,
        claims_until_unix: p.terms.claims_until_unix(),
        verdict,
    })
}

pub(super) fn accept_incoming(
    s: &mut Session<'_>,
    view: &mut OfflineView,
) -> Result<String, String> {
    let review = view
        .incoming
        .take()
        .ok_or_else(|| String::from("Scan the payment first."))?;
    // Check again: the record may have changed since it was read.
    let fresh = read_incoming(s, &review.text)?;
    fresh.verdict?;
    let p = OfflinePayment::from_text(&review.text)
        .ok_or_else(|| String::from("That payment can't be read any more."))?;
    s.book.received.push(ReceivedRecord {
        payment: p.clone(),
        status: String::new(),
    });
    s.save()?;
    let mut msg = format!(
        "Received {} offline from {}. ",
        p.amount.format_symbolic(),
        p.terms.owner.short_hex()
    );
    let index = s.book.received.len() - 1;
    match hand_in(s, index, QUICK_TIMEOUT) {
        Some(true) => {
            let status = s.book.received[index].status.clone();
            msg.push_str(&decode_received_status(&status, &p).label());
        }
        _ => msg.push_str("It settles the next time either phone is online."),
    }
    s.save()?;
    Ok(msg)
}

/// Hands in one received payment. `None` if the network can't be reached, otherwise whether it
/// was handed in (accepted or refused for good).
pub(super) fn hand_in(s: &mut Session<'_>, index: usize, timeout: Duration) -> Option<bool> {
    let p = s.book.received.get(index)?.payment.clone();
    let res = rpc_call(
        s.ctx.node,
        &NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes: p.encode(),
            recipient_pubkey: Some(s.my_pubkey),
        },
        timeout,
    );
    let status = match res {
        Err(e) if is_unreachable(&e) => return None,
        Err(e) => format!("refused:{}", e),
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            amount,
            ..
        }) => {
            if message.contains("held") {
                "held".to_owned()
            } else if message.contains("settled when the allowance closed") {
                format!("settled:{}", amount.bits())
            } else {
                "paid".to_owned()
            }
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            // The allowance may simply not have reached this node yet: try again later.
            if message.contains("not found") && s.ctx.now_unix <= p.terms.claims_until_unix() {
                return Some(false);
            }
            format!(
                "refused:{}",
                message.trim_start_matches("rejected: ").replace(':', " -")
            )
        }
        Ok(NodeRpcResponse::Error(m)) => format!("refused:{m}"),
        Ok(_) => return Some(false),
    };
    if let Some(r) = s.book.received.get_mut(index) {
        r.status = status;
    }
    Some(true)
}
