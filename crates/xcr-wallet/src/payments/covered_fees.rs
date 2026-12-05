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

//! Paying when someone else covers the fee.

use super::*;

/// How long the wallet waits for a shop to answer a covered-fee request.
pub(super) const COVER_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) fn build_fee_cover_request(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
    invoice: &str,
) -> Result<FeeCoverRequest, String> {
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let recipient = cli_resolve_pocket_address(to, ctx.node).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A covered-fee payment goes to a public address (address:…) or an @handle.",
            to.trim()
        )
    })?;
    crate::co_pilot::gate(
        seed,
        &crate::co_pilot::ShieldTo::both(to, recipient),
        amount,
    )
    .map_err(|e| e.to_string())?;
    FeeCoverRequest::build(
        &crate::cli_chain(),
        seed,
        recipient,
        amount,
        invoice,
        ctx.now_unix,
        xcr_crypto::os_random_32(),
    )
    .map_err(str::to_owned)
}

/// The recipient part of an `xcr:` link (`xcr:<recipient>?…`), or the text itself.
pub(super) fn link_recipient(link: &str) -> String {
    let t = link.trim();
    let t = t.strip_prefix("xcr:").unwrap_or(t);
    url_decode(t.split('?').next().unwrap_or(t))
}

/// What a shop's covered-fee link asks for, read without the network (for the review screen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveredLink {
    pub recipient: String,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
    /// Who covers the fee: the host the wallet sends the signed payment to.
    pub cover_host: String,
}

/// Reads a covered-fee payment link. `Err` says what's wrong, in words for the screen.
pub fn read_covered_link(link: &str) -> Result<CoveredLink, String> {
    let url = fee_cover_url(link)
        .ok_or_else(|| String::from("This link doesn't offer to cover the fee."))?;
    let parsed = xcr_sdk::parse_recipient(link).map_err(|e| e.to_string())?;
    if !matches!(
        parsed.recipient,
        xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_)
    ) {
        return Err("A covered-fee payment goes to a public address or an @handle.".into());
    }
    let after_scheme = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
    let cover_host = after_scheme
        .split('/')
        .next()
        .unwrap_or(after_scheme)
        .to_owned();
    Ok(CoveredLink {
        recipient: parsed.recipient.as_str().to_owned(),
        amount: parsed.amount,
        memo: parsed.memo,
        cover_host,
    })
}

/// Reads someone's covered-fee request and checks it, for the review screen.
pub fn read_fee_cover_code(code: &str, now_unix: u64) -> Result<FeeCoverRequest, String> {
    let req = FeeCoverRequest::from_code(&crate::cli_chain(), code)
        .ok_or_else(|| String::from("That isn't a covered-fee request (xcrfeecover1_…)."))?;
    req.check(&crate::cli_chain(), now_unix)
        .map_err(|e| format!("Can't cover this request: {e}."))?;
    Ok(req)
}

pub(super) fn pay_with_covered_fee(
    ctx: &PaymentsCtx<'_>,
    link: &str,
    amount: Amount,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let url = fee_cover_url(link)
        .ok_or_else(|| String::from("This link doesn't offer to cover the fee."))?;
    let invoice = xcr_sdk::checkout::link_param(link, "inv")
        .or_else(|| xcr_sdk::checkout::link_param(link, "invoice"))
        .unwrap_or_default();
    let invoice: String = invoice.chars().take(32).collect();
    let req = build_fee_cover_request(ctx, &seed, &link_recipient(link), amount, &invoice)?;
    let (status, body) =
        xcr_sdk::checkout::http_request("POST", &url, Some(&req.to_code()), COVER_HTTP_TIMEOUT)
            .map_err(|e| format!("Couldn't reach the shop: {e}"))?;
    let msg = json_string_field(&body, "message")
        .or_else(|| json_string_field(&body, "error"))
        .unwrap_or_else(|| format!("the shop answered {status}"));
    if status == 200 && json_bool_field(&body, "accepted") == Some(true) {
        Ok(format!(
            "Paid {} with the fee covered by the shop.",
            amount.format_display()
        ))
    } else {
        // Nothing was spent: without the shop's signature the payment can't settle.
        Err(format!("The shop didn't take the payment: {msg}"))
    }
}

/// Covers the fee of `req` from `coverer_seed`'s wallet and submits it. Used by the apps (a
/// friend covering someone's fee) and by the gateway (a shop covering its customers').
pub fn cover_fee_with_seed(
    coverer_seed: &[u8; 32],
    req: &FeeCoverRequest,
    now_unix: u64,
    node: SocketAddr,
) -> Result<String, String> {
    req.check(&crate::cli_chain(), now_unix)
        .map_err(|e| format!("Can't cover this request: {e}."))?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let spend_id = req.spend_id(&crate::cli_chain());
    let sponsor = xcr_sdk::sign_covered_fee(&crate::cli_chain(), coverer_seed, &spend_id, fee);
    let res = rpc_call(
        node,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: req.grant.to_bytes(),
            session_id: req.grant.session_id,
            spend_id,
            recipient: req.recipient,
            amount: req.amount,
            fee,
            spend_salt: req.spend_salt,
            actor_pubkey: req.grant.session_pubkey,
            actor_sig65: req.spend_sig.clone(),
            sponsor: Some(sponsor),
        },
        RPC_TIMEOUT,
    );
    receipt(res)?;
    Ok(format!(
        "Covered the fee: {} went from {} to {}.",
        req.amount.format_display(),
        req.payer().short_hex(),
        req.recipient.short_hex()
    ))
}
