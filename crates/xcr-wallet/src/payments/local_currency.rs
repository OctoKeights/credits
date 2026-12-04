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

//! Invoices priced in a local currency: quoting one in Credits and paying it.

use super::*;

/// How far the price may move against the payer between the quote and the payment.
pub const LOCAL_CURRENCY_SLIPPAGE_PERCENT: u64 = 2;
/// A reference price older than this gets a warning on the review screen.
pub const STALE_PRICE_SECS: u64 = 3_600;

/// What a local-currency invoice costs in XCR at the network's reference price right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalQuote {
    pub invoice: LocalCurrencyInvoice,
    /// The invoice link it was quoted for.
    pub link: String,
    /// The reference price: millionths of the currency per XCR (`2_500_000` = 2.50 per XCR).
    pub price_micros: u64,
    /// How many reporters the price is the trimmed median of.
    pub reporters: u32,
    /// When the newest report arrived.
    pub updated_unix: u64,
    /// XCR due at that price.
    pub xcr_due: Amount,
    /// The most the payment may take if the price moves before it settles.
    pub max_xcr: Amount,
}

impl LocalQuote {
    /// `2.50 USD per XCR`.
    pub fn price_text(&self) -> String {
        format!(
            "{}.{:02} {} per XCR",
            self.price_micros / 1_000_000,
            (self.price_micros % 1_000_000) / 10_000,
            self.invoice.currency
        )
    }

    pub fn is_stale(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.updated_unix) > STALE_PRICE_SECS
    }
}

/// Reads a local-currency invoice link, for the screens.
pub fn read_local_invoice(link: &str) -> Result<LocalCurrencyInvoice, String> {
    let inv = LocalCurrencyInvoice::parse(link).ok_or_else(|| {
        String::from("That isn't an invoice in a local currency (xcr:…?price=…&currency=…).")
    })?;
    if !xcr_sdk::is_valid_feed_id(&inv.feed_id()) {
        return Err(format!(
            "{} isn't a currency this wallet can price.",
            inv.currency
        ));
    }
    Ok(inv)
}

pub(super) fn quote_local_currency(
    ctx: &PaymentsCtx<'_>,
    link: &str,
) -> Result<LocalQuote, String> {
    let invoice = read_local_invoice(link)?;
    let feeds = match rpc_call(ctx.node, &NodeRpcRequest::GetPoolsAndPrices, RPC_TIMEOUT) {
        Ok(NodeRpcResponse::PoolsAndPricesSnapshot { feeds, .. }) => feeds,
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    };
    let feed_id = invoice.feed_id();
    let Some((_, price_micros, reporters, updated_unix)) =
        feeds.into_iter().find(|(f, ..)| *f == feed_id)
    else {
        return Err(format!(
            "Nobody reports a {} price on this network yet, so this invoice can't be paid in XCR here. Ask for an invoice in XCR instead.",
            invoice.currency
        ));
    };
    let xcr_due = xcr_sdk::fiat_cents_to_xcr(invoice.fiat_cents, price_micros)
        .ok_or_else(|| String::from("Couldn't convert this price to XCR."))?;
    let max_xcr = Amount::from_bits(
        xcr_due
            .bits()
            .saturating_mul(100 + LOCAL_CURRENCY_SLIPPAGE_PERCENT)
            .div_ceil(100),
    );
    Ok(LocalQuote {
        invoice,
        link: link.trim().to_owned(),
        price_micros,
        reporters,
        updated_unix,
        xcr_due,
        max_xcr,
    })
}

pub(super) fn pay_local_currency(
    ctx: &PaymentsCtx<'_>,
    link: &str,
    max_xcr: Amount,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let inv = read_local_invoice(link)?;
    let recipient = cli_resolve_pocket_address(&inv.recipient, ctx.node).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A local-currency invoice is paid to a public address or an @handle.",
            inv.recipient
        )
    })?;
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(&inv.recipient, recipient),
        max_xcr,
    )
    .map_err(|e| e.to_string())?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let salt = xcr_sdk::random_salt16("XCR.WALLET.LOCAL_CURRENCY.V1");
    let feed_id = inv.feed_id();
    let (payer, payer_pubkey, tx_id, sig65) = xcr_sdk::sign_local_currency_payment(
        &crate::cli_chain(),
        &seed,
        &recipient,
        &feed_id,
        inv.fiat_cents,
        max_xcr,
        fee,
        salt,
    )
    .map_err(str::to_owned)?;
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::LocalCurrencyPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            feed_id,
            fiat_cents: inv.fiat_cents,
            max_xcr_spend: max_xcr,
            fee,
            salt,
            sig65,
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok((_, paid, _)) => Ok(format!(
            "Paid {} ({}) to {}.",
            inv.price_text(),
            paid.format_display(),
            recipient.short_hex()
        )),
        Err(e) if e.contains("exceeds max_xcr_spend") => Err(
            "The price moved since you reviewed it, so nothing was paid. Check the new price and try again."
                .into(),
        ),
        Err(e) => Err(e),
    }
}
