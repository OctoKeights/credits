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

//! What the payments screen shows and the actions it runs.

use super::*;

/// What the wallet knows when it runs an action.
pub struct PaymentsCtx<'a> {
    /// The unlocked wallet seed, or `None` while locked (actions that sign then refuse).
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder, where the list of issued limited keys is kept.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`, so practice keys never mix with real ones.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' payments screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentsAction {
    /// Give an app its own key: it may spend up to `max_spend` in total, only to `recipient`
    /// (or anyone when empty), until `valid_for_secs` from now.
    IssueLimitedKey {
        label: String,
        max_spend: Amount,
        recipient: String,
        valid_for_secs: u64,
    },
    /// Forget the just-issued key text once it has been copied.
    DismissNewLimitedKey,
    /// Stop a limited key from spending anything more.
    RevokeLimitedKey { session_id: Hash32 },
    /// Reload the list of issued keys and ask the network how much each has spent.
    RefreshLimitedKeys,
    /// Pay a shop's link that offers to cover the network fee (`cover=` in the link): sign the
    /// payment with a one-off key and post it to the shop, which adds the fee and submits.
    PayWithCoveredFee { link: String, amount: Amount },
    /// Make a covered-fee request (`xcrfeecover1_…`) to hand to whoever will cover the fee.
    MakeFeeCoverRequest { to: String, amount: Amount },
    /// Forget the covered-fee request once it has been shared.
    DismissFeeCoverRequest,
    /// Cover the fee of someone else's request, paying it from this wallet.
    CoverFee { code: String },
    /// Prepare a pre-signed transfer (`xcrpresigned1_…`) from `from` on a fresh payment lane, to
    /// be signed on the device that holds `from`'s key (which may be offline).
    PreparePresigned {
        from: String,
        to: String,
        amount: Amount,
    },
    /// Sign a prepared transfer with this wallet. Needs no network.
    SignPresigned { unsigned: String },
    /// Send a signed pre-signed transfer now. Anyone can do this; no key is needed.
    BroadcastPresigned { signed: String },
    /// Stop a pre-signed transfer from this wallet from ever being sent, by using its lane slot
    /// for a payment of the smallest amount to yourself (costs the network fee).
    CancelPresigned { code: String },
    /// Forget the prepared and signed transfer texts.
    DismissPresigned,
    /// Open a pay button: its web address (`http://…/api/pay-button?…`), its JSON, or a bare
    /// `xcr:` payment link. Paying one goes through the app's normal send review.
    OpenPayButton { source: String },
    /// Close the open pay button.
    DismissPayButton,
    /// Look up what a local-currency invoice costs in XCR at the network's reference price.
    QuoteLocalCurrency { invoice: String },
    /// Pay a local-currency invoice; the network converts at its reference price and refuses if
    /// that comes to more than `max_xcr`.
    PayLocalCurrency { invoice: String, max_xcr: Amount },
    /// Forget the quote.
    DismissLocalQuote,
}

impl PaymentsAction {
    /// What the app shows while the action runs, for actions that take a moment.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::IssueLimitedKey { .. } => Some("Making the key…"),
            Self::RevokeLimitedKey { .. } => Some("Revoking…"),
            Self::PayWithCoveredFee { .. } => Some("Paying…"),
            Self::MakeFeeCoverRequest { .. } => Some("Signing the payment…"),
            Self::CoverFee { .. } => Some("Covering the fee…"),
            Self::PreparePresigned { .. } => Some("Preparing…"),
            Self::SignPresigned { .. } => Some("Signing…"),
            Self::BroadcastPresigned { .. } => Some("Sending…"),
            Self::CancelPresigned { .. } => Some("Cancelling…"),
            Self::DismissNewLimitedKey
            | Self::RefreshLimitedKeys
            | Self::DismissFeeCoverRequest
            | Self::DismissPresigned
            | Self::DismissPayButton
            | Self::DismissLocalQuote => None,
            Self::QuoteLocalCurrency { .. } => Some("Checking the price…"),
            Self::PayLocalCurrency { .. } => Some("Paying…"),
            Self::OpenPayButton { .. } => Some("Opening the pay button…"),
        }
    }

    /// Housekeeping the app runs by itself: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::RefreshLimitedKeys
                | Self::DismissNewLimitedKey
                | Self::DismissFeeCoverRequest
                | Self::DismissPresigned
                | Self::DismissPayButton
                | Self::DismissLocalQuote
        )
    }
}

/// A limited key this wallet issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedKey {
    pub session_id: Hash32,
    pub label: String,
    pub max_spend: Amount,
    pub allowed_recipient: Option<Address>,
    pub expiry_unix: u64,
    /// Spent so far, as the network last reported (`None` until it answers).
    pub spent: Option<Amount>,
    pub revoked: bool,
}

/// Where an issued key stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    UsedUp,
    Expired,
    Revoked,
}

impl KeyStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::UsedUp => "Used up",
            Self::Expired => "Expired",
            Self::Revoked => "Revoked",
        }
    }
}

impl IssuedKey {
    pub fn status(&self, now_unix: u64) -> KeyStatus {
        if self.revoked {
            KeyStatus::Revoked
        } else if now_unix > self.expiry_unix {
            KeyStatus::Expired
        } else if self.spent.is_some_and(|s| s >= self.max_spend) {
            KeyStatus::UsedUp
        } else {
            KeyStatus::Active
        }
    }

    /// What the key may still spend, as far as the wallet knows.
    pub fn remaining(&self) -> Amount {
        self.max_spend
            .checked_sub(self.spent.unwrap_or(Amount::ZERO))
            .unwrap_or(Amount::ZERO)
    }
}

/// A key just issued. Its text holds the key's secret, so the apps show it once for copying and
/// never write it to disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLimitedKey {
    pub session_id: Hash32,
    pub label: String,
    pub uri: String,
}

/// What the payments screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentsView {
    pub limited_keys: Vec<IssuedKey>,
    pub new_limited_key: Option<NewLimitedKey>,
    /// A covered-fee request this wallet made, to share (`xcrfeecover1_…`).
    pub fee_cover_request: String,
    /// A prepared transfer waiting to be signed (`xcrpresigned1_…`).
    pub presigned_unsigned: String,
    /// A signed transfer waiting to be sent (`xcrpresigned1_…:<key>:<signature>`).
    pub presigned_signed: String,
    /// The pay button the wallet opened, with where it came from.
    pub pay_button: Option<OpenedPayButton>,
    /// What the open local-currency invoice costs in XCR right now.
    pub local_quote: Option<LocalQuote>,
}

/// Runs `action`, updating `view`. Returns the message to show: `Ok` for success, `Err` for
/// why it failed. Talks to the node, so call it off the UI thread.
pub fn run(
    action: PaymentsAction,
    ctx: &PaymentsCtx<'_>,
    view: &mut PaymentsView,
) -> Result<String, String> {
    match action {
        PaymentsAction::IssueLimitedKey {
            label,
            max_spend,
            recipient,
            valid_for_secs,
        } => issue_limited_key(ctx, view, &label, max_spend, &recipient, valid_for_secs),
        PaymentsAction::DismissNewLimitedKey => {
            view.new_limited_key = None;
            Ok(String::new())
        }
        PaymentsAction::RevokeLimitedKey { session_id } => {
            revoke_limited_key(ctx, view, session_id)
        }
        PaymentsAction::RefreshLimitedKeys => {
            let seed = need_seed(ctx)?;
            view.limited_keys = load_issued_keys(ctx, &seed, true);
            Ok(String::new())
        }
        PaymentsAction::PayWithCoveredFee { link, amount } => {
            pay_with_covered_fee(ctx, &link, amount)
        }
        PaymentsAction::MakeFeeCoverRequest { to, amount } => {
            let seed = need_seed(ctx)?;
            let req = build_fee_cover_request(ctx, &seed, &to, amount, "")?;
            view.fee_cover_request = req.to_code();
            Ok(String::from(
                "Request ready. Share it with whoever covers the fee: it works for an hour.",
            ))
        }
        PaymentsAction::DismissFeeCoverRequest => {
            view.fee_cover_request.clear();
            Ok(String::new())
        }
        PaymentsAction::CoverFee { code } => {
            let seed = need_seed(ctx)?;
            let req = FeeCoverRequest::from_code(&crate::cli_chain(), &code).ok_or_else(|| {
                String::from("That isn't a covered-fee request (xcrfeecover1_…).")
            })?;
            cover_fee_with_seed(&seed, &req, ctx.now_unix, ctx.node)
        }
        PaymentsAction::PreparePresigned { from, to, amount } => {
            let t = prepare_presigned(ctx, &from, &to, amount)?;
            view.presigned_unsigned = t.to_uri();
            view.presigned_signed.clear();
            Ok(format!(
                "Prepared on lane {}. Sign it on the device that holds the key.",
                t.lane_id
            ))
        }
        PaymentsAction::SignPresigned { unsigned } => {
            let seed = need_seed(ctx)?;
            let t = read_presigned_unsigned(&unsigned)?;
            // Signing is what authorises the payment; anyone can send it afterwards.
            crate::co_pilot::gate(
                &seed,
                &crate::co_pilot::ShieldTo::address(t.recipient),
                t.amount,
            )
            .map_err(|e| e.to_string())?;
            let (pk, sig) = t.sign_offline(&crate::cli_chain(), &seed).map_err(|_| {
                String::from(
                    "This transfer is from another wallet. Sign it on the wallet it's from.",
                )
            })?;
            view.presigned_signed = t.signed_code(&pk, &sig);
            view.presigned_unsigned.clear();
            Ok(String::from(
                "Signed. Carry it to any online device and send it when you're ready.",
            ))
        }
        PaymentsAction::BroadcastPresigned { signed } => {
            let msg = broadcast_presigned(ctx, &signed)?;
            view.presigned_signed.clear();
            Ok(msg)
        }
        PaymentsAction::CancelPresigned { code } => {
            let msg = cancel_presigned(ctx, &code)?;
            view.presigned_unsigned.clear();
            view.presigned_signed.clear();
            Ok(msg)
        }
        PaymentsAction::OpenPayButton { source } => {
            let opened = open_pay_button(&source)?;
            view.pay_button = Some(opened);
            Ok(String::new())
        }
        PaymentsAction::QuoteLocalCurrency { invoice } => {
            view.local_quote = Some(quote_local_currency(ctx, &invoice)?);
            Ok(String::new())
        }
        PaymentsAction::PayLocalCurrency { invoice, max_xcr } => {
            let msg = pay_local_currency(ctx, &invoice, max_xcr)?;
            view.local_quote = None;
            Ok(msg)
        }
        PaymentsAction::DismissLocalQuote => {
            view.local_quote = None;
            Ok(String::new())
        }
        PaymentsAction::DismissPayButton => {
            view.pay_button = None;
            Ok(String::new())
        }
        PaymentsAction::DismissPresigned => {
            view.presigned_unsigned.clear();
            view.presigned_signed.clear();
            Ok(String::new())
        }
    }
}

pub(super) fn need_seed(ctx: &PaymentsCtx<'_>) -> Result<[u8; 32], String> {
    ctx.seed
        .ok_or_else(|| String::from("Unlock your wallet first."))
}

pub(super) fn net_err(e: &io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

/// `Ok(message)` for an accepted receipt, `Err(why)` otherwise.
pub(super) fn receipt(
    res: io::Result<NodeRpcResponse>,
) -> Result<(Hash32, Amount, String), String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            message,
            ..
        }) => Ok((contract_id, amount, message)),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(NodeRpcResponse::Error(m)) => Err(m),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}
