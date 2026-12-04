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

//! What the shop screen shows and the actions it runs.

use super::*;

/// What the wallet knows when it runs an action.
pub struct MerchantCtx<'a> {
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder: the receipt book and saved travel-rule details live here.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' receipts, refunds and reserves screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerchantAction {
    /// Pay `to` (an address or a shop's `xcr:` link) and give the shop a receipt, with
    /// travel-rule details and a one-time return address when asked.
    PayWithReceipt {
        to: String,
        amount: Amount,
        memo: String,
        travel_rule: Option<Box<TravelRuleData>>,
        return_address: bool,
    },
    /// Forget the receipt text once it has been shared.
    DismissReceiptCode,
    /// Remember the sender's own travel-rule details (encrypted, on this device only).
    SaveTravelProfile(Box<TravelRuleParty>),
    /// Forget the saved details.
    ForgetTravelProfile,
    /// Read the saved details and the shop's receipt book.
    Refresh,
    /// A shop takes a receipt a customer handed over (`xcrreceipt1_…`).
    AcceptReceipt {
        code: String,
    },
    /// A shop refunds a receipt's payment to its return address.
    Refund {
        receipt: Hash32,
        amount: Amount,
    },
    /// Check an exchange's proof of reserves (an `http://` address, a file, or the report
    /// itself), and, with `entry`, that this customer's balance is in it. An entry is checked
    /// against what the customer knows themselves: `customer_id` (how the exchange knows them)
    /// and `expected_balance` (the least they are owed), both required with an entry.
    CheckReserves {
        report: String,
        entry: String,
        customer_id: String,
        expected_balance: Option<Amount>,
    },
    DismissReserves,
}

impl MerchantAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::PayWithReceipt { .. } => Some("Paying…"),
            Self::AcceptReceipt { .. } => Some("Checking the receipt…"),
            Self::Refund { .. } => Some("Refunding…"),
            Self::CheckReserves { .. } => Some("Checking the reserves…"),
            Self::DismissReceiptCode
            | Self::SaveTravelProfile(_)
            | Self::ForgetTravelProfile
            | Self::Refresh
            | Self::DismissReserves => None,
        }
    }

    /// Housekeeping the app runs by itself: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::Refresh | Self::DismissReceiptCode | Self::DismissReserves
        )
    }
}

/// A receipt in the shop's book, as the screens show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptRow {
    pub id: Hash32,
    pub invoice: String,
    pub amount: Amount,
    pub received_unix: u64,
    pub payer: String,
    /// A private payment the network confirmed was made to this wallet. Public transfers are
    /// matched against deposits by the shop.
    pub confirmed: bool,
    pub can_refund: bool,
    pub refunded: Amount,
    /// "Alice Citizen to Example Exchange", or empty without travel-rule details.
    pub travel_rule: String,
    /// The travel-rule details as IVMS101 JSON, for the shop's compliance system.
    pub ivms101_json: String,
}

/// Result of a reserves check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesCheck {
    pub ok: bool,
    pub label: String,
    pub as_of_unix: u64,
    pub entries: usize,
    pub asset_total: Amount,
    pub asset_total_now: Amount,
    pub addresses: Vec<String>,
    /// This customer's balance as the report counts it, when an entry was checked.
    pub your_balance: Option<Amount>,
    pub message: String,
}

/// What the screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerchantView {
    pub travel_profile: Option<TravelRuleParty>,
    /// The last receipt, when it couldn't be posted to the shop: share it by hand.
    pub receipt_code: String,
    pub receipts: Vec<ReceiptRow>,
    pub reserves: Option<ReservesCheck>,
}

/// Runs `action`, updating `view`. Returns the message to show.
pub fn run(
    action: MerchantAction,
    ctx: &MerchantCtx<'_>,
    view: &mut MerchantView,
) -> Result<String, String> {
    match action {
        MerchantAction::PayWithReceipt {
            to,
            amount,
            memo,
            travel_rule,
            return_address,
        } => {
            let seed = need_seed(ctx)?;
            let paid = pay_with_receipt(
                &seed,
                &PayWithReceipt {
                    to: &to,
                    amount,
                    memo: &memo,
                    travel_rule: travel_rule.map(|t| *t),
                    return_address,
                },
                ctx.now_unix,
                ctx.node,
            )?;
            view.receipt_code = if paid.posted {
                String::new()
            } else {
                paid.receipt_code.clone()
            };
            Ok(paid.message)
        }
        MerchantAction::DismissReceiptCode => {
            view.receipt_code.clear();
            Ok(String::new())
        }
        MerchantAction::SaveTravelProfile(mut party) => {
            let seed = need_seed(ctx)?;
            party.tidy();
            let path = travel_profile_path(ctx.dir, &seed);
            let sealed = seal_for_wallet(
                &seed,
                TRAVEL_PROFILE_PURPOSE,
                &party_to_bytes(&party),
                xcr_crypto::os_random_32(),
            );
            write_private(&path, &sealed).map_err(|e| e.to_string())?;
            view.travel_profile = Some(*party);
            Ok(String::from(
                "Saved on this device, encrypted with your wallet. It's only sent when you add it to a receipt.",
            ))
        }
        MerchantAction::ForgetTravelProfile => {
            let seed = need_seed(ctx)?;
            let _ = fs::remove_file(travel_profile_path(ctx.dir, &seed));
            view.travel_profile = None;
            Ok(String::from("Forgotten."))
        }
        MerchantAction::Refresh => {
            let seed = need_seed(ctx)?;
            view.travel_profile = load_travel_profile(ctx.dir, &seed);
            let book = ReceiptBook::load(&receipt_book_path(ctx.dir, &seed, ctx.network), &seed);
            view.receipts = book.rows();
            Ok(String::new())
        }
        MerchantAction::AcceptReceipt { code } => {
            let seed = need_seed(ctx)?;
            let path = receipt_book_path(ctx.dir, &seed, ctx.network);
            let row = accept_receipt(&seed, &code, &path, ctx.now_unix, ctx.node)?;
            view.receipts = ReceiptBook::load(&path, &seed).rows();
            Ok(accepted_message(&row))
        }
        MerchantAction::Refund { receipt, amount } => {
            let seed = need_seed(ctx)?;
            let path = receipt_book_path(ctx.dir, &seed, ctx.network);
            let msg = refund_receipt(&seed, &path, &receipt, amount, ctx.now_unix, ctx.node)?;
            view.receipts = ReceiptBook::load(&path, &seed).rows();
            Ok(msg)
        }
        MerchantAction::CheckReserves {
            report,
            entry,
            customer_id,
            expected_balance,
        } => {
            let check = check_reserves(&report, &entry, &customer_id, expected_balance, ctx.node)?;
            let msg = check.message.clone();
            let ok = check.ok;
            view.reserves = Some(check);
            if ok { Ok(msg) } else { Err(msg) }
        }
        MerchantAction::DismissReserves => {
            view.reserves = None;
            Ok(String::new())
        }
    }
}

pub(super) fn need_seed(ctx: &MerchantCtx<'_>) -> Result<[u8; 32], String> {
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

/// What a shop sees after taking a receipt.
pub fn accepted_message(row: &ReceiptRow) -> String {
    let mut msg = format!(
        "Receipt for {}{} saved.",
        row.amount.format_display(),
        if row.invoice.is_empty() {
            String::new()
        } else {
            format!(" ({})", row.invoice)
        }
    );
    if !row.travel_rule.is_empty() {
        msg.push_str(" It has travel-rule details.");
    }
    if row.can_refund {
        msg.push_str(" It can be refunded privately.");
    }
    if !row.confirmed {
        msg.push_str(" Match it against the deposit you received.");
    }
    msg
}
