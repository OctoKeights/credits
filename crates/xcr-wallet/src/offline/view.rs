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

//! What the offline screen shows and what the person can ask it to do.

use super::*;

/// What the wallet knows when it runs an action.
pub struct OfflineCtx<'a> {
    /// The unlocked wallet seed, or `None` while locked (everything then refuses).
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder, where the encrypted offline record is kept.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' offline screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineAction {
    /// Bring the view up to date from the record on this device. Reads only: no network, and
    /// nothing is written.
    Load,
    /// Set money aside for offline payments, usable for `days` (online).
    SetAside {
        amount: Amount,
        days: u64,
    },
    /// Sign an offline payment to `to` (a full address, or a payment link from the receiver's
    /// screen). Needs no network.
    MakePayment {
        to: String,
        amount: Amount,
    },
    /// Stop showing the payment just made.
    DismissOutgoing,
    /// Check an offline payment someone showed this phone (`xcroffline1_…`). Needs no network.
    ReadIncoming {
        text: String,
    },
    /// Keep the payment just checked, and hand it in if the network is reachable.
    AcceptIncoming,
    DismissIncoming,
    /// The most this phone accepts in one offline payment (`None`: the default).
    SetLimit {
        limit: Option<Amount>,
    },
    /// Sign a complete payment for someone else to pass on to the network. Needs no network.
    SignForRelay {
        to: String,
        amount: Amount,
    },
    DismissRelayCode,
    /// Note how a relayed payment was handed over (`"a nearby phone"`, `"text message"`).
    MarkHandedOver {
        tx_id: Hash32,
        via: String,
    },
    /// Send an item of the outbox now, whatever its wait: this wallet's own relayed payment, or
    /// a code kept to pass on. Also "Try again" after the wallet stopped trying by itself or
    /// the network refused it: its count of tries starts over.
    SendNow {
        tx_id: Hash32,
    },
    /// Show a relayed payment's code again.
    ShowRelayCode {
        tx_id: Hash32,
    },
    /// Stop a relayed payment that hasn't settled from ever settling (online; costs a fee).
    CancelRelayed {
        tx_id: Hash32,
    },
    /// Take an item out of the outbox. Removing a payment this wallet signed doesn't cancel it
    /// (anyone who has its code can still send it), and the message says so.
    RemoveRelayed {
        tx_id: Hash32,
    },
    /// Pass someone else's signed code (`xcrrelay1_…` or `xcroffline1_…`) on to the network.
    /// If the network can't take it now, the code is kept in the outbox and passed on by
    /// [`Self::Refresh`] once it can.
    PassOn {
        code: String,
    },
    /// Hand in received payments, check what settled, close allowances that are due, and work
    /// through the outbox: note what settled, and send each item that is due once. Quietly
    /// does nothing while the network can't be reached.
    Refresh,
}

impl OfflineAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::SetAside { .. } => Some("Setting money aside…"),
            Self::MakePayment { .. } => Some("Signing…"),
            Self::AcceptIncoming => Some("Saving the payment…"),
            Self::SignForRelay { .. } => Some("Signing…"),
            Self::SendNow { .. } | Self::PassOn { .. } => Some("Sending…"),
            Self::CancelRelayed { .. } => Some("Cancelling…"),
            Self::RemoveRelayed { .. } => Some("Removing…"),
            _ => None,
        }
    }

    /// Housekeeping the apps run by themselves: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::Load
                | Self::Refresh
                | Self::DismissOutgoing
                | Self::DismissIncoming
                | Self::DismissRelayCode
        )
    }
}

/// A long code to show: as one piece of text, as QR codes to cycle through, and (for relayed
/// payments) as text messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShowCode {
    pub id: Hash32,
    pub to: Address,
    pub amount: Amount,
    pub text: String,
    pub qr_parts: Vec<String>,
    pub sms_parts: Vec<String>,
}

impl ShowCode {
    pub(super) fn new(id: Hash32, to: Address, amount: Amount, text: String) -> Self {
        let qr_parts = split_into_parts(&text, QR_PART_CHARS).unwrap_or_default();
        let sms_parts = split_into_parts(&text, SMS_PART_CHARS).unwrap_or_default();
        Self {
            id,
            to,
            amount,
            text,
            qr_parts,
            sms_parts,
        }
    }
}

/// What the network last said about one of this wallet's allowances.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowanceOnChain {
    pub paid_out: Amount,
    pub handed_in: usize,
    pub double_spent: bool,
    pub closed: bool,
}

/// One of this wallet's allowances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowanceView {
    pub id: Hash32,
    pub amount: Amount,
    /// What this wallet has paid from it offline.
    pub spent: Amount,
    pub payments: usize,
    pub pay_until_unix: u64,
    /// When what's left comes back (anyone may close it from then).
    pub returns_from_unix: u64,
    pub on_chain: Option<AllowanceOnChain>,
    /// `false` for an allowance found on the network that this wallet has no record of (after
    /// restoring from backup words): it can't pay from it safely, only wait for it to close.
    pub known_here: bool,
}

impl AllowanceView {
    pub fn left(&self) -> Amount {
        self.amount.checked_sub(self.spent).unwrap_or(Amount::ZERO)
    }

    /// Can sign offline payments now.
    pub fn can_pay(&self, now_unix: u64) -> bool {
        self.known_here
            && !self.left().is_zero()
            && now_unix + OFFLINE_CLOCK_SLACK_SECS < self.pay_until_unix
            && !self.on_chain.as_ref().is_some_and(|c| c.closed)
    }
}

/// Where a payment this phone received offline stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceivedStatus {
    /// Not handed in yet: it will be the next time this phone is online.
    Waiting,
    /// Paid in full.
    Paid,
    /// The payer signed conflicting payments; it is paid when the allowance closes.
    Held { settles_from_unix: u64 },
    /// Settled when the allowance closed, with what it got.
    SettledAtClose { paid: Amount },
    /// The network refused it, with its reason.
    Refused(String),
}

impl ReceivedStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Waiting => "Not handed in yet".to_owned(),
            Self::Paid => "Paid".to_owned(),
            Self::Held { settles_from_unix } => format!(
                "Held: the payer spent this money twice. Settles from {}",
                xcr_sdk::history::format_utc_minute(*settles_from_unix)
            ),
            Self::SettledAtClose { paid } => format!("Settled: {} paid", paid.format_symbolic()),
            Self::Refused(m) => format!("Refused: {m}"),
        }
    }
}

/// A payment this phone received offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedView {
    pub payment_id: Hash32,
    pub from: Address,
    pub amount: Amount,
    pub made_unix: u64,
    pub status: ReceivedStatus,
}

/// Where an item of the outbox stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayStatus {
    /// Waiting to reach the network (or passed on, and not settled yet). Sent by itself at its
    /// next try ([`RelayView::next_try_unix`]) while the network can be reached.
    Waiting,
    Settled,
    /// An offline payment the network recorded but holds until its allowance closes: the payer
    /// signed the same money twice.
    Held,
    /// The network refused it, with its reason in the network's words: text from outside the
    /// app, shown only through the app's handling for untrusted text.
    Refused(String),
    Cancelled,
    /// The wallet tried [`MAX_RELAY_TRIES`] times without reaching the network and stopped.
    /// [`OfflineAction::SendNow`] tries again; [`OfflineAction::RemoveRelayed`] forgets it.
    GaveUp,
}

impl RelayStatus {
    /// The status in the apps' words. A refusal's reason is the network's, kept on one line and
    /// short.
    pub fn label(&self) -> String {
        match self {
            Self::Waiting => "Waiting to settle".to_owned(),
            Self::Settled => "Settled".to_owned(),
            Self::Held => "Handed in. Held until the payer's allowance closes: they spent this \
                           money twice"
                .to_owned(),
            Self::Refused(m) => format!("Refused: {m}"),
            Self::Cancelled => "Cancelled".to_owned(),
            Self::GaveUp => format!(
                "Not sent: the network couldn't be reached in {MAX_RELAY_TRIES} tries. Send it \
                 again, or remove it"
            ),
        }
    }

    /// Nothing more happens to it by itself.
    pub fn is_done(&self) -> bool {
        !matches!(self, Self::Waiting)
    }
}

/// An item of the outbox: a payment this wallet signed for someone else to pass on, or a code
/// someone gave this phone to pass on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayView {
    pub tx_id: Hash32,
    /// Who signed it.
    pub from: Address,
    pub to: Address,
    pub amount: Amount,
    /// Signed by this wallet. Only these can be cancelled.
    pub mine: bool,
    /// A payment made from an offline allowance (`xcroffline1_`), handed in rather than sent.
    pub offline_payment: bool,
    /// When it was signed (this wallet's own) or kept (someone else's).
    pub made_unix: u64,
    /// How it was handed over, if the user said (`""` if not yet).
    pub via: String,
    pub status: RelayStatus,
    /// Tries that couldn't reach the network since it was kept or last sent by hand.
    pub tries: u32,
    /// While waiting: not sent by itself before this time.
    pub next_try_unix: u64,
}

/// An offline payment shown to this phone, with the outcome of its offline checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingReview {
    pub text: String,
    pub from: Address,
    pub amount: Amount,
    pub allowance_amount: Amount,
    pub pay_until_unix: u64,
    pub claims_until_unix: u64,
    /// `Ok` when every offline check passed, otherwise why it should be turned down.
    pub verdict: Result<(), String>,
}

/// What the offline screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OfflineView {
    pub allowances: Vec<AllowanceView>,
    pub received: Vec<ReceivedView>,
    pub outbox: Vec<RelayView>,
    /// The most this phone accepts per offline payment.
    pub accept_limit: Amount,
    /// The network's cap on one allowance.
    pub network_cap: Amount,
    pub outgoing: Option<ShowCode>,
    pub incoming: Option<IncomingReview>,
    pub relay_code: Option<ShowCode>,
    /// The record of offline payments exists but can't be read (wrong wallet, damaged): the
    /// wallet refuses to pay offline rather than risk signing the same money twice.
    pub book_unreadable: bool,
    /// Whether the last refresh reached the network.
    pub online: bool,
}

impl OfflineView {
    /// The soonest time an item of the outbox is due to be sent, if any is waiting: when a
    /// [`OfflineAction::Refresh`] next has something to send.
    pub fn next_relay_try(&self) -> Option<u64> {
        self.outbox
            .iter()
            .filter(|o| o.status == RelayStatus::Waiting)
            .map(|o| o.next_try_unix)
            .min()
    }

    /// Total this wallet can still pay offline right now.
    pub fn can_spend_offline(&self, now_unix: u64) -> Amount {
        self.allowances
            .iter()
            .filter(|a| a.can_pay(now_unix))
            .fold(Amount::ZERO, |s, a| s.saturating_add(a.left()))
    }
}
