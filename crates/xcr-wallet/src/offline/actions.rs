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

//! Running one action from the offline screen and bringing the view up to date.

use super::*;

/// The network's rules for `network` (`"mainnet"` or anything else for the practice network).
pub fn network_rules(network: &str) -> ProtocolRules {
    let profile = if network == "mainnet" {
        NetworkProfile::Mainnet
    } else {
        NetworkProfile::TestnetBeta
    };
    *RuleSchedule::for_network(profile).rules_at(EpochId(u64::MAX))
}

pub(super) struct Session<'a> {
    pub(super) ctx: &'a OfflineCtx<'a>,
    pub(super) seed: [u8; 32],
    pub(super) me: Address,
    pub(super) my_pubkey: PublicKey,
    pub(super) path: PathBuf,
    pub(super) book: OfflineBook,
    pub(super) rules: ProtocolRules,
    /// The record exists but can't be read: nothing may be saved over it.
    pub(super) unreadable: bool,
}

impl Session<'_> {
    pub(super) fn save(&self) -> Result<(), String> {
        self.book
            .save(&self.path, &self.seed, self.ctx.now_unix)
            .map_err(|e| {
                format!("Couldn't save your record of offline payments ({e}). Nothing was signed.")
            })
    }

    pub(super) fn cap(&self) -> Amount {
        Amount::from_bits(self.rules.max_offline_allowance_bits)
    }

    pub(super) fn accept_limit(&self) -> Amount {
        self.book.limit.unwrap_or_else(|| {
            Amount::from_credits(DEFAULT_ACCEPT_LIMIT_CREDITS).unwrap_or(Amount::ZERO)
        })
    }
}

/// Runs `action`, updating `view`. Returns the message to show: `Ok` for success, `Err` for why
/// it failed. May talk to a node, so call it off the UI thread.
pub fn run(
    action: OfflineAction,
    ctx: &OfflineCtx<'_>,
    view: &mut OfflineView,
) -> Result<String, String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let kp = xcr_sdk::pocket_keypair(&seed);
    let me = kp.address();
    let path = offline_book_path(ctx.dir, &me, ctx.network);
    let (book, unreadable) = match OfflineBook::load(&path, &seed) {
        BookLoad::Fresh => (OfflineBook::default(), false),
        BookLoad::Loaded(b) => (b, false),
        BookLoad::Unreadable => (OfflineBook::default(), true),
    };
    let mut s = Session {
        ctx,
        seed,
        me,
        my_pubkey: kp.public_key(),
        path,
        book,
        rules: network_rules(ctx.network),
        unreadable,
    };
    view.book_unreadable = unreadable;
    // Passing a code on works with an unreadable record too: it is then only not kept.
    let writes = !matches!(
        action,
        OfflineAction::Load
            | OfflineAction::DismissOutgoing
            | OfflineAction::DismissIncoming
            | OfflineAction::DismissRelayCode
            | OfflineAction::ReadIncoming { .. }
            | OfflineAction::PassOn { .. }
    );
    if unreadable && writes {
        refresh_view(&s, view);
        return Err(
            "Your record of offline payments can't be read, so this wallet won't pay or receive \
             offline: it could sign the same money twice. Your money is safe; what you set aside \
             comes back when each allowance closes."
                .into(),
        );
    }
    let out = match action {
        OfflineAction::Load => Ok(String::new()),
        OfflineAction::SetAside { amount, days } => set_aside(&mut s, amount, days),
        OfflineAction::MakePayment { to, amount } => make_payment(&mut s, view, &to, amount),
        OfflineAction::DismissOutgoing => {
            view.outgoing = None;
            Ok(String::new())
        }
        OfflineAction::ReadIncoming { text } => {
            view.incoming = Some(read_incoming(&s, &text)?);
            Ok(String::new())
        }
        OfflineAction::AcceptIncoming => accept_incoming(&mut s, view),
        OfflineAction::DismissIncoming => {
            view.incoming = None;
            Ok(String::new())
        }
        OfflineAction::SetLimit { limit } => {
            s.book.limit = limit;
            s.save()?;
            Ok(format!(
                "This phone now accepts up to {} per offline payment.",
                s.accept_limit().format_symbolic()
            ))
        }
        OfflineAction::SignForRelay { to, amount } => sign_for_relay(&mut s, view, &to, amount),
        OfflineAction::DismissRelayCode => {
            view.relay_code = None;
            Ok(String::new())
        }
        OfflineAction::MarkHandedOver { tx_id, via } => {
            let o = outbox_item(&mut s.book, &tx_id)?;
            o.via = via;
            s.save()?;
            Ok(String::from(
                "Noted. It settles once it reaches the network; this list shows when.",
            ))
        }
        OfflineAction::ShowRelayCode { tx_id } => {
            let o = outbox_item(&mut s.book, &tx_id)?;
            view.relay_code = Some(ShowCode::new(o.tx_id, o.to, o.amount, o.code.clone()));
            Ok(String::new())
        }
        OfflineAction::SendNow { tx_id } => send_now(&mut s, &tx_id),
        OfflineAction::CancelRelayed { tx_id } => cancel_relayed(&mut s, &tx_id),
        OfflineAction::RemoveRelayed { tx_id } => remove_relayed(&mut s, &tx_id),
        OfflineAction::PassOn { code } => pass_on(&mut s, &code),
        OfflineAction::Refresh => {
            view.online = refresh_network(&mut s);
            Ok(String::new())
        }
    };
    refresh_view(&s, view);
    out
}

pub(super) fn outbox_item<'b>(
    book: &'b mut OfflineBook,
    tx_id: &Hash32,
) -> Result<&'b mut OutboxRecord, String> {
    book.outbox
        .iter_mut()
        .find(|o| o.tx_id == *tx_id)
        .ok_or_else(|| String::from("That payment isn't in your list any more."))
}

pub(super) fn refresh_view(s: &Session<'_>, view: &mut OfflineView) {
    let prev: Vec<(Hash32, Option<AllowanceOnChain>)> = view
        .allowances
        .iter()
        .map(|a| (a.id, a.on_chain.clone()))
        .collect();
    let on_chain = |id: &Hash32| {
        prev.iter()
            .find(|(p, _)| p == id)
            .and_then(|(_, c)| c.clone())
    };
    let mut allowances: Vec<AllowanceView> = s
        .book
        .allowances
        .iter()
        .map(|t| {
            let id = t.id(&crate::cli_chain());
            let (n, spent) = s
                .book
                .sent_from(&id)
                .fold((0usize, Amount::ZERO), |(n, a), x| {
                    (n + 1, a.saturating_add(x.amount))
                });
            AllowanceView {
                id,
                amount: t.amount,
                spent,
                payments: n,
                pay_until_unix: t.pay_until_unix,
                returns_from_unix: t.closes_from_unix(),
                on_chain: on_chain(&id),
                known_here: true,
            }
        })
        .collect();
    for (id, amount, pay_until, returns) in &s.book.found {
        allowances.push(AllowanceView {
            id: *id,
            amount: *amount,
            spent: Amount::ZERO,
            payments: 0,
            pay_until_unix: *pay_until,
            returns_from_unix: *returns,
            on_chain: on_chain(id),
            known_here: false,
        });
    }
    view.allowances = allowances;
    view.received = s
        .book
        .received
        .iter()
        .rev()
        .map(|r| ReceivedView {
            payment_id: r.payment.payment_id(&crate::cli_chain()),
            from: r.payment.terms.owner,
            amount: r.payment.amount,
            made_unix: r.payment.made_unix,
            status: decode_received_status(&r.status, &r.payment),
        })
        .collect();
    view.outbox = s
        .book
        .outbox
        .iter()
        .rev()
        .map(|o| RelayView {
            tx_id: o.tx_id,
            from: o.from,
            to: o.to,
            amount: o.amount,
            mine: o.from == s.me,
            offline_payment: o.offline_payment,
            made_unix: o.made_unix,
            via: o.via.clone(),
            status: decode_relay_status(&o.status),
            tries: o.tries,
            next_try_unix: o.next_try_unix,
        })
        .collect();
    view.accept_limit = s.accept_limit();
    view.network_cap = s.cap();
}

pub(super) fn decode_received_status(s: &str, p: &OfflinePayment) -> ReceivedStatus {
    if s == "paid" {
        ReceivedStatus::Paid
    } else if s == "held" {
        ReceivedStatus::Held {
            settles_from_unix: p.terms.closes_from_unix(),
        }
    } else if let Some(bits) = s.strip_prefix("settled:").and_then(|b| b.parse().ok()) {
        ReceivedStatus::SettledAtClose {
            paid: Amount::from_bits(bits),
        }
    } else if let Some(m) = s.strip_prefix("refused:") {
        ReceivedStatus::Refused(m.to_owned())
    } else {
        ReceivedStatus::Waiting
    }
}

pub(super) fn decode_relay_status(s: &str) -> RelayStatus {
    match s {
        "settled" => RelayStatus::Settled,
        "held" => RelayStatus::Held,
        "cancelled" => RelayStatus::Cancelled,
        "gaveup" => RelayStatus::GaveUp,
        _ => match s.strip_prefix("refused:") {
            Some(m) => RelayStatus::Refused(m.to_owned()),
            None => RelayStatus::Waiting,
        },
    }
}

pub(super) fn net_err(e: &io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected | AddrNotAvailable | NetworkUnreachable | HostUnreachable => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

pub(super) fn is_unreachable(e: &io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        TimedOut
            | WouldBlock
            | ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | NotConnected
            | AddrNotAvailable
            | NetworkUnreachable
            | HostUnreachable
    )
}
