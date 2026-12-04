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

impl RelayRequest {
    /// A payment made from an offline allowance (handed in), rather than a relayed payment
    /// (sent).
    pub fn is_offline_payment(&self) -> bool {
        matches!(self.request, NodeRpcRequest::ClaimOfflinePayment { .. })
    }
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

/// What happened when a relay passed a code on. Worked out from the kind of reply and from
/// where the payment stands on the network ([`relay_state`]), never from the words of the
/// reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayOutcome {
    /// The network took it: a relayed payment settled, or an offline payment was paid. The
    /// message is the network's own words: text from outside the app.
    Accepted { tx_id: Hash32, message: String },
    /// The network recorded the offline payment but holds it until its allowance closes,
    /// because the payer signed the same money twice.
    Held { tx_id: Hash32 },
    /// The network had it already: someone passed it on first. Nothing was sent twice.
    AlreadySettled { tx_id: Hash32 },
    /// The network holds it and runs it at its next seal: not settled yet, and not refused.
    Pending { tx_id: Hash32 },
    /// The network refused it. The message is the network's own words: text from outside the
    /// app, so show it only through the app's handling for untrusted text.
    Refused { tx_id: Hash32, message: String },
    /// The network couldn't be reached: keep it and try again later.
    Unreachable { tx_id: Hash32 },
    /// The network was reached but said nothing about the payment (a reply this wallet can't
    /// read, or a node that couldn't handle the request). Nothing is known to have happened:
    /// keep it and try again later.
    NoAnswer { tx_id: Hash32 },
}

impl RelayOutcome {
    pub fn tx_id(&self) -> Hash32 {
        match self {
            Self::Accepted { tx_id, .. }
            | Self::Held { tx_id }
            | Self::AlreadySettled { tx_id }
            | Self::Pending { tx_id }
            | Self::Refused { tx_id, .. }
            | Self::Unreachable { tx_id }
            | Self::NoAnswer { tx_id } => *tx_id,
        }
    }

    /// The network has it, settled or held: there is nothing more to send.
    pub fn network_has_it(&self) -> bool {
        matches!(
            self,
            Self::Accepted { .. } | Self::Held { .. } | Self::AlreadySettled { .. }
        )
    }

    /// Worth keeping and sending again later.
    pub fn try_again_later(&self) -> bool {
        matches!(
            self,
            Self::Pending { .. } | Self::Unreachable { .. } | Self::NoAnswer { .. }
        )
    }
}

/// Where a payment someone may pass on stands on the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayState {
    /// The network doesn't have it (yet).
    NotThere,
    /// An offline payment the network recorded but holds until its allowance closes.
    Held,
    /// Settled: a relayed payment that went through, or an offline payment that was paid (when
    /// it was handed in, or when its allowance closed).
    Settled,
}

/// Where a checked relay request stands on the network: for a relayed payment, whether its
/// transaction is on the ledger; for an offline payment, its claim in the allowance's record
/// (an offline payment is a claim against an allowance, not a transaction of its own, so it is
/// looked for there). `None` if the network can't be reached or its answer can't be read.
pub fn relay_state(node: SocketAddr, r: &RelayRequest) -> Option<RelayState> {
    relay_state_io(node, r, QUICK_TIMEOUT).ok()
}

pub(super) fn relay_state_io(
    node: SocketAddr,
    r: &RelayRequest,
    timeout: Duration,
) -> io::Result<RelayState> {
    let unreadable = || io::Error::new(io::ErrorKind::InvalidData, "unexpected reply");
    match &r.request {
        NodeRpcRequest::ClaimOfflinePayment { payment_bytes, .. } => {
            let p = OfflinePayment::decode(payment_bytes).ok_or_else(unreadable)?;
            let allowance_id = p.allowance_id(&crate::cli_chain());
            match rpc_call(
                node,
                &NodeRpcRequest::GetOfflineAllowances {
                    allowance_ids: vec![allowance_id],
                },
                timeout,
            )? {
                NodeRpcResponse::OfflineAllowanceStates { states } => {
                    Ok(claim_state(&states, &allowance_id, &r.tx_id))
                }
                _ => Err(unreadable()),
            }
        }
        _ => {
            let hex = r.tx_id.to_hex();
            match rpc_call(
                node,
                &NodeRpcRequest::InspectQuery { query: hex.clone() },
                timeout,
            )? {
                NodeRpcResponse::InspectResult {
                    kind: 2,
                    target_hex,
                    ..
                } if target_hex.eq_ignore_ascii_case(&hex) => Ok(RelayState::Settled),
                NodeRpcResponse::InspectResult { .. } => Ok(RelayState::NotThere),
                _ => Err(unreadable()),
            }
        }
    }
}

/// Where the offline payment `payment_id` stands in the network's record of its allowance.
pub(super) fn claim_state(
    states: &[OfflineAllowanceWire],
    allowance_id: &Hash32,
    payment_id: &Hash32,
) -> RelayState {
    states
        .iter()
        .filter(|st| st.found && st.allowance_id == *allowance_id)
        .flat_map(|st| st.claims.iter())
        .find(|c| c.payment_id == *payment_id)
        .map_or(RelayState::NotThere, |c| {
            if c.status == CLAIM_HELD {
                RelayState::Held
            } else {
                RelayState::Settled
            }
        })
}

/// What one reply to a passed-on request means. `state` asks the network where the payment
/// stands: after a refusal (the network refuses a payment it already has), and after an
/// offline payment was accepted (paid, or held).
pub(super) fn classify(
    tx_id: Hash32,
    offline_payment: bool,
    reply: io::Result<NodeRpcResponse>,
    state: impl FnOnce() -> Option<RelayState>,
) -> RelayOutcome {
    match reply {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            if offline_payment && state() == Some(RelayState::Held) {
                RelayOutcome::Held { tx_id }
            } else {
                RelayOutcome::Accepted { tx_id, message }
            }
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => match state() {
            Some(RelayState::Settled) => RelayOutcome::AlreadySettled { tx_id },
            Some(RelayState::Held) => RelayOutcome::Held { tx_id },
            _ => RelayOutcome::Refused { tx_id, message },
        },
        Ok(NodeRpcResponse::ContractPending { .. }) => RelayOutcome::Pending { tx_id },
        // A node's own error (it couldn't handle the request, or forgot it while it waited for
        // a seal) says nothing about the payment, unlike a refusal.
        Ok(_) => RelayOutcome::NoAnswer { tx_id },
        Err(e) if is_unreachable(&e) => RelayOutcome::Unreachable { tx_id },
        Err(_) => RelayOutcome::NoAnswer { tx_id },
    }
}

/// Submits a checked relay request, unless the network already has it (by its transaction
/// id), so the same payment is never sent twice.
pub fn submit_relay(node: SocketAddr, r: &RelayRequest, timeout: Duration) -> RelayOutcome {
    let tx_id = r.tx_id;
    match relay_state_io(node, r, QUICK_TIMEOUT.min(timeout)) {
        Ok(RelayState::Settled) => return RelayOutcome::AlreadySettled { tx_id },
        Ok(RelayState::Held) => return RelayOutcome::Held { tx_id },
        Err(e) if is_unreachable(&e) => return RelayOutcome::Unreachable { tx_id },
        _ => {}
    }
    send_relay(node, r, timeout)
}

/// Sends a checked relay request once, without asking first whether the network has it.
pub(super) fn send_relay(node: SocketAddr, r: &RelayRequest, timeout: Duration) -> RelayOutcome {
    classify(
        r.tx_id,
        r.is_offline_payment(),
        rpc_call(node, &r.request, timeout),
        || relay_state(node, r),
    )
}

/// Tries an outbox item may take by itself without reaching the network before it stops and
/// waits for the person ([`RelayStatus::GaveUp`]).
pub const MAX_RELAY_TRIES: u32 = 4;

/// How long an outbox item waits after its 1st, 2nd and 3rd try that couldn't reach the
/// network: longer each time, so a phone with a poor connection doesn't spend its battery and
/// data on a network it can't reach.
pub const RELAY_RETRY_WAITS_SECS: [u64; 3] = [120, 600, 3_600];

/// Most codes from other people this phone keeps to pass on.
pub const MAX_KEPT_CODES: usize = 200;

/// The longest reason from the network the record keeps.
const REASON_CHARS: usize = 200;

/// A waiting outbox item: sent by itself when it's due.
pub(super) fn is_waiting(status: &str) -> bool {
    status.is_empty() || status == "waiting"
}

/// Notes what one try found on an outbox item.
pub(super) fn note_try(o: &mut OutboxRecord, outcome: &RelayOutcome, now_unix: u64) {
    match outcome {
        RelayOutcome::Accepted { .. } | RelayOutcome::AlreadySettled { .. } => {
            o.status = "settled".into();
        }
        RelayOutcome::Held { .. } => o.status = "held".into(),
        // The network has it: look again (and send again only if it forgot it) a little later.
        RelayOutcome::Pending { .. } => {
            o.status = "waiting".into();
            o.next_try_unix = now_unix.saturating_add(RELAY_RETRY_WAITS_SECS[0]);
        }
        RelayOutcome::Refused { message, .. } => {
            o.status = format!("refused:{}", stored_reason(message));
        }
        RelayOutcome::Unreachable { .. } | RelayOutcome::NoAnswer { .. } => {
            o.tries = o.tries.saturating_add(1);
            if o.tries >= MAX_RELAY_TRIES {
                o.status = "gaveup".into();
            } else {
                o.status = "waiting".into();
                let wait = RELAY_RETRY_WAITS_SECS
                    [(o.tries as usize - 1).min(RELAY_RETRY_WAITS_SECS.len() - 1)];
                o.next_try_unix = now_unix.saturating_add(wait);
            }
        }
    }
}

/// The network's reason for a refusal as the record keeps it: without the node's "rejected:"
/// prefix, on one line and not too long. It is still the network's words, which the apps
/// show through their handling for untrusted text.
fn stored_reason(message: &str) -> String {
    let m = message.trim();
    let m = m.strip_prefix("rejected:").unwrap_or(m).trim();
    m.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(REASON_CHARS)
        .collect()
}

/// Keeps a checked code in the outbox (once per transaction id) and returns its index.
pub(super) fn keep_code(
    s: &mut Session<'_>,
    r: &RelayRequest,
    code: &str,
) -> Result<usize, String> {
    if let Some(i) = s.book.outbox.iter().position(|o| o.tx_id == r.tx_id) {
        return Ok(i);
    }
    let theirs = |o: &OutboxRecord, me: &Address| o.from != *me;
    if r.from != s.me && s.book.outbox.iter().filter(|o| theirs(o, &s.me)).count() >= MAX_KEPT_CODES
    {
        // Make room by forgetting the oldest code of someone else's that is finished with.
        let me = s.me;
        let Some(i) = s
            .book
            .outbox
            .iter()
            .position(|o| theirs(o, &me) && !is_waiting(&o.status))
        else {
            return Err(format!(
                "This phone already keeps {MAX_KEPT_CODES} payments to pass on. Remove some \
                 first."
            ));
        };
        s.book.outbox.remove(i);
    }
    let (lane_id, offline_payment) = match &r.request {
        NodeRpcRequest::ParallelLanePay { lane_id, .. } => (*lane_id, false),
        _ => (0, true),
    };
    s.book.outbox.push(OutboxRecord {
        code: code.trim().to_owned(),
        tx_id: r.tx_id,
        from: r.from,
        to: r.to,
        amount: r.amount,
        lane_id,
        offline_payment,
        made_unix: s.ctx.now_unix,
        via: String::new(),
        status: "waiting".into(),
        tries: 0,
        next_try_unix: s.ctx.now_unix,
    });
    Ok(s.book.outbox.len() - 1)
}

/// Passes someone's code on. If the network can't take it now, this phone keeps it and passes
/// it on by itself once it's online ([`OfflineAction::Refresh`]).
pub(super) fn pass_on(s: &mut Session<'_>, code: &str) -> Result<String, String> {
    let r = read_relay_code(code)?;
    let outcome = submit_relay(s.ctx.node, &r, RPC_TIMEOUT);
    let now = s.ctx.now_unix;
    // Kept so the list shows what happened (and it's sent again later if it must be), unless
    // the network has it and it wasn't in the list before.
    let known = s.book.outbox.iter().any(|o| o.tx_id == r.tx_id);
    let keep = known || !outcome.network_has_it();
    let mut kept = false;
    if keep && !s.unreadable {
        let before = s.book.clone();
        let i = keep_code(s, &r, code)?;
        note_try(&mut s.book.outbox[i], &outcome, now);
        if s.save().is_ok() {
            kept = true;
        } else {
            s.book = before;
        }
    }
    let summary = &r.summary;
    match outcome {
        RelayOutcome::Accepted { .. } if r.is_offline_payment() => {
            Ok(format!("Passed on and paid: {summary}."))
        }
        RelayOutcome::Accepted { .. } => Ok(format!("Passed on and settled: {summary}.")),
        RelayOutcome::Held { .. } => Ok(format!(
            "Passed on: {summary}. The network holds it until the payer's allowance closes, \
             because the payer spent this money twice."
        )),
        RelayOutcome::AlreadySettled { .. } => Ok(String::from(
            "Someone already passed it on: it has settled. Nothing was sent twice.",
        )),
        RelayOutcome::Refused { .. } if kept => Err(String::from(
            "The network refused it. Your list of payments to pass on shows why.",
        )),
        RelayOutcome::Refused { .. } => Err(String::from("The network refused it.")),
        RelayOutcome::Pending { .. } if kept => Ok(format!(
            "Passed on: {summary}. It settles at the network's next seal; this phone checks \
             that it did."
        )),
        RelayOutcome::Pending { .. } => Ok(format!(
            "Passed on: {summary}. It settles at the network's next seal."
        )),
        RelayOutcome::Unreachable { .. } | RelayOutcome::NoAnswer { .. } if kept => {
            Ok(String::from(
                "Couldn't reach the network. This phone keeps the code and passes it on by \
                 itself once it's online.",
            ))
        }
        RelayOutcome::Unreachable { .. } | RelayOutcome::NoAnswer { .. } => Err(String::from(
            "Couldn't reach the network, and this phone couldn't keep the code for later. Keep \
             the code and try again later.",
        )),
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
    let mut used: Vec<u32> = s
        .book
        .outbox
        .iter()
        .filter(|o| o.from == s.me && !o.offline_payment)
        .map(|o| o.lane_id)
        .chain(s.book.used_lanes.iter().copied())
        .collect();
    used.sort_unstable();
    used.dedup();
    if used.len() >= MAX_LANE_ID as usize {
        return Err(
            "This wallet has used every payment lane for payments signed to pass on. \
             Send this one while you're online instead."
                .into(),
        );
    }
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
        from: sender,
        to: recipient,
        amount,
        lane_id,
        offline_payment: false,
        made_unix: s.ctx.now_unix,
        via: String::new(),
        status: "waiting".into(),
        tries: 0,
        next_try_unix: s.ctx.now_unix,
    });
    s.save()?;
    view.relay_code = Some(ShowCode::new(tx_id, recipient, amount, code));
    Ok(String::from(
        "Signed. Hand the code to anyone who can reach the network: a nearby Credits app can \
         scan it, or text it to a Credits gateway. Nobody can change it on the way.",
    ))
}

/// Sends an outbox item now, because the person asked: whatever its wait, and after the
/// wallet stopped trying by itself or the network refused it. Its count of tries starts over.
pub(super) fn send_now(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let node = s.ctx.node;
    let now = s.ctx.now_unix;
    let o = outbox_item(&mut s.book, tx_id)?;
    match o.status.as_str() {
        "settled" => return Ok(String::from("It has already settled.")),
        "held" => {
            return Ok(String::from(
                "The network already has it: it's held until the payer's allowance closes.",
            ));
        }
        "cancelled" => return Err("It was cancelled, so it can never settle.".into()),
        _ => {}
    }
    let r = read_relay_code(&o.code)?;
    o.status = "waiting".into();
    o.tries = 0;
    let outcome = submit_relay(node, &r, RPC_TIMEOUT);
    note_try(o, &outcome, now);
    let msg = match outcome {
        RelayOutcome::Accepted { .. } if r.is_offline_payment() => {
            Ok(String::from("Handed in and paid."))
        }
        RelayOutcome::Accepted { .. } => Ok(String::from("Sent and settled.")),
        RelayOutcome::AlreadySettled { .. } => Ok(String::from(
            "Someone already passed it on: it has settled. Nothing was sent twice.",
        )),
        RelayOutcome::Held { .. } => Ok(String::from(
            "Handed in. The network holds it until the payer's allowance closes, because the \
             payer spent this money twice.",
        )),
        RelayOutcome::Pending { .. } => Ok(String::from(
            "Sent. It settles at the network's next seal; this list shows when.",
        )),
        RelayOutcome::Refused { .. } => {
            Err(String::from("The network refused it. This list shows why."))
        }
        RelayOutcome::Unreachable { .. } | RelayOutcome::NoAnswer { .. } => Err(String::from(
            "Couldn't reach the network. It's kept, and sent by itself once the network answers.",
        )),
    };
    s.save()?;
    msg
}

/// Takes an item out of the outbox for good. Removing a payment this wallet signed doesn't
/// cancel it: the code is complete and signed, so anyone who has it can still send it.
pub(super) fn remove_relayed(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let i = s
        .book
        .outbox
        .iter()
        .position(|o| o.tx_id == *tx_id)
        .ok_or_else(|| String::from("That payment isn't in your list any more."))?;
    let o = s.book.outbox.remove(i);
    let mine = o.from == s.me;
    let own_lane = mine && !o.offline_payment;
    if own_lane && !s.book.used_lanes.contains(&o.lane_id) {
        // So a new payment never takes the lane this one may still use.
        s.book.used_lanes.push(o.lane_id);
    }
    s.save()?;
    let unsettled = o.status != "settled" && o.status != "held" && o.status != "cancelled";
    Ok(match (mine, unsettled) {
        (true, true) if own_lane => String::from(
            "Removed from your list. This didn't cancel the payment: anyone who has its code can \
             still send it, and then it settles. To stop a payment for good, cancel it before \
             removing it.",
        ),
        (true, true) => String::from(
            "Removed from your list. This didn't cancel the payment: anyone who has its code can \
             still hand it in, and then it's paid.",
        ),
        (false, true) => String::from("Removed. This phone won't pass it on."),
        _ => String::from("Removed from your list."),
    })
}

pub(super) fn cancel_relayed(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let node = s.ctx.node;
    let me = s.me;
    let seed = s.seed;
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let o = outbox_item(&mut s.book, tx_id)?;
    if o.from != me || o.offline_payment {
        return Err(
            "Only a payment this wallet signed to pass on can be cancelled. To stop passing \
             someone else's on, remove it."
                .into(),
        );
    }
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
        Ok(NodeRpcResponse::ContractReceipt { .. }) => {
            if is_settled(node, tx_id) == Some(true) {
                o.status = "settled".into();
                Err("Too late: it settled first.".into())
            } else {
                Err("Couldn't cancel it: the network refused. Try again later.".into())
            }
        }
        Ok(_) => Err(
            "Couldn't cancel it: the network's reply couldn't be read. Try again \
                      later."
                .into(),
        ),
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
