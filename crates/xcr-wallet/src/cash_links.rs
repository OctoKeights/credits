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

//! PIN cash links (`xcrcash1_`, `https://…/claim#k=…`) against a node: making one, claiming
//! one into a wallet that may not be registered yet, and taking an unclaimed one back.
//!
//! The link format, the one-time account's derivation and what a PIN is worth are in
//! [`xcr_sdk::cash_links`]. This module only sends the held-payment requests a link is made
//! of:
//!
//! - **make** ([`cash_link_create_with_seed`]): one `CreateHeldPayment` to the link's one-time
//!   address;
//! - **claim** ([`cash_link_claim_with_seed`]): the one-time account claims that held payment,
//!   pays everything it got to the claimer's real address as a second held payment, and the
//!   real wallet claims that one, which creates its Pocket if it has none;
//! - **take back** ([`cash_link_take_back_with_seed`]): the sender's ordinary reclaim after the
//!   expiry.
//!
//! A claim that is interrupted is finished by running it again with the same link, PIN and
//! wallet: each step is skipped once the chain shows it done, and the sweep's id is the same
//! every time.

use std::fmt;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    CashLink, CashLinkError, held_payment_claim_digest, sign_cash_link_claim,
    sign_cash_link_create, sign_cash_link_sweep,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::DEFAULT_RPC_TIMEOUT;
use crate::community::{
    HeldPaymentRecord, HeldPaymentView, HeldStatus, is_on_chain, receipt_result,
};
use crate::held_payments_and_drops::cli_held_payment_claim_with_seed;

/// Sidecar extension of the file where `xcr-cli` keeps the cash links a wallet made
/// ([`crate::community::CommunityBook`], held payments only, no link secrets).
pub const CASH_LINK_BOOK_EXT: &str = "cashlinks";

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn invalid(e: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

/// A cash link that is funded on chain, in both forms, with what the sender should keep.
#[derive(Clone, Debug)]
pub struct CreatedCashLink {
    pub link: CashLink,
    /// `https://<host>/claim#k=…`
    pub url: String,
    /// `xcrcash1_…`
    pub text: String,
    /// The held payment behind the link. It holds no secret: keep it
    /// ([`crate::community::CommunityBook::remember_held`]) to show the link's state and take
    /// it back after the expiry.
    pub record: HeldPaymentRecord,
    /// What the claimer receives.
    pub gift: Amount,
    /// What left the sender's wallet: the gift, the claimer's sweep fee and this payment's fee.
    pub total_cost: Amount,
}

/// What a new cash link is made with, apart from the amount.
#[derive(Clone, Copy, Debug)]
pub struct CashLinkTerms<'a> {
    /// The PIN or passphrase to tell the recipient separately, if any.
    pub pin: Option<&'a str>,
    /// When the sender may take the money back (Unix seconds).
    pub expiry_unix: u64,
    /// Host of the URL form, e.g. [`xcr_sdk::CASH_LINK_DEFAULT_HOST`].
    pub host: &'a str,
    /// Passes of the keystore function, e.g. [`xcr_sdk::CASH_LINK_DEFAULT_KDF_ROUNDS`].
    pub kdf_rounds: u8,
}

/// Makes a cash link worth `gift` to whoever claims it and funds it from the wallet of `seed`.
/// Returns once the node has accepted the held payment; nothing is returned, and no link
/// exists, if it refuses.
pub fn cash_link_create_with_seed(
    seed: &[u8; 32],
    gift: Amount,
    terms: CashLinkTerms<'_>,
    node_addr: SocketAddr,
) -> io::Result<CreatedCashLink> {
    // Two independent draws: the held payment's salt goes on chain, the secret must not be
    // derivable from it.
    // A cash link pays whoever holds the link and its PIN.
    crate::co_pilot::gate(seed, &crate::co_pilot::ShieldTo::nobody(), gift)?;
    let secret = xcr_crypto::os_random_32();
    let salt = xcr_crypto::os_random_16();
    let signed = sign_cash_link_create(
        &crate::cli_chain(),
        seed,
        secret,
        terms.pin,
        gift,
        terms.expiry_unix,
        fee(),
        salt,
        terms.kdf_rounds,
    )
    .map_err(invalid)?;
    // Before any money moves: a host that cannot be put in a URL is refused here.
    let url = signed.link.to_url(terms.host).map_err(invalid)?;
    let text = signed.link.to_text();
    let total_cost = signed
        .link
        .amount
        .checked_add(signed.fee)
        .ok_or_else(|| invalid("amount overflow"))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateHeldPayment {
            claim_id: signed.link.claim_id,
            sender: signed.link.sender,
            sender_pubkey: signed.sender_pubkey,
            recipient: signed.one_time_address,
            amount: signed.link.amount,
            expiry_unix: signed.link.expiry_unix,
            fee: signed.fee,
            salt: signed.salt,
            sig65: signed.sig65.clone(),
        },
        DEFAULT_RPC_TIMEOUT,
    );
    receipt_result(resp).map_err(|why| io::Error::other(format!("the node refused: {why}")))?;
    Ok(CreatedCashLink {
        record: HeldPaymentRecord {
            claim_id: signed.link.claim_id,
            recipient: signed.one_time_address,
            amount: signed.link.amount,
            expiry_unix: signed.link.expiry_unix,
        },
        link: signed.link,
        url,
        text,
        gift,
        total_cost,
    })
}

/// What can be told about a link's money from the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CashLinkState {
    /// This node has no such held payment: the link is for another network, was never funded,
    /// or its payment is not in a sealed epoch yet.
    NotFound,
    /// Funded and not taken back by the sender. Without the right PIN nobody can tell whether
    /// it has been claimed, so this is all a link alone can show.
    Funded,
    /// Claimed by the account the given PIN derives (only reported when a PIN, or none for a
    /// link without one, was supplied and is right).
    Claimed,
    /// The sender took it back after it expired.
    TakenBack,
}

impl CashLinkState {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotFound => "Not found on this network",
            Self::Funded => "Funded",
            Self::Claimed => "Claimed",
            Self::TakenBack => "Taken back by the sender",
        }
    }
}

/// Looks a link's held payment up. `pin` is `Some(None)` for "this link has no PIN",
/// `Some(Some(pin))` to also check whether that PIN's account claimed it, and `None` to look
/// without deriving anything.
pub fn cash_link_state(
    link: &CashLink,
    pin: Option<Option<&str>>,
    node_addr: SocketAddr,
) -> io::Result<CashLinkState> {
    if !is_on_chain(&link.claim_id, node_addr)? {
        return Ok(CashLinkState::NotFound);
    }
    if is_on_chain(
        &held_payment_claim_digest(&crate::cli_chain(), &link.claim_id, &link.sender),
        node_addr,
    )? {
        return Ok(CashLinkState::TakenBack);
    }
    if let Some(pin) = pin {
        let seed = link.claim_seed(pin).map_err(invalid)?;
        let one_time = xcr_sdk::cash_link_address(&seed);
        if is_on_chain(
            &held_payment_claim_digest(&crate::cli_chain(), &link.claim_id, &one_time),
            node_addr,
        )? {
            return Ok(CashLinkState::Claimed);
        }
    }
    Ok(CashLinkState::Funded)
}

/// Why a cash link could not be claimed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CashLinkClaimError {
    /// The link or the PIN is not usable as given.
    Link(CashLinkError),
    /// The node has no such payment (wrong network, never funded, or not sealed yet).
    NotFound,
    /// The sender took the money back after the link expired.
    TakenBack,
    /// Someone has already claimed it.
    AlreadyClaimed,
    /// The node refused the claim because the PIN derives a different account than the one the
    /// money is held for. The money is untouched; try again with the right PIN.
    WrongPin,
    /// A link without a PIN derives a different account than the one the money is held for: the
    /// link does not belong to that payment.
    NotThisPayment,
    /// The money is safe but has not reached the wallet yet: it is in the link's one-time
    /// account, or in the held payment `sweep_id` that only this wallet can claim. Claim the
    /// link again, or claim the held payment `sweep_id` directly.
    Unfinished {
        sweep_id: Option<Hash32>,
        why: String,
    },
    /// The node could not be reached or answered something else.
    Node(String),
}

impl fmt::Display for CashLinkClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link(e) => e.fmt(f),
            Self::NotFound => f.write_str(
                "The network has no payment for this link. It may be for another network, or too new: try again in a minute.",
            ),
            Self::TakenBack => {
                f.write_str("The sender took this payment back after the link expired.")
            }
            Self::AlreadyClaimed => f.write_str("This link has already been claimed."),
            Self::WrongPin => f.write_str(
                "That PIN is not the right one for this link. Nothing was taken; check the PIN with the sender and try again.",
            ),
            Self::NotThisPayment => f.write_str(
                "This link does not open the payment it names. Ask the sender for a new link.",
            ),
            Self::Unfinished {
                sweep_id: Some(id),
                why,
            } => write!(
                f,
                "The money is yours but has not reached your wallet yet ({why}). Claim the link again, or claim held payment {id}."
            ),
            Self::Unfinished {
                sweep_id: None,
                why,
            } => write!(
                f,
                "The money is out of the link but has not reached your wallet yet ({why}). Claim the link again with the same PIN to finish."
            ),
            Self::Node(why) => write!(f, "The node could not do it: {why}"),
        }
    }
}

impl std::error::Error for CashLinkClaimError {}

impl From<CashLinkError> for CashLinkClaimError {
    fn from(e: CashLinkError) -> Self {
        Self::Link(e)
    }
}

/// A cash link's money, arrived in the claimer's wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedCashLink {
    /// What the wallet received.
    pub amount: Amount,
    /// The wallet's address.
    pub destination: Address,
    /// The link's one-time account, now empty.
    pub one_time_address: Address,
    /// Id of the held payment that carried the money from the one-time account to the wallet.
    pub sweep_id: Hash32,
}

fn pocket_balance(address: Address, node_addr: SocketAddr) -> Result<Amount, String> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address },
        DEFAULT_RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        }) => Ok(balance),
        Ok(NodeRpcResponse::PocketInfo { found: false, .. }) => Ok(Amount::ZERO),
        Ok(other) => Err(format!("unexpected reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Reads a cash link, checking nothing against the chain.
pub fn read_cash_link(text: &str) -> Result<CashLink, CashLinkClaimError> {
    Ok(CashLink::parse(text)?)
}

/// Claims `link` into the wallet of `wallet_seed`, which need not be registered: its Pocket is
/// created by the claim. `pin` is what the sender told the claimer separately, `None` for a
/// link without a PIN.
///
/// Safe to repeat. A wrong PIN moves nothing and is reported as
/// [`CashLinkClaimError::WrongPin`]; the node, not the link, is what tells.
pub fn cash_link_claim_with_seed(
    wallet_seed: &[u8; 32],
    link: &CashLink,
    pin: Option<&str>,
    node_addr: SocketAddr,
) -> Result<ClaimedCashLink, CashLinkClaimError> {
    let node = |e: io::Error| CashLinkClaimError::Node(e.to_string());
    let claim_seed = link.claim_seed(pin)?;
    let one_time = xcr_sdk::cash_link_address(&claim_seed);
    let destination = xcr_sdk::pocket_keypair(wallet_seed).address();

    // Step 1: the one-time account claims the link's held payment, unless it already has.
    let one_time_claim = held_payment_claim_digest(&crate::cli_chain(), &link.claim_id, &one_time);
    let claimed_before = is_on_chain(&one_time_claim, node_addr).map_err(node)?;
    if !claimed_before {
        let claim = sign_cash_link_claim(&crate::cli_chain(), &claim_seed, &link.claim_id);
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::ClaimOrReclaimHeldPayment {
                claim_id: claim.claim_id,
                actor: claim.actor,
                actor_pubkey: claim.actor_pubkey,
                sig65: claim.sig65,
            },
            DEFAULT_RPC_TIMEOUT,
        );
        if let Err(why) = receipt_result(resp) {
            return Err(refused_claim(link, &why, node_addr));
        }
    }

    // Step 2: the one-time account pays everything it holds to the wallet's address. When it
    // holds nothing, an earlier run already did this, for the amount the link names.
    let unfinished =
        |sweep_id: Option<Hash32>, why: String| CashLinkClaimError::Unfinished { sweep_id, why };
    let balance = pocket_balance(one_time, node_addr).map_err(|why| unfinished(None, why))?;
    let already_swept = balance <= fee();
    if already_swept && !claimed_before {
        // Just claimed, and it was not even worth the fee of moving it on.
        return Err(CashLinkError::NothingToSweep.into());
    }
    let sweep = sign_cash_link_sweep(
        &crate::cli_chain(),
        &claim_seed,
        &destination,
        if already_swept { link.amount } else { balance },
        fee(),
    )
    .map_err(|e| unfinished(None, e.to_string()))?;
    if !already_swept {
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::CreateHeldPayment {
                claim_id: sweep.sweep_id,
                sender: sweep.one_time_address,
                sender_pubkey: sweep.one_time_pubkey,
                recipient: sweep.destination,
                amount: sweep.amount,
                expiry_unix: sweep.expiry_unix,
                fee: sweep.fee,
                salt: sweep.salt,
                sig65: sweep.sig65.clone(),
            },
            DEFAULT_RPC_TIMEOUT,
        );
        receipt_result(resp).map_err(|why| unfinished(None, why))?;
    }

    // Step 3: the wallet claims the sweep, which creates its Pocket if it has none.
    let done = ClaimedCashLink {
        amount: sweep.amount,
        destination,
        one_time_address: one_time,
        sweep_id: sweep.sweep_id,
    };
    let wallet_claim =
        held_payment_claim_digest(&crate::cli_chain(), &sweep.sweep_id, &destination);
    let landed = || is_on_chain(&wallet_claim, node_addr).unwrap_or(false);
    if landed() {
        return Ok(done);
    }
    match receipt_result(cli_held_payment_claim_with_seed(
        wallet_seed,
        &sweep.sweep_id.to_hex(),
        node_addr,
    )) {
        Ok(_) => Ok(done),
        Err(_) if landed() => Ok(done),
        // Nothing in the one-time account and no sweep under the id the link's amount gives:
        // either another wallet claimed this link with the same PIN, or the link named a
        // different amount than was held and an earlier run's sweep has another id.
        Err(_) if already_swept => Err(CashLinkClaimError::AlreadyClaimed),
        Err(why) => Err(unfinished(Some(sweep.sweep_id), why)),
    }
}

/// Turns the node's refusal of the one-time account's claim into what happened.
fn refused_claim(link: &CashLink, why: &str, node_addr: SocketAddr) -> CashLinkClaimError {
    if why.contains("unauthorized") {
        // The payment is open and held for another address than the one this PIN derives.
        return if link.pin_required {
            CashLinkClaimError::WrongPin
        } else {
            CashLinkClaimError::NotThisPayment
        };
    }
    if why.contains("not found") || why.contains("already closed") {
        // Closed payments leave the node's table, so both mean "not open". Which of never
        // funded, taken back, or claimed it was shows in which transactions are on chain.
        return match cash_link_state(link, None, node_addr) {
            Ok(CashLinkState::NotFound) => CashLinkClaimError::NotFound,
            Ok(CashLinkState::TakenBack) => CashLinkClaimError::TakenBack,
            Ok(_) => CashLinkClaimError::AlreadyClaimed,
            Err(e) => CashLinkClaimError::Node(e.to_string()),
        };
    }
    CashLinkClaimError::Node(why.to_owned())
}

/// Whether an unclaimed cash link has expired and its money has not come back yet. The network
/// refunds an expired held payment by itself at the next epoch seal, so this is true only for
/// the moment before that seal (or for longer if the sender's Pocket no longer exists). A
/// sender who does not want to wait can take it back by hand in that moment.
pub fn cash_link_needs_take_back(view: &HeldPaymentView, now_unix: u64) -> bool {
    view.status == HeldStatus::Waiting && now_unix >= view.record.expiry_unix
}

/// Takes an unclaimed, expired cash link's money back into the wallet of `sender_seed` with the
/// ordinary held-payment reclaim, without waiting for the network's own refund at the next seal. The node refuses before the expiry, and when the link has
/// been claimed. Returns the amount returned.
pub fn cash_link_take_back_with_seed(
    sender_seed: &[u8; 32],
    claim_id: &Hash32,
    node_addr: SocketAddr,
) -> Result<Amount, String> {
    match receipt_result(cli_held_payment_claim_with_seed(
        sender_seed,
        &claim_id.to_hex(),
        node_addr,
    )) {
        // A node answers a reclaim it has already applied with an empty receipt, so that a
        // resent request is harmless. Nothing came back this time.
        Ok((amount, _)) if amount.is_zero() => {
            Err("This cash link was already taken back.".to_owned())
        }
        Ok((amount, _)) => Ok(amount),
        Err(why) if why.contains("unauthorized") => {
            Err("This cash link has not expired yet. You can take it back once it has.".to_owned())
        }
        Err(why) if why.contains("not found") || why.contains("already closed") => Err(
            "This cash link is no longer open: it was claimed, or already taken back.".to_owned(),
        ),
        Err(why) => Err(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::{CASH_LINK_DEFAULT_HOST, CashLinkError};

    /// A port nothing listens on: a call that reaches the node fails, so a test that passes
    /// proves the function returned before asking.
    fn nowhere() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    fn terms<'a>(pin: Option<&'a str>, host: &'a str) -> CashLinkTerms<'a> {
        CashLinkTerms {
            pin,
            expiry_unix: 1_900_000_000,
            host,
            kdf_rounds: 1,
        }
    }

    #[test]
    fn create_refuses_bad_input_before_asking_a_node() {
        let seed = [0x31; 32];
        let one = Amount::from_credits(1).unwrap();
        let err = |gift, t| {
            cash_link_create_with_seed(&seed, gift, t, nowhere())
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            err(Amount::ZERO, terms(None, CASH_LINK_DEFAULT_HOST)),
            CashLinkError::BadAmount.to_string()
        );
        assert_eq!(
            err(one, terms(Some("12"), CASH_LINK_DEFAULT_HOST)),
            CashLinkError::PinTooShort.to_string()
        );
        assert_eq!(
            err(one, terms(None, "evil.example/claim?k=")),
            CashLinkError::BadHost.to_string()
        );
        let mut t = terms(None, CASH_LINK_DEFAULT_HOST);
        t.kdf_rounds = 0;
        assert_eq!(err(one, t), CashLinkError::BadKdfRounds(0).to_string());
    }

    #[test]
    fn claim_refuses_a_bad_link_or_pin_before_asking_a_node() {
        assert_eq!(
            read_cash_link("xcrclaim1_abcdef").unwrap_err(),
            CashLinkClaimError::Link(CashLinkError::NotACashLink)
        );
        let signed = xcr_sdk::sign_cash_link_create(
            &crate::cli_chain(),
            &[0x31; 32],
            [0x32; 32],
            Some("4821"),
            Amount::from_credits(1).unwrap(),
            1_900_000_000,
            fee(),
            [0x33; 16],
            1,
        )
        .unwrap();
        let link = read_cash_link(&signed.link.to_text()).unwrap();
        assert_eq!(link, signed.link);
        let wallet = [0x34; 32];
        assert_eq!(
            cash_link_claim_with_seed(&wallet, &link, None, nowhere()).unwrap_err(),
            CashLinkClaimError::Link(CashLinkError::PinRequired)
        );
        assert_eq!(
            cash_link_claim_with_seed(&wallet, &link, Some("1"), nowhere()).unwrap_err(),
            CashLinkClaimError::Link(CashLinkError::PinTooShort)
        );
    }

    #[test]
    fn take_back_is_offered_only_for_expired_waiting_links() {
        let view = |status, expiry_unix| HeldPaymentView {
            record: HeldPaymentRecord {
                claim_id: Hash32::from_bytes([1; 32]),
                recipient: Address::from_bytes([2; 32]),
                amount: Amount::from_credits(1).unwrap(),
                expiry_unix,
            },
            status,
        };
        assert!(cash_link_needs_take_back(
            &view(HeldStatus::Waiting, 100),
            100
        ));
        assert!(!cash_link_needs_take_back(
            &view(HeldStatus::Waiting, 100),
            99
        ));
        for done in [
            HeldStatus::Claimed,
            HeldStatus::Reclaimed,
            HeldStatus::Unknown,
        ] {
            assert!(!cash_link_needs_take_back(&view(done, 100), 200));
        }
    }

    #[test]
    fn errors_say_what_to_do() {
        let id = Hash32::from_bytes([7; 32]);
        let text = CashLinkClaimError::Unfinished {
            sweep_id: Some(id),
            why: "timeout".into(),
        }
        .to_string();
        assert!(text.contains(&id.to_string()) && text.contains("again"));
        assert!(CashLinkClaimError::WrongPin.to_string().contains("PIN"));
        assert_eq!(CashLinkState::TakenBack.label(), "Taken back by the sender");
    }
}
