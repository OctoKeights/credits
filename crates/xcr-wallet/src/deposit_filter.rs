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

//! The deposit filter from a wallet: an account's own opt-in limits on what it accepts, to
//! refuse dust. It sets a minimum deposit and, optionally, a list of senders it always accepts
//! (or the only senders it accepts). Nobody else can set, change or lift it.
//!
//! The network enforces it on payments whose recipient is visible (fee-free transfers, lane
//! payments, bundles, converting payments). Private payments hide the recipient, so Credits
//! wallets check the filter themselves before paying a handle or address, and say plainly why
//! a payment was refused.

use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::sign_deposit_filter;
use xcr_types::{
    Address, Amount, DEPOSIT_FILTER_BELOW_MINIMUM, DEPOSIT_FILTER_NOT_APPROVED,
    DEPOSIT_FILTER_REFUSAL,
};

use crate::{DEFAULT_RPC_TIMEOUT, cli_resolve_pocket_address};

/// The most senders an allowlist holds.
pub const MAX_ALLOWLIST: usize = 16;

/// An account's deposit filter as the network holds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositFilterView {
    /// The filter refuses something. A cleared filter is inactive.
    pub active: bool,
    pub min_deposit: Amount,
    /// Only senders on the allowlist are accepted.
    pub only_approved: bool,
    /// Senders always accepted, whatever the amount.
    pub allowlist: Vec<Address>,
}

impl DepositFilterView {
    /// Why the filter would refuse `amount` from `sender`, mirroring the node's check
    /// (`PersistentLedger::check_deposit_filter_allowed`).
    pub fn refusal(&self, sender: &Address, amount: Amount) -> Option<&'static str> {
        if !self.active || self.allowlist.contains(sender) {
            None
        } else if self.only_approved {
            Some(DEPOSIT_FILTER_NOT_APPROVED)
        } else if amount < self.min_deposit {
            Some(DEPOSIT_FILTER_BELOW_MINIMUM)
        } else {
            None
        }
    }

    /// One line describing the filter, for settings.
    pub fn summary(&self) -> String {
        if !self.active {
            return String::from("Off: you accept payments of any size from anyone.");
        }
        let list = match self.allowlist.len() {
            0 => String::new(),
            1 => String::from(" 1 approved sender."),
            n => format!(" {n} approved senders."),
        };
        if self.only_approved {
            format!("On: you only accept payments from senders you've approved.{list}")
        } else {
            format!(
                "On: you refuse payments under {}.{list}",
                self.min_deposit.format_display()
            )
        }
    }
}

/// A plain explanation for the sender when the network or a wallet refused a payment because
/// of `recipient`'s deposit filter, or `None` if `message` is about something else.
pub fn explain_refusal(
    message: &str,
    recipient: &str,
    filter: Option<&DepositFilterView>,
) -> Option<String> {
    if !message.contains(DEPOSIT_FILTER_REFUSAL) {
        return None;
    }
    let who = recipient.trim();
    Some(if message.contains(DEPOSIT_FILTER_NOT_APPROVED) {
        format!(
            "{who} only accepts payments from senders they've approved (their deposit filter). Nothing was sent. Ask them to add your address."
        )
    } else {
        match filter.filter(|f| f.active && !f.only_approved) {
            Some(f) => format!(
                "{who} doesn't accept payments under {} (their deposit filter). Nothing was sent. Send at least that much.",
                f.min_deposit.format_display()
            ),
            None => format!(
                "{who} doesn't accept payments this small (their deposit filter). Nothing was sent. Send a larger amount."
            ),
        }
    })
}

/// Reads `owner`'s deposit filter.
pub fn get_deposit_filter(owner: Address, node: SocketAddr) -> io::Result<DepositFilterView> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetDepositFilter { owner },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::DepositFilterRecord {
            active,
            min_deposit,
            strict_allowlist_only,
            allowlist,
            ..
        } => Ok(DepositFilterView {
            active,
            min_deposit,
            only_approved: strict_allowlist_only,
            allowlist,
        }),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Why `sender` can't pay `amount` to `recipient` (an `@handle` or address), from the
/// recipient's deposit filter. `None` when it's allowed, or when the filter can't be read
/// (the network still enforces it on public payments).
pub fn check_before_paying(
    sender: &Address,
    recipient: &str,
    amount: Amount,
    node: SocketAddr,
) -> Option<String> {
    let to = cli_resolve_pocket_address(recipient, node).ok()?;
    if to == *sender {
        return None;
    }
    let filter = get_deposit_filter(to, node).ok()?;
    let reason = filter.refusal(sender, amount)?;
    explain_refusal(reason, recipient, Some(&filter))
}

/// Sets this wallet's deposit filter. `allowlist` holds `@handle`s or addresses.
pub fn set_deposit_filter_with_seed(
    seed: &[u8; 32],
    min_deposit: Amount,
    only_approved: bool,
    allowlist: &[String],
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let items: Vec<&str> = allowlist
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if items.len() > MAX_ALLOWLIST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("An allowlist holds at most {MAX_ALLOWLIST} senders."),
        ));
    }
    let mut resolved = Vec::with_capacity(items.len());
    for item in items {
        resolved.push(cli_resolve_pocket_address(item, node)?);
    }
    let (owner, owner_pubkey, tx_id, sig65) = sign_deposit_filter(
        &crate::cli_chain(),
        seed,
        min_deposit,
        only_approved,
        &resolved,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node,
        &NodeRpcRequest::SetDepositFilter {
            tx_id,
            owner,
            owner_pubkey,
            min_deposit,
            strict_allowlist_only: only_approved,
            allowlist: resolved,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Turns this wallet's deposit filter off: no minimum and no allowlist.
pub fn clear_deposit_filter_with_seed(
    seed: &[u8; 32],
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    set_deposit_filter_with_seed(seed, Amount::ZERO, false, &[], salt, node)
}

/// Splits an allowlist typed as commas, spaces or lines.
pub fn split_allowlist(text: &str) -> Vec<String> {
    text.split([',', '\n', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    #[test]
    fn refusals_mirror_the_node() {
        let min = Amount::from_credits(1).unwrap();
        let f = DepositFilterView {
            active: true,
            min_deposit: min,
            only_approved: false,
            allowlist: vec![a(1)],
        };
        assert_eq!(
            f.refusal(&a(2), Amount::from_bits(1)),
            Some(DEPOSIT_FILTER_BELOW_MINIMUM)
        );
        assert_eq!(f.refusal(&a(2), min), None);
        assert_eq!(
            f.refusal(&a(1), Amount::from_bits(1)),
            None,
            "approved sender"
        );
        let strict = DepositFilterView {
            only_approved: true,
            ..f.clone()
        };
        assert_eq!(
            strict.refusal(&a(2), min),
            Some(DEPOSIT_FILTER_NOT_APPROVED)
        );
        assert_eq!(strict.refusal(&a(1), min), None);
        assert_eq!(
            DepositFilterView::default().refusal(&a(2), Amount::ZERO),
            None
        );
    }

    #[test]
    fn refusals_are_explained_plainly() {
        let f = DepositFilterView {
            active: true,
            min_deposit: Amount::from_credits(1).unwrap(),
            only_approved: false,
            allowlist: Vec::new(),
        };
        let msg = explain_refusal(DEPOSIT_FILTER_BELOW_MINIMUM, "@maya", Some(&f)).unwrap();
        assert!(
            msg.starts_with("@maya doesn't accept payments under 1"),
            "{msg}"
        );
        assert!(msg.contains("Nothing was sent"));
        let msg = explain_refusal(DEPOSIT_FILTER_NOT_APPROVED, "@maya", None).unwrap();
        assert!(msg.contains("only accepts payments from senders they've approved"));
        assert_eq!(explain_refusal("insufficient balance", "@maya", None), None);
        assert!(f.summary().starts_with("On: you refuse payments under 1"));
        assert!(DepositFilterView::default().summary().starts_with("Off"));
        assert_eq!(
            split_allowlist("@a.xcr, @b.xcr\n@c.xcr  "),
            ["@a.xcr", "@b.xcr", "@c.xcr"]
        );
    }
}
