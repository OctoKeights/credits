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

//! **Private by default** (`docs/ZK_COMPLIANCE.md` §2): where the shielded pool takes deposits,
//! an ordinary payment is a pool spend, final in one round trip and settled at the next seal,
//! and a public payment is an explicit choice (`--public`), never a silent fallback. Where the
//! pool does not take deposits yet (Mainnet until the external audit of `xcr-stark`), payments
//! stay public and the wallet says why in one line.
//!
//! **Auto-shield.** Money reaches the pool from the wallet's Pocket. Each time the wallet checks
//! its balance or makes a private payment, and only while deposits are open at the node's
//! epoch, it tops its private balance up to a target the user sets, by default the Pocket's
//! daily limit, with one deposit of at most what the Pocket holds and its daily limit allows.
//! Money above the target stays in the Pocket, under its daily limit and Safety Vault rescue.
//! A target of 0 turns auto-shield off. The target is kept beside the wallet
//! (`<wallet>.pooltarget`).

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_net::NodeRpcResponse;
use xcr_stark::pool_tx::SHIELDED_ADDRESS_PREFIX;
use xcr_types::{Amount, EpochId, Hash32};

use crate::pq_wallet::{
    build_spend_tx, cli_pool_scan, cli_pool_shield, consolidate_until_covered, submit,
};
use crate::{WalletFile, cli_get_balance, cli_get_status, cli_network, load_wallet_seed};

/// Said once, before a payment that goes public because the pool does not take deposits yet.
pub const PUBLIC_UNTIL_POOL_OPENS: &str = "Public: the shielded pool does not take deposits on \
     this network yet, so payments are public until it does (docs/ZK_COMPLIANCE.md §2).";
/// Why a payment to a public address is refused by default once the pool is open.
pub const ASK_FOR_PRIVATE_ADDRESS: &str = "payments are private by default: ask the payee for \
     their private address (address/shielded:..., shown by `xcr-cli pool-keys`), or pass --public to \
     pay this address publicly";
/// Why `--public` is refused for a private address.
pub const PRIVATE_ADDRESS_ONLY_PRIVATE: &str =
    "a private address (address/shielded:...) can only be paid privately: leave out --public";

/// What the payer asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayChoice {
    /// Private where the pool is open, public (with a one-line reason) where it is not.
    Default,
    /// An explicit public payment (`--public`).
    Public,
}

/// How a payment goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayRoute {
    /// A pool spend: sender, recipient and amount are hidden.
    Private,
    /// A public Pocket payment; `why` is the line to show when the payer did not choose it.
    Public { why: Option<&'static str> },
}

/// Whether `to` is a private (shielded-pool) address.
pub fn is_private_address(to: &str) -> bool {
    to.trim().starts_with(SHIELDED_ADDRESS_PREFIX)
}

/// Whether `network` takes shielded-pool deposits at `epoch`: the rule that makes payments
/// private by default.
pub fn pool_deposits_open(network: NetworkProfile, epoch: EpochId) -> bool {
    RuleSchedule::for_network(network)
        .rules_at(epoch)
        .shielded_pool_deposits
}

/// How a payment to `to` goes, or why it is refused. Nothing falls back silently: a payment
/// that cannot go the way the payer asked is refused with the reason.
pub fn route_payment(
    to: &str,
    choice: PayChoice,
    deposits_open: bool,
) -> Result<PayRoute, &'static str> {
    match (is_private_address(to), choice, deposits_open) {
        (true, PayChoice::Public, _) => Err(PRIVATE_ADDRESS_ONLY_PRIVATE),
        (true, PayChoice::Default, _) => Ok(PayRoute::Private),
        (false, PayChoice::Public, _) => Ok(PayRoute::Public { why: None }),
        (false, PayChoice::Default, true) => Err(ASK_FOR_PRIVATE_ADDRESS),
        (false, PayChoice::Default, false) => Ok(PayRoute::Public {
            why: Some(PUBLIC_UNTIL_POOL_OPENS),
        }),
    }
}

/// The epoch the node at `node_addr` is in.
pub fn cli_node_epoch(node_addr: SocketAddr) -> io::Result<EpochId> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected status reply: {other:?}"),
        )),
    }
}

/// Whether this run's network takes pool deposits at the epoch the node is in.
pub fn cli_pool_deposits_open(node_addr: SocketAddr) -> io::Result<bool> {
    Ok(pool_deposits_open(
        cli_network(),
        cli_node_epoch(node_addr)?,
    ))
}

/// Where the wallet at `wallet_path` keeps its private-balance target.
pub fn pool_target_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".pooltarget");
    PathBuf::from(name)
}

/// The private-balance target the user set, in bits; `None` for the default (the Pocket's
/// daily limit).
pub fn load_pool_target(wallet_path: &Path) -> io::Result<Option<Amount>> {
    match fs::read_to_string(pool_target_path(wallet_path)) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map(|bits| Some(Amount::from_bits(bits)))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "unreadable pool target")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Sets the private-balance target; 0 turns auto-shield off.
pub fn save_pool_target(wallet_path: &Path, target: Amount) -> io::Result<()> {
    fs::write(
        pool_target_path(wallet_path),
        format!("{}\n", target.bits()),
    )
}

/// How much one auto-shield deposit moves (fee included), or `None` when there is nothing
/// worth moving: the gap up to `target`, no more than the Pocket holds or its daily limit
/// allows, and more than the fee.
pub fn auto_shield_amount(
    target: Amount,
    private: Amount,
    pocket_balance: Amount,
    daily_limit: Amount,
    fee: Amount,
) -> Option<Amount> {
    let gap = target.bits().saturating_sub(private.bits());
    let bits = gap.min(pocket_balance.bits()).min(daily_limit.bits());
    (bits > fee.bits()).then_some(Amount::from_bits(bits))
}

/// What an auto-shield did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoShield {
    /// The pool does not take deposits at the node's epoch.
    PoolClosed,
    /// The user's target is 0.
    Off,
    /// The private balance is at its target, or the Pocket has nothing to move.
    UpToTarget,
    /// A deposit of `amount` (fee included) was confirmed at the seal.
    Shielded { amount: Amount, tx_id: Hash32 },
    /// The node refused the deposit (for example, the Pocket's daily limit is spent).
    Refused(String),
}

impl AutoShield {
    /// One line for people, when there is something to say.
    pub fn line(&self) -> Option<String> {
        match self {
            Self::Shielded { amount, .. } => Some(format!(
                "Shielded {} from your Pocket into your private balance.",
                amount.format_symbolic()
            )),
            Self::Refused(why) => Some(format!("Auto-shield refused: {why}")),
            _ => None,
        }
    }
}

/// Tops the wallet's private balance up to its target from its Pocket, if the pool takes
/// deposits at the node's epoch (see the module notes). Returns once the deposit is sealed.
pub fn cli_auto_shield(
    wallet_path: &WalletFile,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<AutoShield> {
    if !cli_pool_deposits_open(node_addr)? {
        return Ok(AutoShield::PoolClosed);
    }
    let target = load_pool_target(wallet_path)?;
    if target.is_some_and(|t| t.is_zero()) {
        return Ok(AutoShield::Off);
    }
    let NodeRpcResponse::PocketInfo {
        found: true,
        balance,
        daily_limit,
        ..
    } = cli_get_balance(wallet_path, node_addr)?.1
    else {
        return Ok(AutoShield::UpToTarget);
    };
    let private = Amount::from_bits(cli_pool_scan(wallet_path, node_addr)?.unspent_value());
    let Some(amount) = auto_shield_amount(
        target.unwrap_or(daily_limit),
        private,
        balance,
        daily_limit,
        fee,
    ) else {
        return Ok(AutoShield::UpToTarget);
    };
    Ok(
        match cli_pool_shield(wallet_path, amount, fee, node_addr)? {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                ..
            } => AutoShield::Shielded {
                amount,
                tx_id: contract_id,
            },
            NodeRpcResponse::ContractReceipt { message, .. } => AutoShield::Refused(message),
            other => AutoShield::Refused(format!("{other:?}")),
        },
    )
}

/// A payment the wallet sent.
#[derive(Clone, Debug)]
pub struct PaySent {
    pub route: PayRoute,
    /// What auto-shield did first (private payments only).
    pub shield: Option<AutoShield>,
    /// The node's answer: a `ContractReceipt` for a private payment (its `contract_id` is the
    /// spend's id), a `FastPayReceipt` for a public one.
    pub answer: NodeRpcResponse,
    /// From sending the payment to its final answer: the round trip, after the proof was made.
    pub confirmed_in: Duration,
}

/// Pays `amount` to `to` the way `choice` and the network's rules say (see [`route_payment`]):
/// privately through the pool, after an auto-shield, or publicly from the Pocket.
pub fn cli_pay(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    node_addr: SocketAddr,
    choice: PayChoice,
) -> io::Result<PaySent> {
    let route = route_payment(to, choice, cli_pool_deposits_open(node_addr)?)
        .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    if let PayRoute::Public { .. } = route {
        let started = Instant::now();
        let answer = crate::cli_send_bulletproof_payment_with_memo(
            wallet_path,
            to.as_bytes(),
            amount,
            fee,
            memo,
            node_addr,
        )?;
        return Ok(PaySent {
            route,
            shield: None,
            answer,
            confirmed_in: started.elapsed(),
        });
    }
    crate::co_pilot::gate(
        &load_wallet_seed(wallet_path)?,
        &crate::co_pilot::ShieldTo::text(to),
        amount,
    )?;
    let shield = cli_auto_shield(wallet_path, fee, node_addr)?;
    let need = amount.bits().saturating_add(fee.bits());
    let have = cli_pool_scan(wallet_path, node_addr)?.unspent_value();
    if have < need {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "your private balance ({}) cannot cover this payment and its fee ({}): shield \
                 more first (`xcr-cli pool-shield --amount <XCR>`, or raise `xcr-cli pool-target`), \
                 or pay a public address with --public",
                Amount::from_bits(have).format_symbolic(),
                Amount::from_bits(need).format_symbolic(),
            ),
        ));
    }
    let view = consolidate_until_covered(wallet_path, need, fee, node_addr)?;
    let tx = build_spend_tx(
        wallet_path,
        &view,
        Some((to, amount, memo.as_bytes())),
        None,
        fee,
    )?;
    let started = Instant::now();
    let answer = submit(node_addr, &tx)?;
    Ok(PaySent {
        route,
        shield: Some(shield),
        answer,
        confirmed_in: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHIELDED: &str = "address/shielded:00";
    const PUBLIC: &str = "xcr:stealth:00";

    /// Proves CLAIM-PRIV-01: once the pool takes deposits a payment is private unless the payer
    /// chooses public; a public address is refused by default rather than paid publicly in
    /// silence; while deposits are closed payments stay public and say why.
    #[test]
    fn payments_are_private_by_default_once_the_pool_opens() {
        assert_eq!(
            route_payment(SHIELDED, PayChoice::Default, true),
            Ok(PayRoute::Private)
        );
        assert_eq!(
            route_payment(PUBLIC, PayChoice::Default, true),
            Err(ASK_FOR_PRIVATE_ADDRESS)
        );
        assert_eq!(
            route_payment(PUBLIC, PayChoice::Public, true),
            Ok(PayRoute::Public { why: None })
        );
        assert_eq!(
            route_payment(SHIELDED, PayChoice::Public, true),
            Err(PRIVATE_ADDRESS_ONLY_PRIVATE)
        );
        assert_eq!(
            route_payment(PUBLIC, PayChoice::Default, false),
            Ok(PayRoute::Public {
                why: Some(PUBLIC_UNTIL_POOL_OPENS)
            })
        );
        // Mainnet takes no deposits at genesis, so its payments stay public there; the
        // practice network and devnets take them.
        assert!(!pool_deposits_open(NetworkProfile::Mainnet, EpochId(0)));
        assert!(pool_deposits_open(NetworkProfile::LocalDevnet, EpochId(0)));
    }

    /// Auto-shield moves the gap up to the target, never more than the Pocket holds or its
    /// daily limit allows, and nothing not worth the fee.
    #[test]
    fn auto_shield_tops_up_to_the_target_and_no_further() {
        let a = Amount::from_bits;
        let fee = a(500);
        assert_eq!(
            auto_shield_amount(a(10_000), a(4_000), a(50_000), a(100_000), fee),
            Some(a(6_000))
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(0), a(3_000), a(100_000), fee),
            Some(a(3_000))
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(0), a(50_000), a(2_000), fee),
            Some(a(2_000))
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(9_800), a(50_000), a(100_000), fee),
            None
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(12_000), a(50_000), a(100_000), fee),
            None
        );
        assert_eq!(
            auto_shield_amount(a(0), a(0), a(50_000), a(100_000), fee),
            None
        );
    }

    #[test]
    fn the_target_is_kept_beside_the_wallet() {
        let dir = std::env::temp_dir().join(format!("xcr-pooltarget-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("w.wallet");
        assert_eq!(load_pool_target(&wallet).unwrap(), None);
        save_pool_target(&wallet, Amount::from_bits(0)).unwrap();
        assert_eq!(load_pool_target(&wallet).unwrap(), Some(Amount::ZERO));
        assert_eq!(pool_target_path(&wallet), dir.join("w.wallet.pooltarget"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
