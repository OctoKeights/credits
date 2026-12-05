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

//! What each contract request does to the Credits ledger (`xcr-ops`).
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10). Every node runs the same
//! contract operations, in the order and at the time the epoch's seal lists them
//! (`docs/CONSENSUS_PONC.md` §4.2.1), and must reach the same state: an operation here is a pure
//! function of the request, the ledger state and the [`Ctx`] it is given. It never reads a clock,
//! a file or a socket (`crates/xcr-contracts/tests/firewall.rs`).
//!
//! An operation returns an [`Outcome`]: either an answer that changes nothing, or the records
//! to write and the reply to give once they are written. The node writes the records to its
//! log, which applies them to the state, and fills in the new state root of the reply. A change
//! to an operation here is a network upgrade.
//!
//! Handlers do not change `PocketState::nonce`, so payment nonces never wait on a contract.

#![forbid(unsafe_code)]

pub mod account_ops;
pub mod best_price_swap;
pub mod burns;
pub mod cancel_copilot;
pub mod cancellable_sends;
pub mod checks;
pub mod deeds_and_endorsements;
pub mod deposit_filter;
pub mod drops;
pub mod free_transfers;
pub mod group_pledges;
pub mod guardian_and_family;
pub mod handles;
pub mod held_payments;
pub mod htlc;
pub mod key_rotation;
pub mod lanes_and_bundles;
pub mod legacy_policy;
pub mod limited_keys;
pub mod liquidity_pools;
pub mod metered_checks;
pub mod milestone_pledges;
pub mod offline_allowance;
pub mod orders;
pub mod paychan;
pub mod polls;
pub mod pq_pool;
pub mod prices;
pub mod restricted_keys;
pub mod script_vaults;
mod staged_ledger;
pub mod summary;
pub mod token_payments;
pub mod tokens;
pub mod vault;

mod release_probe;
pub use release_probe::release_probe;

use xcr_consensus::{
    CancelWindowRules, HandleExpiryRules, KeyRotationRules, LegacyWindowRules, ProtocolRules,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, FeeSplit, Hash32};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

/// What an operation may know besides the request and the ledger, computed once per request.
#[derive(Clone, Copy, Debug)]
pub struct Ctx {
    /// The time of the seal that lists the operation.
    pub now_unix: u64,
    /// The lowest fee a contract operation may pay.
    pub min_fee: Amount,
    /// The supply floor in force ([`ProtocolRules::supply_floor_bps`]), which decides how a fee
    /// is split when it is charged ([`charge_split`]).
    pub supply_floor_bps: u16,
    pub hybrid_accounts_only: bool,
    pub demo_fiat_mediator_enabled: bool,
    /// Advisory polls are accepted ([`ProtocolRules::polls_enabled`]).
    pub polls_enabled: bool,
    /// The cancel windows a sender may choose and the grace before a send settles
    /// ([`ProtocolRules::cancel_window`]). The longest window is also how long a change to a
    /// co-pilot in force waits.
    pub cancel_window: CancelWindowRules,
    /// Handle release and expiry ([`ProtocolRules::handle_expiry`]).
    pub handle_expiry: HandleExpiryRules,
    /// The bounds on an inheritance plan's windows ([`ProtocolRules::legacy_window`]). A
    /// network whose shortest inactivity window is 100 epochs or less (a local devnet) also
    /// allows the shortest Safety Vault timelock.
    pub legacy_window: LegacyWindowRules,
    /// A guardian may sign with a stateless hybrid key ([`ProtocolRules::stateless_guardian_keys`]).
    pub stateless_guardian_keys: bool,
    /// A full pool note tree starts a new era instead of refusing the note
    /// ([`ProtocolRules::pool_note_eras`]).
    pub pool_note_eras: bool,
    /// The most an offline allowance may lock; zero turns offline allowances off
    /// ([`ProtocolRules::max_offline_allowance_bits`]).
    pub max_offline_allowance: Amount,
    /// Shielded-pool deposits are accepted ([`ProtocolRules::shielded_pool_deposits`]; on
    /// Mainnet, after the external audit). [`pq_pool::transact`] refuses a deposit without it;
    /// spends and withdrawals are never gated.
    pub shielded_pool_deposits: bool,
    /// Key changes ([`ProtocolRules::key_rotation`]): off on every network until a signalled
    /// upgrade (`docs/KEY_ROTATION_PLAN.md`).
    pub key_rotation: KeyRotationRules,
}

impl Ctx {
    /// The context under `rules` (the rules in force at the operation's epoch) at `now_unix`.
    pub const fn new(rules: &ProtocolRules, now_unix: u64) -> Self {
        Self {
            now_unix,
            min_fee: Amount::from_bits(rules.min_base_fee_bits),
            supply_floor_bps: rules.supply_floor_bps,
            hybrid_accounts_only: rules.hybrid_accounts_only,
            demo_fiat_mediator_enabled: rules.demo_fiat_mediator_enabled,
            polls_enabled: rules.polls_enabled,
            cancel_window: rules.cancel_window,
            handle_expiry: rules.handle_expiry,
            legacy_window: rules.legacy_window,
            stateless_guardian_keys: rules.stateless_guardian_keys,
            pool_note_eras: rules.pool_note_eras,
            max_offline_allowance: Amount::from_bits(rules.max_offline_allowance_bits),
            shielded_pool_deposits: rules.shielded_pool_deposits,
            key_rotation: rules.key_rotation,
        }
    }
}

/// How a fee is split when it is charged, under the supply floor in force
/// ([`ProtocolRules::supply_floor_bps`]). Without a supply floor the record that charges it burns
/// its burned share at once ([`FeeSplit::compute`]); with one nothing burns yet and the whole fee
/// waits for the seal, which takes the burn or, below the floor, sends it to the Endurance Pool
/// ([`FeeSplit::charged_for_seal`], `docs/LONG_TERM_SUSTAINABILITY.md` #16). Every operation that
/// charges a fee splits it here, so the rule is the same on every path.
pub const fn charge_split(supply_floor_bps: u16, fee: Amount) -> FeeSplit {
    if supply_floor_bps == 0 {
        FeeSplit::compute(fee)
    } else {
        FeeSplit::charged_for_seal(fee)
    }
}

/// What stays on record once a payment channel or script vault has been opened under `id`.
/// A closed channel and a spent vault are cleared away in time; without this the signed
/// request that opened one could be sent again to open it, and take the money, a second time,
/// and the voucher or witness that emptied it could then be sent again too.
pub fn opened_marker(id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OPENED.V1", &[id.as_bytes()])
}

/// What an operation does.
#[derive(Debug)]
pub enum Outcome {
    /// Answer without changing the ledger.
    Answer(NodeRpcResponse),
    /// Write records, then reply.
    Write(Change),
}

/// The records an operation writes, in order, and what follows from them.
#[derive(Debug)]
pub struct Change {
    pub records: Vec<WalRecord>,
    /// The fees paid. Each is burned in part by the records; the node holds the rest
    /// ([`FeeSplit::unburned`]) until the seal pays it out.
    pub fees: Vec<FeeSplit>,
    pub reply: Reply,
}

/// The reply to an operation that wrote records.
#[derive(Debug)]
pub enum Reply {
    /// An accepted [`NodeRpcResponse::ContractReceipt`], whose state root is the one after the
    /// records were written.
    Receipt {
        contract_id: Hash32,
        amount: Amount,
        message: String,
    },
    /// A [`NodeRpcResponse::PocketInfo`] for a Pocket the records create, as they leave it.
    PocketInfo {
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
    },
    /// An accepted [`NodeRpcResponse::StealthClaimReceipt`], whose state root is the one after
    /// the records were written.
    StealthClaim {
        claimed_amount: Amount,
        fee_burned: Amount,
        new_pocket_balance: Amount,
    },
}

impl Change {
    /// A change that writes `records`, pays `fee` and replies with an accepted receipt.
    pub fn receipt(
        records: Vec<WalRecord>,
        fee: Option<FeeSplit>,
        contract_id: Hash32,
        amount: Amount,
        message: impl Into<String>,
    ) -> Outcome {
        Outcome::Write(Self {
            records,
            fees: fee.into_iter().collect(),
            reply: Reply::Receipt {
                contract_id,
                amount,
                message: message.into(),
            },
        })
    }
}

impl Reply {
    /// The reply, given the state root after the records were written.
    pub fn into_response(self, new_state_root: Hash32) -> NodeRpcResponse {
        match self {
            Self::Receipt {
                contract_id,
                amount,
                message,
            } => NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                amount,
                new_state_root,
                message,
            },
            Self::PocketInfo {
                balance,
                nonce,
                daily_limit,
            } => NodeRpcResponse::PocketInfo {
                found: true,
                balance,
                nonce,
                daily_limit,
            },
            Self::StealthClaim {
                claimed_amount,
                fee_burned,
                new_pocket_balance,
            } => NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                fee_burned,
                new_pocket_balance,
                new_state_root,
                message: "stealth output claimed into Pocket".to_owned(),
            },
        }
    }
}

/// A refused operation: a receipt that is not accepted, with the current state root.
pub fn reject(state: &LedgerState, id: Hash32, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: state.state_merkle_root(),
        message: format!("rejected: {msg}"),
    })
}

/// An accepted receipt that changes nothing (a repeated request), with the current state root.
pub fn unchanged(state: &LedgerState, id: Hash32, amount: Amount, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: msg.to_owned(),
    })
}

/// A repeated request that some operations refuse as already done: a receipt that is not
/// accepted, with the current state root and `msg` as it is (no `rejected:` prefix).
pub fn already_done(state: &LedgerState, id: Hash32, amount: Amount, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: msg.to_owned(),
    })
}

/// What `req` does to `state`, or `None` for a request this crate does not handle yet (the
/// node then runs its own handler).
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Option<Outcome> {
    Some(match req {
        NodeRpcRequest::LockHtlc { .. } => htlc::lock(chain, req, state, ctx),
        NodeRpcRequest::ClaimHtlc { .. } => htlc::claim(req, state, ctx),
        NodeRpcRequest::RefundHtlc { .. } => htlc::refund(req, state, ctx),
        NodeRpcRequest::GetHtlcs | NodeRpcRequest::GetHtlcById { .. } => htlc::list(req, state),
        NodeRpcRequest::LockScriptVault { .. } => script_vaults::lock(chain, req, state, ctx),
        NodeRpcRequest::SpendScriptVault { .. } => script_vaults::spend(chain, req, state, ctx),
        NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::GetGuardianKey { .. }
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::GetFamilyPocket { .. } => {
            guardian_and_family::execute(chain, req, state, ctx)
        }
        NodeRpcRequest::FreeDailyTransfer { .. } => {
            free_transfers::transfer(chain, req, state, ctx)
        }
        NodeRpcRequest::PoolLiquidity { .. } => {
            liquidity_pools::pool_liquidity(chain, req, state, ctx)
        }
        NodeRpcRequest::CreateHeldPayment { .. } => held_payments::create(chain, req, state, ctx),
        NodeRpcRequest::ClaimOrReclaimHeldPayment { .. } => {
            held_payments::claim_or_reclaim(chain, req, state, ctx)
        }
        NodeRpcRequest::CreateDrop { .. } => drops::create(chain, req, state, ctx),
        NodeRpcRequest::ClaimDrop { .. } => drops::claim(chain, req, state, ctx),
        NodeRpcRequest::ReclaimDrop { .. } => drops::reclaim(chain, req, state, ctx),
        NodeRpcRequest::GetPoolsAndPrices => prices::pools_and_prices(req, state),
        NodeRpcRequest::SubmitPriceReport { .. } => prices::submit_report(chain, req, state),
        NodeRpcRequest::LocalCurrencyPayment { .. } => {
            prices::local_currency_payment(chain, req, state, ctx)
        }
        NodeRpcRequest::BestPriceSwap { .. } => best_price_swap::swap(chain, req, state, ctx),
        NodeRpcRequest::BindOrUseRestrictedKey { .. } => {
            restricted_keys::bind_or_use(chain, req, state, ctx)
        }
        NodeRpcRequest::BindTradeKey { .. } => {
            restricted_keys::bind_trade_key(chain, req, state, ctx)
        }
        NodeRpcRequest::GetRestrictedKey { owner, delegate } => Outcome::Answer(
            restricted_keys::key_info(state, owner, delegate, ctx.now_unix),
        ),
        NodeRpcRequest::BurnWithReceipt { .. } => burns::burn_with_receipt(chain, req, state, ctx),
        NodeRpcRequest::RegisterCopilot { .. } => cancel_copilot::register(chain, req, state, ctx),
        NodeRpcRequest::CopilotCancelSend { .. } => cancel_copilot::cancel(chain, req, state, ctx),
        NodeRpcRequest::CreateCancellableSend { .. } => {
            cancellable_sends::create(chain, req, state, ctx)
        }
        NodeRpcRequest::CancelCancellableSend { .. } => {
            cancellable_sends::cancel(chain, req, state, ctx)
        }
        NodeRpcRequest::ExecuteLimitedKey { .. } => limited_keys::execute(chain, req, state, ctx),
        NodeRpcRequest::OpenPayChannel { .. } => paychan::open(chain, req, state, ctx),
        NodeRpcRequest::ClosePayChannel { .. } => paychan::close(chain, req, state, ctx),
        NodeRpcRequest::ClosePayChannelSubBit { .. } => {
            paychan::close_sub_bit(chain, req, state, ctx)
        }
        NodeRpcRequest::ReclaimPayChannel { .. } => paychan::reclaim(chain, req, state, ctx),
        NodeRpcRequest::GetPayChannels => paychan::list(state),
        NodeRpcRequest::CreateGroupPledge { .. } => group_pledges::create(chain, req, state, ctx),
        // A milestone pledge takes the plain pledge's join and finalize requests too.
        NodeRpcRequest::JoinGroupPledge {
            group_pledge_id, ..
        } => {
            if state.milestone_pledges.contains_key(group_pledge_id) {
                milestone_pledges::join(chain, req, state, ctx)
            } else {
                group_pledges::join(chain, req, state, ctx)
            }
        }
        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } => {
            if state.milestone_pledges.contains_key(group_pledge_id) {
                milestone_pledges::finalize(req, state)
            } else {
                group_pledges::finalize(req, state, ctx)
            }
        }
        NodeRpcRequest::CreateMilestonePledge { .. } => {
            milestone_pledges::create(chain, req, state, ctx)
        }
        NodeRpcRequest::VetoGroupPledge { .. } => milestone_pledges::veto(chain, req, state, ctx),
        NodeRpcRequest::GetMilestonePledge { .. } => milestone_pledges::status(req, state),
        NodeRpcRequest::ListMilestonePledges { .. } => milestone_pledges::list(req, state),
        NodeRpcRequest::CashOrCancelCheck { .. } => checks::cash_or_cancel(chain, req, state, ctx),
        NodeRpcRequest::CashOrCancelMeteredCheck { .. } => {
            metered_checks::cash_or_cancel(chain, req, state, ctx)
        }
        NodeRpcRequest::GetCheckStatus { .. } => checks::status(req, state),
        NodeRpcRequest::GetSupplyAndContractsSummary => summary::supply_and_contracts(state),
        NodeRpcRequest::OpenOfflineAllowance { .. } => {
            offline_allowance::open(chain, req, state, ctx)
        }
        NodeRpcRequest::ClaimOfflinePayment { .. } => {
            offline_allowance::claim(chain, req, state, ctx)
        }
        NodeRpcRequest::CloseOfflineAllowance { .. } => offline_allowance::close(req, state, ctx),
        NodeRpcRequest::IssueToken { .. } => tokens::issue(chain, req, state, ctx),
        NodeRpcRequest::SendToken { .. } => tokens::send(chain, req, state, ctx),
        NodeRpcRequest::GetTokenBalances { .. } => tokens::balances(req, state),
        NodeRpcRequest::PlaceOrder { .. } => orders::place(chain, req, state, ctx),
        NodeRpcRequest::CancelOrder { .. } => orders::cancel(chain, req, state),
        NodeRpcRequest::GetOrderBook { .. } => orders::book(req, state),
        NodeRpcRequest::ConvertingPayment { .. } => {
            token_payments::converting_payment(chain, req, state, ctx)
        }
        NodeRpcRequest::TokenFeeTransfer { .. } => {
            token_payments::token_fee_transfer(chain, req, state, ctx)
        }
        NodeRpcRequest::ParallelLanePay { .. } | NodeRpcRequest::ParallelLanePayV2 { .. } => {
            lanes_and_bundles::lane_pay(chain, req, state, ctx)
        }
        NodeRpcRequest::LaneAdvance { .. } => {
            lanes_and_bundles::lane_advance(chain, req, state, ctx)
        }
        NodeRpcRequest::ExecuteBundle { .. } => lanes_and_bundles::bundle(chain, req, state, ctx),
        NodeRpcRequest::RegisterOrTransferHandle { .. } => {
            handles::register_or_transfer(chain, req, state, ctx)
        }
        NodeRpcRequest::ReleaseHandle { .. } => handles::release(chain, req, state, ctx),
        NodeRpcRequest::ResolveHandle { .. } => handles::resolve(req, state),
        NodeRpcRequest::GetDeedsAndEndorsements { .. } => deeds_and_endorsements::list(req, state),
        NodeRpcRequest::LookupDeedOrEndorsement { .. } => {
            deeds_and_endorsements::lookup(req, state)
        }
        NodeRpcRequest::IssueOrTransferDeed { .. } => {
            deeds_and_endorsements::issue_or_transfer_deed(chain, req, state, ctx)
        }
        NodeRpcRequest::IssueOrRevokeEndorsement { .. } => {
            deeds_and_endorsements::issue_or_revoke_endorsement(chain, req, state, ctx)
        }
        NodeRpcRequest::PollAction { .. } => polls::action(chain, req, state, ctx),
        NodeRpcRequest::GetPollSummary => polls::summary(req, state),
        NodeRpcRequest::SetDepositFilter { .. } => deposit_filter::set(chain, req, state),
        NodeRpcRequest::GetDepositFilter { .. } => deposit_filter::get(req, state),
        _ => return None,
    })
}

#[cfg(test)]
mod account_ops_tests;
#[cfg(test)]
mod best_price_swap_tests;
#[cfg(test)]
mod burns_tests;
#[cfg(test)]
mod cancel_copilot_tests;
#[cfg(test)]
mod cancellable_sends_tests;
#[cfg(test)]
mod checks_tests;
#[cfg(test)]
mod deeds_and_endorsements_tests;
#[cfg(test)]
mod drops_tests;
#[cfg(test)]
mod free_transfers_tests;
#[cfg(test)]
mod group_pledges_tests;
#[cfg(test)]
mod guardian_and_family_tests;
#[cfg(test)]
mod handles_tests;
#[cfg(test)]
mod held_payments_tests;
#[cfg(test)]
mod htlc_tests;
#[cfg(test)]
mod lanes_and_bundles_tests;
#[cfg(test)]
mod legacy_policy_tests;
#[cfg(test)]
mod limited_keys_tests;
#[cfg(test)]
mod liquidity_pools_tests;
#[cfg(test)]
mod metered_checks_tests;
#[cfg(test)]
mod milestone_pledges_tests;
#[cfg(test)]
mod offline_allowance_tests;
#[cfg(test)]
mod orders_tests;
#[cfg(test)]
mod paychan_tests;
#[cfg(test)]
mod polls_tests;
#[cfg(test)]
mod pq_pool_tests;
#[cfg(test)]
mod prices_tests;
#[cfg(test)]
mod restricted_keys_tests;
#[cfg(test)]
mod script_vaults_tests;
#[cfg(test)]
mod tokens_tests;
#[cfg(test)]
mod vault_tests;
