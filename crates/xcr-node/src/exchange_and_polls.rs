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

//! Exchange, identity and poll contracts: the order book, converting payments and fees paid in
//! tokens, `@name.xcr` handles, payment lanes and bundles, deeds and endorsements, advisory polls
//! (practice network only) and deposit filters.

use std::collections::{BTreeSet, HashMap};
use std::io;
use xcr_types::ChainDomain;

#[cfg(test)]
use std::collections::BTreeMap;
use xcr_consensus::{HandleExpiryRules, ProtocolRules};
use xcr_contracts::deeds_and_endorsements::{
    deed_issue_digest, deed_transfer_digest, endorsement_issue_digest, endorsement_revoke_digest,
    verify_deed_or_endorsement_sig,
};
use xcr_contracts::onchain_names::{
    format_xcr_handle, handle_register_digest, handle_release_digest, handle_transfer_digest,
    normalize_xcr_handle, registration_fee_for_handle, verify_handle_sig,
};
use xcr_contracts::polls_and_deposit_filter::{
    check_poll_parameter, deposit_filter_digest, poll_create_digest, poll_delegate_digest,
    poll_vote_digest, verify_gov_or_shield_sig,
};
#[cfg(test)]
use xcr_contracts::{lanes_and_bundles::BundleOp, order_book::LimitOrder};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{
    PersistentLedger, StoredDeed, StoredDepositFilter, StoredEndorsement, StoredOnchainHandle,
    StoredPoll, WalRecord,
};
#[cfg(test)]
use xcr_types::MIN_BASE_FEE_BITS;
use xcr_types::{Address, Amount, FeeSplit, Hash32};

mod deeds_and_endorsements;
mod deposit_filter;
mod handles;
mod polls;

use deeds_and_endorsements::*;
use deposit_filter::*;
use handles::*;
pub use handles::{HANDLE_SWEEP_EVERY_EPOCHS, release_abandoned_handles_at_epoch};
use polls::*;

/// Values each request handler may need, computed once per request.
#[derive(Clone, Copy)]
struct HandlerCtx {
    /// The supply floor in force ([`ProtocolRules::supply_floor_bps`]), which decides how a fee
    /// is split when it is charged ([`crate::charge_split`]).
    supply_floor_bps: u16,
    min_fee: Amount,
    /// Advisory polls are accepted ([`ProtocolRules::polls_enabled`]).
    polls_enabled: bool,
    /// The time the request runs at: for an operation, the time of the seal that lists it.
    now_unix: u64,
    /// Handle release and expiry ([`ProtocolRules::handle_expiry`]).
    handle_expiry: HandleExpiryRules,
}

/// Why a network without polls (mainnet) refuses polls, votes and vote
/// delegation. See `docs/UPGRADES.md`.
pub const POLLS_NOT_ON_THIS_NETWORK: &str = "polls are not part of this network: rule changes go through compute-signalled upgrades (docs/UPGRADES.md)";

/// [`execute_exchange_and_polls_rpc_with_rules`] under the local devnet's genesis rules,
/// for tests.
#[cfg(test)]
pub fn execute_exchange_and_polls_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_exchange_and_polls_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_exchange_and_polls_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_exchange_and_polls_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

pub fn execute_exchange_and_polls_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if let Some(outcome) = xcr_ops::execute(chain, req, ledger, &xcr_ops::Ctx::new(rules, now_unix))
    {
        return crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome);
    }
    let min_fee = Amount::from_bits(rules.min_base_fee_bits);

    let ctx = HandlerCtx {
        supply_floor_bps: rules.supply_floor_bps,
        min_fee,
        polls_enabled: rules.polls_enabled,
        now_unix,
        handle_expiry: rules.handle_expiry,
    };
    match req {
        req @ NodeRpcRequest::RegisterOrTransferHandle { .. } => {
            handle_register_or_transfer_handle(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ResolveHandle { .. } => {
            handle_resolve_handle(req, ledger, unsettled_fee_bits)
        }

        req @ NodeRpcRequest::ReleaseHandle { .. } => {
            handle_release_handle(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::GetDeedsAndEndorsements { .. } => {
            handle_get_deeds_and_endorsements(req, ledger, unsettled_fee_bits)
        }

        NodeRpcRequest::LookupDeedOrEndorsement { id } => {
            Ok((lookup_deed_or_endorsement(ledger, id), false))
        }

        NodeRpcRequest::GetDepositFilter { owner } => {
            Ok((deposit_filter_record(ledger, owner), false))
        }

        req @ NodeRpcRequest::IssueOrTransferDeed { .. } => {
            handle_issue_or_transfer_deed(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::IssueOrRevokeEndorsement { .. } => {
            handle_issue_or_revoke_endorsement(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::PollAction { .. } => {
            handle_poll_action(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::SetDepositFilter { .. } => {
            handle_set_deposit_filter(chain, req, ledger, unsettled_fee_bits)
        }

        req @ NodeRpcRequest::GetPollSummary => {
            handle_get_poll_summary(req, ledger, unsettled_fee_bits)
        }

        _ => crate::pools_and_onboarding::execute_pools_and_onboarding_rpc_at(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        ),
    }
}

fn reject(ledger: &PersistentLedger, id: Hash32, msg: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: format!("rejected: {msg}"),
    }
}

#[cfg(test)]
mod handle_expiry_tests;
#[cfg(test)]
mod tests;
