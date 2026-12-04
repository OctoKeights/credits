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

//! Layer-1 **Zero-Custody Programmable Settlement Contracts** (`HTLC`, `PayChan`, `Check`, `SwapOffer`).
//!
//! Every node runs these handlers on the same operations, in the same order and at the same
//! time: the order and the time come from the epoch's seal (`contract_ops`,
//! `docs/CONSENSUS_PONC.md` §4.2.1). A handler must therefore decide everything from the
//! request, the ledger and the `now_unix` it is given, and never from the node's own clock.
//! Handlers do not change `PocketState::nonce`, so payment nonces never wait on a contract.

use std::collections::BTreeMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_types::ChainDomain;

use xcr_consensus::ProtocolRules;
use xcr_contracts::checks::{
    DigitalCheck, check_cancel_digest, check_cancelled_marker, check_cash_digest, check_status,
};
use xcr_contracts::credscript::{
    CredEvalContext, CredScript, decode_witness_stack, script_vault_lock_digest,
    script_vault_spend_digest,
};
use xcr_contracts::group_pledges::{
    group_pledge_create_digest, group_pledge_deadline_ok, group_pledge_join_digest,
    group_pledge_total,
};
use xcr_contracts::htlc_offers::{AtomicSwapOffer, htlc_lock_signing_digest, verify_htlc_preimage};
use xcr_contracts::limited_keys::{
    LimitedKeyGrant, covered_fee_digest, limited_key_revoke_digest, limited_key_spend_digest,
};
use xcr_contracts::paychan::{
    ChannelCloseProof, PayChanVoucher, SubBitPayChanVoucher, paychan_open_signing_digest,
    paychan_reclaim_opens_at, verify_paychan_reclaim,
};
use xcr_contracts::tokens::{TokenIssue, token_send_digest};
use xcr_crypto::Signature;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{
    PersistentLedger, StoredGroupPledge, StoredHtlc, StoredPayChannel, StoredScriptVault,
    StoredSessionState, StoredToken, WalRecord,
};
#[cfg(test)]
use xcr_types::MIN_BASE_FEE_BITS;
use xcr_types::{Amount, Hash32, PocketState};

/// Values each request handler may need, computed once per request.
#[derive(Clone, Copy)]
struct HandlerCtx {
    /// The supply floor in force ([`ProtocolRules::supply_floor_bps`]), which decides how a fee
    /// is split when it is charged ([`crate::charge_split`]).
    supply_floor_bps: u16,
    now_unix: u64,
    min_fee: Amount,
    hybrid_accounts_only: bool,
    demo_fiat_mediator_enabled: bool,
}

/// [`execute_contract_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_contract_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_contract_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

/// Applies a contract RPC under `rules` (the rules in force at the node's current epoch).
/// Returns `(response, newly_mutated)`.
pub fn execute_contract_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    execute_contract_rpc_at(
        chain,
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Applies a contract RPC at `now_unix`: the time of the seal that lists the operation, so
/// every node judges expiries and deadlines at the same moment.
pub fn execute_contract_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
        execute_contract_rpc_unchecked(
            chain,
            req,
            ledger,
            swap_offers,
            unsettled_fee_bits,
            rules,
            now_unix,
        )
    })
}

fn execute_contract_rpc_unchecked(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let min_fee = Amount::from_bits(rules.min_base_fee_bits);

    let ctx = HandlerCtx {
        supply_floor_bps: rules.supply_floor_bps,
        now_unix,
        min_fee,
        hybrid_accounts_only: rules.hybrid_accounts_only,
        demo_fiat_mediator_enabled: rules.demo_fiat_mediator_enabled,
    };
    match req {
        req @ NodeRpcRequest::LockHtlc { .. } => {
            handle_lock_htlc(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClaimHtlc { .. } => {
            handle_claim_htlc(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::RefundHtlc { .. } => {
            handle_refund_htlc(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetHtlcs => {
            let escrows = ledger
                .htlcs
                .values()
                .rev()
                .take(32)
                .map(|h| {
                    (
                        h.escrow_id,
                        h.sender,
                        h.recipient,
                        h.amount,
                        h.hashlock,
                        h.expiry_unix,
                        h.status,
                        h.revealed_preimage,
                    )
                })
                .collect();
            Ok((NodeRpcResponse::HtlcList { escrows }, false))
        }

        NodeRpcRequest::GetHtlcById { escrow_id } => {
            let escrows = ledger
                .htlcs
                .get(escrow_id)
                .map(|h| {
                    vec![(
                        h.escrow_id,
                        h.sender,
                        h.recipient,
                        h.amount,
                        h.hashlock,
                        h.expiry_unix,
                        h.status,
                        h.revealed_preimage,
                    )]
                })
                .unwrap_or_default();
            Ok((NodeRpcResponse::HtlcList { escrows }, false))
        }

        req @ NodeRpcRequest::OpenPayChannel { .. } => {
            handle_open_pay_channel(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClosePayChannel { .. } => {
            handle_close_pay_channel(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::ClosePayChannelSubBit { .. } => {
            handle_close_pay_channel_sub_bit(chain, req, ledger, &ctx)
        }

        req @ NodeRpcRequest::ReclaimPayChannel { .. } => {
            handle_reclaim_pay_channel(chain, req, ledger, &ctx)
        }

        NodeRpcRequest::GetPayChannels => {
            let channels = ledger
                .pay_channels
                .values()
                .rev()
                .take(32)
                .map(|c| {
                    (
                        c.channel_id,
                        c.payer,
                        c.payer_pubkey,
                        c.payee,
                        c.deposit,
                        c.expiry_unix,
                        c.closed,
                        c.settled_amount,
                    )
                })
                .collect();
            Ok((NodeRpcResponse::PayChannelList { channels }, false))
        }

        req @ NodeRpcRequest::CashOrCancelCheck { .. } => {
            handle_cash_or_cancel_check(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::CashOrCancelMeteredCheck { .. } => {
            handle_cash_or_cancel_metered_check(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::PostSwapOffer { .. } => {
            handle_post_swap_offer(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetSwapOffers => {
            let offers: Vec<Vec<u8>> = swap_offers
                .values()
                .filter(|(expiry_unix, _)| *expiry_unix > now_unix)
                .take(32)
                .map(|(_, raw)| raw.clone())
                .collect();
            Ok((NodeRpcResponse::SwapOfferList { offers }, false))
        }

        req @ NodeRpcRequest::LockScriptVault { .. } => {
            handle_lock_script_vault(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::SpendScriptVault { .. } => {
            handle_spend_script_vault(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ (NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::GetGuardianKey { .. }
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::GetFamilyPocket { .. }) => {
            crate::guardian_and_family::execute_guardian_and_family_rpc_at(
                chain, req, ledger, now_unix,
            )
        }

        req @ NodeRpcRequest::ExecuteLimitedKey { .. } => {
            handle_execute_limited_key(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::IssueToken { .. } => {
            handle_issue_token(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::SendToken { .. } => {
            handle_send_token(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetTokenBalances { owner } => {
            let assets = ledger
                .tokens
                .values()
                .take(32)
                .map(|a| {
                    let bal = owner
                        .and_then(|o| ledger.asset_balances.get(&(o, a.asset_id)).copied())
                        .unwrap_or(a.total_supply);
                    (
                        a.asset_id,
                        a.ticker.clone(),
                        a.total_supply,
                        a.decimals,
                        bal,
                    )
                })
                .collect();
            Ok((NodeRpcResponse::AssetPortfolio { assets }, false))
        }

        req @ NodeRpcRequest::CreateGroupPledge { .. } => {
            handle_create_group_pledge(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::CreateMilestonePledge { .. } => {
            handle_create_milestone_pledge(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        // The plain pledge's join request also joins a milestone pledge.
        req @ NodeRpcRequest::JoinGroupPledge {
            group_pledge_id, ..
        } if ledger.milestone_pledges.contains_key(group_pledge_id) => {
            handle_join_milestone_pledge(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id }
            if ledger.milestone_pledges.contains_key(group_pledge_id) =>
        {
            Ok((
                reject(
                    ledger,
                    *group_pledge_id,
                    "a milestone pledge settles by itself at each seal",
                ),
                false,
            ))
        }

        req @ NodeRpcRequest::VetoGroupPledge { .. } => {
            handle_veto_group_pledge(chain, req, ledger, unsettled_fee_bits, &ctx)
        }

        NodeRpcRequest::GetCheckStatus { check_id } => Ok((
            NodeRpcResponse::CheckStatus {
                check_id: *check_id,
                status: check_status(|id| ledger.spent_nullifiers.contains(id), check_id),
            },
            false,
        )),

        NodeRpcRequest::GetMilestonePledge {
            group_pledge_id,
            backer,
        } => Ok((
            milestone_pledge_status(ledger, group_pledge_id, backer.as_ref()),
            false,
        )),

        NodeRpcRequest::ListMilestonePledges { address } => {
            Ok((milestone_pledge_list(ledger, address), false))
        }

        req @ NodeRpcRequest::JoinGroupPledge { .. } => {
            handle_join_group_pledge(chain, req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::FinalizeGroupPledge { .. } => {
            handle_finalize_group_pledge(req, ledger, swap_offers, unsettled_fee_bits, &ctx)
        }

        req @ NodeRpcRequest::GetSupplyAndContractsSummary => {
            handle_get_supply_and_contracts_summary(req, ledger, swap_offers, unsettled_fee_bits)
        }

        req @ (NodeRpcRequest::OpenOfflineAllowance { .. }
        | NodeRpcRequest::ClaimOfflinePayment { .. }
        | NodeRpcRequest::CloseOfflineAllowance { .. }) => crate::offline_allowance::execute_at(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        )
        .map(|out| {
            out.unwrap_or((
                NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
                false,
            ))
        }),

        req @ (NodeRpcRequest::CreateCancellableSend { .. }
        | NodeRpcRequest::CancelCancellableSend { .. }
        | NodeRpcRequest::RegisterCopilot { .. }
        | NodeRpcRequest::CopilotCancelSend { .. }) => {
            crate::cancellable_sends::execute_cancellable_send_rpc(
                chain,
                req,
                ledger,
                unsettled_fee_bits,
                rules,
                now_unix,
            )
        }

        _ => crate::exchange_and_polls::execute_exchange_and_polls_rpc_at(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        ),
    }
}

mod checks_and_swaps;
mod group_pledges;
mod htlc;
mod limited_keys;
mod metered_checks;
mod milestone_pledges;
mod paychan;
mod script_vaults;
mod summary;
mod tokens;

use checks_and_swaps::*;
use group_pledges::*;
use htlc::*;
pub use limited_keys::*;
use metered_checks::*;
pub use milestone_pledges::settle_milestone_pledges;
use milestone_pledges::*;
use paychan::*;
use script_vaults::*;
use summary::*;
use tokens::*;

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
mod metered_checks_tests;
#[cfg(test)]
mod milestone_pledges_tests;
#[cfg(test)]
mod paychan_subbit_tests;
#[cfg(test)]
mod tests;
