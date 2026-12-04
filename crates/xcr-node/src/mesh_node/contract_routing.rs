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

//! Which RPC requests are contract operations or queries, and running one against the ledger.

use super::*;

/// Runs a contract request with whichever handler takes it: vaults and legacy plans, the
/// quantum-safe pool, or the general contracts. Returns the answer, whether anything changed,
/// and the stealth outputs it announced.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_contract_request(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    data_dir: Option<&Path>,
    unsettled_fee_bits: &mut i64,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    active_epoch: EpochId,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
    now_unix: u64,
) -> io::Result<crate::pq_pool::PoolRpcOutcome> {
    if let Some(outcome) = crate::account_ops::execute_account_rpc(
        chain,
        req,
        ledger,
        stealth_announcements,
        unsettled_fee_bits,
        rules_now,
        network,
        reserved_stealth,
        now_unix,
    )? {
        return Ok(outcome);
    }
    if let Some(outcome) = crate::vault_and_legacy::execute_vault_and_legacy_rpc(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        active_epoch,
        now_unix,
        rules_now,
    )? {
        return Ok(outcome);
    }
    // Where pool spends are confirmed by committee vote, a pool transaction that spends notes
    // runs only where a seal lists it as one (`docs/CONSENSUS_PONC.md` §4.3.1), never as a
    // contract operation, which could spend a nullifier the committee certified for another.
    if rules_now.fast_pool_spends
        && let NodeRpcRequest::PqPoolTransact { tx_bytes } = req
        && xcr_stark::pool_tx::PoolTx::from_bytes(tx_bytes)
            .is_some_and(|tx| crate::mesh_node::is_fast_spend(&tx))
    {
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: Hash32::ZERO,
                amount: Amount::ZERO,
                new_state_root: ledger.state_merkle_root(),
                message: "rejected: a pool spend is confirmed by committee vote, not as a contract operation".to_owned(),
            },
            false,
            Vec::new(),
        ));
    }
    if let Some(outcome) = crate::pq_pool::execute_pq_pool_rpc_full(
        chain,
        req,
        ledger,
        stealth_announcements,
        data_dir,
        unsettled_fee_bits,
        rules_now,
    )? {
        return Ok(outcome);
    }
    let (resp, mutated) = crate::contracts::execute_contract_rpc_at(
        chain,
        req,
        ledger,
        swap_offers,
        unsettled_fee_bits,
        rules_now,
        now_unix,
    )?;
    Ok((resp, mutated, Vec::new()))
}

/// Whether `req` is a contract request: a contract operation or a query about contracts.
pub(super) fn is_contract_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::RegisterPocket { .. }
            | NodeRpcRequest::ClaimStealthUtxo { .. }
            | NodeRpcRequest::LockHtlc { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::OpenPayChannel { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::CashOrCancelCheck { .. }
            | NodeRpcRequest::CashOrCancelMeteredCheck { .. }
            | NodeRpcRequest::PostSwapOffer { .. }
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::LockScriptVault { .. }
            | NodeRpcRequest::SpendScriptVault { .. }
            | NodeRpcRequest::ExecuteLimitedKey { .. }
            | NodeRpcRequest::IssueToken { .. }
            | NodeRpcRequest::SendToken { .. }
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::CreateGroupPledge { .. }
            | NodeRpcRequest::JoinGroupPledge { .. }
            | NodeRpcRequest::FinalizeGroupPledge { .. }
            | NodeRpcRequest::CreateMilestonePledge { .. }
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::GetMilestonePledge { .. }
            | NodeRpcRequest::ListMilestonePledges { .. }
            | NodeRpcRequest::GetCheckStatus { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::PlaceOrder { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ConvertingPayment { .. }
            | NodeRpcRequest::TokenFeeTransfer { .. }
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::RegisterOrTransferHandle { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ParallelLanePay { .. }
            | NodeRpcRequest::ParallelLanePayV2 { .. }
            | NodeRpcRequest::LaneAdvance { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::ExecuteBundle { .. }
            | NodeRpcRequest::IssueOrTransferDeed { .. }
            | NodeRpcRequest::IssueOrRevokeEndorsement { .. }
            | NodeRpcRequest::PollAction { .. }
            | NodeRpcRequest::SetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::PqPoolTransact { .. }
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::PoolLiquidity { .. }
            | NodeRpcRequest::BestPriceSwap { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::SubmitPriceReport { .. }
            | NodeRpcRequest::LocalCurrencyPayment { .. }
            | NodeRpcRequest::FreeDailyTransfer { .. }
            | NodeRpcRequest::CreateHeldPayment { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CreateDrop { .. }
            | NodeRpcRequest::ClaimDrop { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::BurnWithReceipt { .. }
            | NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
            | NodeRpcRequest::OpenOfflineAllowance { .. }
            | NodeRpcRequest::ClaimOfflinePayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::RegisterGuardianKey(_)
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::AdjustLimitedKey(_)
            | NodeRpcRequest::GetFamilyPocket { .. }
            | NodeRpcRequest::CreateCancellableSend { .. }
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::RegisterCopilot { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::VaultDeposit(_)
            | NodeRpcRequest::VaultQueueWithdrawal(_)
            | NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::GetVaultState { .. }
            | NodeRpcRequest::SetLegacySplitPolicy(_)
            | NodeRpcRequest::HeartbeatPing(_)
            | NodeRpcRequest::CancelLegacyClaim(_)
            | NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
            | NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::GetKeyRecord { .. }
    )
}

/// Whether `req` is a contract request that only reads.
pub(super) fn is_contract_query(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::GetMilestonePledge { .. }
            | NodeRpcRequest::ListMilestonePledges { .. }
            | NodeRpcRequest::GetCheckStatus { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::GetFamilyPocket { .. }
            | NodeRpcRequest::GetKeyRecord { .. }
    ) || crate::vault_and_legacy::is_vault_or_legacy_read_rpc(req)
}

/// Whether `req` is a contract operation: a request that changes contract state, which only a
/// seal may run.
pub(super) fn is_contract_operation(req: &NodeRpcRequest) -> bool {
    is_contract_request(req) && !is_contract_query(req)
}
