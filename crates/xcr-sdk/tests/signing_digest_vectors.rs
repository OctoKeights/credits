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

//! Pins every contract signing digest and id to known bytes, and checks that every signed one
//! is bound to the network and its genesis.
//!
//! A signature made by one release must verify on the next, so these values may only change
//! together with a deliberate, announced protocol change. Moving a function to another file or
//! crate must leave every line of `vectors/signing_digests.txt` as it is.
//!
//! To record a deliberate change, run this test with `XCR_BLESS_VECTORS=1` and commit the file.

use xcr_consensus::NetworkProfile;
use xcr_crypto::PublicKey;
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32, TransactionKind};

fn addr(n: u8) -> Address {
    Address([n; 32])
}

fn h32(n: u8) -> Hash32 {
    Hash32([n.wrapping_mul(17).wrapping_add(3); 32])
}

fn pk(n: u8) -> PublicKey {
    xcr_sdk::pocket_keypair(&[n; 32]).public_key()
}

/// The network every pinned vector is signed for.
fn chain() -> ChainDomain {
    ChainDomain::new("xcr-vector-chain", h32(9))
}

/// Every digest and id, computed for the network `chain`.
fn vectors_for(chain: ChainDomain) -> Vec<(&'static str, Hash32)> {
    vec![
        (
            "NetworkProfile::LocalDevnet::genesis_hash",
            NetworkProfile::LocalDevnet.genesis_hash(),
        ),
        (
            "tx_signing_digest(FastTransfer)",
            xcr_consensus::tx_signing_digest(
                &chain,
                &TransactionKind::FastTransfer {
                    from: addr(1),
                    to_stealth: addr(2),
                    stealth_view_tag: 7,
                    amount: Amount::from_bits(1040),
                    fee: Amount::from_bits(1041),
                    nonce: 3,
                    commitment: h32(4),
                    innocence_nullifier: Some(h32(5)),
                },
            ),
        ),
        (
            "tx_signing_digest(VaultQueueWithdrawal)",
            xcr_consensus::tx_signing_digest(
                &chain,
                &TransactionKind::VaultQueueWithdrawal {
                    vault_owner: addr(1),
                    destination: addr(2),
                    amount: Amount::from_bits(1042),
                    fee: Amount::from_bits(1043),
                    nonce: 4,
                },
            ),
        ),
        (
            "tx_signing_digest(VaultEmergencyCancel)",
            xcr_consensus::tx_signing_digest(
                &chain,
                &TransactionKind::VaultEmergencyCancel {
                    vault_owner: addr(1),
                    withdrawal_id: 6,
                    fee: Amount::from_bits(1044),
                    nonce: 5,
                },
            ),
        ),
        (
            "batch_vote_message",
            xcr_consensus::batch_vote_message(&chain, EpochId(8), &h32(6)),
        ),
        (
            "cancellable_sends::cancellable_send_id",
            xcr_sdk::cancellable_sends::cancellable_send_id(
                &chain,
                &addr(1),
                &addr(2),
                Amount::from_bits(1021),
                1700000052,
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "cancellable_sends::cancellable_send_cancel_id",
            xcr_sdk::cancellable_sends::cancellable_send_cancel_id(&chain, &h32(1), &addr(2)),
        ),
        (
            "cancellable_sends::cancellable_send_settle_id",
            xcr_sdk::cancellable_sends::cancellable_send_settle_id(&h32(1)),
        ),
        (
            "checks::check_cash_digest",
            xcr_sdk::checks::check_cash_digest(&chain, &h32(1), Amount::from_bits(1014)),
        ),
        (
            "checks::check_cancel_digest",
            xcr_sdk::checks::check_cancel_digest(&chain, &h32(1)),
        ),
        (
            "checks::DigitalCheck::compute_id",
            xcr_sdk::checks::DigitalCheck::compute_id(
                &chain,
                &addr(1),
                &pk(2),
                &addr(3),
                Amount::from_bits(1028),
                1700000065,
                &[166u8; 16],
            ),
        ),
        (
            "credscript::script_vault_lock_digest",
            xcr_sdk::credscript::script_vault_lock_digest(
                &chain,
                &addr(1),
                &h32(2),
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "deeds_and_endorsements::deed_issue_digest",
            xcr_sdk::deeds_and_endorsements::deed_issue_digest(
                &chain,
                &addr(1),
                &addr(2),
                "collection-3",
                "title-4",
                &h32(5),
                Amount::from_bits(1042),
                &[167u8; 16],
            ),
        ),
        (
            "deeds_and_endorsements::deed_transfer_digest",
            xcr_sdk::deeds_and_endorsements::deed_transfer_digest(
                &chain,
                &h32(1),
                &addr(2),
                &addr(3),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "deeds_and_endorsements::compute_claim_commitment",
            xcr_sdk::deeds_and_endorsements::compute_claim_commitment("raw_claim-1", &[162u8; 16]),
        ),
        (
            "deeds_and_endorsements::endorsement_issue_digest",
            xcr_sdk::deeds_and_endorsements::endorsement_issue_digest(
                &chain,
                &addr(1),
                &addr(2),
                "schema-3",
                &h32(4),
                1700000065,
                Amount::from_bits(1042),
                &[167u8; 16],
            ),
        ),
        (
            "deeds_and_endorsements::endorsement_revoke_digest",
            xcr_sdk::deeds_and_endorsements::endorsement_revoke_digest(&chain, &addr(1), &h32(2)),
        ),
        (
            "deeds_and_endorsements::deed_content_hash",
            xcr_sdk::deeds_and_endorsements::deed_content_hash("content-1"),
        ),
        (
            "family_pockets::limited_key_adjust_digest",
            xcr_sdk::family_pockets::limited_key_adjust_digest(
                &chain,
                &h32(1),
                42,
                Amount::from_bits(1021),
                1700000052,
            ),
        ),
        (
            "family_pockets::FamilyAsk::digest",
            xcr_sdk::family_pockets::FamilyAsk::digest(
                &h32(1),
                "recipient-2",
                Amount::from_bits(1021),
                "note-4",
                &[165u8; 16],
            ),
        ),
        (
            "free_transfers::free_transfer_digest",
            xcr_sdk::free_transfers::free_transfer_digest(
                &chain,
                &addr(1),
                &addr(2),
                1700000039,
                4,
                Amount::from_bits(1035),
            ),
        ),
        (
            "group_pledges::group_pledge_create_digest",
            xcr_sdk::group_pledges::group_pledge_create_digest(
                &chain,
                &addr(1),
                &addr(2),
                "title-3",
                Amount::from_bits(1028),
                1700000065,
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "group_pledges::group_pledge_join_digest",
            xcr_sdk::group_pledges::group_pledge_join_digest(
                &chain,
                &h32(1),
                &addr(2),
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "guardian_keys::guardian_register_digest",
            xcr_sdk::guardian_keys::guardian_register_digest(
                &chain,
                &addr(1),
                42,
                &h32(3),
                1700000052,
            ),
        ),
        (
            "held_payments_and_drops::held_payment_create_digest",
            xcr_sdk::held_payments_and_drops::held_payment_create_digest(
                &chain,
                &addr(1),
                &addr(2),
                Amount::from_bits(1021),
                1700000052,
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "held_payments_and_drops::held_payment_claim_digest",
            xcr_sdk::held_payments_and_drops::held_payment_claim_digest(&chain, &h32(1), &addr(2)),
        ),
        (
            "held_payments_and_drops::drop_claim_key_root_of_secret",
            xcr_sdk::held_payments_and_drops::drop_claim_key_root_of_secret(&[177u8; 32]),
        ),
        (
            "held_payments_and_drops::drop_claim_digest",
            xcr_sdk::held_payments_and_drops::drop_claim_digest(&chain, &h32(5), &addr(2)),
        ),
        (
            "held_payments_and_drops::drop_reclaim_digest",
            xcr_sdk::held_payments_and_drops::drop_reclaim_digest(&chain, &h32(5), &addr(1)),
        ),
        (
            "held_payments_and_drops::drop_create_digest",
            xcr_sdk::held_payments_and_drops::drop_create_digest(
                &chain,
                &addr(1),
                Amount::from_bits(1014),
                23,
                &h32(4),
                1700000065,
                Amount::from_bits(1042),
            ),
        ),
        (
            "held_payments_and_drops::burn_receipt_digest",
            xcr_sdk::held_payments_and_drops::burn_receipt_digest(
                &addr(1),
                Some(&h32(2)),
                1700000039,
                "memo-4",
                &[165u8; 16],
            ),
        ),
        (
            "held_payments_and_drops::burn_receipt_signing_digest",
            xcr_sdk::held_payments_and_drops::burn_receipt_signing_digest(
                &chain,
                &h32(1),
                Amount::from_bits(1014),
            ),
        ),
        (
            "htlc_offers::htlc_lock_signing_digest",
            xcr_sdk::htlc_offers::htlc_lock_signing_digest(
                &chain,
                &addr(1),
                &addr(2),
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                &h32(5),
                1700000078,
                &[167u8; 16],
            ),
        ),
        (
            "htlc_offers::AtomicSwapOffer::compute_id",
            xcr_sdk::htlc_offers::AtomicSwapOffer::compute_id(
                &chain,
                &addr(1),
                &pk(2),
                Amount::from_bits(1021),
                "counter_asset-4",
                "counter_amount-5",
                &h32(6),
                1700000091,
                1700000104,
            ),
        ),
        (
            "lanes_and_bundles::parallel_lane_pay_digest",
            xcr_sdk::lanes_and_bundles::parallel_lane_pay_digest(
                &chain,
                &addr(1),
                &addr(2),
                43,
                1700000052,
                Amount::from_bits(1035),
                Amount::from_bits(1042),
            ),
        ),
        (
            "lanes_and_bundles::bundle_digest",
            xcr_sdk::lanes_and_bundles::bundle_digest(
                &chain,
                &addr(1),
                &[2u8, 2, 3, 4, 5],
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "legacy_and_vault::vault_deposit_digest",
            xcr_sdk::legacy_and_vault::vault_deposit_digest(
                &chain,
                &addr(1),
                Amount::from_bits(1014),
                1700000039,
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "legacy_and_vault::vault_queue_withdrawal_digest",
            xcr_sdk::legacy_and_vault::vault_queue_withdrawal_digest(
                &chain,
                &addr(1),
                &addr(2),
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "legacy_and_vault::vault_emergency_cancel_digest",
            xcr_sdk::legacy_and_vault::vault_emergency_cancel_digest(
                &chain,
                &addr(1),
                1700000026,
                true,
                &[164u8; 16],
            ),
        ),
        (
            "legacy_and_vault::legacy_set_policy_digest",
            xcr_sdk::legacy_and_vault::legacy_set_policy_digest(
                &chain,
                &addr(1),
                false,
                None,
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "legacy_and_vault::heartbeat_ping_digest",
            xcr_sdk::legacy_and_vault::heartbeat_ping_digest(
                &chain,
                &addr(1),
                EpochId(902),
                &[163u8; 16],
            ),
        ),
        (
            "legacy_and_vault::legacy_status_query_digest",
            xcr_sdk::legacy_and_vault::legacy_status_query_digest(&chain, &addr(1), EpochId(904)),
        ),
        (
            "legacy_and_vault::legacy_cancel_claim_digest",
            xcr_sdk::legacy_and_vault::legacy_cancel_claim_digest(
                &chain,
                &addr(1),
                false,
                EpochId(903),
                &[164u8; 16],
            ),
        ),
        (
            "limited_keys::limited_key_spend_digest",
            xcr_sdk::limited_keys::limited_key_spend_digest(
                &chain,
                &h32(1),
                &addr(2),
                Amount::from_bits(1021),
                &[164u8; 16],
            ),
        ),
        (
            "limited_keys::limited_key_revoke_digest",
            xcr_sdk::limited_keys::limited_key_revoke_digest(&chain, &h32(1)),
        ),
        (
            "limited_keys::covered_fee_digest",
            xcr_sdk::limited_keys::covered_fee_digest(&chain, &h32(1), Amount::from_bits(1014)),
        ),
        (
            "limited_keys::LimitedKeyGrant::compute_id",
            xcr_sdk::limited_keys::LimitedKeyGrant::compute_id(
                &chain,
                &addr(1),
                &pk(2),
                &pk(3),
                Amount::from_bits(1028),
                Some(&addr(5)),
                1700000078,
                &[167u8; 16],
            ),
        ),
        (
            "liquidity_pools::pool_liquidity_digest",
            xcr_sdk::liquidity_pools::pool_liquidity_digest(
                &chain,
                true,
                &addr(2),
                &h32(3),
                Amount::from_bits(1028),
                1700000065,
                Amount::from_bits(1042),
                &[167u8; 16],
            ),
        ),
        (
            "liquidity_pools::best_price_swap_digest",
            xcr_sdk::liquidity_pools::best_price_swap_digest(
                &chain,
                &addr(1),
                &h32(2),
                true,
                1700000052,
                1700000065,
                Amount::from_bits(1042),
                &[167u8; 16],
            ),
        ),
        (
            "offline_allowance::offline_payment_digest",
            xcr_sdk::offline_allowance::offline_payment_digest(
                &chain,
                &h32(1),
                42,
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                &addr(5),
                1700000078,
            ),
        ),
        (
            "onchain_names::handle_register_digest",
            xcr_sdk::onchain_names::handle_register_digest(
                &chain,
                "normalized_name-1",
                &addr(2),
                "stealth_uri-3",
                Amount::from_bits(1028),
            ),
        ),
        (
            "onchain_names::handle_transfer_digest",
            xcr_sdk::onchain_names::handle_transfer_digest(
                &chain,
                "normalized_name-1",
                &addr(2),
                &addr(3),
                "new_stealth_uri-4",
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "onchain_names::handle_release_digest",
            xcr_sdk::onchain_names::handle_release_digest(
                &chain,
                "normalized_name-1",
                &addr(2),
                Amount::from_bits(1028),
                &[166u8; 16],
            ),
        ),
        (
            "order_book::order_cancel_digest",
            xcr_sdk::order_book::order_cancel_digest(&chain, &addr(1), &h32(2)),
        ),
        (
            "order_book::converting_payment_digest",
            xcr_sdk::order_book::converting_payment_digest(
                &chain,
                &addr(1),
                &addr(2),
                &h32(3),
                1700000052,
                Some(&h32(5)),
                1700000078,
                Amount::from_bits(1049),
                &[168u8; 16],
            ),
        ),
        (
            "order_book::token_fee_transfer_digest",
            xcr_sdk::order_book::token_fee_transfer_digest(
                &chain,
                &h32(1),
                &addr(2),
                &addr(3),
                1700000052,
                1700000065,
                &[166u8; 16],
            ),
        ),
        (
            "order_book::LimitOrder::compute_id",
            xcr_sdk::order_book::LimitOrder::compute_id(
                &chain,
                &addr(1),
                &h32(2),
                true,
                1700000052,
                1700000065,
                false,
                Amount::from_bits(1049),
                &[168u8; 16],
            ),
        ),
        (
            "paychan::paychan_open_signing_digest",
            xcr_sdk::paychan::paychan_open_signing_digest(
                &chain,
                &addr(1),
                &addr(2),
                Amount::from_bits(1021),
                Amount::from_bits(1028),
                1700000065,
                &[166u8; 16],
            ),
        ),
        (
            "paychan::paychan_tick_digest",
            xcr_sdk::paychan::paychan_tick_digest(&chain, &h32(1), Amount::from_bits(1014)),
        ),
        (
            "paychan::paychan_subbit_tick_digest",
            xcr_sdk::paychan::paychan_subbit_tick_digest(&chain, &h32(1), 100000000000000000002),
        ),
        (
            "paychan::paychan_reclaim_digest",
            xcr_sdk::paychan::paychan_reclaim_digest(&chain, &h32(1)),
        ),
        (
            "polls_and_deposit_filter::poll_create_digest",
            xcr_sdk::polls_and_deposit_filter::poll_create_digest(
                &chain,
                &addr(1),
                "title-2",
                "param_key-3",
                1700000052,
                1700000065,
                &[166u8; 16],
            ),
        ),
        (
            "polls_and_deposit_filter::poll_delegate_digest",
            xcr_sdk::polls_and_deposit_filter::poll_delegate_digest(
                &chain,
                &addr(1),
                &addr(2),
                &[163u8; 16],
            ),
        ),
        (
            "polls_and_deposit_filter::poll_vote_digest",
            xcr_sdk::polls_and_deposit_filter::poll_vote_digest(&chain, &h32(1), &addr(2), 3),
        ),
        (
            "polls_and_deposit_filter::deposit_filter_digest",
            xcr_sdk::polls_and_deposit_filter::deposit_filter_digest(
                &chain,
                &addr(1),
                Amount::from_bits(1014),
                true,
                &[addr(4), addr(5)],
                &[165u8; 16],
            ),
        ),
        (
            "presigned_and_restricted_keys::restricted_key_bind_digest",
            xcr_sdk::presigned_and_restricted_keys::restricted_key_bind_digest(
                &chain,
                &addr(1),
                &pk(2),
                3,
                &[164u8; 16],
            ),
        ),
        (
            "presigned_and_restricted_keys::restricted_key_signing_digest",
            xcr_sdk::presigned_and_restricted_keys::restricted_key_signing_digest(
                &chain,
                &h32(1),
                Amount::from_bits(1014),
            ),
        ),
        (
            "presigned_and_restricted_keys::restricted_key_use_digest",
            xcr_sdk::presigned_and_restricted_keys::restricted_key_use_digest(
                &chain,
                &addr(1),
                &h32(9),
                2,
                &h32(3),
                4,
                1700000065,
                1700000078,
                &[167u8; 16],
            ),
        ),
        (
            "price_feeds::price_report_digest",
            xcr_sdk::price_feeds::price_report_digest(
                &chain,
                &addr(1),
                "feed_id-2",
                1700000039,
                1700000052,
            ),
        ),
        (
            "price_feeds::local_currency_pay_digest",
            xcr_sdk::price_feeds::local_currency_pay_digest(
                &chain,
                &addr(1),
                &addr(2),
                "feed_id-3",
                1700000052,
                Amount::from_bits(1035),
                Amount::from_bits(1042),
                &[167u8; 16],
            ),
        ),
        (
            "tokens::token_send_digest",
            xcr_sdk::tokens::token_send_digest(
                &chain,
                &h32(1),
                &addr(2),
                &addr(3),
                1700000052,
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "tokens::TokenIssue::compute_asset_id",
            xcr_sdk::tokens::TokenIssue::compute_asset_id(
                &chain,
                &addr(1),
                "ticker-2",
                1700000039,
                4,
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "credscript::script_vault_spend_digest",
            xcr_sdk::credscript::script_vault_spend_digest(
                &chain,
                &h32(1),
                &[
                    (addr(2), Amount::from_bits(1021)),
                    (addr(3), Amount::from_bits(1028)),
                ],
            ),
        ),
        (
            "lanes_and_bundles::parallel_lane_pay_v2_digest",
            xcr_sdk::lanes_and_bundles::parallel_lane_pay_v2_digest(
                &chain,
                &addr(1),
                &addr(2),
                3,
                4,
                Amount::from_bits(1035),
                Amount::from_bits(1042),
                1700000091,
            ),
        ),
        (
            "lanes_and_bundles::parallel_lane_pay_v2_digest(not_before=0)",
            xcr_sdk::lanes_and_bundles::parallel_lane_pay_v2_digest(
                &chain,
                &addr(1),
                &addr(2),
                3,
                4,
                Amount::from_bits(1035),
                Amount::from_bits(1042),
                0,
            ),
        ),
        (
            "lanes_and_bundles::lane_advance_digest",
            xcr_sdk::lanes_and_bundles::lane_advance_digest(
                &chain,
                &addr(1),
                2,
                3,
                Amount::from_bits(1028),
            ),
        ),
        (
            "restricted_keys::trade_key_bind_digest",
            xcr_sdk::presigned_and_restricted_keys::trade_key_bind_digest(
                &chain,
                &addr(1),
                &pk(2),
                &xcr_sdk::TradeKeyBand {
                    asset_id: h32(3),
                    min_sell_price_bits: 1028,
                    max_buy_price_bits: 1021,
                    max_units_per_order: Some(46),
                    max_units_per_day: 147,
                    max_fee_bits_per_order: 1056,
                    max_fee_bits_per_day: 2063,
                },
                &[170u8; 16],
            ),
        ),
        (
            "restricted_keys::trade_key_bind_digest(no order cap)",
            xcr_sdk::presigned_and_restricted_keys::trade_key_bind_digest(
                &chain,
                &addr(1),
                &pk(2),
                &xcr_sdk::TradeKeyBand {
                    asset_id: h32(3),
                    min_sell_price_bits: 1028,
                    max_buy_price_bits: 1021,
                    max_units_per_order: None,
                    max_units_per_day: 147,
                    max_fee_bits_per_order: 1056,
                    max_fee_bits_per_day: 2063,
                },
                &[170u8; 16],
            ),
        ),
        (
            "cancel_copilot::copilot_register_digest(set)",
            xcr_sdk::cancel_copilot::copilot_register_digest(
                &chain,
                &addr(1),
                &xcr_sdk::cancel_copilot::CopilotChange::Set(pk(2)),
                1700000039,
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "cancel_copilot::copilot_register_digest(remove)",
            xcr_sdk::cancel_copilot::copilot_register_digest(
                &chain,
                &addr(1),
                &xcr_sdk::cancel_copilot::CopilotChange::Remove,
                1700000039,
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "cancel_copilot::copilot_cancel_digest",
            xcr_sdk::cancel_copilot::copilot_cancel_digest(&chain, &h32(1), &addr(2), &addr(3)),
        ),
        (
            "key_rotation::KeyRotationCert::signing_digest",
            xcr_crypto::KeyRotationCert::signing_digest(
                &chain,
                &addr(1),
                2,
                &pk(3),
                &pk(4),
                EpochId(1065),
            ),
        ),
        (
            "key_rotation::escape_root_register_digest",
            xcr_sdk::key_rotation::escape_root_register_digest(
                &chain,
                &addr(1),
                &pk(2),
                &h32(3),
                Amount::from_bits(1028),
            ),
        ),
        (
            "key_rotation::escape_root_register_digest_for(escape_signed_only)",
            xcr_sdk::key_rotation::escape_root_register_digest_for(
                &chain,
                &addr(1),
                &pk(2),
                &h32(3),
                Amount::from_bits(1028),
                true,
            ),
        ),
        (
            "metered_checks::MeteredCheck::compute_id",
            xcr_sdk::metered_checks::MeteredCheck::compute_id(
                &chain,
                &addr(1),
                &pk(2),
                &addr(3),
                Amount::from_bits(1028),
                1700000035,
                &pk(6),
                &[112u8; 16],
            ),
        ),
        (
            "metered_checks::meter_reading_digest",
            xcr_sdk::metered_checks::meter_reading_digest(&chain, &h32(1), Amount::from_bits(1014)),
        ),
        (
            "metered_checks::metered_cash_digest",
            xcr_sdk::metered_checks::metered_cash_digest(
                &chain,
                &h32(1),
                Amount::from_bits(1014),
                Amount::from_bits(1021),
            ),
        ),
        (
            "metered_checks::metered_cancel_digest",
            xcr_sdk::metered_checks::metered_cancel_digest(&chain, &h32(1)),
        ),
        (
            "metered_checks::meter_keypair(address)",
            Hash32(
                xcr_sdk::metered_checks::meter_keypair(&[7u8; 32])
                    .address()
                    .0,
            ),
        ),
        (
            "milestone_pledges::milestone_pledge_create_digest",
            xcr_sdk::milestone_pledges::milestone_pledge_create_digest(
                &chain,
                &addr(1),
                &addr(2),
                "title-3",
                Amount::from_bits(1028),
                1700000065,
                &[
                    xcr_sdk::milestone_pledges::Tranche {
                        share_bps: 2500,
                        unlock_unix: 0,
                    },
                    xcr_sdk::milestone_pledges::Tranche {
                        share_bps: 3500,
                        unlock_unix: 1702592065,
                    },
                    xcr_sdk::milestone_pledges::Tranche {
                        share_bps: 4000,
                        unlock_unix: 1707776065,
                    },
                ],
                Amount::from_bits(1035),
                &[166u8; 16],
            ),
        ),
        (
            "milestone_pledges::group_pledge_veto_digest",
            xcr_sdk::milestone_pledges::group_pledge_veto_digest(
                &chain,
                &h32(1),
                &addr(2),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "milestone_pledges::group_pledge_veto_withdraw_digest",
            xcr_sdk::milestone_pledges::group_pledge_veto_withdraw_digest(
                &chain,
                &h32(1),
                &addr(2),
                Amount::from_bits(1028),
                &[165u8; 16],
            ),
        ),
        (
            "pocket_registration::pocket_registration_digest",
            xcr_sdk::pocket_registration::pocket_registration_digest(
                &chain,
                &addr(1),
                Amount::from_bits(1029),
                Amount::from_bits(1030),
            ),
        ),
    ]
}

fn vectors() -> Vec<(&'static str, Hash32)> {
    vectors_for(chain())
}

/// Values that are not signed, so they carry no network: ids and hashes that a signed digest
/// commits to in turn.
const NOT_SIGNED: &[&str] = &[
    "NetworkProfile::LocalDevnet::genesis_hash",
    "cancellable_sends::cancellable_send_settle_id",
    "deeds_and_endorsements::compute_claim_commitment",
    "deeds_and_endorsements::deed_content_hash",
    "family_pockets::FamilyAsk::digest",
    "held_payments_and_drops::drop_claim_key_root_of_secret",
    "held_payments_and_drops::burn_receipt_digest",
    "metered_checks::meter_keypair(address)",
];

/// Every signed digest commits to the network and its genesis: computed for another chain id,
/// or for another genesis of the same chain id, it differs, so a signature made for one is
/// refused on the other.
#[test]
fn every_signed_digest_differs_between_networks_and_between_runs() {
    let here = chain();
    let other_network = ChainDomain::new("xcr-other-chain", here.genesis_hash);
    let other_run = ChainDomain::new(here.chain_id, h32(10));
    let rows = vectors_for(here)
        .into_iter()
        .zip(vectors_for(other_network))
        .zip(vectors_for(other_run));
    let mut signed = 0;
    for (((name, a), (_, b)), (_, c)) in rows {
        if NOT_SIGNED.contains(&name) {
            assert!(
                a == b && a == c,
                "{name} is listed as not signed but depends on the network"
            );
        } else {
            assert_ne!(a, b, "{name} is the same on another network");
            assert_ne!(a, c, "{name} is the same after the network restarts");
            signed += 1;
        }
    }
    assert!(signed > 70, "only {signed} signed digests were compared");
}

#[test]
fn signing_digests_match_the_pinned_vectors() {
    let mut actual = String::new();
    for (name, digest) in vectors() {
        actual.push_str(name);
        actual.push('=');
        actual.push_str(&xcr_sdk::hex::hex_encode(digest.as_bytes()));
        actual.push('\n');
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/signing_digests.txt"
    );
    if std::env::var_os("XCR_BLESS_VECTORS").is_some() {
        std::fs::write(path, &actual).expect("write vectors");
    }
    let pinned = std::fs::read_to_string(path)
        .expect("read vectors")
        .replace("\r\n", "\n");
    for (want, got) in pinned.lines().zip(actual.lines()) {
        assert_eq!(want, got, "a signing digest changed");
    }
    assert_eq!(
        pinned.lines().count(),
        actual.lines().count(),
        "a vector was added or removed"
    );
}
