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

use super::*;
use std::env;
use std::fs;

use xcr_contracts::free_transfers::sign_free_transfer;
use xcr_contracts::held_payments_and_drops::{
    SignedDropClaim, decode_drop_uri, sign_burn_receipt, sign_drop_claim, sign_drop_create,
    sign_drop_reclaim, sign_held_payment_claim, sign_held_payment_create,
};
use xcr_contracts::liquidity_pools::{sign_best_price_swap, sign_pool_liquidity};
use xcr_contracts::polls_and_deposit_filter::sign_poll_create;
use xcr_contracts::price_feeds::{sign_local_currency_payment, sign_price_report};
use xcr_contracts::tokens::TokenIssue;
use xcr_sdk::{sign_restricted_key_bind, sign_restricted_key_use};

#[test]
fn all_five_features_preserve_exact_supply_prune_cleanly_and_survive_wal_checkpoint() {
    let dir = env::temp_dir().join(format!("xcr_pools_onboarding_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("pools_onboarding.wal");

    let alice_seed = [0x11; 32];
    let bob_seed = [0x22; 32];
    let carol_unregistered_seed = [0x33; 32];
    let proxy_hot_seed = [0x44; 32];
    let rep3_seed = [0x55; 32];

    let akp = xcr_contracts::keys::pocket_keypair(&alice_seed);
    let bkp = xcr_contracts::keys::pocket_keypair(&bob_seed);
    let ckp = xcr_contracts::keys::pocket_keypair(&carol_unregistered_seed);
    let pkp = xcr_contracts::keys::pocket_keypair(&proxy_hot_seed);
    let r3kp = xcr_contracts::keys::pocket_keypair(&rep3_seed);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let total_minted = Amount::from_credits(300).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: total_minted,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (kp, credits) in [(&akp, 150u64), (&bkp, 100u64), (&r3kp, 50u64)] {
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(credits).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            })
            .unwrap();
    }
    let initial_accounted = ledger.total_live_accounted_bits();
    assert_eq!(initial_accounted, total_minted.bits() as u128);

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut unsettled_fees = 0i64;
    let mut swap_offers = BTreeMap::new();

    // --------------------------------------------------------------------
    // Feature 1: liquidity pool (`x * y = k`) and best-price swap
    // --------------------------------------------------------------------
    let asset = TokenIssue::sign_new(
        &crate::test_chain(),
        &alice_seed,
        "UNI27",
        2_000,
        0,
        fee,
        [10u8; 16],
    )
    .unwrap();
    crate::contracts::execute_contract_rpc(
        &NodeRpcRequest::IssueToken {
            asset_id: asset.asset_id,
            issuer: asset.issuer,
            issuer_pubkey: asset.issuer_pubkey,
            ticker: asset.ticker,
            total_supply: asset.total_supply,
            decimals: asset.decimals,
            fee: asset.fee,
            salt: asset.salt,
            sig65: asset.sig65,
        },
        &mut ledger,
        &mut swap_offers,
        &mut unsettled_fees,
    )
    .unwrap();

    let (lp_p, lp_pk, lp_tx, lp_sig) = sign_pool_liquidity(
        &crate::test_chain(),
        &alice_seed,
        false,
        &asset.asset_id,
        Amount::from_credits(20).unwrap(),
        1_000,
        fee,
        [11u8; 16],
    )
    .unwrap();
    let (_, am) = execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id: lp_tx,
            provider: lp_p,
            provider_pubkey: lp_pk,
            asset_id: asset.asset_id,
            xcr_amount: Amount::from_credits(20).unwrap(),
            asset_units_or_lp_shares: 1_000,
            fee,
            salt: [11u8; 16],
            sig65: lp_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(am);

    let (sw_t, sw_pk, sw_tx, sw_sig) = sign_best_price_swap(
        &crate::test_chain(),
        &bob_seed,
        &asset.asset_id,
        true,
        2_000_000,
        80,
        fee,
        [12u8; 16],
    )
    .unwrap();
    let (sw_resp, swm) = execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::BestPriceSwap {
            tx_id: sw_tx,
            trader: sw_t,
            trader_pubkey: sw_pk,
            asset_id: asset.asset_id,
            is_buy_asset: true,
            amount_in_bits_or_units: 2_000_000,
            min_out_units_or_bits: 80,
            fee,
            salt: [12u8; 16],
            sig65: sw_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(swm, "{sw_resp:?}");

    // --------------------------------------------------------------------
    // Feature 2: reference price from 3 reporters (one an outlier) and a local-currency payment
    // --------------------------------------------------------------------
    for (seed, price) in [
        (&alice_seed, 2_500_000u64),
        (&bob_seed, 2_500_000u64),
        (&rep3_seed, 999_000_000u64), // Byzantine outlier trimmed!
    ] {
        let (rep, rpk, rtx, rsig) =
            sign_price_report(&crate::test_chain(), seed, "USD/XCR", price, 1_800_000_000).unwrap();
        let (_, om) = execute_pools_and_onboarding_rpc(
            &NodeRpcRequest::SubmitPriceReport {
                tx_id: rtx,
                reporter: rep,
                reporter_pubkey: rpk,
                feed_id: "USD/XCR".to_owned(),
                price_micros: price,
                timestamp_unix: 1_800_000_000,
                sig65: rsig,
            },
            &mut ledger,
            &mut unsettled_fees,
        )
        .unwrap();
        assert!(om);
    }
    // Pay $5.00 USD (500 cents) @ $2.50/XCR = 2.000000 XCR:
    let (fp, fpk, ftx, fsig) = sign_local_currency_payment(
        &crate::test_chain(),
        &bob_seed,
        &akp.address(),
        "USD/XCR",
        500,
        Amount::from_credits(3).unwrap(),
        fee,
        [13u8; 16],
    )
    .unwrap();
    let (_, fm) = execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::LocalCurrencyPayment {
            tx_id: ftx,
            payer: fp,
            payer_pubkey: fpk,
            recipient: akp.address(),
            feed_id: "USD/XCR".to_owned(),
            fiat_cents: 500,
            max_xcr_spend: Amount::from_credits(3).unwrap(),
            fee,
            salt: [13u8; 16],
            sig65: fsig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(fm);

    // --------------------------------------------------------------------
    // Feature 3: free daily transfers (`0` fee)
    // --------------------------------------------------------------------
    let cur_day = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;
    let (bw_s, bw_pk, bw_tx, bw_sig) = sign_free_transfer(
        &crate::test_chain(),
        &alice_seed,
        &bkp.address(),
        cur_day,
        0,
        Amount::from_credits(1).unwrap(),
    )
    .unwrap();
    let (_, bwm) = execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::FreeDailyTransfer {
            tx_id: bw_tx,
            sender: bw_s,
            sender_pubkey: bw_pk,
            recipient: bkp.address(),
            utc_day: cur_day,
            slot_index: 0,
            amount: Amount::from_credits(1).unwrap(),
            sig65: bw_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(bwm); // 0 fee!

    // --------------------------------------------------------------------
    // Feature 4: held payment (Carol is not registered yet), drop and burn receipt
    // --------------------------------------------------------------------
    assert!(!ledger.pockets.contains_key(&ckp.address()));
    let (cl_s, cl_pk, cl_id, cl_sig) = sign_held_payment_create(
        &crate::test_chain(),
        &alice_seed,
        &ckp.address(),
        Amount::from_credits(5).unwrap(),
        1_999_999_999,
        fee,
        [14u8; 16],
    )
    .unwrap();
    execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::CreateHeldPayment {
            claim_id: cl_id,
            sender: cl_s,
            sender_pubkey: cl_pk,
            recipient: ckp.address(),
            amount: Amount::from_credits(5).unwrap(),
            expiry_unix: 1_999_999_999,
            fee,
            salt: [14u8; 16],
            sig65: cl_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    let (sw_c, sw_cpk, _, sw_csig) =
        sign_held_payment_claim(&crate::test_chain(), &carol_unregistered_seed, &cl_id);
    let (_, csm) = execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id: cl_id,
            actor: sw_c,
            actor_pubkey: sw_cpk,
            sig65: sw_csig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(csm);
    assert_eq!(
        ledger.pockets[&ckp.address()].state.balance,
        Amount::from_credits(5).unwrap()
    );

    let (rp_c, rp_pk, rp_id, rp_sh, rp_uri, rp_sig) = sign_drop_create(
        &crate::test_chain(),
        &alice_seed,
        Amount::from_credits(2).unwrap(),
        1,
        [0x7a; 32],
        1_999_999_999,
        fee,
    )
    .unwrap();
    execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::CreateDrop {
            drop_id: rp_id,
            creator: rp_c,
            creator_pubkey: rp_pk,
            each_amount: Amount::from_credits(2).unwrap(),
            max_claims: 1,
            claim_key_root: rp_sh,
            expiry_unix: 1_999_999_999,
            fee,
            sig65: rp_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    let (_, decoded_sec) = decode_drop_uri(&rp_uri).unwrap();
    let bob_claim = sign_drop_claim(&crate::test_chain(), &decoded_sec, &rp_id, &bob_seed);
    execute_pools_and_onboarding_rpc(
        &claim_request(rp_id, bob_claim),
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    let (bn_a, bn_pk, bn_id, bn_sig) = sign_burn_receipt(
        &crate::test_chain(),
        &alice_seed,
        None,
        3_000_000,
        "Deflation Burn",
        [15u8; 16],
    )
    .unwrap();
    execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::BurnWithReceipt {
            burn_id: bn_id,
            burner: bn_a,
            burner_pubkey: bn_pk,
            asset_id: None,
            amount_bits_or_units: 3_000_000,
            memo: "Deflation Burn".to_owned(),
            fee,
            salt: [15u8; 16],
            sig65: bn_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    // --------------------------------------------------------------------
    // Feature 5: restricted key that can never withdraw (`PollOnly`)
    // --------------------------------------------------------------------
    let (pr_a, pr_pk, prop_id, pr_sig) = sign_poll_create(
        &crate::test_chain(),
        &alice_seed,
        "Relay Fee 600 Bits",
        "min_relay_fee_bits",
        600,
        1_999_999_999,
        [16u8; 16],
    )
    .unwrap();
    crate::exchange_and_polls::execute_exchange_and_polls_rpc(
        &NodeRpcRequest::PollAction {
            kind: 0,
            tx_id: prop_id,
            actor: pr_a,
            actor_pubkey: pr_pk,
            target_id: Hash32::ZERO,
            title: "Relay Fee 600 Bits".to_owned(),
            param_key: "min_relay_fee_bits".to_owned(),
            param_value: 600,
            deadline_unix: 1_999_999_999,
            choice: 0,
            salt: [16u8; 16],
            sig65: pr_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    let (ow, ow_pk, bind_tx, bind_sig) = sign_restricted_key_bind(
        &crate::test_chain(),
        &alice_seed,
        &pkp.public_key(),
        KEY_ROLE_POLL_ONLY,
        [17u8; 16],
    )
    .unwrap();
    execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: false,
            tx_id: bind_tx,
            owner: ow,
            actor_pubkey: ow_pk,
            proxy_pubkey: pkp.public_key(),
            role: KEY_ROLE_POLL_ONLY,
            target_id: Hash32::ZERO,
            vote_choice_or_side: 0,
            units: 0,
            price_bits: 0,
            fee,
            salt: [17u8; 16],
            sig65: bind_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    let (ex_pk, ex_tx, ex_sig) = sign_restricted_key_use(
        &crate::test_chain(),
        &proxy_hot_seed,
        &akp.address(),
        &bind_tx,
        KEY_ROLE_POLL_ONLY,
        &prop_id,
        1,
        0,
        0,
        [18u8; 16],
    );
    let (_, exm) = execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id: ex_tx,
            owner: akp.address(),
            actor_pubkey: ex_pk,
            proxy_pubkey: ex_pk,
            role: KEY_ROLE_POLL_ONLY,
            target_id: prop_id,
            vote_choice_or_side: 1,
            units: 0,
            price_bits: 0,
            fee: Amount::ZERO,
            salt: [18u8; 16],
            sig65: ex_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(exm);

    // Verify 100% mathematical bit conservation across all 5 features!
    let final_accounted = ledger.total_live_accounted_bits();
    assert_eq!(
        final_accounted + (ledger.total_burned.bits() as u128) + (unsettled_fees as u128),
        initial_accounted
    );

    // Verify flat-RAM pruning + WAL checkpoint replay preserve exact 256-bit state root!
    let root_before = ledger.state_merkle_root();
    let evicted = ledger.prune_closed_contracts(cur_day * 86_400 + 5_000, 3_600);
    assert!(evicted >= 2); // claimed held payment + emptied drop evicted
    assert!(ledger.held_payments.is_empty());
    assert!(ledger.drops.is_empty());
    assert_eq!(ledger.state_merkle_root(), root_before);

    ledger.compact_checkpoint().unwrap();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);

    let _ = fs::remove_dir_all(&dir);
}

/// An unclaimed held payment goes back to its sender at the first seal at or after its
/// expiry, once, and a claim or take-back sent afterwards moves nothing.
#[test]
fn an_expired_held_payment_is_refunded_at_the_seal_and_only_once() {
    const T0: u64 = 1_900_000_000;
    let dir = env::temp_dir().join(format!(
        "xcr-held-refund-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    let rules = crate::test_genesis_rules();
    let alice_seed = [0x11; 32];
    let carol_seed = [0x33; 32];
    let akp = xcr_contracts::keys::pocket_keypair(&alice_seed);
    let ckp = xcr_contracts::keys::pocket_keypair(&carol_seed);
    let xcr = |n: u64| Amount::from_credits(n).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: xcr(100),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: akp.address(),
            public_key: akp.public_key(),
            state: PocketState::new(xcr(100), xcr(200)),
        })
        .unwrap();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut fees = 0i64;
    let mut hold = |ledger: &mut PersistentLedger, amount: Amount, expiry: u64, salt: u8| {
        let (sender, pk, id, sig) = sign_held_payment_create(
            &crate::test_chain(),
            &alice_seed,
            &ckp.address(),
            amount,
            expiry,
            fee,
            [salt; 16],
        )
        .unwrap();
        let (_, ok) = execute_pools_and_onboarding_rpc_at(
            &crate::test_chain(),
            &NodeRpcRequest::CreateHeldPayment {
                claim_id: id,
                sender,
                sender_pubkey: pk,
                recipient: ckp.address(),
                amount,
                expiry_unix: expiry,
                fee,
                salt: [salt; 16],
                sig65: sig,
            },
            ledger,
            &mut fees,
            &rules,
            T0,
        )
        .unwrap();
        assert!(ok);
        id
    };
    let soon = hold(&mut ledger, xcr(5), T0 + 100, 1);
    let later = hold(&mut ledger, xcr(7), T0 + 10_000, 2);
    let never = hold(&mut ledger, xcr(3), u64::MAX, 3);
    let after_holds = ledger.pockets[&akp.address()].state.balance;
    let accounted = ledger.total_live_accounted_bits();

    // Before the expiry nothing is due.
    assert_eq!(
        refund_expired_held_payments(&crate::test_chain(), &mut ledger, T0 + 99).unwrap(),
        0
    );
    assert_eq!(ledger.pockets[&akp.address()].state.balance, after_holds);

    // At the expiry exactly the one that expired comes back, and no money is made or lost.
    assert_eq!(
        refund_expired_held_payments(&crate::test_chain(), &mut ledger, T0 + 100).unwrap(),
        1
    );
    let refunded = after_holds.checked_add(xcr(5)).unwrap();
    assert_eq!(ledger.pockets[&akp.address()].state.balance, refunded);
    assert!(ledger.held_payments.get(&soon).is_none_or(|h| h.closed));
    assert!(!ledger.held_payments[&later].closed);
    assert!(!ledger.held_payments[&never].closed);
    assert_eq!(ledger.total_live_accounted_bits(), accounted);

    // A second seal, and one far in the future, do not refund it again; the payment that
    // never expires is never due.
    assert_eq!(
        refund_expired_held_payments(&crate::test_chain(), &mut ledger, T0 + 101).unwrap(),
        0
    );
    assert_eq!(ledger.pockets[&akp.address()].state.balance, refunded);

    // The sender's own take-back afterwards is answered as done and pays nothing more.
    let (a, apk, _, asig) = sign_held_payment_claim(&crate::test_chain(), &alice_seed, &soon);
    let (_, changed) = execute_pools_and_onboarding_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id: soon,
            actor: a,
            actor_pubkey: apk,
            sig65: asig,
        },
        &mut ledger,
        &mut fees,
        &rules,
        T0 + 200,
    )
    .unwrap();
    assert!(!changed);
    assert_eq!(ledger.pockets[&akp.address()].state.balance, refunded);

    // The recipient can no longer claim the refunded payment, and gets no Pocket from it.
    let (c, cpk, _, csig) = sign_held_payment_claim(&crate::test_chain(), &carol_seed, &soon);
    let (_, changed) = execute_pools_and_onboarding_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id: soon,
            actor: c,
            actor_pubkey: cpk,
            sig65: csig,
        },
        &mut ledger,
        &mut fees,
        &rules,
        T0 + 200,
    )
    .unwrap();
    assert!(!changed);
    assert!(!ledger.pockets.contains_key(&ckp.address()));

    // The other payment can still be claimed before its own expiry.
    let (c, cpk, _, csig) = sign_held_payment_claim(&crate::test_chain(), &carol_seed, &later);
    let (_, changed) = execute_pools_and_onboarding_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id: later,
            actor: c,
            actor_pubkey: cpk,
            sig65: csig,
        },
        &mut ledger,
        &mut fees,
        &rules,
        T0 + 200,
    )
    .unwrap();
    assert!(changed);
    assert_eq!(ledger.pockets[&ckp.address()].state.balance, xcr(7));
    assert_eq!(
        refund_expired_held_payments(&crate::test_chain(), &mut ledger, T0 + 20_000).unwrap(),
        0
    );
    assert_eq!(ledger.total_live_accounted_bits(), accounted);

    // A node that replays the log arrives at the same state.
    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

fn claim_request(drop_id: Hash32, c: SignedDropClaim) -> NodeRpcRequest {
    NodeRpcRequest::ClaimDrop {
        drop_id,
        claimant: c.claimant,
        claimant_pubkey: c.claimant_pubkey,
        claimant_sig: c.claimant_sig,
        claim_pubkey: c.claim_pubkey,
        claim_sig: c.claim_sig,
    }
}

/// A drop claim is the claim key's signature for one claimant: a copy redirected to another
/// Pocket, a claim after expiry, and a reclaim by anyone but the creator are refused; the
/// creator's signed reclaim after expiry returns exactly the unclaimed shares, and a replay of
/// the log agrees.
#[test]
fn a_drop_claim_cannot_be_redirected_and_only_its_creator_reclaims_it_after_expiry() {
    const T0: u64 = 1_900_000_000;
    let dir = env::temp_dir().join(format!(
        "xcr-drop-claims-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    let rules = crate::test_genesis_rules();
    let chain = crate::test_chain();
    let alice_seed = [0x11; 32];
    let bob_seed = [0x22; 32];
    let mallory_seed = [0x66; 32];
    let akp = xcr_contracts::keys::pocket_keypair(&alice_seed);
    let bkp = xcr_contracts::keys::pocket_keypair(&bob_seed);
    let mkp = xcr_contracts::keys::pocket_keypair(&mallory_seed);
    let xcr = |n: u64| Amount::from_credits(n).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: xcr(100),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: akp.address(),
            public_key: akp.public_key(),
            state: PocketState::new(xcr(100), xcr(200)),
        })
        .unwrap();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut fees = 0i64;
    let secret = [0x7a; 32];
    let expiry = T0 + 1_000;
    let (c, cpk, drop_id, root, _, csig) =
        sign_drop_create(&chain, &alice_seed, xcr(2), 3, secret, expiry, fee).unwrap();
    let mut run = |ledger: &mut PersistentLedger, req: NodeRpcRequest, now: u64| {
        execute_pools_and_onboarding_rpc_at(&chain, &req, ledger, &mut fees, &rules, now)
            .unwrap()
            .1
    };
    assert!(run(
        &mut ledger,
        NodeRpcRequest::CreateDrop {
            drop_id,
            creator: c,
            creator_pubkey: cpk,
            each_amount: xcr(2),
            max_claims: 3,
            claim_key_root: root,
            expiry_unix: expiry,
            fee,
            sig65: csig,
        },
        T0,
    ));
    let after_create = ledger.pockets[&akp.address()].state.balance;

    // Bob's claim, seen in transit and retargeted to Mallory (with Mallory's own key): refused.
    let bob = sign_drop_claim(&chain, &secret, &drop_id, &bob_seed);
    let mallory = sign_drop_claim(&chain, &[0x01; 32], &drop_id, &mallory_seed);
    let stolen = SignedDropClaim {
        claim_pubkey: bob.claim_pubkey,
        claim_sig: bob.claim_sig.clone(),
        ..mallory
    };
    assert!(!run(&mut ledger, claim_request(drop_id, stolen), T0 + 1));
    // Bob's claim with Bob as claimant but no valid claimant signature: refused.
    let unsigned = SignedDropClaim {
        claimant_sig: Vec::new(),
        claimant: bob.claimant,
        claimant_pubkey: bob.claimant_pubkey,
        claim_pubkey: bob.claim_pubkey,
        claim_sig: bob.claim_sig.clone(),
    };
    assert!(!run(&mut ledger, claim_request(drop_id, unsigned), T0 + 1));
    // A claim signed by a key the drop did not commit to: refused.
    let wrong = sign_drop_claim(&chain, &[0x7b; 32], &drop_id, &mallory_seed);
    assert!(!run(&mut ledger, claim_request(drop_id, wrong), T0 + 1));
    assert!(!ledger.pockets.contains_key(&mkp.address()));
    // Bob's honest claim pays Bob.
    let bob_claim = claim_request(drop_id, bob);
    assert!(run(&mut ledger, bob_claim.clone(), T0 + 2));
    assert_eq!(ledger.pockets[&bkp.address()].state.balance, xcr(2));
    // Sent again: answered as done, pays nothing more.
    assert!(!run(&mut ledger, bob_claim, T0 + 3));
    assert_eq!(ledger.pockets[&bkp.address()].state.balance, xcr(2));

    // Reclaim before expiry: refused.
    let (ra, rpk, rsig) = sign_drop_reclaim(&chain, &alice_seed, &drop_id);
    let reclaim = NodeRpcRequest::ReclaimDrop {
        drop_id,
        creator: ra,
        creator_pubkey: rpk,
        sig65: rsig.clone(),
    };
    assert!(!run(&mut ledger, reclaim.clone(), expiry - 1));

    // After expiry a claim is refused, even a correctly signed one.
    let late = sign_drop_claim(&chain, &secret, &drop_id, &mallory_seed);
    assert!(!run(&mut ledger, claim_request(drop_id, late), expiry));
    // A reclaim by someone else, or unsigned, or with the creator's name and another's key:
    // refused.
    let (fa, fpk, fsig) = sign_drop_reclaim(&chain, &mallory_seed, &drop_id);
    assert!(!run(
        &mut ledger,
        NodeRpcRequest::ReclaimDrop {
            drop_id,
            creator: fa,
            creator_pubkey: fpk,
            sig65: fsig.clone(),
        },
        expiry,
    ));
    assert!(!run(
        &mut ledger,
        NodeRpcRequest::ReclaimDrop {
            drop_id,
            creator: ra,
            creator_pubkey: rpk,
            sig65: Vec::new(),
        },
        expiry,
    ));
    assert!(!run(
        &mut ledger,
        NodeRpcRequest::ReclaimDrop {
            drop_id,
            creator: ra,
            creator_pubkey: fpk,
            sig65: fsig,
        },
        expiry,
    ));
    assert_eq!(ledger.pockets[&akp.address()].state.balance, after_create);
    // The creator's signed reclaim returns the two unclaimed shares, once.
    assert!(run(&mut ledger, reclaim.clone(), expiry));
    let refunded = after_create.checked_add(xcr(4)).unwrap();
    assert_eq!(ledger.pockets[&akp.address()].state.balance, refunded);
    assert!(!run(&mut ledger, reclaim, expiry + 1));
    assert_eq!(ledger.pockets[&akp.address()].state.balance, refunded);

    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    assert_eq!(reopened.pockets[&akp.address()].state.balance, refunded);
    assert_eq!(reopened.drops[&drop_id].remaining_claims, 0);
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------------
// Trade-only restricted keys: bound with a band, every order checked against it
// ------------------------------------------------------------------------

const TK_OWNER_SEED: [u8; 32] = [0x71; 32];
const TK_KEY_SEED: [u8; 32] = [0x72; 32];
const TK_THIEF_SEED: [u8; 32] = [0x73; 32];
/// A seal time on day 20,000, a little after midnight.
const TK_NOW: u64 = 20_000 * 86_400 + 60;

struct TradeKeyWorld {
    ledger: PersistentLedger,
    dir: std::path::PathBuf,
    fees: i64,
    owner: Address,
    /// The address of the trade-only key.
    delegate: Address,
    /// The token the owner holds 1,000 units of.
    gold: Hash32,
    /// A token the thief issued to themselves.
    junk: Hash32,
}

fn tk_fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn tk_issue(ledger: &mut PersistentLedger, seed: &[u8; 32], ticker: &str, salt: u8) -> Hash32 {
    let t = TokenIssue::sign_new(
        &crate::test_chain(),
        seed,
        ticker,
        1_000,
        0,
        tk_fee(),
        [salt; 16],
    )
    .unwrap();
    let asset_id = t.asset_id;
    let (_, mutated) = crate::contracts::execute_contract_rpc(
        &NodeRpcRequest::IssueToken {
            asset_id: t.asset_id,
            issuer: t.issuer,
            issuer_pubkey: t.issuer_pubkey,
            ticker: t.ticker,
            total_supply: t.total_supply,
            decimals: t.decimals,
            fee: t.fee,
            salt: t.salt,
            sig65: t.sig65,
        },
        ledger,
        &mut BTreeMap::new(),
        &mut 0,
    )
    .unwrap();
    assert!(mutated);
    asset_id
}

/// The owner and the thief hold 100 XCR each; the owner holds 1,000 GOLD and the thief 1,000
/// JUNK.
fn trade_key_world(name: &str) -> TradeKeyWorld {
    let dir = env::temp_dir().join(format!("xcr_trade_key_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("trade_keys.wal")).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: Amount::from_credits(200).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for seed in [TK_OWNER_SEED, TK_THIEF_SEED] {
        let kp = xcr_contracts::keys::pocket_keypair(&seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(200).unwrap(),
                ),
            })
            .unwrap();
    }
    let gold = tk_issue(&mut ledger, &TK_OWNER_SEED, "GOLD", 1);
    let junk = tk_issue(&mut ledger, &TK_THIEF_SEED, "JUNK", 2);
    TradeKeyWorld {
        ledger,
        dir,
        fees: 0,
        owner: xcr_contracts::keys::pocket_keypair(&TK_OWNER_SEED).address(),
        delegate: xcr_contracts::keys::pocket_keypair(&TK_KEY_SEED).address(),
        gold,
        junk,
    }
}

/// Sells from 1,000 bits a unit, buys up to 900, 10 units an order and 12 a day, a fee of at
/// most twice the minimum for an order and three times the minimum for a day.
fn tk_band(asset_id: Hash32) -> TradeKeyBand {
    TradeKeyBand {
        asset_id,
        min_sell_price_bits: 1_000,
        max_buy_price_bits: 900,
        max_units_per_order: Some(10),
        max_units_per_day: 12,
        max_fee_bits_per_order: 2 * MIN_BASE_FEE_BITS,
        max_fee_bits_per_day: 3 * MIN_BASE_FEE_BITS,
    }
}

impl TradeKeyWorld {
    fn run(&mut self, req: &NodeRpcRequest, now_unix: u64) -> (bool, bool, String) {
        let (resp, mutated) = execute_pools_and_onboarding_rpc_at(
            &crate::test_chain(),
            req,
            &mut self.ledger,
            &mut self.fees,
            &crate::test_genesis_rules(),
            now_unix,
        )
        .unwrap();
        let NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } = resp
        else {
            panic!("expected a receipt, got {resp:?}");
        };
        (accepted, mutated, message)
    }

    /// The first form of bind: a role and no limits.
    fn bind_v1(&mut self, role: u8, salt: u8) -> (bool, bool, String) {
        let proxy_pubkey = xcr_contracts::keys::pocket_keypair(&TK_KEY_SEED).public_key();
        let (owner, actor_pubkey, tx_id, sig65) = sign_restricted_key_bind(
            &crate::test_chain(),
            &TK_OWNER_SEED,
            &proxy_pubkey,
            role,
            [salt; 16],
        )
        .unwrap();
        self.run(
            &NodeRpcRequest::BindOrUseRestrictedKey {
                is_execute: false,
                tx_id,
                owner,
                actor_pubkey,
                proxy_pubkey,
                role,
                target_id: Hash32::ZERO,
                vote_choice_or_side: 0,
                units: 0,
                price_bits: 0,
                fee: tk_fee(),
                salt: [salt; 16],
                sig65,
            },
            TK_NOW,
        )
    }

    fn bind_request(&self, band: &TradeKeyBand, salt: u8) -> NodeRpcRequest {
        let proxy_pubkey = xcr_contracts::keys::pocket_keypair(&TK_KEY_SEED).public_key();
        let (owner, owner_pubkey, tx_id, sig65) =
            xcr_contracts::restricted_keys::sign_trade_key_bind(
                &crate::test_chain(),
                &TK_OWNER_SEED,
                &proxy_pubkey,
                band,
                tk_fee(),
                [salt; 16],
            )
            .unwrap();
        NodeRpcRequest::BindTradeKey {
            tx_id,
            owner,
            owner_pubkey,
            proxy_pubkey,
            band_bytes: band.encode().to_vec(),
            fee: tk_fee(),
            salt: [salt; 16],
            sig65,
        }
    }

    fn bind(&mut self, band: &TradeKeyBand, salt: u8) -> (bool, bool, String) {
        let req = self.bind_request(band, salt);
        self.run(&req, TK_NOW)
    }

    /// An order from whoever holds the key.
    #[allow(clippy::too_many_arguments)]
    fn order(
        &mut self,
        asset: Hash32,
        is_sell: bool,
        units: u64,
        price_bits: u64,
        fee: Amount,
        salt: u8,
        now_unix: u64,
    ) -> (bool, bool, String) {
        // Signed under the bind in force, as a wallet would after `GetRestrictedKey`.
        let bind_id = self
            .ledger
            .role_proxies
            .get(&(self.owner, self.delegate))
            .map_or(Hash32::ZERO, |&(_, _, id)| id);
        self.order_under(
            asset, is_sell, units, price_bits, fee, salt, now_unix, bind_id,
        )
    }

    /// An order signed under the bind `bind_id`.
    #[allow(clippy::too_many_arguments)]
    fn order_under(
        &mut self,
        asset: Hash32,
        is_sell: bool,
        units: u64,
        price_bits: u64,
        fee: Amount,
        salt: u8,
        now_unix: u64,
        bind_id: Hash32,
    ) -> (bool, bool, String) {
        let side = u8::from(is_sell);
        let (actor_pubkey, tx_id, sig65) = xcr_sdk::sign_restricted_key_use_with_fee(
            &crate::test_chain(),
            &TK_KEY_SEED,
            &self.owner,
            &bind_id,
            KEY_ROLE_TRADE_ONLY,
            &asset,
            side,
            units,
            price_bits,
            fee,
            [salt; 16],
        );
        self.run(
            &NodeRpcRequest::BindOrUseRestrictedKey {
                is_execute: true,
                tx_id,
                owner: self.owner,
                actor_pubkey,
                proxy_pubkey: actor_pubkey,
                role: KEY_ROLE_TRADE_ONLY,
                target_id: asset,
                vote_choice_or_side: side,
                units,
                price_bits,
                fee,
                salt: [salt; 16],
                sig65,
            },
            now_unix,
        )
    }

    fn owner_xcr(&self) -> Amount {
        self.ledger.pockets[&self.owner].state.balance
    }

    fn owner_gold(&self) -> u64 {
        self.ledger.asset_balances[&(self.owner, self.gold)]
    }

    fn usage(&self) -> TradeKeyUsage {
        self.ledger
            .trade_key(&self.owner, &self.delegate)
            .unwrap()
            .usage
    }
}

/// The first form of bind carries no limits, so it is refused for a trade-only key, with the
/// reason. It still revokes, and still binds a poll-only key.
#[test]
fn a_trade_only_key_cannot_be_bound_without_limits() {
    let mut w = trade_key_world("v1_refused");
    let root = w.ledger.state_merkle_root();
    let (accepted, mutated, message) = w.bind_v1(KEY_ROLE_TRADE_ONLY, 1);
    assert!(!accepted && !mutated, "{message}");
    assert!(
        message.contains("must be bound with its limits"),
        "{message}"
    );
    assert!(w.ledger.role_proxies.is_empty());
    assert_eq!(w.ledger.state_merkle_root(), root);
    assert_eq!(
        w.owner_xcr(),
        Amount::from_credits(100)
            .unwrap()
            .checked_sub(tk_fee())
            .unwrap()
    );

    let (accepted, mutated, message) = w.bind_v1(KEY_ROLE_POLL_ONLY, 2);
    assert!(accepted && mutated, "{message}");
    assert_eq!(
        w.ledger.role_proxies[&(w.owner, w.delegate)].1,
        KEY_ROLE_POLL_ONLY
    );
    let (accepted, mutated, message) = w.bind_v1(0, 3);
    assert!(accepted && mutated, "{message}");
    assert!(w.ledger.role_proxies.is_empty());
    let _ = fs::remove_dir_all(&w.dir);
}

/// A banded bind stores the key, its band and an empty usage, and charges the owner the fee.
/// A band the owner did not sign, a band that could be traded against itself, and a bind
/// nobody but the owner signed are refused.
#[test]
fn a_banded_bind_is_stored_and_a_forged_or_unsafe_one_is_refused() {
    let mut w = trade_key_world("bind");
    let band = tk_band(w.gold);
    let before = w.owner_xcr();

    // The band changed after signing: a lower sell floor.
    let mut forged = w.bind_request(&band, 1);
    if let NodeRpcRequest::BindTradeKey { band_bytes, .. } = &mut forged {
        let mut lower = band;
        lower.min_sell_price_bits = 1;
        lower.max_buy_price_bits = 1;
        *band_bytes = lower.encode().to_vec();
    }
    let (accepted, mutated, message) = w.run(&forged, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("signature"), "{message}");

    // Signed by someone who is not the owner, for the owner's address.
    let mut not_owner = w.bind_request(&band, 1);
    if let NodeRpcRequest::BindTradeKey {
        tx_id,
        owner_pubkey,
        sig65,
        proxy_pubkey,
        ..
    } = &mut not_owner
    {
        let (_, thief_pk, _, _) = xcr_contracts::restricted_keys::sign_trade_key_bind(
            &crate::test_chain(),
            &TK_THIEF_SEED,
            proxy_pubkey,
            &band,
            tk_fee(),
            [1; 16],
        )
        .unwrap();
        let mut thief = xcr_contracts::keys::pocket_keypair(&TK_THIEF_SEED);
        let msg = xcr_contracts::restricted_keys::restricted_key_signing_digest(
            &crate::test_chain(),
            tx_id,
            tk_fee(),
        );
        *owner_pubkey = thief_pk;
        *sig65 = xcr_contracts::keys::sign_self_contained(&mut thief, msg.as_bytes());
    }
    let (accepted, mutated, message) = w.run(&not_owner, TK_NOW);
    assert!(!accepted && !mutated, "{message}");

    // A band that buys above where it sells: the key could buy high and sell low for ever.
    let mut unsafe_band = band;
    unsafe_band.max_buy_price_bits = 1_001;
    let mut unsafe_req = w.bind_request(&band, 1);
    if let NodeRpcRequest::BindTradeKey {
        tx_id,
        band_bytes,
        sig65,
        owner,
        proxy_pubkey,
        salt,
        ..
    } = &mut unsafe_req
    {
        // Signed properly by the owner, so only the band can be the reason.
        *band_bytes = unsafe_band.encode().to_vec();
        *tx_id = xcr_contracts::restricted_keys::trade_key_bind_digest(
            &crate::test_chain(),
            owner,
            proxy_pubkey,
            &unsafe_band,
            salt,
        );
        let mut kp = xcr_contracts::keys::pocket_keypair(&TK_OWNER_SEED);
        let msg = xcr_contracts::restricted_keys::restricted_key_signing_digest(
            &crate::test_chain(),
            tx_id,
            tk_fee(),
        );
        *sig65 = xcr_contracts::keys::sign_self_contained(&mut kp, msg.as_bytes());
    }
    let (accepted, mutated, message) = w.run(&unsafe_req, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("highest buy price"), "{message}");

    // A token that does not exist.
    let (accepted, mutated, message) = w.bind(&tk_band(Hash32::from_bytes([9; 32])), 4);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("does not exist"), "{message}");
    assert!(w.ledger.trade_key(&w.owner, &w.delegate).is_none());
    assert_eq!(w.owner_xcr(), before);

    let (accepted, mutated, message) = w.bind(&band, 1);
    assert!(accepted && mutated, "{message}");
    let stored = w.ledger.trade_key(&w.owner, &w.delegate).unwrap();
    assert_eq!(stored.band, band);
    assert_eq!(stored.usage, TradeKeyUsage::NONE);
    assert_eq!(
        w.ledger.role_proxies[&(w.owner, w.delegate)].1,
        KEY_ROLE_TRADE_ONLY
    );
    assert_eq!(w.owner_xcr(), before.checked_sub(tk_fee()).unwrap());
    // The same bind again changes nothing.
    let (_, mutated, _) = w.bind(&band, 1);
    assert!(!mutated);
    assert_eq!(w.owner_xcr(), before.checked_sub(tk_fee()).unwrap());
    let _ = fs::remove_dir_all(&w.dir);
}

/// What a thief holding a trade-only key did before bands: sell the owner's tokens to
/// themselves for one bit each, buy their own worthless token at any price, and burn the
/// balance in fees. Each is refused, and the owner's Pocket and tokens do not move.
#[test]
fn a_thief_holding_a_trade_only_key_cannot_drain_its_owner() {
    let mut w = trade_key_world("drain");
    let (accepted, _, message) = w.bind(&tk_band(w.gold), 1);
    assert!(accepted, "{message}");
    let (xcr, gold, root) = (w.owner_xcr(), w.owner_gold(), w.ledger.state_merkle_root());
    let orders_before = w.ledger.book_orders.len();
    let fees_before = w.fees;

    // Sell all the owner's GOLD for one bit a unit (the thief's own bid would take it).
    let (accepted, mutated, message) = w.order(w.gold, true, 10, 1, tk_fee(), 10, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("may not sell below 1000"), "{message}");

    // Buy the thief's worthless token with everything the owner has.
    let all = (xcr.bits() - tk_fee().bits()) / 10;
    let (accepted, mutated, message) = w.order(w.junk, false, 10, all, tk_fee(), 11, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("may not trade that token"), "{message}");

    // Buy GOLD back from the thief far above its price.
    let (accepted, mutated, message) = w.order(w.gold, false, 10, all, tk_fee(), 12, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("may not buy above 900"), "{message}");

    // Hand the owner's balance to the network as a fee.
    let huge_fee = Amount::from_credits(90).unwrap();
    let (accepted, mutated, message) = w.order(w.gold, true, 1, 1_000, huge_fee, 13, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("in fees for one order"), "{message}");

    // One order bigger than the owner allows.
    let (accepted, mutated, message) = w.order(w.gold, true, 11, 1_000, tk_fee(), 14, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(
        message.contains("at most 10 units in one order"),
        "{message}"
    );

    assert_eq!(w.owner_xcr(), xcr);
    assert_eq!(w.owner_gold(), gold);
    assert_eq!(w.ledger.book_orders.len(), orders_before);
    assert_eq!(w.usage(), TradeKeyUsage::NONE);
    assert_eq!(w.ledger.state_merkle_root(), root);
    assert_eq!(w.fees, fees_before);
    let _ = fs::remove_dir_all(&w.dir);
}

/// Orders inside the band are placed for the owner and counted against the day's caps in the
/// same record. The caps hold until the next day, and the log replays to the same state.
#[test]
fn orders_inside_the_band_are_placed_and_counted_against_the_daily_caps() {
    let mut w = trade_key_world("caps");
    let band = tk_band(w.gold);
    let (accepted, _, message) = w.bind(&band, 1);
    assert!(accepted, "{message}");
    let (xcr, gold) = (w.owner_xcr(), w.owner_gold());
    let today = TK_NOW / 86_400;

    // A sell at the floor: the units leave the owner's balance into the order.
    let records = w.ledger.record_count();
    let (accepted, mutated, message) = w.order(w.gold, true, 5, 1_000, tk_fee(), 20, TK_NOW);
    assert!(accepted && mutated, "{message}");
    assert_eq!(w.ledger.record_count(), records + 1, "one record");
    assert_eq!(w.owner_gold(), gold - 5);
    assert_eq!(w.owner_xcr(), xcr.checked_sub(tk_fee()).unwrap());
    assert_eq!(
        w.usage(),
        TradeKeyUsage {
            day: today,
            units: 5,
            fee_bits: MIN_BASE_FEE_BITS
        }
    );
    let placed = w.ledger.book_orders.values().last().unwrap();
    assert_eq!((placed.maker, placed.asset_id), (w.owner, w.gold));
    assert!(placed.is_sell_asset);

    // The same order again is not placed twice.
    let (_, mutated, _) = w.order(w.gold, true, 5, 1_000, tk_fee(), 20, TK_NOW);
    assert!(!mutated);
    assert_eq!(w.usage().units, 5);

    // A buy at the ceiling, with the highest fee one order may carry: 10 units used, and all
    // three minimum fees the day allows.
    let double = Amount::from_bits(2 * MIN_BASE_FEE_BITS);
    let (accepted, mutated, message) = w.order(w.gold, false, 5, 900, double, 21, TK_NOW);
    assert!(accepted && mutated, "{message}");
    assert_eq!(
        w.usage(),
        TradeKeyUsage {
            day: today,
            units: 10,
            fee_bits: 3 * MIN_BASE_FEE_BITS
        }
    );
    assert_eq!(
        w.owner_xcr().bits(),
        xcr.bits() - 3 * MIN_BASE_FEE_BITS - 5 * 900
    );

    // The day's fees are spent: even a small order is refused now.
    let (accepted, mutated, message) = w.order(w.gold, true, 1, 1_000, tk_fee(), 22, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("in fees a day"), "{message}");

    // Replaying the log gives the same band, usage and root.
    let root = w.ledger.state_merkle_root();
    let wal = w.dir.join("trade_keys.wal");
    let (owner, delegate, gold_id) = (w.owner, w.delegate, w.gold);
    let dir = w.dir.clone();
    let usage = w.usage();
    drop(w.ledger);
    let mut reopened = PersistentLedger::open(&wal).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    assert_eq!(reopened.trade_key(&owner, &delegate).unwrap().usage, usage);
    reopened.compact_checkpoint().unwrap();
    drop(reopened);
    let compacted = PersistentLedger::open(&wal).unwrap();
    assert_eq!(compacted.state_merkle_root(), root);
    assert_eq!(compacted.trade_key(&owner, &delegate).unwrap().band, band);
    assert_eq!(compacted.trade_key(&owner, &delegate).unwrap().usage, usage);

    // After the restart the caps still hold that day, and start again the next day.
    let mut w = TradeKeyWorld {
        ledger: compacted,
        dir,
        fees: 0,
        owner,
        delegate,
        gold: gold_id,
        junk: Hash32::ZERO,
    };
    let (accepted, mutated, message) = w.order(w.gold, true, 1, 1_000, tk_fee(), 23, TK_NOW + 60);
    assert!(!accepted && !mutated, "{message}");
    let tomorrow = TK_NOW + 86_400;
    let (accepted, mutated, message) = w.order(w.gold, true, 10, 1_000, tk_fee(), 24, tomorrow);
    assert!(accepted && mutated, "{message}");
    // 12 units a day: 10 are used, so 3 more are too many and 2 are not.
    let (accepted, mutated, message) = w.order(w.gold, true, 3, 1_000, tk_fee(), 25, tomorrow);
    assert!(!accepted && !mutated, "{message}");
    assert!(
        message.contains("12 units a day: 10 used, 3 asked"),
        "{message}"
    );
    let (accepted, mutated, message) = w.order(w.gold, true, 2, 1_000, tk_fee(), 26, tomorrow);
    assert!(accepted && mutated, "{message}");
    assert_eq!(
        w.usage(),
        TradeKeyUsage {
            day: today + 1,
            units: 12,
            fee_bits: 2 * MIN_BASE_FEE_BITS
        }
    );
    let _ = fs::remove_dir_all(&w.dir);
}

/// A revoke removes the band with the key. A key bound to the trade role with no band on
/// record (a log written before bands) can place no order.
#[test]
fn a_revoke_clears_the_band_and_a_key_without_a_band_cannot_trade() {
    let mut w = trade_key_world("revoke");
    let before_bind = w.ledger.state_merkle_root();
    let (accepted, _, message) = w.bind(&tk_band(w.gold), 1);
    assert!(accepted, "{message}");
    assert!(w.ledger.trade_key(&w.owner, &w.delegate).is_some());

    let (accepted, mutated, message) = w.bind_v1(0, 2);
    assert!(accepted && mutated, "{message}");
    assert!(w.ledger.trade_key(&w.owner, &w.delegate).is_none());
    assert!(w.ledger.role_proxies.is_empty());
    let (accepted, mutated, message) = w.order(w.gold, true, 1, 1_000, tk_fee(), 30, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("no active RestrictedKey"), "{message}");

    // Nothing of the key is left in the state: the root differs from the one before the bind
    // only by the two fees and the two spent ids, so it replays to itself.
    assert_ne!(w.ledger.state_merkle_root(), before_bind);
    let root = w.ledger.state_merkle_root();
    let wal = w.dir.join("trade_keys.wal");
    drop(w.ledger);
    w.ledger = PersistentLedger::open(&wal).unwrap();
    assert_eq!(w.ledger.state_merkle_root(), root);
    assert!(w.ledger.trade_keys.is_empty());

    // A trade-role key as an older log could hold it: bound, with no band.
    w.ledger
        .append(WalRecord::UpsertRestrictedKey {
            tx_id: Hash32::from_bytes([0xAB; 32]),
            proxy_bind: Some((
                w.owner,
                xcr_contracts::keys::pocket_keypair(&TK_KEY_SEED).public_key(),
                KEY_ROLE_TRADE_ONLY,
                Hash32::from_bytes([0xAB; 32]),
            )),
            poll: None,
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let (accepted, mutated, message) = w.order(w.gold, true, 1, 1, tk_fee(), 31, TK_NOW);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("no limits on record"), "{message}");

    // Binding it with a band makes it usable, inside the band only.
    let (accepted, _, message) = w.bind(&tk_band(w.gold), 3);
    assert!(accepted, "{message}");
    let (accepted, _, message) = w.order(w.gold, true, 1, 1, tk_fee(), 32, TK_NOW);
    assert!(!accepted, "{message}");
    let (accepted, _, message) = w.order(w.gold, true, 1, 1_000, tk_fee(), 33, TK_NOW);
    assert!(accepted, "{message}");
    let _ = fs::remove_dir_all(&w.dir);
}

/// The free-transfer minimum is what the Pocket keeps: a Pocket holding 1.5 XCR cannot send
/// 1 XCR for free (it would keep 0.5), but can send 0.5 XCR.
#[test]
fn a_free_transfer_must_leave_the_minimum_in_the_pocket() {
    let dir = env::temp_dir().join(format!("xcr_free_transfer_min_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    let sender_seed = [0x71; 32];
    let skp = xcr_contracts::keys::pocket_keypair(&sender_seed);
    let rkp = xcr_contracts::keys::pocket_keypair(&[0x72; 32]);
    let one_and_a_half = Amount::from_bits(1_500_000);
    for (kp, balance) in [(&skp, one_and_a_half), (&rkp, Amount::ZERO)] {
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(balance, Amount::from_credits(100).unwrap()),
            })
            .unwrap();
    }
    let now = 20_000 * 86_400 + 600;
    let day = now / 86_400;
    let send = |ledger: &mut PersistentLedger, amount: Amount| {
        let (sender, sender_pubkey, tx_id, sig65) = sign_free_transfer(
            &crate::test_chain(),
            &sender_seed,
            &rkp.address(),
            day,
            0,
            amount,
        )
        .unwrap();
        execute_pools_and_onboarding_rpc_at(
            &crate::test_chain(),
            &NodeRpcRequest::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient: rkp.address(),
                utc_day: day,
                slot_index: 0,
                amount,
                sig65,
            },
            ledger,
            &mut 0,
            &crate::test_genesis_rules(),
            now,
        )
        .unwrap()
    };
    let (resp, mutated) = send(&mut ledger, Amount::from_credits(1).unwrap());
    assert!(!mutated, "{resp:?}");
    assert_eq!(ledger.pockets[&skp.address()].state.balance, one_and_a_half);
    let (resp, mutated) = send(&mut ledger, Amount::from_bits(500_000));
    assert!(mutated, "{resp:?}");
    assert_eq!(
        ledger.pockets[&skp.address()].state.balance,
        Amount::from_credits(1).unwrap()
    );
}

/// An order commits to the bind it was signed under. One signed while the first bind was in
/// force, and held back, is refused once the owner has revoked the key and bound it again
/// with the same limits; the same order signed under the new bind goes through (E16).
#[test]
fn an_order_signed_before_a_revoke_and_rebind_is_refused() {
    let mut w = trade_key_world("rebind");
    let band = tk_band(w.gold);
    let (accepted, _, message) = w.bind(&band, 1);
    assert!(accepted, "{message}");
    let first_bind = w.ledger.role_proxies[&(w.owner, w.delegate)].2;

    let (accepted, _, message) = w.bind_v1(0, 2);
    assert!(accepted, "{message}");
    let (accepted, _, message) = w.bind(&band, 3);
    assert!(accepted, "{message}");
    let second_bind = w.ledger.role_proxies[&(w.owner, w.delegate)].2;
    assert_ne!(first_bind, second_bind);

    let (accepted, mutated, message) =
        w.order_under(w.gold, true, 1, 1_000, tk_fee(), 40, TK_NOW, first_bind);
    assert!(!accepted && !mutated, "{message}");
    let (accepted, mutated, message) =
        w.order_under(w.gold, true, 1, 1_000, tk_fee(), 40, TK_NOW, second_bind);
    assert!(accepted && mutated, "{message}");
    let _ = fs::remove_dir_all(&w.dir);
}

/// `GetRestrictedKey` answers with the key in force: its role, band, bind and what it has
/// used today; and with `found: false` once it is revoked.
#[test]
fn get_restricted_key_reports_the_bind_band_and_todays_usage() {
    let mut w = trade_key_world("info");
    let band = tk_band(w.gold);
    let ask = |w: &mut TradeKeyWorld, now: u64| {
        execute_pools_and_onboarding_rpc_at(
            &crate::test_chain(),
            &NodeRpcRequest::GetRestrictedKey {
                owner: w.owner,
                delegate: w.delegate,
            },
            &mut w.ledger,
            &mut w.fees,
            &crate::test_genesis_rules(),
            now,
        )
        .unwrap()
    };
    let (resp, mutated) = ask(&mut w, TK_NOW);
    assert!(!mutated);
    assert!(matches!(
        resp,
        NodeRpcResponse::RestrictedKeyInfo { found: false, .. }
    ));

    let (accepted, _, message) = w.bind(&band, 1);
    assert!(accepted, "{message}");
    let (accepted, _, message) = w.order(w.gold, true, 2, 1_000, tk_fee(), 50, TK_NOW);
    assert!(accepted, "{message}");
    let bind = w.ledger.role_proxies[&(w.owner, w.delegate)].2;
    let (resp, mutated) = ask(&mut w, TK_NOW);
    assert!(!mutated);
    let NodeRpcResponse::RestrictedKeyInfo {
        found,
        role,
        proxy_pubkey,
        bind_id,
        band_bytes,
        units_today,
        fee_bits_today,
        ..
    } = resp
    else {
        panic!("expected RestrictedKeyInfo, got {resp:?}");
    };
    assert!(found);
    assert_eq!(role, KEY_ROLE_TRADE_ONLY);
    assert_eq!(
        proxy_pubkey,
        Some(xcr_contracts::keys::pocket_keypair(&TK_KEY_SEED).public_key())
    );
    assert_eq!(bind_id, bind);
    assert_eq!(band_bytes, band.encode().to_vec());
    assert_eq!((units_today, fee_bits_today), (2, tk_fee().bits()));

    // The next day nothing is used yet.
    let next_day = TK_NOW + xcr_contracts::restricted_keys::TRADE_KEY_DAY_SECS;
    let (resp, _) = ask(&mut w, next_day);
    assert!(matches!(
        resp,
        NodeRpcResponse::RestrictedKeyInfo {
            units_today: 0,
            fee_bits_today: 0,
            ..
        }
    ));
    let _ = fs::remove_dir_all(&w.dir);
}
