// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::env;
use std::fs;

use xcr_sdk::{
    TokenIssue, decode_drop_uri, sign_best_price_swap, sign_burn_receipt, sign_drop_create,
    sign_free_transfer, sign_held_payment_claim, sign_held_payment_create,
    sign_local_currency_payment, sign_poll_create, sign_pool_liquidity, sign_price_report,
    sign_restricted_key_bind, sign_restricted_key_use,
};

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

    let akp = xcr_sdk::pocket_keypair(&alice_seed);
    let bkp = xcr_sdk::pocket_keypair(&bob_seed);
    let ckp = xcr_sdk::pocket_keypair(&carol_unregistered_seed);
    let pkp = xcr_sdk::pocket_keypair(&proxy_hot_seed);
    let r3kp = xcr_sdk::pocket_keypair(&rep3_seed);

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
    let mut endurance_bits = 0u128;
    let mut swap_offers = BTreeMap::new();
    let fs_one = FeeSplit::compute(fee);

    // --------------------------------------------------------------------
    // Feature 1: liquidity pool (`x * y = k`) and best-price swap
    // --------------------------------------------------------------------
    let asset = TokenIssue::sign_new(&alice_seed, "UNI27", 2_000, 0, fee, [10u8; 16]).unwrap();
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    let (lp_p, lp_pk, lp_tx, lp_sig) = sign_pool_liquidity(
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    let (sw_t, sw_pk, sw_tx, sw_sig) = sign_best_price_swap(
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    // --------------------------------------------------------------------
    // Feature 2: reference price from 3 reporters (one an outlier) and a local-currency payment
    // --------------------------------------------------------------------
    for (seed, price) in [
        (&alice_seed, 2_500_000u64),
        (&bob_seed, 2_500_000u64),
        (&rep3_seed, 999_000_000u64), // Byzantine outlier trimmed!
    ] {
        let (rep, rpk, rtx, rsig) =
            sign_price_report(seed, "USD/XCR", price, 1_800_000_000).unwrap();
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    // --------------------------------------------------------------------
    // Feature 3: free daily transfers (`0` fee)
    // --------------------------------------------------------------------
    let cur_day = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400;
    let (bw_s, bw_pk, bw_tx, bw_sig) = sign_free_transfer(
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    let (sw_c, sw_cpk, _, sw_csig) = sign_held_payment_claim(&carol_unregistered_seed, &cl_id);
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
            secret_hash: rp_sh,
            expiry_unix: 1_999_999_999,
            fee,
            sig65: rp_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    let (_, decoded_sec) = decode_drop_uri(&rp_uri).unwrap();
    execute_pools_and_onboarding_rpc(
        &NodeRpcRequest::ClaimOrReclaimDrop {
            drop_id: rp_id,
            actor: bkp.address(),
            actor_pubkey: bkp.public_key(),
            drop_secret: decoded_sec,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();

    let (bn_a, bn_pk, bn_id, bn_sig) =
        sign_burn_receipt(&alice_seed, None, 3_000_000, "Deflation Burn", [15u8; 16]).unwrap();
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    // --------------------------------------------------------------------
    // Feature 5: restricted key that can never withdraw (`PollOnly`)
    // --------------------------------------------------------------------
    let (pr_a, pr_pk, prop_id, pr_sig) = sign_poll_create(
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    let (ow, ow_pk, bind_tx, bind_sig) = sign_restricted_key_bind(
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
    endurance_bits += fs_one.endurance_deposit.bits() as u128;

    let (ex_pk, ex_tx, ex_sig) = sign_restricted_key_use(
        &proxy_hot_seed,
        &akp.address(),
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
        final_accounted
            + (ledger.total_burned.bits() as u128)
            + (unsettled_fees as u128)
            + endurance_bits,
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
    let mut ledger = PersistentLedger::open(&dir.join("ledger.wal")).unwrap();
    let rules = crate::test_genesis_rules();
    let alice_seed = [0x11; 32];
    let carol_seed = [0x33; 32];
    let akp = xcr_sdk::pocket_keypair(&alice_seed);
    let ckp = xcr_sdk::pocket_keypair(&carol_seed);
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
        let (sender, pk, id, sig) =
            sign_held_payment_create(&alice_seed, &ckp.address(), amount, expiry, fee, [salt; 16])
                .unwrap();
        let (_, ok) = execute_pools_and_onboarding_rpc_at(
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
        refund_expired_held_payments(&mut ledger, T0 + 99).unwrap(),
        0
    );
    assert_eq!(ledger.pockets[&akp.address()].state.balance, after_holds);

    // At the expiry exactly the one that expired comes back, and no money is made or lost.
    assert_eq!(
        refund_expired_held_payments(&mut ledger, T0 + 100).unwrap(),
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
        refund_expired_held_payments(&mut ledger, T0 + 101).unwrap(),
        0
    );
    assert_eq!(ledger.pockets[&akp.address()].state.balance, refunded);

    // The sender's own take-back afterwards is answered as done and pays nothing more.
    let (a, apk, _, asig) = sign_held_payment_claim(&alice_seed, &soon);
    let (_, changed) = execute_pools_and_onboarding_rpc_at(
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
    let (c, cpk, _, csig) = sign_held_payment_claim(&carol_seed, &soon);
    let (_, changed) = execute_pools_and_onboarding_rpc_at(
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
    let (c, cpk, _, csig) = sign_held_payment_claim(&carol_seed, &later);
    let (_, changed) = execute_pools_and_onboarding_rpc_at(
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
        refund_expired_held_payments(&mut ledger, T0 + 20_000).unwrap(),
        0
    );
    assert_eq!(ledger.total_live_accounted_bits(), accounted);

    // A node that replays the log arrives at the same state.
    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&dir.join("ledger.wal")).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}
