// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::env;
use std::fs;
use xcr_crypto::domain_hash;
use xcr_sdk::{
    TokenIssue, compute_claim_commitment, sign_bundle, sign_converting_payment, sign_deed_issue,
    sign_deposit_filter, sign_endorsement_issue, sign_endorsement_revoke, sign_handle_register,
    sign_parallel_lane_pay, sign_poll_create, sign_poll_delegate, sign_poll_vote,
    sign_token_fee_transfer,
};
use xcr_types::PocketState;

#[test]
fn order_book_handles_lanes_atomic_deeds_and_polls_end_to_end() {
    let dir = env::temp_dir().join(format!("xcr_exchange_polls_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("exchange_polls.wal");

    let alice_seed = [0xA1; 32];
    let bob_seed = [0xB2; 32];
    let zero_xcr_user = [0xC3; 32];

    let akp = xcr_sdk::pocket_keypair(&alice_seed);
    let bkp = xcr_sdk::pocket_keypair(&bob_seed);
    let zkp = xcr_sdk::pocket_keypair(&zero_xcr_user);

    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (kp, credits) in [(&akp, 50u64), (&bkp, 50u64), (&zkp, 0u64)] {
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(credits).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
    }

    let mut swap_offers = BTreeMap::new();
    let mut unsettled_fees = 0i64;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let initial_accounted = ledger.total_live_accounted_bits();

    // 1. Issue tokens `GOLD` (Alice) and `SILVER` (Bob), post bids and asks, then pay a fee in a token and make a converting payment:
    let gold = TokenIssue::sign_new(&alice_seed, "GOLD", 1_000, 0, fee, [1u8; 16]).unwrap();
    let (_, m) = crate::contracts::execute_contract_rpc(
        &NodeRpcRequest::IssueToken {
            asset_id: gold.asset_id,
            issuer: gold.issuer,
            issuer_pubkey: gold.issuer_pubkey,
            ticker: gold.ticker,
            total_supply: gold.total_supply,
            decimals: gold.decimals,
            fee: gold.fee,
            salt: gold.salt,
            sig65: gold.sig65,
        },
        &mut ledger,
        &mut swap_offers,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(m);

    // Give a user with no XCR 50 GOLD, so they can send it and pay the fee in GOLD.
    let (snd, spk, xid, xsig) = xcr_sdk::sign_token_send(
        &alice_seed,
        &gold.asset_id,
        &zkp.address(),
        50,
        fee,
        [2u8; 16],
    );
    let (_, m2) = crate::contracts::execute_contract_rpc(
        &NodeRpcRequest::SendToken {
            xfer_id: xid,
            asset_id: gold.asset_id,
            sender: snd,
            sender_pubkey: spk,
            recipient: zkp.address(),
            units: 50,
            fee,
            salt: [2u8; 16],
            sig65: xsig,
        },
        &mut ledger,
        &mut swap_offers,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(m2);
    assert!(ledger.pockets[&zkp.address()].state.balance.is_zero());

    // Bob posts a resting Bid on GOLD: 100 units @ 10,000 bits (0.01 XCR) each -> escrows 1.00 XCR
    let bid = LimitOrder::sign_new(
        &bob_seed,
        gold.asset_id,
        false,
        100,
        10_000,
        false,
        fee,
        [3u8; 16],
    )
    .unwrap();
    let (_, m3) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::PlaceOrder {
            order_id: bid.order_id,
            maker: bid.maker,
            maker_pubkey: bid.maker_pubkey,
            asset_id: bid.asset_id,
            is_sell_asset: false,
            asset_units: bid.asset_units,
            price_bits_per_unit: bid.price_bits_per_unit,
            immediate_or_cancel: false,
            fee: bid.fee,
            salt: bid.salt,
            sig65: bid.sig65,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(m3);

    // The user with no XCR sends 20 GOLD to Alice and pays the fee with 1 GOLD:
    let (bsnd, bpk, bxid, bsig) = sign_token_fee_transfer(
        &zero_xcr_user,
        &gold.asset_id,
        &akp.address(),
        20,
        1,
        [4u8; 16],
    )
    .unwrap();
    let (b_resp, m4) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::TokenFeeTransfer {
            xfer_id: bxid,
            asset_id: gold.asset_id,
            sender: bsnd,
            sender_pubkey: bpk,
            recipient: akp.address(),
            units: 20,
            fee_token_units: 1,
            salt: [4u8; 16],
            sig65: bsig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(
        m4 && matches!(
            b_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        )
    );

    // Cross-Asset Auto-Bridged Payment: Alice spends 10 GOLD -> delivers 0.10 XCR to Zero-XCR user!
    let (payer, ppk, br_id, br_sig) = sign_converting_payment(
        &alice_seed,
        &zkp.address(),
        &gold.asset_id,
        10,
        None,
        100_000,
        fee,
        [5u8; 16],
    )
    .unwrap();
    let (_, m5) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::ConvertingPayment {
            tx_id: br_id,
            payer,
            payer_pubkey: ppk,
            recipient: zkp.address(),
            in_asset_id: gold.asset_id,
            max_in_units: 10,
            out_asset_id: None,
            min_out_amount_or_units: 100_000,
            fee,
            salt: [5u8; 16],
            sig65: br_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(m5);

    // 2. Register @alice.xcr on-chain handle:
    let (hname, howner, hpk, hfee, htx, hsig) =
        sign_handle_register(&alice_seed, "@Alice.xcr", "xcrstealth2_test").unwrap();
    let (_, m6) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id: htx,
            normalized_name: hname,
            actor: howner,
            actor_pubkey: hpk,
            target_owner: howner,
            stealth_uri: "xcrstealth2_test".to_owned(),
            fee: hfee,
            salt: [0u8; 16],
            sig65: hsig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(m6 && ledger.handles.contains_key("alice"));

    // 3. Parallel 2D Nonce Lanes (#7 & #3 concurrently) + Bundle + Post-Condition revert test:
    for lane in [7u32, 3u32] {
        let (ls, lpk, ltx, lsig) = sign_parallel_lane_pay(
            &alice_seed,
            &bkp.address(),
            lane,
            0,
            Amount::from_chips(50).unwrap(),
            fee,
        )
        .unwrap();
        let (_, ml) = execute_exchange_and_polls_rpc(
            &NodeRpcRequest::ParallelLanePay {
                tx_id: ltx,
                sender: ls,
                sender_pubkey: lpk,
                recipient: bkp.address(),
                lane_id: lane,
                lane_seq: 0,
                amount: Amount::from_chips(50).unwrap(),
                fee,
                sig65: lsig,
            },
            &mut ledger,
            &mut unsettled_fees,
        )
        .unwrap();
        assert!(ml);
    }

    // Post-Condition Guard MUST revert if max_xcr_debit < actual debit!
    let ops = vec![
        BundleOp::TransferXcr {
            to: bkp.address(),
            amount: Amount::from_credits(2).unwrap(),
        },
        BundleOp::TransferAsset {
            asset_id: gold.asset_id,
            to: bkp.address(),
            units: 5,
        },
    ];
    let (bs, b_pk, ops_raw, bad_bid, bad_sig) = sign_bundle(
        &alice_seed,
        &ops,
        Amount::from_credits(1).unwrap(),
        fee,
        [6u8; 16],
    )
    .unwrap();
    let (rev_resp, rev_mut) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::ExecuteBundle {
            batch_id: bad_bid,
            sender: bs,
            sender_pubkey: b_pk,
            ops_bytes: ops_raw,
            max_xcr_debit: Amount::from_credits(1).unwrap(),
            fee,
            salt: [6u8; 16],
            sig65: bad_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(!rev_mut);
    assert!(matches!(
        rev_resp,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));

    // Valid Post-Condition Guard commits all ops atomically:
    let (bs2, b_pk2, ops_raw2, ok_bid, ok_sig) = sign_bundle(
        &alice_seed,
        &ops,
        Amount::from_credits(3).unwrap(),
        fee,
        [7u8; 16],
    )
    .unwrap();
    let (_, ok_mut) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::ExecuteBundle {
            batch_id: ok_bid,
            sender: bs2,
            sender_pubkey: b_pk2,
            ops_bytes: ops_raw2,
            max_xcr_debit: Amount::from_credits(3).unwrap(),
            fee,
            salt: [7u8; 16],
            sig65: ok_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(ok_mut);

    // 4. 1-of-1 Deed + Zero-PII Endorsement + 1-RTT Revoke:
    let chash = domain_hash("DEED", &[b"Hardware Credchip #0001"]);
    let (ais, apk, art_id, asig) = sign_deed_issue(
        &alice_seed,
        &bkp.address(),
        "CREDCHIP-GEN1",
        "Unit #0001",
        chash,
        fee,
        [8u8; 16],
    )
    .unwrap();
    let (_, ma) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: false,
            tx_id: art_id,
            deed_id: art_id,
            actor: ais,
            actor_pubkey: apk,
            recipient: bkp.address(),
            collection: "CREDCHIP-GEN1".to_owned(),
            title: "Unit #0001".to_owned(),
            content_hash: chash,
            fee,
            salt: [8u8; 16],
            sig65: asig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(ma);

    let comm = compute_claim_commitment("AML-CLEAN-2027", &[9u8; 16]);
    let (att, att_pk, att_id, att_sig) = sign_endorsement_issue(
        &alice_seed,
        &bkp.address(),
        "ISO-CLEAN-V1",
        comm,
        1_900_000_000,
        fee,
        [9u8; 16],
    )
    .unwrap();
    let (_, matt) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::IssueOrRevokeEndorsement {
            is_revoke: false,
            tx_id: att_id,
            endorsement_id: att_id,
            endorser: att,
            endorser_pubkey: att_pk,
            subject: bkp.address(),
            schema: "ISO-CLEAN-V1".to_owned(),
            claim_commitment: comm,
            expiry_unix: 1_900_000_000,
            fee,
            salt: [9u8; 16],
            sig65: att_sig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(matt);
    let (ratt, rpk, rtx, rsig) = sign_endorsement_revoke(&alice_seed, &att_id);
    let (_, mrev) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::IssueOrRevokeEndorsement {
            is_revoke: true,
            tx_id: rtx,
            endorsement_id: att_id,
            endorser: ratt,
            endorser_pubkey: rpk,
            subject: Address::default(),
            schema: String::new(),
            claim_commitment: Hash32::ZERO,
            expiry_unix: 0,
            fee: Amount::ZERO,
            salt: [0u8; 16],
            sig65: rsig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(mrev && ledger.endorsements[&att_id].revoked);

    // 5. Poll delegation, a poll and a vote, then a deposit filter against dust:
    let (del, del_pk, dtx, dsig) = sign_poll_delegate(&bob_seed, &akp.address(), [10u8; 16]);
    let (_, mdel) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::PollAction {
            kind: 1,
            tx_id: dtx,
            actor: del,
            actor_pubkey: del_pk,
            target_id: Hash32(akp.address().0),
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice: 0,
            salt: [10u8; 16],
            sig65: dsig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(mdel);

    let (pr, pr_pk, pid, psig) = sign_poll_create(
        &alice_seed,
        "Tune Relay Floor",
        "min_relay_fee_bits",
        450,
        1_900_000_000,
        [11u8; 16],
    )
    .unwrap();
    let poll = NodeRpcRequest::PollAction {
        kind: 0,
        tx_id: pid,
        actor: pr,
        actor_pubkey: pr_pk,
        target_id: Hash32::ZERO,
        title: "Tune Relay Floor".to_owned(),
        param_key: "min_relay_fee_bits".to_owned(),
        param_value: 450,
        deadline_unix: 1_900_000_000,
        choice: 0,
        salt: [11u8; 16],
        sig65: psig,
    };
    // Mainnet has no polls: the same valid poll is refused and changes nothing.
    let mainnet_rules =
        *xcr_consensus::RuleSchedule::for_network(xcr_consensus::NetworkProfile::Mainnet)
            .rules_at(xcr_types::EpochId(0));
    let fees_before = unsettled_fees;
    let (main_resp, main_mut) = execute_exchange_and_polls_rpc_with_rules(
        &poll,
        &mut ledger,
        &mut unsettled_fees,
        &mainnet_rules,
    )
    .unwrap();
    assert!(!main_mut && !ledger.polls.contains_key(&pid));
    assert_eq!(unsettled_fees, fees_before);
    assert!(
        matches!(&main_resp, NodeRpcResponse::ContractReceipt { accepted: false, message, .. }
            if message.contains("polls are not part of this network"))
    );

    let (_, mp) = execute_exchange_and_polls_rpc(&poll, &mut ledger, &mut unsettled_fees).unwrap();
    assert!(mp);

    let (vt, vpk, vid, vsig) = sign_poll_vote(&alice_seed, &pid, 1).unwrap();
    let (_, mv) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::PollAction {
            kind: 2,
            tx_id: vid,
            actor: vt,
            actor_pubkey: vpk,
            target_id: pid,
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice: 1,
            salt: [0u8; 16],
            sig65: vsig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(mv);

    // Set DepositFilter on Bob (min_deposit = 1.00 XCR) and confirm 0.01 XCR dust is blocked!
    let (so, spk2, stx, ssig) = sign_deposit_filter(
        &bob_seed,
        Amount::from_credits(1).unwrap(),
        false,
        &[],
        [12u8; 16],
    )
    .unwrap();
    let (_, msh) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::SetDepositFilter {
            tx_id: stx,
            owner: so,
            owner_pubkey: spk2,
            min_deposit: Amount::from_credits(1).unwrap(),
            strict_allowlist_only: false,
            allowlist: Vec::new(),
            salt: [12u8; 16],
            sig65: ssig,
        },
        &mut ledger,
        &mut unsettled_fees,
    )
    .unwrap();
    assert!(msh);
    assert!(
        ledger
            .check_deposit_filter_allowed(
                &akp.address(),
                &bkp.address(),
                Amount::from_chips(1).unwrap()
            )
            .is_err()
    );

    // Verify exact mathematical XCR supply conservation across all exchange and poll contracts
    // (70% worker + 15% SecurityEndurancePool + 15% burned across 11 base-fee txs + 1 handle reg):
    let endurance_bits = 11 * (FeeSplit::compute(fee).endurance_deposit.bits() as u128)
        + (FeeSplit::compute(hfee).endurance_deposit.bits() as u128);
    let final_accounted = ledger.total_live_accounted_bits();
    assert_eq!(
        initial_accounted,
        final_accounted
            + (ledger.total_burned.bits() as u128)
            + (unsettled_fees as u128)
            + endurance_bits
    );

    // Verify crash-safe WAL replay reproduces identical state_merkle_root()!
    let root_before = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    let _ = fs::remove_dir_all(&dir);
}
