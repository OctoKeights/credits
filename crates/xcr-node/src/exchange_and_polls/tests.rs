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
use xcr_contracts::deeds_and_endorsements::{
    compute_claim_commitment, sign_deed_issue, sign_endorsement_issue, sign_endorsement_revoke,
};
use xcr_contracts::lanes_and_bundles::{sign_bundle, sign_parallel_lane_pay};
use xcr_contracts::onchain_names::sign_handle_register;
use xcr_contracts::order_book::{sign_converting_payment, sign_token_fee_transfer};
use xcr_contracts::polls_and_deposit_filter::{
    sign_deposit_filter, sign_poll_create, sign_poll_delegate, sign_poll_vote,
};
use xcr_contracts::tokens::TokenIssue;
use xcr_crypto::domain_hash;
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

    let akp = xcr_contracts::keys::pocket_keypair(&alice_seed);
    let bkp = xcr_contracts::keys::pocket_keypair(&bob_seed);
    let zkp = xcr_contracts::keys::pocket_keypair(&zero_xcr_user);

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
    let gold = TokenIssue::sign_new(
        &crate::test_chain(),
        &alice_seed,
        "GOLD",
        1_000,
        0,
        fee,
        [1u8; 16],
    )
    .unwrap();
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
    let (snd, spk, xid, xsig) = xcr_contracts::tokens::sign_token_send(
        &crate::test_chain(),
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
        &crate::test_chain(),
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
        &crate::test_chain(),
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
        &crate::test_chain(),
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
    let (hname, howner, hpk, hfee, htx, hsig) = sign_handle_register(
        &crate::test_chain(),
        &alice_seed,
        "@Alice.xcr",
        "address/private:test",
    )
    .unwrap();
    let (_, m6) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id: htx,
            normalized_name: hname,
            actor: howner,
            actor_pubkey: hpk,
            target_owner: howner,
            stealth_uri: "address/private:test".to_owned(),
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
            &crate::test_chain(),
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
        &crate::test_chain(),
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
        &crate::test_chain(),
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
        &crate::test_chain(),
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
        &crate::test_chain(),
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
    let (ratt, rpk, rtx, rsig) =
        sign_endorsement_revoke(&crate::test_chain(), &alice_seed, &att_id);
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
    let (del, del_pk, dtx, dsig) =
        sign_poll_delegate(&crate::test_chain(), &bob_seed, &akp.address(), [10u8; 16]);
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
        &crate::test_chain(),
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
        &crate::test_chain(),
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

    let (vt, vpk, vid, vsig) = sign_poll_vote(&crate::test_chain(), &alice_seed, &pid, 1).unwrap();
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
        &crate::test_chain(),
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

    // Verify exact mathematical XCR supply conservation across all exchange and poll contracts:
    // each fee is burned in part at once and the rest waits, unsettled, for the seal.
    let final_accounted = ledger.total_live_accounted_bits();
    assert_eq!(
        initial_accounted,
        final_accounted + (ledger.total_burned.bits() as u128) + (unsettled_fees as u128)
    );

    // Verify crash-safe WAL replay reproduces identical state_merkle_root()!
    let root_before = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------------
// Payment lanes: the last sequence number, not-before payments, lane advance
// ------------------------------------------------------------------------

const LANE_ALICE_SEED: [u8; 32] = [0xA7; 32];
const LANE_BOB_SEED: [u8; 32] = [0xB8; 32];

/// A ledger with Alice and Bob holding 50 XCR each, and its folder.
fn lane_ledger(name: &str) -> (PersistentLedger, std::path::PathBuf) {
    let dir = env::temp_dir().join(format!("xcr_lane_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("lanes.wal")).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: Amount::from_credits(100).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for seed in [LANE_ALICE_SEED, LANE_BOB_SEED] {
        let kp = xcr_contracts::keys::pocket_keypair(&seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
    }
    (ledger, dir)
}

fn lane_addr(seed: &[u8; 32]) -> Address {
    xcr_contracts::keys::pocket_keypair(seed).address()
}

fn lane_balance(ledger: &PersistentLedger, seed: &[u8; 32]) -> Amount {
    ledger.pockets[&lane_addr(seed)].state.balance
}

/// Runs `req` at seal time `now_unix`: `(accepted, changed anything, message)`.
fn run_lane_op(
    ledger: &mut PersistentLedger,
    fees: &mut i64,
    req: &NodeRpcRequest,
    now_unix: u64,
) -> (bool, bool, String) {
    let (resp, mutated) = execute_exchange_and_polls_rpc_at(
        &crate::test_chain(),
        req,
        ledger,
        fees,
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

/// Alice's lane payment to Bob signed the first way.
fn lane_pay_v1(lane_id: u32, lane_seq: u64, amount: Amount) -> NodeRpcRequest {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let recipient = lane_addr(&LANE_BOB_SEED);
    let (sender, sender_pubkey, tx_id, sig65) = sign_parallel_lane_pay(
        &crate::test_chain(),
        &LANE_ALICE_SEED,
        &recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
    )
    .unwrap();
    NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        sig65,
    }
}

/// Alice's lane payment to Bob that no seal runs before `not_before_unix`.
fn lane_pay_v2(
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    not_before_unix: u64,
) -> NodeRpcRequest {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let recipient = lane_addr(&LANE_BOB_SEED);
    let (sender, sender_pubkey, tx_id, sig65) =
        xcr_contracts::lanes_and_bundles::sign_parallel_lane_pay_v2(
            &crate::test_chain(),
            &LANE_ALICE_SEED,
            &recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            not_before_unix,
        )
        .unwrap();
    NodeRpcRequest::ParallelLanePayV2 {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        not_before_unix,
        sig65,
    }
}

fn lane_advance(seed: &[u8; 32], lane_id: u32, new_seq: u64) -> NodeRpcRequest {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, sig65) =
        xcr_contracts::lanes_and_bundles::sign_lane_advance(
            &crate::test_chain(),
            seed,
            lane_id,
            new_seq,
            fee,
        )
        .unwrap();
    NodeRpcRequest::LaneAdvance {
        tx_id,
        sender,
        sender_pubkey,
        lane_id,
        new_seq,
        fee,
        sig65,
    }
}

fn op_id(req: &NodeRpcRequest) -> Hash32 {
    match req {
        NodeRpcRequest::ParallelLanePay { tx_id, .. }
        | NodeRpcRequest::ParallelLanePayV2 { tx_id, .. }
        | NodeRpcRequest::LaneAdvance { tx_id, .. } => *tx_id,
        other => panic!("not a lane operation: {other:?}"),
    }
}

/// A lane whose next number is the last one a `u64` holds refuses a payment: the number after
/// it does not exist. Nothing panics, nothing wraps to zero, nothing is written.
#[test]
fn a_lane_at_its_last_sequence_number_refuses_a_payment() {
    let (mut ledger, dir) = lane_ledger("overflow");
    let mut fees = 0i64;
    let alice = lane_addr(&LANE_ALICE_SEED);
    // No request can bring a lane here (an advance stops at 2^62), so the record is written
    // directly.
    ledger
        .append(WalRecord::UpsertLaneOrBundle {
            tx_id: Hash32::from_bytes([0xEE; 32]),
            lane_update: Some((alice, 3, u64::MAX)),
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    let root = ledger.state_merkle_root();
    let pay = lane_pay_v1(3, u64::MAX, Amount::from_credits(1).unwrap());
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &pay, 1_000);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("no sequence numbers left"), "{message}");
    assert_eq!(ledger.lane_nonces[&(alice, 3)], u64::MAX);
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(fees, 0);
    assert!(!ledger.spent_nullifiers.contains(&op_id(&pay)));
    let _ = fs::remove_dir_all(&dir);
}

/// A payment signed with an earliest time is refused, with the reason, by a seal dated before
/// that time, and nothing is written: its id is not spent. The same payment is accepted by the
/// first seal dated at or after the time, and then never again. Payments signed the first way
/// are untouched.
#[test]
fn a_not_before_payment_is_refused_early_and_accepted_later() {
    let (mut ledger, dir) = lane_ledger("not_before");
    let mut fees = 0i64;
    let one = Amount::from_credits(1).unwrap();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let pay = lane_pay_v2(5, 0, one, 2_000);
    let root = ledger.state_merkle_root();

    for early in [0, 1_999] {
        let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &pay, early);
        assert!(!accepted && !mutated, "{message}");
        assert!(message.contains("can't be made yet"), "{message}");
        assert!(message.contains("2000"), "{message}");
    }
    assert!(!ledger.spent_nullifiers.contains(&op_id(&pay)));
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(fees, 0);
    assert_eq!(
        lane_balance(&ledger, &LANE_BOB_SEED),
        Amount::from_credits(50).unwrap()
    );

    // The first way of signing still works, on its own lane, at any time.
    let v1 = lane_pay_v1(6, 0, one);
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &v1, 0);
    assert!(accepted && mutated, "{message}");

    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &pay, 2_000);
    assert!(accepted && mutated, "{message}");
    assert!(ledger.spent_nullifiers.contains(&op_id(&pay)));
    assert_eq!(ledger.lane_nonces[&(lane_addr(&LANE_ALICE_SEED), 5)], 1);
    assert_eq!(
        lane_balance(&ledger, &LANE_BOB_SEED),
        Amount::from_credits(52).unwrap()
    );
    assert_eq!(
        lane_balance(&ledger, &LANE_ALICE_SEED),
        Amount::from_bits(Amount::from_credits(48).unwrap().bits() - 2 * fee.bits())
    );

    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &pay, 9_000);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("already settled"), "{message}");

    // A payment whose time has come still waits for its turn on the lane.
    let skipped = lane_pay_v2(5, 2, one, 0);
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &skipped, 9_000);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("lane sequence"), "{message}");

    let root = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(dir.join("lanes.wal")).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    let _ = fs::remove_dir_all(&dir);
}

/// The earliest time is part of what is signed, and the two ways of signing never stand in
/// for each other.
#[test]
fn a_not_before_payment_with_a_wrong_digest_or_signature_is_refused() {
    let (mut ledger, dir) = lane_ledger("v2_forged");
    let mut fees = 0i64;
    let one = Amount::from_credits(1).unwrap();
    let root = ledger.state_merkle_root();
    let good = lane_pay_v2(5, 0, one, 2_000);
    let NodeRpcRequest::ParallelLanePayV2 {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        not_before_unix,
        sig65,
    } = good.clone()
    else {
        unreachable!()
    };
    let rebuilt =
        |tx_id, not_before_unix, amount, sender_pubkey, sig65| NodeRpcRequest::ParallelLanePayV2 {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            not_before_unix,
            sig65,
        };
    let bob = xcr_contracts::keys::pocket_keypair(&LANE_BOB_SEED);
    let mut bad_sig = sig65.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 1;
    let earlier_id = xcr_contracts::lanes_and_bundles::parallel_lane_pay_v2_digest(
        &crate::test_chain(),
        &sender,
        &recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        0,
    );
    let NodeRpcRequest::ParallelLanePay {
        tx_id: v1_id,
        sig65: v1_sig,
        ..
    } = lane_pay_v1(5, 0, one)
    else {
        unreachable!()
    };
    let forged = [
        // The time moved earlier under the same id, and under the id it would then have.
        rebuilt(tx_id, 0, amount, sender_pubkey, sig65.clone()),
        rebuilt(earlier_id, 0, amount, sender_pubkey, sig65.clone()),
        // More money under the same signature.
        rebuilt(
            tx_id,
            not_before_unix,
            Amount::from_credits(2).unwrap(),
            sender_pubkey,
            sig65.clone(),
        ),
        // A damaged signature, and someone else's key.
        rebuilt(tx_id, not_before_unix, amount, sender_pubkey, bad_sig),
        rebuilt(
            tx_id,
            not_before_unix,
            amount,
            bob.public_key(),
            sig65.clone(),
        ),
        // A payment signed the first way, presented as the second way.
        rebuilt(v1_id, 0, amount, sender_pubkey, v1_sig),
        // A payment signed the second way, presented as the first way: it would lose its
        // earliest time.
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            sig65: sig65.clone(),
        },
    ];
    for (i, req) in forged.iter().enumerate() {
        // Late enough that only the signature can be the reason.
        let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, req, 9_000);
        assert!(!accepted && !mutated, "forged request {i}: {message}");
        assert!(message.contains("sequence or signature"), "{i}: {message}");
    }
    assert_eq!(ledger.state_merkle_root(), root);
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &good, 9_000);
    assert!(accepted && mutated, "{message}");
    let _ = fs::remove_dir_all(&dir);
}

/// Moving a lane forward cancels every payment signed on it below the new number, charges the
/// owner the fee, can only go forward, cannot be replayed and takes the owner's own signature.
#[test]
fn a_lane_advance_cancels_lower_payments_and_cannot_go_back_or_be_replayed() {
    let (mut ledger, dir) = lane_ledger("advance");
    let mut fees = 0i64;
    let alice = lane_addr(&LANE_ALICE_SEED);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let initial_accounted = ledger.total_live_accounted_bits();

    // A subscription of three payments, one every 100 seconds from 1000.
    let schedule = xcr_sdk::presign_subscription_schedule(
        &crate::test_chain(),
        &LANE_ALICE_SEED,
        &xcr_sdk::SubscriptionTerms {
            recipient: lane_addr(&LANE_BOB_SEED),
            lane_id: 7,
            first_lane_seq: 0,
            amount: Amount::from_credits(2).unwrap(),
            fee,
            first_not_before_unix: 1_000,
            interval_secs: 100,
            count: 3,
        },
    )
    .unwrap();
    let payments: Vec<NodeRpcRequest> = schedule
        .payments
        .iter()
        .map(|p| NodeRpcRequest::ParallelLanePayV2 {
            tx_id: p.transfer.signing_digest(&crate::test_chain()),
            sender: p.transfer.sender,
            sender_pubkey: p.pubkey,
            recipient: p.transfer.recipient,
            lane_id: p.transfer.lane_id,
            lane_seq: p.transfer.lane_seq,
            amount: p.transfer.amount,
            fee: p.transfer.fee,
            not_before_unix: p.transfer.not_before_unix,
            sig65: p.sig.clone(),
        })
        .collect();
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &payments[0], 1_000);
    assert!(accepted && mutated, "{message}");

    // Someone else cannot move Alice's lane: with their own signature the id is for their
    // lane, and with Alice's address the signature is not hers.
    let NodeRpcRequest::LaneAdvance {
        tx_id,
        sender_pubkey,
        sig65,
        ..
    } = lane_advance(&LANE_BOB_SEED, 7, 3)
    else {
        unreachable!()
    };
    let stolen = NodeRpcRequest::LaneAdvance {
        tx_id,
        sender: alice,
        sender_pubkey,
        lane_id: 7,
        new_seq: 3,
        fee,
        sig65,
    };
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &stolen, 1_050);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("signature"), "{message}");

    // A changed number or fee under Alice's signature is refused too.
    let cancel_seq = schedule.cancel_seq().unwrap();
    assert_eq!(cancel_seq, 3);
    let advance = lane_advance(&LANE_ALICE_SEED, 7, cancel_seq);
    let mut tampered = advance.clone();
    if let NodeRpcRequest::LaneAdvance { new_seq, .. } = &mut tampered {
        *new_seq = 2;
    }
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &tampered, 1_050);
    assert!(!accepted && !mutated, "{message}");

    let alice_before = lane_balance(&ledger, &LANE_ALICE_SEED);
    let fees_before = fees;
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &advance, 1_050);
    assert!(accepted && mutated, "{message}");
    assert_eq!(ledger.lane_nonces[&(alice, 7)], 3);
    assert!(ledger.spent_nullifiers.contains(&op_id(&advance)));
    // It costs exactly the fee, taken from the owner.
    assert_eq!(
        lane_balance(&ledger, &LANE_ALICE_SEED),
        alice_before.checked_sub(fee).unwrap()
    );
    assert_eq!(
        fees - fees_before,
        xcr_types::FeeSplit::compute(fee).unburned().bits() as i64
    );

    // The two payments below the new number can never be made, however late it is.
    let bob_before = lane_balance(&ledger, &LANE_BOB_SEED);
    for cancelled in &payments[1..] {
        let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, cancelled, 9_000);
        assert!(!accepted && !mutated, "{message}");
        assert!(message.contains("lane sequence"), "{message}");
    }
    assert_eq!(lane_balance(&ledger, &LANE_BOB_SEED), bob_before);

    // The same advance again changes nothing, and a lane never moves back or stays put.
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &advance, 1_060);
    assert!(!accepted && !mutated, "{message}");
    for not_forward in [1, 2, 3] {
        // A fee of one bit more, so the request to stay at 3 is not the one that already ran.
        let more = Amount::from_bits(fee.bits() + 1);
        let (sender, sender_pubkey, tx_id, sig65) =
            xcr_contracts::lanes_and_bundles::sign_lane_advance(
                &crate::test_chain(),
                &LANE_ALICE_SEED,
                7,
                not_forward,
                more,
            )
            .unwrap();
        let back = NodeRpcRequest::LaneAdvance {
            tx_id,
            sender,
            sender_pubkey,
            lane_id: 7,
            new_seq: not_forward,
            fee: more,
            sig65,
        };
        let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &back, 1_060);
        assert!(!accepted && !mutated, "{message}");
        assert!(message.contains("only move forward"), "{message}");
    }
    assert_eq!(ledger.lane_nonces[&(alice, 7)], 3);

    // A lane that does not exist, and an owner who cannot pay the fee.
    let (.., message) = run_lane_op(
        &mut ledger,
        &mut fees,
        &{
            let (sender, sender_pubkey, _, _) =
                xcr_contracts::lanes_and_bundles::sign_lane_advance(
                    &crate::test_chain(),
                    &LANE_ALICE_SEED,
                    7,
                    9,
                    fee,
                )
                .unwrap();
            let tx_id = xcr_contracts::lanes_and_bundles::lane_advance_digest(
                &crate::test_chain(),
                &sender,
                0,
                9,
                fee,
            );
            let mut kp = xcr_contracts::keys::pocket_keypair(&LANE_ALICE_SEED);
            NodeRpcRequest::LaneAdvance {
                tx_id,
                sender,
                sender_pubkey,
                lane_id: 0,
                new_seq: 9,
                fee,
                sig65: xcr_contracts::keys::sign_self_contained(&mut kp, tx_id.as_bytes()),
            }
        },
        1_060,
    );
    assert!(message.contains("doesn't exist"), "{message}");
    let broke = lane_advance(&[0xD9; 32], 7, 4);
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &broke, 1_060);
    assert!(!accepted && !mutated, "{message}");
    assert!(message.contains("Pocket not found"), "{message}");

    // The lane goes on from the new number.
    let next = lane_pay_v2(7, 3, Amount::from_credits(1).unwrap(), 0);
    let (accepted, mutated, message) = run_lane_op(&mut ledger, &mut fees, &next, 1_070);
    assert!(accepted && mutated, "{message}");

    // Three fees were paid (two payments and the advance) and no money was made or lost.
    assert_eq!(
        initial_accounted,
        ledger.total_live_accounted_bits() + (ledger.total_burned.bits() as u128) + (fees as u128)
    );

    // Replaying the log gives the same state, and so does a compacted log.
    let root = ledger.state_merkle_root();
    drop(ledger);
    let mut reopened = PersistentLedger::open(dir.join("lanes.wal")).unwrap();
    assert_eq!(reopened.state_merkle_root(), root);
    assert_eq!(reopened.lane_nonces[&(alice, 7)], 4);
    reopened.compact_checkpoint().unwrap();
    drop(reopened);
    let compacted = PersistentLedger::open(dir.join("lanes.wal")).unwrap();
    assert_eq!(compacted.state_merkle_root(), root);
    // The cancelled payments and the advance stay refused after compaction.
    let mut compacted = compacted;
    for dead in payments[1..].iter().chain([&advance]) {
        let (accepted, mutated, message) = run_lane_op(&mut compacted, &mut fees, dead, 9_000);
        assert!(!accepted && !mutated, "{message}");
    }
    let _ = fs::remove_dir_all(&dir);
}
