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

use xcr_contracts::checks::sign_check_cash;
use xcr_contracts::htlc_offers::{generate_htlc_secret, sign_htlc_lock};
use xcr_contracts::paychan::sign_paychan_open;

/// A closed channel is cleared from the ledger in time. The signed request that opened it
/// must not open it again afterwards: the payer's money would be locked a second time and
/// the old voucher could then pay it out a second time.
#[test]
fn a_closed_channel_cannot_be_reopened_by_sending_its_request_again() {
    let mut wal_path = std::env::temp_dir();
    wal_path.push(format!("xcr_paychan_replay_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&wal_path);
    let (alice_master, bob_master) = ([0xA7u8; 32], [0xB7u8; 32]);
    let alice_kp = xcr_contracts::keys::pocket_keypair(&alice_master);
    let bob_kp = xcr_contracts::keys::pocket_keypair(&bob_master);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: Amount::from_credits(60).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (kp, credits) in [(&alice_kp, 50), (&bob_kp, 10)] {
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(credits).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();
    }
    let mut offers = BTreeMap::new();
    let mut fees = 0i64;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let deposit = Amount::from_credits(5).unwrap();
    let (payer, payer_pk, cid, ch_sig) = sign_paychan_open(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        deposit,
        fee,
        now + 3600,
        [9u8; 16],
    );
    let open = NodeRpcRequest::OpenPayChannel {
        channel_id: cid,
        payer,
        payer_pubkey: payer_pk,
        payee: bob_kp.address(),
        deposit,
        fee,
        expiry_unix: now + 3600,
        salt: [9u8; 16],
        sig65: ch_sig,
    };
    let tick = PayChanVoucher::sign_tick(&crate::test_chain(), &alice_master, cid, deposit);
    let close = NodeRpcRequest::ClosePayChannel {
        channel_id: cid,
        cumulative_amount: tick.cumulative_amount,
        voucher_sig65: tick.signature_65,
    };
    let mut run = |req: &NodeRpcRequest, ledger: &mut PersistentLedger| {
        execute_contract_rpc(req, ledger, &mut offers, &mut fees).unwrap()
    };
    assert!(run(&open, &mut ledger).1);
    assert!(run(&close, &mut ledger).1);
    assert!(ledger.pay_channels[&cid].closed);
    let alice_after = ledger.pockets[&alice_kp.address()].state.balance;
    let bob_after = ledger.pockets[&bob_kp.address()].state.balance;
    assert_eq!(bob_after, Amount::from_credits(15).unwrap());

    // While the closed channel is still on record, the request is answered as done.
    assert!(!run(&open, &mut ledger).1);
    // Once it has been cleared away, the request is refused, and so is the voucher.
    ledger.prune_closed_contracts(now + 3_600 + 31 * 86_400, 3_600);
    assert!(!ledger.pay_channels.contains_key(&cid));
    let (answer, changed) = run(&open, &mut ledger);
    assert!(!changed);
    assert!(matches!(
        answer,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));
    assert!(!run(&close, &mut ledger).1);
    assert_eq!(
        ledger.pockets[&alice_kp.address()].state.balance,
        alice_after
    );
    assert_eq!(ledger.pockets[&bob_kp.address()].state.balance, bob_after);
    // The record of it survives a restart.
    drop(ledger);
    let mut reopened = PersistentLedger::open(&wal_path).unwrap();
    assert!(!run(&open, &mut reopened).1);
    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn htlc_paychan_check_and_swap_offer_end_to_end_wal_persistence() {
    let dir = env::temp_dir().join("xcr_contracts_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("test.wal");

    let alice_master = [0xA1; 32];
    let bob_master = [0xB2; 32];
    let alice_kp = xcr_contracts::keys::pocket_keypair(&alice_master);
    let bob_kp = xcr_contracts::keys::pocket_keypair(&bob_master);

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
    ledger
        .append(WalRecord::UpsertPocket {
            address: alice_kp.address(),
            public_key: alice_kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: bob_kp.address(),
            public_key: bob_kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();

    let mut offers = BTreeMap::new();
    let mut fees = 0i64;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. HTLC Lock + Preimage Claim:
    let (preimage, hashlock) = generate_htlc_secret(&[0x55; 32]);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (snd, snd_pk, eid, sig65) = sign_htlc_lock(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        Amount::from_credits(5).unwrap(),
        fee,
        &hashlock,
        now + 3600,
        [1u8; 16],
    );
    let (r1, m1) = execute_contract_rpc(
        &NodeRpcRequest::LockHtlc {
            escrow_id: eid,
            sender: snd,
            sender_pubkey: snd_pk,
            recipient: bob_kp.address(),
            amount: Amount::from_credits(5).unwrap(),
            fee,
            hashlock,
            expiry_unix: now + 3600,
            salt: [1u8; 16],
            sig65,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m1 && matches!(r1, NodeRpcResponse::ContractReceipt { accepted: true, .. }));

    let (r2, m2) = execute_contract_rpc(
        &NodeRpcRequest::ClaimHtlc {
            escrow_id: eid,
            preimage,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m2 && matches!(r2, NodeRpcResponse::ContractReceipt { accepted: true, .. }));
    assert_eq!(ledger.htlcs[&eid].revealed_preimage, Some(preimage));

    // 2. PayChan Open -> Off-Chain Tick -> Close (settles 1.25 XCR, refunds 3.75 XCR):
    let (payer, payer_pk, cid, ch_sig) = sign_paychan_open(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        Amount::from_credits(5).unwrap(),
        fee,
        now + 3600,
        [2u8; 16],
    );
    let (_, m3) = execute_contract_rpc(
        &NodeRpcRequest::OpenPayChannel {
            channel_id: cid,
            payer,
            payer_pubkey: payer_pk,
            payee: bob_kp.address(),
            deposit: Amount::from_credits(5).unwrap(),
            fee,
            expiry_unix: now + 3600,
            salt: [2u8; 16],
            sig65: ch_sig,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m3);
    let tick = PayChanVoucher::sign_tick(
        &crate::test_chain(),
        &alice_master,
        cid,
        Amount::from_chips(125).unwrap(),
    );
    let (_, m4) = execute_contract_rpc(
        &NodeRpcRequest::ClosePayChannel {
            channel_id: cid,
            cumulative_amount: tick.cumulative_amount,
            voucher_sig65: tick.signature_65,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m4);

    // 3. Up-To-Max Digital Check (max 10 XCR, cashed for 3.50 XCR):
    let chk = DigitalCheck::issue(
        &crate::test_chain(),
        &alice_master,
        bob_kp.address(),
        Amount::from_credits(10).unwrap(),
        now + 3600,
        [3u8; 16],
    )
    .unwrap();
    let (b_pk, b_sig) = sign_check_cash(
        &crate::test_chain(),
        &bob_master,
        &chk,
        Amount::from_chips(350).unwrap(),
    )
    .unwrap();
    // A check, or a cash, signed for another run of this network is refused, and changes
    // nothing: the signatures cover the other genesis.
    let earlier_run = ChainDomain::new(crate::test_chain().chain_id, Hash32([0xEE; 32]));
    let old_chk = DigitalCheck::issue(
        &earlier_run,
        &alice_master,
        bob_kp.address(),
        Amount::from_credits(10).unwrap(),
        now + 3600,
        [4u8; 16],
    )
    .unwrap();
    let (old_pk, old_sig) = sign_check_cash(
        &earlier_run,
        &bob_master,
        &old_chk,
        Amount::from_chips(350).unwrap(),
    )
    .unwrap();
    let wrong_run_cash = sign_check_cash(
        &earlier_run,
        &bob_master,
        &chk,
        Amount::from_chips(350).unwrap(),
    )
    .unwrap();
    for (check, (pk, sig)) in [(&old_chk, (old_pk, old_sig)), (&chk, wrong_run_cash)] {
        let root = ledger.state_merkle_root();
        let (resp, mutated) = execute_contract_rpc(
            &NodeRpcRequest::CashOrCancelCheck {
                is_cancel: false,
                check_bytes: check.to_bytes().to_vec(),
                check_id: check.check_id,
                actor_pubkey: pk,
                actual_amount: Amount::from_chips(350).unwrap(),
                actor_sig65: sig,
            },
            &mut ledger,
            &mut offers,
            &mut fees,
        )
        .unwrap();
        assert!(!mutated, "{resp:?}");
        assert!(
            matches!(
                resp,
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                }
            ),
            "{resp:?}"
        );
        assert_eq!(ledger.state_merkle_root(), root);
    }

    let (_, m5) = execute_contract_rpc(
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey: b_pk,
            actual_amount: Amount::from_chips(350).unwrap(),
            actor_sig65: b_sig,
        },
        &mut ledger,
        &mut offers,
        &mut fees,
    )
    .unwrap();
    assert!(m5);

    // Verify crash-safe WAL replay reproduces identical state_merkle_root()!
    let root_before = ledger.state_merkle_root();
    drop(ledger);
    let reopened = PersistentLedger::open(&wal_path).unwrap();
    assert_eq!(reopened.state_merkle_root(), root_before);

    // 4. Expired HTLC rejects post-expiry ClaimHtlc and permits RefundHtlc:
    let mut reopened = reopened;
    let rules = crate::test_genesis_rules();
    let (exp_preimage, exp_hashlock) = generate_htlc_secret(&[0x77; 32]);
    let expiry = now + 60;
    let (snd2, snd_pk2, eid2, sig2) = sign_htlc_lock(
        &crate::test_chain(),
        &alice_master,
        &bob_kp.address(),
        Amount::from_credits(2).unwrap(),
        fee,
        &exp_hashlock,
        expiry,
        [9u8; 16],
    );
    let (lock_resp, locked) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::LockHtlc {
            escrow_id: eid2,
            sender: snd2,
            sender_pubkey: snd_pk2,
            recipient: bob_kp.address(),
            amount: Amount::from_credits(2).unwrap(),
            fee,
            hashlock: exp_hashlock,
            expiry_unix: expiry,
            salt: [9u8; 16],
            sig65: sig2,
        },
        &mut reopened,
        &mut offers,
        &mut fees,
        &rules,
        now,
    )
    .unwrap();
    assert!(
        locked
            && matches!(
                lock_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            )
    );

    let (late_claim, mutated_claim) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::ClaimHtlc {
            escrow_id: eid2,
            preimage: exp_preimage,
        },
        &mut reopened,
        &mut offers,
        &mut fees,
        &rules,
        expiry,
    )
    .unwrap();
    assert!(
        !mutated_claim
            && matches!(
                late_claim,
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                }
            )
    );

    let (refund_resp, mutated_refund) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::RefundHtlc { escrow_id: eid2 },
        &mut reopened,
        &mut offers,
        &mut fees,
        &rules,
        expiry,
    )
    .unwrap();
    assert!(
        mutated_refund
            && matches!(
                refund_resp,
                NodeRpcResponse::ContractReceipt { accepted: true, .. }
            )
    );

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

/// Cashing a cheque to a payee with no Pocket is one record: it takes the drawer's money,
/// opens the payee's Pocket holding the amount (with the protocol's default limit) and
/// nothing else. There is no second record that could be refused after the first was written.
#[test]
fn cashing_a_cheque_opens_the_payees_pocket_in_the_same_record() {
    let dir = env::temp_dir().join(format!("xcr_cheque_one_record_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (drawer_master, payee_master) = ([0xC1u8; 32], [0xC2u8; 32]);
    let drawer = xcr_contracts::keys::pocket_keypair(&drawer_master);
    let payee = xcr_contracts::keys::pocket_keypair(&payee_master).address();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: drawer.address(),
            public_key: drawer.public_key(),
            state: PocketState::new(
                Amount::from_credits(50).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        })
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let amount = Amount::from_credits(4).unwrap();
    let chk = DigitalCheck::issue(
        &crate::test_chain(),
        &drawer_master,
        payee,
        Amount::from_credits(10).unwrap(),
        now + 3_600,
        [9u8; 16],
    )
    .unwrap();
    let (pk, sig) = sign_check_cash(&crate::test_chain(), &payee_master, &chk, amount).unwrap();
    let records_before = ledger.record_count();
    let (resp, mutated) = execute_contract_rpc(
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey: pk,
            actual_amount: amount,
            actor_sig65: sig,
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut 0,
    )
    .unwrap();
    assert!(mutated, "{resp:?}");
    assert_eq!(ledger.record_count(), records_before + 1);
    let opened = &ledger.pockets[&payee].state;
    assert_eq!(opened.balance, amount);
    assert_eq!(opened.daily_limit, xcr_types::DEFAULT_POCKET_DAILY_LIMIT);
    // And the log replays to the same ledger.
    let root = ledger.state_merkle_root();
    drop(ledger);
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    assert_eq!(ledger.state_merkle_root(), root);
    assert_eq!(ledger.pockets[&payee].state.balance, amount);
    let _ = fs::remove_dir_all(dir);
}

/// Mainnet's offer book refuses swaps that need the unaudited EVM swap contract and lists
/// Bitcoin and Lightning swaps; a practice network lists both.
/// Proves CLAIM-SWAP-02.
#[test]
fn mainnet_refuses_evm_swap_offers_until_the_contract_is_audited() {
    let mut wal_path = std::env::temp_dir();
    wal_path.push(format!("xcr_evm_offer_gate_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&wal_path);
    let mut ledger = PersistentLedger::open(&wal_path).unwrap();
    let rules = crate::test_genesis_rules();
    let now = 1_900_000_000;
    let (_, hashlock) = generate_htlc_secret(&[0x5A; 32]);
    for (network, asset, listed) in [
        (xcr_consensus::NetworkProfile::Mainnet, "ETH", false),
        (xcr_consensus::NetworkProfile::Mainnet, "USDC-BASE", false),
        (xcr_consensus::NetworkProfile::Mainnet, "BTC-LN", true),
        (xcr_consensus::NetworkProfile::TestnetBeta, "ETH", true),
    ] {
        let chain = network.chain_domain();
        let offer = xcr_contracts::htlc_offers::AtomicSwapOffer::sign_new(
            &chain,
            &[0x33; 32],
            Amount::from_credits(10).unwrap(),
            asset,
            "1",
            hashlock,
            3_600,
            now + 3_600,
        )
        .unwrap();
        let mut offers = BTreeMap::new();
        let mut fees = 0i64;
        let (resp, _) = execute_contract_rpc_at(
            &chain,
            &NodeRpcRequest::PostSwapOffer {
                offer_bytes: offer.to_bytes(),
            },
            &mut ledger,
            &mut offers,
            &mut fees,
            &rules,
            now,
        )
        .unwrap();
        let NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } = resp
        else {
            panic!("a receipt");
        };
        assert_eq!(accepted, listed, "{network:?} {asset}: {message}");
        assert_eq!(offers.len(), usize::from(listed), "{network:?} {asset}");
        if !listed {
            assert!(message.contains("independent audit"), "{message}");
        }
    }
    let _ = std::fs::remove_file(&wal_path);
}
