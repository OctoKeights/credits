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

//! Closing a payment channel with a sub-bit voucher, beside the whole-bit close.

use super::*;
use std::path::PathBuf;

use xcr_contracts::paychan::{
    PICO_PER_BIT, paychan_reclaim_opens_at, sign_paychan_open, sign_paychan_reclaim,
};
use xcr_types::Address;

const ALICE: [u8; 32] = [0xA7; 32];
const BOB: [u8; 32] = [0xB7; 32];
const MALLORY: [u8; 32] = [0x3E; 32];
const T0: u64 = 1_900_000_000;
const EXPIRY: u64 = T0 + 3_600;
/// The channel's deposit: 5 XCR, in bits.
const DEPOSIT_BITS: u64 = 5_000_000;

fn bits(n: u64) -> Amount {
    Amount::from_bits(n)
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_contracts::keys::pocket_keypair(seed).address()
}

fn balance(l: &PersistentLedger, seed: &[u8; 32]) -> u64 {
    l.pockets[&addr(seed)].state.balance.bits()
}

/// Runs `req` at seal time `now`: `(accepted, message, changed the ledger)`.
fn run(l: &mut PersistentLedger, req: &NodeRpcRequest, now: u64) -> (bool, String, bool) {
    let (resp, mutated) = execute_contract_rpc_at(
        &crate::test_chain(),
        req,
        l,
        &mut BTreeMap::new(),
        &mut 0i64,
        &crate::test_genesis_rules(),
        now,
    )
    .unwrap();
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, message, mutated),
        other => panic!("unexpected {other:?}"),
    }
}

/// A ledger where Alice (50 XCR) has opened a 5 XCR channel to Bob (10 XCR) until [`EXPIRY`].
/// Returns the ledger, its log's path, the channel id and Alice's balance after opening.
fn open_channel(name: &str) -> (PersistentLedger, PathBuf, Hash32, u64) {
    let dir = std::env::temp_dir().join(format!("xcr_subbit_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("credit.wal");
    let mut ledger = PersistentLedger::open(&path).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: xcr_types::EpochId(1),
            minted_emission: Amount::from_credits(70).unwrap(),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (seed, credits) in [(ALICE, 50), (BOB, 10), (MALLORY, 10)] {
        let kp = xcr_contracts::keys::pocket_keypair(&seed);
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
    let fee = bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, channel_id, sig65) = sign_paychan_open(
        &crate::test_chain(),
        &ALICE,
        &addr(&BOB),
        bits(DEPOSIT_BITS),
        fee,
        EXPIRY,
        [9u8; 16],
    );
    let open = NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer,
        payer_pubkey,
        payee: addr(&BOB),
        deposit: bits(DEPOSIT_BITS),
        fee,
        expiry_unix: EXPIRY,
        salt: [9u8; 16],
        sig65,
    };
    let (ok, msg, mutated) = run(&mut ledger, &open, T0);
    assert!(ok && mutated, "{msg}");
    let alice = balance(&ledger, &ALICE);
    assert_eq!(alice, 50_000_000 - DEPOSIT_BITS - MIN_BASE_FEE_BITS);
    (ledger, path, channel_id, alice)
}

/// A close with a sub-bit voucher for `pico` pico-XCR in all, signed by `signer`.
fn sub_bit_close(signer: &[u8; 32], channel_id: Hash32, pico: u128) -> NodeRpcRequest {
    let v = SubBitPayChanVoucher::sign_subbit_tick(&crate::test_chain(), signer, channel_id, pico);
    NodeRpcRequest::ClosePayChannelSubBit {
        channel_id,
        cumulative_pico_xcr_le: v.cumulative_pico_xcr.to_le_bytes(),
        voucher_sig: v.signature,
    }
}

fn whole_bit_close(signer: &[u8; 32], channel_id: Hash32, amount_bits: u64) -> NodeRpcRequest {
    let v = PayChanVoucher::sign_tick(&crate::test_chain(), signer, channel_id, bits(amount_bits));
    NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount: v.cumulative_amount,
        voucher_sig65: v.signature_65,
    }
}

fn reclaim(signer: &[u8; 32], channel_id: Hash32) -> NodeRpcRequest {
    NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        sig65: sign_paychan_reclaim(&crate::test_chain(), signer, &channel_id),
    }
}

/// Pockets, the channel's deposit and burned fees together: a close never changes the sum.
fn accounted(l: &PersistentLedger) -> u128 {
    l.total_live_accounted_bits() + l.total_burned.bits() as u128
}

/// Proves CLAIM-SAFE-13.
/// At the channel's expiry one close pays the payee the voucher rounded down to whole bits and
/// returns everything else, the fraction of a bit included, to the payer.
#[test]
fn sub_bit_close_pays_the_rounded_down_amount_and_returns_the_rest_to_the_payer() {
    let (mut l, _, cid, alice) = open_channel("round_down");
    let total = accounted(&l);
    // 1,234,567.890123 bits: the payee is owed 1,234,567 whole bits.
    let pico = 1_234_567 * PICO_PER_BIT + 890_123;
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, pico), EXPIRY);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 10_000_000 + 1_234_567);
    assert_eq!(balance(&l, &ALICE), alice + DEPOSIT_BITS - 1_234_567);
    let ch = &l.pay_channels[&cid];
    assert!(ch.closed && ch.deposit.is_zero());
    assert_eq!(ch.settled_amount, bits(1_234_567));
    assert_eq!(accounted(&l), total);

    // The voucher again: the channel is closed and nothing moves.
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, pico), EXPIRY + 1);
    assert!(ok && !mutated && msg.contains("already closed"), "{msg}");
    // Nor does a larger one.
    let (_, _, mutated) = run(
        &mut l,
        &sub_bit_close(&ALICE, cid, 3_000_000 * PICO_PER_BIT),
        EXPIRY + 1,
    );
    assert!(!mutated);
    assert_eq!(balance(&l, &BOB), 10_000_000 + 1_234_567);
    assert_eq!(accounted(&l), total);

    // Once the closed channel is cleared away, the voucher finds no channel.
    l.prune_closed_contracts(EXPIRY + 31 * 86_400, 3_600);
    assert!(!l.pay_channels.contains_key(&cid));
    let (ok, _, mutated) = run(
        &mut l,
        &sub_bit_close(&ALICE, cid, pico),
        EXPIRY + 32 * 86_400,
    );
    assert!(!ok && !mutated);
    assert_eq!(balance(&l, &BOB), 10_000_000 + 1_234_567);
}

/// Before expiry a sub-bit close settles like a whole-bit one: the payee is paid the whole bits
/// so far and the channel stays open with the rest. A later voucher pays only the difference,
/// and the payer gets the remainder when the channel closes at its expiry.
#[test]
fn sub_bit_close_before_expiry_settles_and_keeps_the_rest_in_the_channel() {
    let (mut l, _, cid, alice) = open_channel("partial");
    let total = accounted(&l);
    let first = 1_000_000 * PICO_PER_BIT + 999_999;
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, first), T0 + 10);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 11_000_000);
    assert_eq!(balance(&l, &ALICE), alice, "nothing back before expiry");
    let ch = l.pay_channels[&cid].clone();
    assert!(!ch.closed);
    assert_eq!(ch.deposit, bits(DEPOSIT_BITS - 1_000_000));
    assert_eq!(ch.settled_amount, bits(1_000_000));

    // The same voucher, and one worth the same number of whole bits, are stale now.
    for pico in [first, 1_000_000 * PICO_PER_BIT, 999_999 * PICO_PER_BIT] {
        let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, pico), T0 + 20);
        assert!(!ok && !mutated && msg.contains("stale"), "{msg}");
    }

    // A later voucher pays the difference between the two totals, not its whole amount.
    let second = 2_500_000 * PICO_PER_BIT + 1;
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, second), T0 + 30);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 12_500_000);

    // At expiry the same voucher pays nothing more, so it closes nothing (anyone could send
    // it to cut off a newer one). After the grace period the payer's signed reclaim returns
    // the rest.
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, second), EXPIRY);
    assert!(!ok && !mutated && msg.contains("stale"), "{msg}");
    let (ok, msg, mutated) = run(
        &mut l,
        &reclaim(&ALICE, cid),
        paychan_reclaim_opens_at(EXPIRY),
    );
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 12_500_000);
    assert_eq!(balance(&l, &ALICE), alice + DEPOSIT_BITS - 2_500_000);
    assert!(l.pay_channels[&cid].closed);
    assert_eq!(accounted(&l), total);
}

/// A voucher for more than the channel holds pays the payee everything the channel holds and
/// not one bit more: the payer's other money is never touched.
#[test]
fn a_sub_bit_voucher_above_the_deposit_is_capped_at_the_deposit() {
    let (mut l, _, cid, alice) = open_channel("capped");
    let total = accounted(&l);
    let over = 9_000_000 * PICO_PER_BIT + 5;
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, over), T0 + 10);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 10_000_000 + DEPOSIT_BITS);
    assert_eq!(balance(&l, &ALICE), alice);
    let ch = &l.pay_channels[&cid];
    assert!(ch.closed && ch.deposit.is_zero());
    assert_eq!(ch.settled_amount, bits(DEPOSIT_BITS));
    assert_eq!(accounted(&l), total);

    // After part of the channel has been paid out, the cap is still everything the channel
    // ever held: an oversized voucher pays only what is left.
    let (mut l, _, cid, alice) = open_channel("capped_after_partial");
    assert!(
        run(
            &mut l,
            &sub_bit_close(&ALICE, cid, 2_000_000 * PICO_PER_BIT),
            T0 + 1
        )
        .2
    );
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, u128::MAX), T0 + 2);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 10_000_000 + DEPOSIT_BITS);
    assert_eq!(balance(&l, &ALICE), alice);
    assert!(l.pay_channels[&cid].closed);
}

#[test]
fn a_forged_misplaced_or_worthless_sub_bit_voucher_is_refused() {
    let (mut l, _, cid, alice) = open_channel("refused");
    let root = l.state_merkle_root();
    let pico = 1_000_000 * PICO_PER_BIT;

    // Signed by someone who is not the payer: the payee, or a stranger.
    for seed in [BOB, MALLORY] {
        let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&seed, cid, pico), T0 + 1);
        assert!(!ok && !mutated && msg.contains("signature"), "{msg}");
    }

    // The payer's voucher with its total raised after signing.
    let v = SubBitPayChanVoucher::sign_subbit_tick(&crate::test_chain(), &ALICE, cid, pico);
    let raised = NodeRpcRequest::ClosePayChannelSubBit {
        channel_id: cid,
        cumulative_pico_xcr_le: (pico * 3).to_le_bytes(),
        voucher_sig: v.signature.clone(),
    };
    let (ok, msg, mutated) = run(&mut l, &raised, T0 + 1);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // The payer's voucher for another channel, presented for this one.
    let other = Hash32::from_bytes([0x55; 32]);
    let v = SubBitPayChanVoucher::sign_subbit_tick(&crate::test_chain(), &ALICE, other, pico);
    let moved = NodeRpcRequest::ClosePayChannelSubBit {
        channel_id: cid,
        cumulative_pico_xcr_le: pico.to_le_bytes(),
        voucher_sig: v.signature,
    };
    let (ok, msg, mutated) = run(&mut l, &moved, T0 + 1);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // The payer's whole-bit signature over 1,000,000 bits, presented as a sub-bit voucher for
    // 1,000,000 pico-XCR, and as one for 1,000,000 bits' worth: neither digest matches.
    let whole = PayChanVoucher::sign_tick(&crate::test_chain(), &ALICE, cid, bits(1_000_000));
    for claimed in [1_000_000u128, pico] {
        let crossed = NodeRpcRequest::ClosePayChannelSubBit {
            channel_id: cid,
            cumulative_pico_xcr_le: claimed.to_le_bytes(),
            voucher_sig: whole.signature_65.clone(),
        };
        let (ok, msg, mutated) = run(&mut l, &crossed, T0 + 1);
        assert!(!ok && !mutated && msg.contains("signature"), "{msg}");
    }
    // And a sub-bit signature never closes a channel as a whole-bit voucher.
    let sub = SubBitPayChanVoucher::sign_subbit_tick(&crate::test_chain(), &ALICE, cid, pico);
    let crossed = NodeRpcRequest::ClosePayChannel {
        channel_id: cid,
        cumulative_amount: bits(1_000_000),
        voucher_sig65: sub.signature,
    };
    let (ok, msg, mutated) = run(&mut l, &crossed, T0 + 1);
    assert!(!ok && !mutated && msg.contains("signature"), "{msg}");

    // A genuine voucher worth less than one bit pays nothing, so it is refused, before expiry
    // and after.
    for now in [T0 + 1, EXPIRY, EXPIRY + 10] {
        let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, cid, 999_999), now);
        assert!(!ok && !mutated && msg.contains("worth nothing"), "{msg}");
    }

    // A channel that does not exist.
    let (ok, msg, mutated) = run(&mut l, &sub_bit_close(&ALICE, other, pico), T0 + 1);
    assert!(!ok && !mutated && msg.contains("not found"), "{msg}");

    assert_eq!(l.state_merkle_root(), root);
    assert_eq!(balance(&l, &ALICE), alice);
    assert_eq!(balance(&l, &BOB), 10_000_000);

    // Only the payer's signed reclaim, after the grace period, returns the deposit.
    let (ok, msg, mutated) = run(
        &mut l,
        &reclaim(&ALICE, cid),
        paychan_reclaim_opens_at(EXPIRY),
    );
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 10_000_000);
    assert_eq!(balance(&l, &ALICE), alice + DEPOSIT_BITS);
}

/// The two kinds of voucher state one running total. A whole-bit close after a sub-bit one, or
/// the other way round, pays the difference, and a whole-bit close behaves as it always has.
#[test]
fn whole_bit_close_is_unchanged_and_counts_on_the_same_total() {
    let (mut l, _, cid, alice) = open_channel("mixed");
    let total = accounted(&l);
    assert!(
        run(
            &mut l,
            &sub_bit_close(&ALICE, cid, 1_000_000 * PICO_PER_BIT + 7),
            T0 + 1
        )
        .2
    );
    // A whole-bit voucher for no more than has been paid is stale; one for more pays the rest.
    let (ok, msg, mutated) = run(&mut l, &whole_bit_close(&ALICE, cid, 1_000_000), T0 + 2);
    assert!(!ok && !mutated && msg.contains("stale"), "{msg}");
    let (ok, msg, mutated) = run(&mut l, &whole_bit_close(&ALICE, cid, 1_750_000), T0 + 3);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 11_750_000);
    // A whole-bit voucher above the deposit is still refused outright, not capped.
    let (ok, msg, mutated) = run(
        &mut l,
        &whole_bit_close(&ALICE, cid, DEPOSIT_BITS + 1),
        T0 + 4,
    );
    assert!(!ok && !mutated && msg.contains("exceeds"), "{msg}");
    // And a sub-bit voucher on top of the whole-bit total pays the difference again.
    let (ok, msg, mutated) = run(
        &mut l,
        &sub_bit_close(&ALICE, cid, 2_000_000 * PICO_PER_BIT + 999_999),
        T0 + 5,
    );
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 12_000_000);
    assert_eq!(balance(&l, &ALICE), alice);

    // Nobody may close the channel with no voucher, before expiry or after; the payer's
    // signed reclaim after the grace period returns the rest.
    let unsigned = NodeRpcRequest::ClosePayChannel {
        channel_id: cid,
        cumulative_amount: Amount::ZERO,
        voucher_sig65: Vec::new(),
    };
    for now in [T0 + 6, EXPIRY, paychan_reclaim_opens_at(EXPIRY)] {
        let (ok, msg, mutated) = run(&mut l, &unsigned, now);
        assert!(!ok && !mutated, "{msg}");
    }
    let (ok, msg, mutated) = run(
        &mut l,
        &reclaim(&ALICE, cid),
        paychan_reclaim_opens_at(EXPIRY),
    );
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l, &BOB), 12_000_000);
    assert_eq!(balance(&l, &ALICE), alice + DEPOSIT_BITS - 2_000_000);
    assert_eq!(accounted(&l), total);

    // A whole-bit close on a fresh channel pays exactly what it did before sub-bit closes
    // existed: the amount to the payee, and at expiry the rest to the payer.
    let (mut l, _, cid, alice) = open_channel("whole_only");
    let (ok, msg, mutated) = run(&mut l, &whole_bit_close(&ALICE, cid, 1_250_000), EXPIRY);
    assert!(ok && mutated, "{msg}");
    assert!(msg.contains("PayChan settled"), "{msg}");
    assert_eq!(balance(&l, &BOB), 11_250_000);
    assert_eq!(balance(&l, &ALICE), alice + DEPOSIT_BITS - 1_250_000);
}

/// A sub-bit close takes money from no Pocket, and a node that restarts after one comes back
/// to the same state root; two nodes that run the same closes agree.
#[test]
fn sub_bit_close_only_credits_and_the_state_root_survives_a_wal_reopen() {
    let (mut a, path, cid, _) = open_channel("reopen_a");
    let (mut b, _, cid_b, _) = open_channel("reopen_b");
    assert_eq!(cid, cid_b);
    let close = sub_bit_close(&ALICE, cid, 1_500_000 * PICO_PER_BIT + 123);
    a.watch_spenders();
    assert!(run(&mut a, &close, T0 + 5).2);
    assert!(a.end_spend_guard().is_empty());
    assert!(run(&mut b, &close, T0 + 5).2);
    let root = a.state_merkle_root();
    assert_eq!(root, b.state_merkle_root());
    drop(a);

    let mut a = PersistentLedger::open(&path).unwrap();
    assert_eq!(a.state_merkle_root(), root);
    assert_eq!(a.pay_channels[&cid].settled_amount, bits(1_500_000));
    // The same voucher after the restart is stale; the channel is as it was.
    let (ok, msg, mutated) = run(&mut a, &close, T0 + 6);
    assert!(!ok && !mutated && msg.contains("stale"), "{msg}");
    assert_eq!(a.state_merkle_root(), root);
}

/// After expiry nobody can end a channel with a zero or stale voucher and cut off the payee's
/// newer one; during the grace period the payee's voucher still wins; only the payer, with a
/// signature, reclaims after it, and a node replaying the log agrees.
#[test]
fn after_expiry_the_payee_voucher_wins_until_the_payer_signs_a_reclaim() {
    let (mut l, path, cid, alice) = open_channel("reclaim_race");
    let total = accounted(&l);
    // Bob collects 1 XCR before expiry.
    let (ok, msg, _) = run(&mut l, &whole_bit_close(&ALICE, cid, 1_000_000), T0 + 1);
    assert!(ok, "{msg}");
    // At expiry, a third party replays that already-settled voucher, or sends a zero close,
    // to close the channel before Bob's newer voucher: refused.
    for stale in [
        whole_bit_close(&ALICE, cid, 1_000_000),
        whole_bit_close(&ALICE, cid, 0),
        sub_bit_close(&ALICE, cid, 1_000_000 * PICO_PER_BIT),
        NodeRpcRequest::ClosePayChannel {
            channel_id: cid,
            cumulative_amount: Amount::ZERO,
            voucher_sig65: Vec::new(),
        },
    ] {
        let (ok, msg, mutated) = run(&mut l, &stale, EXPIRY);
        assert!(!ok && !mutated, "{msg}");
    }
    // The payer cannot reclaim during the grace period, and nobody else can at any time.
    let opens = paychan_reclaim_opens_at(EXPIRY);
    let (ok, msg, mutated) = run(&mut l, &reclaim(&ALICE, cid), opens - 1);
    assert!(!ok && !mutated && msg.contains("grace"), "{msg}");
    for now in [opens - 1, opens, opens + 86_400] {
        let (ok, msg, mutated) = run(&mut l, &reclaim(&MALLORY, cid), now);
        assert!(!ok && !mutated && msg.contains("only the payer"), "{msg}");
        let (ok, _, _) = run(
            &mut l,
            &NodeRpcRequest::ReclaimPayChannel {
                channel_id: cid,
                sig65: Vec::new(),
            },
            now,
        );
        assert!(!ok);
    }
    assert!(!l.pay_channels[&cid].closed);
    // Bob's newer voucher, late in the grace period, still wins and closes the channel.
    let (ok, msg, mutated) = run(&mut l, &whole_bit_close(&ALICE, cid, 3_000_000), opens - 1);
    assert!(ok && mutated, "{msg}");
    assert!(l.pay_channels[&cid].closed);
    assert_eq!(balance(&l, &BOB), 13_000_000);
    assert_eq!(balance(&l, &ALICE), alice + DEPOSIT_BITS - 3_000_000);
    // The payer's reclaim afterwards moves nothing.
    let (ok, _, mutated) = run(&mut l, &reclaim(&ALICE, cid), opens);
    assert!(ok && !mutated);
    assert_eq!(accounted(&l), total);

    // On a second channel the payee never closes: the payer's reclaim after the grace period
    // returns the deposit, once, and replay agrees.
    let (mut l2, path2, cid2, alice2) = open_channel("reclaim_late");
    let (ok, msg, mutated) = run(&mut l2, &reclaim(&ALICE, cid2), opens);
    assert!(ok && mutated, "{msg}");
    assert_eq!(balance(&l2, &ALICE), alice2 + DEPOSIT_BITS);
    let (ok, _, mutated) = run(&mut l2, &reclaim(&ALICE, cid2), opens + 1);
    assert!(ok && !mutated);
    let root = l2.state_merkle_root();
    drop(l2);
    assert_eq!(
        PersistentLedger::open(&path2).unwrap().state_merkle_root(),
        root
    );
    let root = l.state_merkle_root();
    drop(l);
    assert_eq!(
        PersistentLedger::open(&path).unwrap().state_merkle_root(),
        root
    );
}
