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
use xcr_types::Address;

const HOUR: u64 = 3_600;
const NOW: u64 = 1_800_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn on(threshold: u64, window_secs: u64) -> ShieldPolicy {
    ShieldPolicy {
        enabled: true,
        threshold: xcr(threshold),
        window_secs,
    }
}

fn known(address: &str, name: Option<&str>, since_unix: u64) -> KnownParty {
    KnownParty {
        address: canonical_address(address),
        name: name.map(str::to_owned),
        since_unix,
    }
}

fn pocket(byte: u8) -> String {
    xcr_crypto::format_payable_address(&Address::from_bytes([byte; 32]))
}

#[test]
fn off_means_every_payment_is_instant() {
    let d = decide(
        &ShieldPolicy::default(),
        &[pocket(1)],
        xcr(1_000_000),
        &[],
        NOW,
    );
    assert_eq!(d, ShieldDecision::Instant(InstantReason::ShieldOff));
}

#[test]
fn thresholds_split_new_recipients_at_the_chosen_amount() {
    let p = on(100, 4 * HOUR);
    let to = [pocket(1)];
    assert_eq!(
        decide(&p, &to, Amount::from_bits(xcr(100).bits() - 1), &[], NOW),
        ShieldDecision::Instant(InstantReason::BelowThreshold)
    );
    // "At or above": the threshold itself is shielded.
    for amount in [xcr(100), xcr(101), xcr(50_000)] {
        assert_eq!(
            decide(&p, &to, amount, &[], NOW),
            ShieldDecision::Shielded {
                window_secs: 4 * HOUR,
                reason: ShieldReason::NewRecipient
            }
        );
    }
    // A threshold of zero shields every payment to a stranger.
    assert!(decide(&on(0, HOUR), &to, Amount::from_bits(1), &[], NOW).is_shielded());
}

#[test]
fn first_time_recipients_are_shielded_and_known_ones_are_not() {
    let p = on(100, 4 * HOUR);
    let bob = pocket(2);
    let paid_long_ago = [known(&bob, None, NOW - 30 * 24 * HOUR)];
    assert_eq!(
        decide(&p, &[bob.as_str()], xcr(5_000), &paid_long_ago, NOW),
        ShieldDecision::Instant(InstantReason::KnownRecipient)
    );
    assert!(decide(&p, &[pocket(3)], xcr(5_000), &paid_long_ago, NOW).is_shielded());
    // The wallet may know a recipient by what was typed or by the address it resolved to:
    // either is enough.
    let by_handle = [known("@bob", Some("Bob"), NOW - 30 * 24 * HOUR)];
    assert_eq!(
        decide(
            &p,
            &["@Bob".to_owned(), pocket(9)],
            xcr(5_000),
            &by_handle,
            NOW
        ),
        ShieldDecision::Instant(InstantReason::KnownRecipient)
    );
}

#[test]
fn knowing_someone_takes_a_whole_window() {
    let p = on(100, 4 * HOUR);
    let eve = pocket(4);
    // Paid one coin ten minutes ago, or added as a contact while on the call: still new.
    for k in [
        known(&eve, None, NOW - 600),
        known(&eve, Some("Bank safe account"), NOW - 600),
    ] {
        assert_eq!(
            decide(&p, &[eve.as_str()], xcr(5_000), &[k], NOW),
            ShieldDecision::Shielded {
                window_secs: 4 * HOUR,
                reason: ShieldReason::RecentRecipient {
                    since_unix: NOW - 600
                }
            }
        );
    }
    // Small amounts to them stay instant meanwhile.
    assert_eq!(
        decide(
            &p,
            &[eve.as_str()],
            xcr(5),
            &[known(&eve, None, NOW - 600)],
            NOW
        ),
        ShieldDecision::Instant(InstantReason::BelowThreshold)
    );
    // Exactly one window later they are known.
    assert_eq!(
        decide(
            &p,
            &[eve.as_str()],
            xcr(5_000),
            &[known(&eve, None, NOW - 4 * HOUR)],
            NOW
        ),
        ShieldDecision::Instant(InstantReason::KnownRecipient)
    );
}

#[test]
fn look_alikes_are_shielded_whatever_the_amount() {
    let p = on(100, 4 * HOUR);
    let old = NOW - 90 * 24 * HOUR;
    let contacts = [
        known("@paypal", Some("PayPal"), old),
        known("address:9f2aaaaaa1aa", Some("Mum"), old),
    ];
    // One bit to a look-alike handle.
    let d = decide(&p, &["@paypa1"], Amount::from_bits(1), &contacts, NOW);
    match d {
        ShieldDecision::Shielded {
            reason: ShieldReason::LookAlike { like, .. },
            ..
        } => assert_eq!(like, "PayPal"),
        other => panic!("expected a look-alike, got {other:?}"),
    }
    // Same start and end as Mum's address, different middle.
    assert!(matches!(
        decide(&p, &["address:9f2bbbbbb1aa"], xcr(1), &contacts, NOW),
        ShieldDecision::Shielded {
            reason: ShieldReason::LookAlike { .. },
            ..
        }
    ));
    // The real ones still pay instantly.
    assert_eq!(
        decide(&p, &["@paypal"], xcr(9_000), &contacts, NOW),
        ShieldDecision::Instant(InstantReason::KnownRecipient)
    );
}

#[test]
fn a_payment_that_names_nobody_counts_as_a_new_recipient() {
    let p = on(100, HOUR);
    let nobody: [&str; 0] = [];
    assert_eq!(
        decide(&p, &nobody, xcr(100), &[], NOW),
        ShieldDecision::Shielded {
            window_secs: HOUR,
            reason: ShieldReason::NoNamedRecipient
        }
    );
    assert!(!decide(&p, &nobody, xcr(99), &[], NOW).is_shielded());
}

#[test]
fn tightening_is_immediate() {
    let mut b = CoPilotBook::default();
    assert_eq!(
        b.request_policy(on(100, 4 * HOUR), NOW),
        ChangeOutcome::Immediate
    );
    assert_eq!(b.policy_at(NOW), on(100, 4 * HOUR));
    // Lower amount and longer window: stricter both ways.
    assert_eq!(
        b.request_policy(on(20, 8 * HOUR), NOW + 1),
        ChangeOutcome::Immediate
    );
    assert_eq!(b.policy_at(NOW + 1), on(20, 8 * HOUR));
    assert_eq!(b.pending, None);
    assert_eq!(
        b.request_policy(on(20, 8 * HOUR), NOW + 2),
        ChangeOutcome::Unchanged
    );
}

#[test]
fn turning_it_off_waits_one_window() {
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, 4 * HOUR), NOW);
    let off = ShieldPolicy {
        enabled: false,
        ..on(100, 4 * HOUR)
    };
    assert_eq!(
        b.request_policy(off, NOW + 10),
        ChangeOutcome::Delayed {
            effective_unix: NOW + 10 + 4 * HOUR
        }
    );
    // Still on, and still shielding, right up to the last second.
    assert!(b.policy_at(NOW + 11).enabled);
    assert!(
        b.decide(&[pocket(1)], xcr(500), NOW + 10 + 4 * HOUR - 1)
            .is_shielded()
    );
    // Then off.
    assert!(!b.policy_at(NOW + 10 + 4 * HOUR).enabled);
    assert!(
        !b.decide(&[pocket(1)], xcr(500), NOW + 10 + 4 * HOUR)
            .is_shielded()
    );
    b.settle(NOW + 10 + 4 * HOUR);
    assert_eq!((b.active, b.pending), (off, None));
}

#[test]
fn loosening_waits_and_the_stricter_half_of_a_mixed_change_applies_at_once() {
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, 4 * HOUR), NOW);
    // Higher amount: looser. Waits the window.
    assert_eq!(
        b.request_policy(on(10_000, 4 * HOUR), NOW),
        ChangeOutcome::Delayed {
            effective_unix: NOW + 4 * HOUR
        }
    );
    assert_eq!(b.policy_at(NOW + HOUR).threshold, xcr(100));
    assert_eq!(b.policy_at(NOW + 4 * HOUR).threshold, xcr(10_000));

    // Shorter window: looser too, and it waits the *old*, longer window.
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, 4 * HOUR), NOW);
    assert_eq!(
        b.request_policy(on(100, 600), NOW),
        ChangeOutcome::Delayed {
            effective_unix: NOW + 4 * HOUR
        }
    );
    assert_eq!(b.policy_at(NOW + 601).window_secs, 4 * HOUR);

    // Lower amount (stricter) with a shorter window (looser): the amount drops now, the
    // window shortens later.
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, 4 * HOUR), NOW);
    assert!(matches!(
        b.request_policy(on(10, HOUR), NOW),
        ChangeOutcome::Delayed { .. }
    ));
    assert_eq!(b.policy_at(NOW + 1), on(10, 4 * HOUR));
    assert_eq!(b.policy_at(NOW + 4 * HOUR), on(10, HOUR));
}

#[test]
fn asking_again_restarts_the_wait_and_tightening_drops_a_waiting_change() {
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, 4 * HOUR), NOW);
    let off = ShieldPolicy::default();
    b.request_policy(off, NOW);
    // Asking again an hour later doesn't shorten anything: the wait starts over.
    assert_eq!(
        b.request_policy(off, NOW + HOUR),
        ChangeOutcome::Delayed {
            effective_unix: NOW + 5 * HOUR
        }
    );
    assert!(b.policy_at(NOW + 4 * HOUR).enabled);
    // The owner thinks better of it: asking for the policy in force drops the request.
    assert_eq!(
        b.request_policy(on(100, 4 * HOUR), NOW + 2 * HOUR),
        ChangeOutcome::Immediate
    );
    assert_eq!(b.pending, None);
    assert!(b.policy_at(NOW + 9 * HOUR).enabled);
}

#[test]
fn the_co_pilot_cannot_be_swapped_out_in_a_hurry() {
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, 4 * HOUR), NOW);
    let ann = CoPilot {
        name: "Ann".into(),
        stealth_uri: "address/private:ann".into(),
        since_unix: NOW,
    };
    let eve = CoPilot {
        name: "Eve".into(),
        stealth_uri: "address/private:eve".into(),
        since_unix: NOW + 5,
    };
    // The first co-pilot is named at once.
    assert_eq!(
        b.request_co_pilot(Some(ann.clone()), NOW),
        ChangeOutcome::Immediate
    );
    // Replacing or removing waits a window; Ann keeps getting the notes meanwhile.
    assert_eq!(
        b.request_co_pilot(Some(eve.clone()), NOW + 5),
        ChangeOutcome::Delayed {
            effective_unix: NOW + 5 + 4 * HOUR
        }
    );
    assert_eq!(b.co_pilot_at(NOW + HOUR), Some(&ann));
    assert_eq!(b.co_pilot_at(NOW + 5 + 4 * HOUR), Some(&eve));
    assert!(matches!(
        b.request_co_pilot(None, NOW + 6),
        ChangeOutcome::Delayed { .. }
    ));
    assert_eq!(b.co_pilot_at(NOW + HOUR), Some(&ann));
    assert_eq!(b.co_pilot_at(NOW + 6 + 4 * HOUR), None);
    // Asking for Ann again withdraws the removal.
    assert_eq!(
        b.request_co_pilot(Some(ann.clone()), NOW + 7),
        ChangeOutcome::Immediate
    );
    assert_eq!(b.co_pilot_at(NOW + 99 * HOUR), Some(&ann));
}

#[test]
fn windows_are_clamped_to_what_each_network_accepts() {
    assert_eq!(
        network_window_limits(NetworkProfile::Mainnet),
        (600, 86_400)
    );
    assert_eq!(
        network_window_limits(NetworkProfile::TestnetBeta),
        (600, 86_400)
    );
    assert_eq!(
        network_window_limits(NetworkProfile::LocalDevnet),
        (3, 86_400)
    );
    assert_eq!(
        clamp_window(DEFAULT_SHIELD_WINDOW_SECS, NetworkProfile::Mainnet),
        14_400
    );
    assert_eq!(clamp_window(60, NetworkProfile::Mainnet), 600);
    assert_eq!(clamp_window(7 * 86_400, NetworkProfile::Mainnet), 86_400);
    assert_eq!(clamp_window(5, NetworkProfile::LocalDevnet), 5);
}

#[test]
fn a_cancelled_send_makes_nobody_a_known_recipient() {
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, HOUR), NOW);
    let to = Address::from_bytes([7; 32]);
    let to_text = pocket(7);
    let send = ShieldedSend {
        send_id: Hash32::from_bytes([1; 32]),
        recipient: to,
        to_text: to_text.clone(),
        amount: xcr(500),
        created_unix: NOW,
        cancel_until_unix: NOW + HOUR,
        note_parts_sent: 0,
        undo_requested_unix: None,
        cancelled_unix: None,
    };
    b.record_shielded(send.clone());
    // Known from the moment the window closes, not before.
    assert!(
        b.decide(&[to_text.as_str()], xcr(500), NOW + HOUR - 1)
            .is_shielded()
    );
    assert!(
        !b.decide(&[to_text.as_str()], xcr(500), NOW + HOUR)
            .is_shielded()
    );
    // Cancelled: a stranger again, for good.
    assert!(b.record_cancelled(&send.send_id, NOW + 60));
    assert!(
        b.decide(&[to_text.as_str()], xcr(500), NOW + 30 * HOUR)
            .is_shielded()
    );
    // An earlier, settled payment to the same person isn't forgotten by a later cancel.
    let mut b = CoPilotBook::default();
    b.request_policy(on(100, HOUR), NOW);
    b.remember_paid(&[to_text.as_str()], NOW - 50 * HOUR);
    b.record_shielded(send.clone());
    b.record_cancelled(&send.send_id, NOW + 60);
    assert!(!b.decide(&[to_text], xcr(500), NOW + 61).is_shielded());
}

#[test]
fn notes_fit_an_encrypted_memo_and_round_trip() {
    let note = ShieldedSendNote {
        send_id: Hash32::from_bytes([0xAB; 32]),
        recipient: Address::from_bytes([0xCD; 32]),
        amount: Amount::from_bits(u64::MAX),
        cancel_until_unix: NOW + 4 * HOUR,
        undo_token: [9; UNDO_TOKEN_BYTES],
    };
    let memos = note.to_memos();
    let undo = CoPilotMemo::UndoRequest {
        send_id: note.send_id,
        undo_token: note.undo_token,
    };
    for m in memos.iter().chain([&undo]) {
        let text = m.to_text();
        assert!(
            text.len() <= xcr_crypto::MAX_STEALTH_MEMO_BYTES,
            "{}",
            text.len()
        );
        assert_eq!(text.trim(), text);
        assert_eq!(CoPilotMemo::parse(&text), Some(*m));
    }
    for junk in [
        "",
        "~",
        "~A",
        "thanks for lunch",
        "~Zabc",
        "~A!!!!",
        "~Aabc def",
    ] {
        assert_eq!(CoPilotMemo::parse(junk), None, "{junk}");
    }
    // The right mark with the wrong length is not a memo of ours.
    let mut short = memos[0].to_text();
    short.pop();
    assert_eq!(CoPilotMemo::parse(&short), None);

    // The co-pilot's book joins the halves in either order, once.
    for order in [[0, 1], [1, 0]] {
        let mut b = CoPilotBook::default();
        assert!(b.take_note_memo(&memos[order[0]], NOW));
        assert!(b.take_note_memo(&memos[order[1]], NOW));
        assert!(!b.take_note_memo(&memos[0], NOW + 1));
        assert!(!b.take_note_memo(&memos[1], NOW + 1));
        assert_eq!(b.notes.len(), 1);
        assert!(b.loose_parts.is_empty());
        let n = &b.notes[0];
        assert_eq!(
            (
                n.send_id,
                n.amount,
                n.cancel_until_unix,
                n.recipient,
                n.undo_token
            ),
            (
                note.send_id,
                note.amount,
                note.cancel_until_unix,
                Some(note.recipient),
                Some(note.undo_token)
            )
        );
        assert_eq!(n.ward, None, "nothing is confirmed until a node says so");
    }
}

#[test]
fn only_the_right_token_makes_an_undo_request() {
    let seed = [0x11; 32];
    let mut b = CoPilotBook::default();
    let send_id = Hash32::from_bytes([3; 32]);
    b.record_shielded(ShieldedSend {
        send_id,
        recipient: Address::from_bytes([7; 32]),
        to_text: pocket(7),
        amount: xcr(500),
        created_unix: NOW,
        cancel_until_unix: NOW + HOUR,
        note_parts_sent: 2,
        undo_requested_unix: None,
        cancelled_unix: None,
    });
    let token = undo_token(&seed, &send_id);
    assert_ne!(token, undo_token(&[0x12; 32], &send_id));
    assert_ne!(token, undo_token(&seed, &Hash32::from_bytes([4; 32])));
    assert!(!b.take_undo_request(&seed, &send_id, &[0; UNDO_TOKEN_BYTES], NOW + 5));
    assert!(b.open_undo_requests(NOW + 5).is_empty());
    // A send this wallet never made.
    let other = Hash32::from_bytes([5; 32]);
    assert!(!b.take_undo_request(&seed, &other, &undo_token(&seed, &other), NOW + 5));
    assert!(b.take_undo_request(&seed, &send_id, &token, NOW + 5));
    assert_eq!(b.open_undo_requests(NOW + 6).len(), 1);
    // Once the window has closed there is nothing left to undo.
    assert!(b.open_undo_requests(NOW + HOUR).is_empty());
    b.record_cancelled(&send_id, NOW + 7);
    assert!(b.open_undo_requests(NOW + 8).is_empty());
    assert!(!b.take_undo_request(&seed, &send_id, &token, NOW + 9));
}

#[test]
fn the_book_seals_opens_and_refuses_another_wallet() {
    let seed = [0x42; 32];
    let mut b = CoPilotBook::default();
    b.request_policy(on(250, 2 * HOUR), NOW);
    b.request_policy(ShieldPolicy::default(), NOW + 1);
    b.request_co_pilot(
        Some(CoPilot {
            name: "Ann\tSmith\n".into(),
            stealth_uri: "address/private:ann".into(),
            since_unix: NOW,
        }),
        NOW,
    );
    b.request_co_pilot(None, NOW + 2);
    b.trust("Mum", "@mum", NOW).unwrap();
    assert!(b.trust("Mum again", "@MUM", NOW).is_err());
    assert!(b.trust("", "@x", NOW).is_err());
    b.remember_paid(&["@shop", &pocket(8)], NOW - 5);
    b.record_shielded(ShieldedSend {
        send_id: Hash32::from_bytes([1; 32]),
        recipient: Address::from_bytes([7; 32]),
        to_text: "@new".into(),
        amount: xcr(500),
        created_unix: NOW,
        cancel_until_unix: NOW + HOUR,
        note_parts_sent: 1,
        undo_requested_unix: Some(NOW + 3),
        cancelled_unix: None,
    });
    b.add_ward("Dad", Address::from_bytes([5; 32]), " address/private:dad ")
        .unwrap();
    let note = ShieldedSendNote {
        send_id: Hash32::from_bytes([0xAB; 32]),
        recipient: Address::from_bytes([0xCD; 32]),
        amount: xcr(3),
        cancel_until_unix: NOW + HOUR,
        undo_token: [9; UNDO_TOKEN_BYTES],
    };
    b.take_note_memo(&note.to_memos()[0], NOW);
    b.take_note_memo(
        &CoPilotMemo::NoteRecipient {
            recipient: Address::from_bytes([1; 32]),
            send_prefix: [0xEE; 4],
            undo_token: [2; UNDO_TOKEN_BYTES],
        },
        NOW,
    );

    let sealed = b.seal(&seed);
    assert_eq!(CoPilotBook::open(&sealed, &seed), Some(b.clone()));
    assert_eq!(CoPilotBook::open(&sealed, &[0x43; 32]), None);
    let mut bent = sealed.clone();
    bent[30] ^= 1;
    assert_eq!(CoPilotBook::open(&bent, &seed), None);

    let dir = std::env::temp_dir().join(format!("xcr_copilot_book_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("w.copilot");
    // No file: an empty book. A file that can't be read: an error, never "shield off".
    assert_eq!(
        CoPilotBook::load(&path, &seed).unwrap(),
        CoPilotBook::default()
    );
    b.save(&path, &seed).unwrap();
    assert_eq!(CoPilotBook::load(&path, &seed).unwrap(), b);
    assert!(CoPilotBook::load(&path, &[0x43; 32]).is_err());
    fs::write(&path, b"garbage").unwrap();
    assert!(CoPilotBook::load(&path, &seed).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_undo_code_is_the_owners_cancel_and_nothing_else() {
    let seed = [0x33; 32];
    let send_id = Hash32::from_bytes([6; 32]);
    let code = UndoCode::sign(&crate::TEST_CHAIN, &seed, &send_id);
    assert!(code.verify(&crate::TEST_CHAIN));
    assert_eq!(code.sender, crate::pocket_keypair(&seed).address());
    let text = code.to_code();
    assert!(text.starts_with("xcrundo1_"));
    assert_eq!(UndoCode::parse(&text), Some(code.clone()));
    // It is the very signature a node checks for a cancel by the sender.
    let (sender, pubkey, cancel_id, _) =
        sign_cancellable_send_cancel(&crate::TEST_CHAIN, &seed, &send_id);
    assert!(crate::verify_gift_or_burn_sig(
        &pubkey, &sender, &cancel_id, &code.sig
    ));
    // It cancels that send only: pointed at another send, or claimed for another sender,
    // it no longer verifies.
    let mut other = code.clone();
    other.send_id = Hash32::from_bytes([7; 32]);
    assert!(!other.verify(&crate::TEST_CHAIN));
    let mut stolen = code.clone();
    stolen.sender = Address::from_bytes([9; 32]);
    assert!(!stolen.verify(&crate::TEST_CHAIN));
    // And it is not a signature over the send itself, a payment, or any other id.
    assert!(!crate::verify_gift_or_burn_sig(
        &pubkey, &sender, &send_id, &code.sig
    ));
    assert_eq!(UndoCode::parse("xcrundo1_00"), None);
    assert_eq!(UndoCode::parse(&text[..text.len() - 2]), None);
}
