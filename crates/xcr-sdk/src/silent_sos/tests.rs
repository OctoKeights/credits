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
use crate::wallet_keys::{pocket_keypair, stealth_keypair};
use xcr_crypto::{open_stealth_memo, seal_stealth_memo};

const NOW: u64 = 1_800_000_000;

fn pack_for(owner_seed: &[u8; 32], key: [u8; 32], first: u64, count: u16) -> GuardianPack {
    let mut kp = pocket_keypair(owner_seed);
    let mut n = 0u8;
    GuardianPack::create(
        &crate::TEST_CHAIN,
        &mut kp,
        "Sam",
        key,
        first,
        count,
        || {
            n += 1;
            [n; 16]
        },
        NOW,
    )
    .unwrap()
}

fn msg(owner_seed: &[u8; 32], reason: SosReason, id: u64, time: u64, nonce: u8) -> SosMessage {
    let owner = pocket_keypair(owner_seed).address();
    SosMessage::new(reason, &owner, id, time, [nonce; 8])
}

#[test]
fn message_round_trips_and_is_always_the_longest_note() {
    let key = [7u8; 32];
    for (reason, id, time) in [
        (SosReason::VaultWithdrawal, 1, NOW),
        (SosReason::VaultWithdrawal, u64::MAX, u64::MAX),
        (SosReason::Transfer, 0, 0),
        (SosReason::Drill, 0, NOW),
    ] {
        let m = msg(&[1; 32], reason, id, time, 9);
        let memo = m.to_memo(&key);
        assert_eq!(memo.len(), SOS_MEMO_CHARS);
        assert_eq!(memo.len(), MAX_STEALTH_MEMO_BYTES);
        assert!(looks_like_sos_memo(&memo));
        assert_eq!(SosMessage::from_memo(&memo, &key), Some(m));
        // Another guardian's key doesn't open it.
        assert_eq!(SosMessage::from_memo(&memo, &[8u8; 32]), None);
    }
}

#[test]
fn message_survives_the_ordinary_note_encryption_at_the_same_size_as_a_long_note() {
    let memo = msg(&[1; 32], SosReason::VaultWithdrawal, 3, NOW, 1).to_memo(&[7; 32]);
    let note_key = [0x42u8; 32];
    let sealed = seal_stealth_memo(&note_key, &memo);
    // Exactly what any 64-character note seals to: 64 bytes and a 16-byte tag.
    let ordinary = seal_stealth_memo(&note_key, &"x".repeat(64));
    let overlong = seal_stealth_memo(&note_key, &"rent for March, ".repeat(9));
    assert_eq!(sealed.len(), 80);
    assert_eq!(sealed.len(), ordinary.len());
    assert_eq!(sealed.len(), overlong.len());
    assert_eq!(open_stealth_memo(&note_key, &sealed), Some(memo));
    // A short note is shorter on the wire: lengths are not hidden on this network.
    assert_eq!(seal_stealth_memo(&note_key, "thanks").len(), 22);
}

#[test]
fn a_changed_or_ordinary_note_is_not_an_sos() {
    let key = [7u8; 32];
    let memo = msg(&[1; 32], SosReason::VaultWithdrawal, 3, NOW, 1).to_memo(&key);
    for i in 0..memo.len() {
        let mut bytes = memo.clone().into_bytes();
        bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(bytes).unwrap();
        assert_eq!(SosMessage::from_memo(&changed, &key), None, "char {i}");
    }
    for ordinary in ["", "thanks", "Flat White", &"x".repeat(64), &memo[..63]] {
        assert!(!looks_like_sos_memo(ordinary), "{ordinary}");
        assert_eq!(SosMessage::from_memo(ordinary, &key), None);
    }
}

#[test]
fn tickets_are_the_owners_own_cancellations_and_nothing_else() {
    let mut owner = pocket_keypair(&[1; 32]);
    let pk = owner.public_key();
    let t = CancelTicket::sign(&crate::TEST_CHAIN, &mut owner, 4, [5; 16]);
    assert!(t.verify(&crate::TEST_CHAIN, &pk));
    assert_eq!(
        t.tx_id(&crate::TEST_CHAIN, &pk.to_address()),
        vault_emergency_cancel_digest(&crate::TEST_CHAIN, &pk.to_address(), 4, false, &[5; 16])
    );
    // Not for another withdrawal, another salt, or another vault.
    let mut other_id = t.clone();
    other_id.withdrawal_id = 5;
    assert!(!other_id.verify(&crate::TEST_CHAIN, &pk));
    let mut other_salt = t.clone();
    other_salt.salt = [6; 16];
    assert!(!other_salt.verify(&crate::TEST_CHAIN, &pk));
    assert!(!t.verify(&crate::TEST_CHAIN, &pocket_keypair(&[2; 32]).public_key()));
}

#[test]
fn pack_opens_only_for_its_guardian_and_only_if_the_owner_signed_it() {
    let guardian = stealth_keypair(&[3; 32]);
    let stranger = stealth_keypair(&[4; 32]);
    let pack = pack_for(&[1; 32], [7; 32], 1, 3);
    assert_eq!(pack.owner(), pocket_keypair(&[1; 32]).address());
    assert_eq!(
        pack.tickets
            .iter()
            .map(|t| t.withdrawal_id)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    let code = pack.seal(&guardian.meta_address(), [9; 32]).unwrap();
    assert!(code.starts_with(SOS_PACK_PREFIX));
    assert_eq!(
        GuardianPack::open(&crate::TEST_CHAIN, &code, &guardian).unwrap(),
        pack
    );
    assert_eq!(
        GuardianPack::open(&crate::TEST_CHAIN, &code, &stranger),
        Err(SosError::Malformed)
    );
    assert_eq!(
        GuardianPack::open(&crate::TEST_CHAIN, &code[..code.len() - 4], &guardian),
        Err(SosError::Malformed)
    );
    assert_eq!(
        GuardianPack::open(&crate::TEST_CHAIN, "xcrsos1_AAAA", &guardian),
        Err(SosError::Malformed)
    );

    // A pack that names one vault but carries another key's signatures is refused.
    let mut forged = pack_for(&[2; 32], [7; 32], 1, 3);
    forged.owner_pubkey = pocket_keypair(&[1; 32]).public_key();
    let code = forged.seal(&guardian.meta_address(), [9; 32]).unwrap();
    assert_eq!(
        GuardianPack::open(&crate::TEST_CHAIN, &code, &guardian),
        Err(SosError::BadSignature)
    );

    let mut kp = pocket_keypair(&[1; 32]);
    for (first, count) in [(1, 0), (1, MAX_SOS_TICKETS + 1), (0, 1)] {
        assert_eq!(
            GuardianPack::create(
                &crate::TEST_CHAIN,
                &mut kp,
                "Sam",
                [0; 32],
                first,
                count,
                || [0; 16],
                NOW
            ),
            Err(SosError::BadTicketCount)
        );
    }
    assert_eq!(
        GuardianPack::create(
            &crate::TEST_CHAIN,
            &mut kp,
            " ",
            [0; 32],
            1,
            1,
            || [0; 16],
            NOW
        ),
        Err(SosError::BadLabel)
    );
}

#[test]
fn courier_is_its_own_account() {
    let decoy = [9u8; 32];
    let courier = sos_courier_seed(&decoy);
    assert_ne!(courier, decoy);
    assert_eq!(courier, sos_courier_seed(&decoy));
    assert_ne!(courier, sos_courier_seed(&[8u8; 32]));
    assert_ne!(
        pocket_keypair(&courier).address(),
        pocket_keypair(&decoy).address()
    );
}

fn guardian(label: &str, seed: u8) -> SosGuardian {
    SosGuardian {
        label: label.to_owned(),
        meta: stealth_keypair(&[seed; 32]).meta_address(),
        key: [seed; 32],
        first_ticket: 1,
        tickets: 8,
        enrolled_unix: NOW,
    }
}

#[test]
fn kit_file_is_one_size_and_opens_only_with_its_seed() {
    let empty = SosKit::default();
    let mut full = SosKit {
        min_transfer: Amount::from_credits(5).unwrap(),
        ..SosKit::default()
    };
    for i in 0..MAX_SOS_GUARDIANS as u8 {
        // The longest names there can be.
        let label = format!("{}{i}", "n".repeat(MAX_SOS_LABEL_BYTES - 1));
        full.enrol(guardian(&label, 10 + i)).unwrap();
    }
    assert_eq!(
        full.enrol(guardian("one more", 99)),
        Err(SosError::TooManyGuardians)
    );
    let seed = [1u8; 32];
    for kit in [&empty, &full] {
        let file = kit.seal(&seed, [5; 32]);
        assert_eq!(file.len(), SOS_KIT_FILE_LEN);
        assert_eq!(SosKit::open(&file, &seed).as_ref(), Some(kit));
        assert_eq!(SosKit::open(&file, &[2u8; 32]), None);
        let mut changed = file.clone();
        changed[100] ^= 1;
        assert_eq!(SosKit::open(&changed, &seed), None);
    }
    // Random bytes are the same size and open for nobody.
    let cover = sos_cover_bytes();
    assert_eq!(cover.len(), SOS_KIT_FILE_LEN);
    assert_eq!(SosKit::open(&cover, &seed), None);
    // Fresh entropy gives a file that shares nothing with the last one.
    let a = full.seal(&seed, [5; 32]);
    let b = full.seal(&seed, [6; 32]);
    assert!(a.iter().zip(&b).filter(|(x, y)| x == y).count() < SOS_KIT_FILE_LEN / 16);
}

#[test]
fn kit_enrols_and_removes_by_name() {
    let mut kit = SosKit::default();
    kit.enrol(guardian("Ana", 1)).unwrap();
    assert_eq!(
        kit.enrol(guardian("ana", 2)),
        Err(SosError::AlreadyEnrolled)
    );
    assert_eq!(
        kit.enrol(guardian("Ben", 1)),
        Err(SosError::AlreadyEnrolled)
    );
    assert_eq!(kit.enrol(guardian("", 3)), Err(SosError::BadLabel));
    let mut none = guardian("Cy", 3);
    none.tickets = 0;
    assert_eq!(kit.enrol(none), Err(SosError::BadTicketCount));
    assert!(kit.guardians[0].covers(1) && kit.guardians[0].covers(8));
    assert!(!kit.guardians[0].covers(0) && !kit.guardians[0].covers(9));
    assert_eq!(kit.remove("Zed"), Err(SosError::NotFound));
    assert_eq!(kit.remove(" ANA ").unwrap().label, "Ana");
    assert!(kit.guardians.is_empty());
}

fn book_guarding(owner_seed: &[u8; 32], key: [u8; 32]) -> GuardianBook {
    let mut book = GuardianBook::default();
    book.add_ward(pack_for(owner_seed, key, 1, 2), None, NOW)
        .unwrap();
    book
}

#[test]
fn guardian_accepts_a_fresh_sos_once() {
    let key = [7u8; 32];
    let mut book = book_guarding(&[1; 32], key);
    let m = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 1);
    let memo = m.to_memo(&key);
    assert_eq!(
        book.receive(&memo, NOW + 5),
        SosVerdict::Accepted { index: 0 }
    );
    assert_eq!(book.alerts[0].message, m);
    assert_eq!(book.alerts[0].state, AlertState::Waiting);
    assert_eq!(book.alerts[0].received_unix, NOW + 5);
    // The same message again, now or much later, is a replay and changes nothing.
    let before = book.clone();
    assert_eq!(book.receive(&memo, NOW + 6), SosVerdict::Replayed);
    assert_eq!(
        book.receive(&memo, NOW + 2 * SOS_FRESHNESS_SECS),
        SosVerdict::Replayed
    );
    assert_eq!(book, before);
    // A second, different message is its own alert.
    let second = msg(&[1; 32], SosReason::Transfer, 0, NOW + 10, 2).to_memo(&key);
    assert_eq!(
        book.receive(&second, NOW + 11),
        SosVerdict::Accepted { index: 1 }
    );
    assert_eq!(book.alerts[1].state, AlertState::Noted);
    let drill = msg(&[1; 32], SosReason::Drill, 0, NOW + 20, 3).to_memo(&key);
    assert_eq!(
        book.receive(&drill, NOW + 21),
        SosVerdict::Accepted { index: 2 }
    );
    assert_eq!(book.alerts[2].state, AlertState::Noted);
}

#[test]
fn guardian_ignores_forged_stale_and_future_messages() {
    let key = [7u8; 32];
    let mut book = book_guarding(&[1; 32], key);
    let untouched = book.clone();

    // A stranger who knows the vault and the format, but not the shared secret.
    let forged = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 1).to_memo(&[0xEE; 32]);
    assert_eq!(book.receive(&forged, NOW), SosVerdict::Forged);
    // The right secret but naming a vault this guardian doesn't hold it for.
    let wrong_vault = msg(&[2; 32], SosReason::VaultWithdrawal, 1, NOW, 1).to_memo(&key);
    assert_eq!(book.receive(&wrong_vault, NOW), SosVerdict::Forged);
    assert_eq!(book.receive("see you at 8", NOW), SosVerdict::NotSos);
    assert_eq!(book.receive(&"x".repeat(64), NOW), SosVerdict::NotSos);

    let old = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 2).to_memo(&key);
    assert_eq!(
        book.receive(&old, NOW + SOS_FRESHNESS_SECS + 1),
        SosVerdict::Stale
    );
    let early = msg(
        &[1; 32],
        SosReason::VaultWithdrawal,
        1,
        NOW + SOS_CLOCK_SLACK_SECS + 1,
        3,
    )
    .to_memo(&key);
    assert_eq!(book.receive(&early, NOW), SosVerdict::FromTheFuture);
    assert_eq!(book.alerts, untouched.alerts, "nothing refused is an alert");
    assert_eq!(book.wards, untouched.wards);
    // The early one is judged again when its time has come; nothing else is.
    assert_eq!(book.judged.len(), 3);
    assert!(matches!(
        book.receive(&early, NOW + SOS_CLOCK_SLACK_SECS + 1),
        SosVerdict::Accepted { .. }
    ));

    // On the edges it is accepted.
    let edge = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 5).to_memo(&key);
    assert!(matches!(
        book.receive(&edge, NOW + SOS_FRESHNESS_SECS),
        SosVerdict::Accepted { .. }
    ));
    let slack = msg(&[1; 32], SosReason::Drill, 0, NOW + SOS_CLOCK_SLACK_SECS, 4).to_memo(&key);
    assert!(matches!(
        book.receive(&slack, NOW),
        SosVerdict::Accepted { .. }
    ));
}

#[test]
fn a_refused_note_is_reported_once_and_the_memory_of_them_is_bounded() {
    let key = [7u8; 32];
    let mut book = book_guarding(&[1; 32], key);
    let forged = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 1).to_memo(&[0xEE; 32]);
    let stale = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 2).to_memo(&key);
    let late = NOW + SOS_FRESHNESS_SECS + 1;
    assert_eq!(book.receive(&forged, late), SosVerdict::Forged);
    assert_eq!(book.receive(&stale, late), SosVerdict::Stale);
    // The same notes on the next look, and the one after, are passed over in silence.
    for _ in 0..3 {
        assert_eq!(book.receive(&forged, late + 60), SosVerdict::JudgedBefore);
        assert_eq!(book.receive(&stale, late + 60), SosVerdict::JudgedBefore);
    }
    assert_eq!(book.judged.len(), 2);
    assert!(book.alerts.is_empty());
    // It survives the book being saved.
    let seed = [5u8; 32];
    let mut reopened = GuardianBook::open(&book.seal(&seed, [1; 32]), &seed).unwrap();
    assert_eq!(reopened, book);
    assert_eq!(reopened.receive(&forged, late), SosVerdict::JudgedBefore);

    // A stranger can send as many as they like: the memory stops at its cap, dropping the
    // oldest, which would only be reported once more if it were still on the network.
    for i in 0..(MAX_JUDGED_NOTES as u64 + 10) {
        let m = SosMessage::new(
            SosReason::Drill,
            &pocket_keypair(&[1; 32]).address(),
            0,
            NOW,
            i.to_le_bytes(),
        );
        assert_eq!(
            book.receive(&m.to_memo(&[0xEE; 32]), late),
            SosVerdict::Forged
        );
    }
    assert_eq!(book.judged.len(), MAX_JUDGED_NOTES);
    assert_eq!(book.receive(&forged, late), SosVerdict::Forged, "forgotten");
    assert!(GuardianBook::open(&book.seal(&seed, [2; 32]), &seed).is_some());

    // Taking in a new owner's pack clears it: a note refused as a stranger's may be theirs.
    let from_robin = msg(&[2; 32], SosReason::VaultWithdrawal, 5, late, 9).to_memo(&[8; 32]);
    assert_eq!(book.receive(&from_robin, late), SosVerdict::Forged);
    assert_eq!(book.receive(&from_robin, late), SosVerdict::JudgedBefore);
    book.add_ward(pack_for(&[2; 32], [8; 32], 5, 1), Some("Robin"), late)
        .unwrap();
    assert!(book.judged.is_empty());
    assert!(matches!(
        book.receive(&from_robin, late),
        SosVerdict::Accepted { .. }
    ));
}

#[test]
fn guardian_book_keeps_wards_apart_and_round_trips() {
    let mut book = GuardianBook::default();
    book.add_ward(pack_for(&[1; 32], [7; 32], 1, 2), None, NOW)
        .unwrap();
    book.add_ward(pack_for(&[2; 32], [8; 32], 5, 1), Some("Robin"), NOW)
        .unwrap();
    assert_eq!(book.wards[0].label, "Sam");
    assert_eq!(book.wards[1].label, "Robin");
    // A second owner can't take a name in use; the same owner's newer pack replaces theirs.
    assert_eq!(
        book.add_ward(pack_for(&[3; 32], [9; 32], 1, 1), Some("robin"), NOW)
            .err(),
        Some(SosError::AlreadyEnrolled)
    );
    book.add_ward(pack_for(&[2; 32], [8; 32], 6, 2), Some("Robin"), NOW + 1)
        .unwrap();
    assert_eq!(book.wards.len(), 2);
    let robin = pocket_keypair(&[2; 32]).address();
    assert!(book.ward(&robin).unwrap().ticket_for(5).is_none());
    assert!(book.ward(&robin).unwrap().ticket_for(7).is_some());

    // Sam's secret doesn't speak for Robin's vault.
    let cross = msg(&[2; 32], SosReason::VaultWithdrawal, 6, NOW, 1).to_memo(&[7; 32]);
    assert_eq!(book.receive(&cross, NOW), SosVerdict::Forged);
    let real = msg(&[2; 32], SosReason::VaultWithdrawal, 6, NOW, 1).to_memo(&[8; 32]);
    assert_eq!(book.receive(&real, NOW), SosVerdict::Accepted { index: 0 });
    assert_eq!(book.alerts[0].owner, robin);
    book.alerts[0].state = AlertState::Cancelled {
        restored: Amount::from_credits(3).unwrap(),
    };

    let seed = [5u8; 32];
    let sealed = book.seal(&seed, [1; 32]);
    assert_eq!(GuardianBook::open(&sealed, &seed), Some(book.clone()));
    assert_eq!(GuardianBook::open(&sealed, &[6u8; 32]), None);
    let mut changed = sealed.clone();
    changed[40] ^= 1;
    assert_eq!(GuardianBook::open(&changed, &seed), None);

    assert_eq!(book.remove_ward("nobody").err(), Some(SosError::NotFound));
    assert_eq!(book.remove_ward("sam").unwrap().label, "Sam");
    // With Sam gone, Sam's messages are a stranger's.
    let sam = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 2).to_memo(&[7; 32]);
    assert_eq!(book.receive(&sam, NOW), SosVerdict::Forged);
}

#[test]
fn old_alerts_are_dropped_but_never_fresh_ones() {
    let key = [7u8; 32];
    let mut book = book_guarding(&[1; 32], key);
    let owner = pocket_keypair(&[1; 32]).address();
    let total = MAX_OLD_ALERTS as u64 + 40;
    for i in 0..total {
        let m = SosMessage::new(SosReason::Drill, &owner, 0, NOW + i, i.to_le_bytes());
        assert!(matches!(
            book.receive(&m.to_memo(&key), NOW + i),
            SosVerdict::Accepted { .. }
        ));
    }
    // All fresh: all kept, so every one still stops its own replay.
    assert_eq!(book.alerts.len(), total as usize);
    let first = SosMessage::new(SosReason::Drill, &owner, 0, NOW, 0u64.to_le_bytes());
    assert_eq!(
        book.receive(&first.to_memo(&key), NOW + 50),
        SosVerdict::Replayed
    );
    // Much later one more arrives; the old ones shrink to the cap and it is kept.
    let later = NOW + 10 * SOS_FRESHNESS_SECS;
    let m = SosMessage::new(SosReason::Drill, &owner, 0, later, [0xFF; 8]);
    let SosVerdict::Accepted { index } = book.receive(&m.to_memo(&key), later) else {
        panic!("refused");
    };
    assert_eq!(book.alerts[index].message, m);
    assert_eq!(book.alerts.len(), MAX_OLD_ALERTS + 1);
    // A dropped one can't come back: it is refused for its date.
    assert_eq!(book.receive(&first.to_memo(&key), later), SosVerdict::Stale);
}
