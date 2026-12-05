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
use crate::lanes_and_bundles::{bundle_digest, decode_bundle_ops, verify_bundle_or_lane_sig};
use crate::text_parts::QR_PART_CHARS;

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn addr_of(n: u8) -> Address {
    pocket_keypair(&seed(n)).address()
}

fn no_terms() -> BundleTerms {
    BundleTerms {
        ops_bytes: Vec::new(),
        max_xcr_debit: Amount::ZERO,
        fee: Amount::ZERO,
        salt: [0; 16],
    }
}

fn bits(n: u64) -> Amount {
    Amount::from_bits(n)
}

/// A group of the wallets with seeds `1..=n`, created by wallet 1.
fn group_of(n: u8) -> Group {
    let mut g = Group::create(
        "Lisbon trip",
        addr_of(1),
        "member 1",
        1_800_000_000,
        [7; 16],
    )
    .unwrap();
    for i in 2..=n {
        assert!(g.add_member(addr_of(i), &format!("member {i}")).unwrap());
    }
    g
}

/// An entry signed by everyone who has to sign it.
fn signed(g: &Group, payer: u8, seq: u64, amount: u64, split: Split, n: u8) -> SignedExpense {
    let e = Expense::new(
        g.id,
        addr_of(payer),
        seq,
        bits(amount),
        split,
        "dinner",
        100 + seq,
    )
    .unwrap();
    let mut s = SignedExpense::new(e);
    for i in 1..=n {
        if s.missing_signers().unwrap().contains(&addr_of(i)) {
            assert!(s.sign(&seed(i)).unwrap());
        }
    }
    s
}

fn equal(members: &[u8]) -> Split {
    Split::Equal(members.iter().map(|m| addr_of(*m)).collect())
}

fn fake(n: u8) -> Address {
    Address::from_bytes([n; 32])
}

fn bal(list: &[(u8, i128)]) -> Vec<Balance> {
    list.iter()
        .map(|(a, v)| Balance {
            member: fake(*a),
            net_bits: *v,
        })
        .collect()
}

/// Applies `plan` to `balances` and checks that everyone ends at zero.
fn assert_settles(balances: &[Balance], plan: &SettlementPlan) {
    let mut net: BTreeMap<Address, i128> =
        balances.iter().map(|b| (b.member, b.net_bits)).collect();
    for t in &plan.transfers {
        assert!(!t.amount.is_zero() && t.from != t.to);
        *net.get_mut(&t.from).unwrap() += i128::from(t.amount.bits());
        *net.get_mut(&t.to).unwrap() -= i128::from(t.amount.bits());
    }
    assert!(net.values().all(|v| *v == 0), "{net:?}");
}

#[test]
fn invitation_round_trips_and_its_id_binds_name_and_creator() {
    let g = group_of(3);
    let code = g.to_invite();
    assert!(code.starts_with(GROUP_INVITE_PREFIX));
    assert_eq!(Group::from_invite(&format!("  {code}\n")).unwrap(), g);
    assert_eq!(
        g.id,
        Group::compute_id("Lisbon trip", &addr_of(1), 1_800_000_000, &[7; 16])
    );
    assert!(g.members().windows(2).all(|w| w[0].address < w[1].address));

    // A code with the name, creator, time or salt changed no longer matches its id.
    let mut renamed = g.clone();
    renamed.name = String::from("Lisbon trap");
    assert_eq!(
        Group::from_invite(&renamed.to_invite()),
        Err(TabError::BadCode)
    );
    let mut stolen = g.clone();
    stolen.creator = addr_of(2);
    assert_eq!(
        Group::from_invite(&stolen.to_invite()),
        Err(TabError::BadCode)
    );
    let mut later = g.clone();
    later.created_unix += 1;
    assert_eq!(
        Group::from_invite(&later.to_invite()),
        Err(TabError::BadCode)
    );

    // Other kinds of code, cut-off codes and trailing bytes are refused.
    assert_eq!(
        Group::from_invite("xcrgroupiou1_AAAA"),
        Err(TabError::BadCode)
    );
    assert_eq!(
        Group::from_invite(&code[..code.len() - 9]),
        Err(TabError::BadCode)
    );
    let mut raw = g.encode();
    raw.push(0);
    let padded = format!("{GROUP_INVITE_PREFIX}{}", b64url_encode(&raw));
    assert_eq!(Group::from_invite(&padded), Err(TabError::BadCode));
}

#[test]
fn group_names_and_size_are_limited() {
    let a = addr_of(1);
    assert_eq!(
        Group::create("", a, "me", 0, [0; 16]),
        Err(TabError::BadName)
    );
    assert_eq!(
        Group::create("a\nb", a, "me", 0, [0; 16]),
        Err(TabError::BadName)
    );
    assert_eq!(
        Group::create(&"x".repeat(49), a, "me", 0, [0; 16]),
        Err(TabError::BadName)
    );
    assert_eq!(
        Group::create("ok", a, " ", 0, [0; 16]),
        Err(TabError::BadName)
    );
    let mut g = Group::create("  Flat 4  ", a, "me", 0, [0; 16]).unwrap();
    assert_eq!(g.name, "Flat 4");
    for i in 0..(MAX_GROUP_MEMBERS as u8 - 1) {
        assert!(g.add_member(fake(i), "friend").unwrap());
    }
    assert_eq!(
        g.add_member(fake(200), "one more"),
        Err(TabError::TooManyMembers)
    );
    // Someone already in the group is not added twice and keeps their name.
    assert!(!g.add_member(a, "other name").unwrap());
    assert_eq!(g.member_name(&a), Some("me"));
    assert_eq!(Group::from_invite(&g.to_invite()).unwrap(), g);
}

#[test]
fn rosters_merge_as_a_union_in_any_order() {
    let base = group_of(1);
    let mut on_bob = base.clone();
    on_bob.add_member(addr_of(2), "bob").unwrap();
    let mut on_carol = base.clone();
    on_carol.add_member(addr_of(3), "carol").unwrap();

    let mut one = on_bob.clone();
    assert_eq!(one.merge(&on_carol).unwrap(), 1);
    let mut other = on_carol.clone();
    assert_eq!(other.merge(&on_bob).unwrap(), 1);
    assert_eq!(one, other);
    assert_eq!(one.members().len(), 3);
    assert_eq!(one.merge(&on_carol).unwrap(), 0);

    let stranger = Group::create("Other", addr_of(1), "me", 5, [1; 16]).unwrap();
    assert_eq!(one.merge(&stranger), Err(TabError::WrongGroup));
}

#[test]
fn members_are_found_by_name_or_address() {
    let mut g = group_of(2);
    g.add_member(addr_of(3), "Sam").unwrap();
    g.add_member(addr_of(4), "sam").unwrap();
    assert_eq!(g.resolve_member("MEMBER 2"), Ok(addr_of(2)));
    assert_eq!(g.resolve_member("sam"), Err(TabError::AmbiguousMember));
    assert_eq!(g.resolve_member("nobody"), Err(TabError::UnknownMember));
    let hex = crate::hex::hex_encode(addr_of(3).as_bytes());
    assert_eq!(g.resolve_member(&hex), Ok(addr_of(3)));
    assert_eq!(
        g.resolve_member(&xcr_crypto::format_payable_address(&addr_of(3))),
        Ok(addr_of(3))
    );
    let outsider = crate::hex::hex_encode(fake(9).as_bytes());
    assert_eq!(
        g.resolve_member(&outsider),
        Err(TabError::NotAMember(fake(9)))
    );
}

#[test]
fn equal_split_shares_sum_exactly_and_the_remainder_rotates() {
    let g = group_of(3);
    let mut order = [addr_of(1), addr_of(2), addr_of(3)];
    order.sort();
    let shares_at = |seq: u64, amount: u64| -> Vec<u64> {
        let e = Expense::new(
            g.id,
            addr_of(1),
            seq,
            bits(amount),
            equal(&[3, 1, 2]),
            "",
            0,
        )
        .unwrap();
        let shares = e.shares().unwrap();
        // Always in ascending address order, whatever order the split was given in.
        assert_eq!(shares.iter().map(|(a, _)| *a).collect::<Vec<_>>(), order);
        assert_eq!(shares.iter().map(|(_, s)| s.bits()).sum::<u64>(), amount);
        shares.iter().map(|(_, s)| s.bits()).collect()
    };
    // 100 / 3 = 33 remainder 1: the extra bit starts at position seq % 3.
    assert_eq!(shares_at(0, 100), [34, 33, 33]);
    assert_eq!(shares_at(1, 100), [33, 34, 33]);
    assert_eq!(shares_at(2, 100), [33, 33, 34]);
    assert_eq!(shares_at(3, 100), [34, 33, 33]);
    // 101 / 3 = 33 remainder 2: two extra bits, wrapping round.
    assert_eq!(shares_at(0, 101), [34, 34, 33]);
    assert_eq!(shares_at(2, 101), [34, 33, 34]);
    // No remainder: nothing to assign.
    assert_eq!(shares_at(1, 99), [33, 33, 33]);
    assert_eq!(shares_at(u64::MAX, u64::MAX), [u64::MAX / 3; 3]);
    // Fewer bits than people can't be shared by everyone.
    assert_eq!(
        Expense::new(g.id, addr_of(1), 0, bits(2), equal(&[1, 2, 3]), "", 0),
        Err(TabError::ZeroShare)
    );
}

#[test]
fn malformed_expenses_are_refused() {
    let g = group_of(3);
    let (a, b, c) = (addr_of(1), addr_of(2), addr_of(3));
    let new = |amount: u64, split: Split| Expense::new(g.id, a, 0, bits(amount), split, "", 0);
    assert_eq!(new(0, equal(&[1, 2])), Err(TabError::ZeroAmount));
    assert_eq!(new(10, Split::Equal(vec![])), Err(TabError::BadSplit));
    assert_eq!(new(10, equal(&[1])), Err(TabError::NoDebtor));
    assert_eq!(new(10, equal(&[2, 2])), Err(TabError::DuplicateParticipant));
    let exact =
        |list: &[(Address, u64)]| Split::Exact(list.iter().map(|(m, s)| (*m, bits(*s))).collect());
    assert!(new(10, exact(&[(b, 4), (c, 6)])).is_ok());
    assert_eq!(
        new(10, exact(&[(b, 4), (c, 5)])),
        Err(TabError::SharesDoNotSum)
    );
    assert_eq!(
        new(10, exact(&[(b, 4), (c, 7)])),
        Err(TabError::SharesDoNotSum)
    );
    assert_eq!(new(10, exact(&[(b, 10), (c, 0)])), Err(TabError::ZeroShare));
    assert_eq!(
        new(10, exact(&[(b, 5), (b, 5)])),
        Err(TabError::DuplicateParticipant)
    );
    // Shares whose sum doesn't fit in 64 bits are refused, not wrapped round.
    assert_eq!(
        new(10, exact(&[(b, u64::MAX), (c, 11)])),
        Err(TabError::Overflow)
    );
    assert_eq!(
        Expense::new(g.id, a, 0, bits(10), equal(&[1, 2]), &"m".repeat(141), 0),
        Err(TabError::BadMemo)
    );
    assert_eq!(
        Expense::new(g.id, a, 0, bits(10), equal(&[1, 2]), "two\nlines", 0),
        Err(TabError::BadMemo)
    );
    // A settlement is exactly one payment to one other member.
    let pay = SettlementTransfer {
        from: a,
        to: b,
        amount: bits(5),
    };
    let mut s =
        Expense::settlement(g.id, &pay, 0, Hash32::from_bytes([9; 32]), no_terms(), 0).unwrap();
    assert_eq!(s.debtors().unwrap(), vec![(b, bits(5))]);
    s.split = Split::Equal(vec![b]);
    assert_eq!(s.validate(), Err(TabError::BadSettlement));
    let to_self = SettlementTransfer { to: a, ..pay };
    assert_eq!(
        Expense::settlement(g.id, &to_self, 0, Hash32::ZERO, no_terms(), 0),
        Err(TabError::NoDebtor)
    );
}

#[test]
fn the_digest_covers_every_field_and_is_domain_separated() {
    let g = group_of(3);
    let base = Expense::new(g.id, addr_of(1), 4, bits(90), equal(&[1, 2, 3]), "taxi", 55).unwrap();
    let mut variants = vec![base.clone(); 8];
    variants[0].group_id = Hash32::from_bytes([1; 32]);
    variants[1].payer = addr_of(2);
    variants[2].seq = 5;
    variants[3].amount = bits(91);
    variants[4].split = equal(&[1, 2]);
    variants[4].split.sort();
    variants[5].memo = String::from("bus");
    variants[6].at_unix = 56;
    variants[7].kind = ExpenseKind::Settlement {
        bundle_id: Hash32::ZERO,
        terms: BundleTerms {
            ops_bytes: Vec::new(),
            max_xcr_debit: Amount::ZERO,
            fee: Amount::ZERO,
            salt: [0; 16],
        },
    };
    let mut digests: BTreeSet<Hash32> = variants.iter().map(Expense::digest).collect();
    digests.insert(base.digest());
    assert_eq!(digests.len(), 9);
    // The same shares written as an explicit split are a different entry.
    let exact = Expense::new(
        g.id,
        addr_of(1),
        4,
        bits(90),
        Split::Exact(base.shares().unwrap()),
        "taxi",
        55,
    )
    .unwrap();
    assert_ne!(exact.digest(), base.digest());
    assert_eq!(
        base.digest(),
        domain_hash(EXPENSE_DOMAIN, &[&base.encode()])
    );
    assert_ne!(
        base.digest(),
        domain_hash("XCR.BUNDLE.V1", &[&base.encode()])
    );
}

#[test]
fn an_entry_needs_the_payer_and_every_debtor_and_nobody_else() {
    let g = group_of(4);
    let e = Expense::new(g.id, addr_of(1), 0, bits(90), equal(&[1, 2, 3]), "", 0).unwrap();
    let mut need = vec![addr_of(1), addr_of(2), addr_of(3)];
    need.sort();
    assert_eq!(e.required_signers().unwrap(), need);

    let mut s = SignedExpense::new(e.clone());
    assert_eq!(s.verify(&g), Err(TabError::MissingSignature(need[0])));
    assert!(s.sign(&seed(1)).unwrap());
    assert!(!s.sign(&seed(1)).unwrap(), "signing twice adds nothing");
    assert!(s.verify_partial(&g).is_ok());
    assert!(!s.is_complete());
    assert!(s.sign(&seed(2)).unwrap());
    assert_eq!(s.missing_signers().unwrap(), vec![addr_of(3)]);
    assert_eq!(s.verify(&g), Err(TabError::MissingSignature(addr_of(3))));

    // A member who isn't part of the entry can't sign it, and neither can a stranger.
    assert_eq!(s.sign(&seed(4)), Err(TabError::NotAParty));
    assert_eq!(sign_expense(&seed(9), &e), Err(TabError::NotAParty));
    // A signature from them made over the right digest is still refused.
    let mut outsider_kp = pocket_keypair(&seed(4));
    let outsider = ExpenseSignature {
        pubkey: outsider_kp.public_key(),
        sig: sign_self_contained(&mut outsider_kp, e.digest().as_bytes()),
    };
    assert_eq!(
        s.add_signature(outsider.clone()),
        Err(TabError::WrongSigner(addr_of(4)))
    );
    let mut forced = s.clone();
    forced.signatures.push(outsider);
    assert_eq!(
        forced.verify_partial(&g),
        Err(TabError::WrongSigner(addr_of(4)))
    );

    // Carol's signature on a different entry doesn't count for this one.
    let other = Expense::new(g.id, addr_of(1), 1, bits(90), equal(&[1, 2, 3]), "", 0).unwrap();
    let wrong = sign_expense(&seed(3), &other).unwrap();
    assert_eq!(
        s.add_signature(wrong.clone()),
        Err(TabError::BadSignature(addr_of(3)))
    );
    let mut forced = s.clone();
    forced.signatures.push(wrong);
    assert_eq!(forced.verify(&g), Err(TabError::BadSignature(addr_of(3))));

    // The same signature twice is refused when an entry is checked.
    let mut doubled = s.clone();
    doubled.signatures.push(s.signatures[0].clone());
    assert_eq!(
        doubled.verify_partial(&g),
        Err(TabError::DuplicateSignature(s.signatures[0].signer()))
    );

    assert!(s.sign(&seed(3)).unwrap());
    assert!(s.is_complete());
    assert_eq!(s.verify(&g), Ok(()));

    // Changing anything after signing breaks every signature.
    let mut altered = s.clone();
    altered.expense.amount = bits(900);
    assert!(matches!(altered.verify(&g), Err(TabError::BadSignature(_))));

    // The same entry is refused for another group, and for a roster missing a participant.
    let elsewhere = Group::create("Other", addr_of(1), "me", 1, [2; 16]).unwrap();
    assert_eq!(s.verify(&elsewhere), Err(TabError::WrongGroup));
    let small = group_of(2);
    assert_eq!(small.id, g.id);
    assert_eq!(s.verify(&small), Err(TabError::NotAMember(addr_of(3))));
    // A payer who isn't a member is refused too.
    let from_outside = Expense::new(g.id, addr_of(9), 0, bits(10), equal(&[1, 2]), "", 0).unwrap();
    assert_eq!(
        SignedExpense::new(from_outside).verify_partial(&g),
        Err(TabError::NotAMember(addr_of(9)))
    );
}

#[test]
fn entry_and_signature_codes_round_trip_and_split_into_parts() {
    let g = group_of(3);
    let e = Expense::new(
        g.id,
        addr_of(1),
        0,
        bits(90),
        equal(&[1, 2, 3]),
        "caf\u{e9}",
        7,
    )
    .unwrap();
    let mut at_payer = SignedExpense::new(e.clone());
    at_payer.sign(&seed(1)).unwrap();

    // The payer sends the entry; each debtor checks it and sends back a countersignature.
    let code = at_payer.to_code();
    assert!(code.starts_with(GROUP_EXPENSE_PREFIX));
    let at_bob = SignedExpense::from_code(&code).unwrap();
    assert_eq!(at_bob, at_payer);
    assert!(at_bob.verify_partial(&g).is_ok());
    let from_bob = Countersignature::sign(&seed(2), &at_bob.expense).unwrap();
    let bob_code = from_bob.to_code();
    assert!(bob_code.starts_with(GROUP_SIGNATURE_PREFIX));
    assert!(bob_code.len() < code.len());
    let back = Countersignature::from_code(&bob_code).unwrap();
    assert_eq!(back, from_bob);
    assert_eq!(back.entry_id, e.id());
    assert!(at_payer.add_signature(back.signature).unwrap());

    // Or a debtor signs their copy and sends the whole entry back to be merged.
    let mut at_carol = SignedExpense::from_code(&code).unwrap();
    at_carol.sign(&seed(3)).unwrap();
    assert_eq!(at_payer.merge(&at_carol).unwrap(), 1);
    assert_eq!(at_payer.merge(&at_carol).unwrap(), 0);
    assert_eq!(at_payer.verify(&g), Ok(()));
    let full = at_payer.to_code();
    assert_eq!(SignedExpense::from_code(&full).unwrap(), at_payer);

    // Long codes travel as `xcrpart1_` parts and join again in any order.
    let mut parts = code_parts(&full, QR_PART_CHARS).unwrap();
    assert!(parts.len() > 1);
    assert!(parts.iter().all(|p| p.starts_with(PART_PREFIX)));
    parts.reverse();
    let invite = g.to_invite();
    let pasted = format!("{invite}\n{}\n{bob_code}", parts.join("\n"));
    assert_eq!(
        join_code_parts(&pasted),
        vec![invite, full.clone(), bob_code.clone()]
    );
    // A code missing a part never completes.
    assert!(join_code_parts(&parts[1..].join(" ")).is_empty());

    // Damaged codes are refused.
    assert_eq!(SignedExpense::from_code(&bob_code), Err(TabError::BadCode));
    assert_eq!(
        SignedExpense::from_code(&full[..full.len() - 5]),
        Err(TabError::BadCode)
    );
    assert_eq!(Countersignature::from_code(&full), Err(TabError::BadCode));
    // An entry written with its split out of order is refused rather than re-sorted, so
    // one entry has exactly one encoding and one id.
    let mut unsorted = e.clone();
    if let Split::Equal(list) = &mut unsorted.split {
        list.reverse();
    }
    let mut raw = Vec::new();
    put_bytes16(&mut raw, &unsorted.encode());
    raw.push(0);
    let bad = format!("{GROUP_EXPENSE_PREFIX}{}", b64url_encode(&raw));
    assert_eq!(SignedExpense::from_code(&bad), Err(TabError::BadSplit));
}

#[test]
fn ledger_balances_sum_to_zero_whatever_the_order() {
    let g = group_of(4);
    let (a, b, c, d) = (addr_of(1), addr_of(2), addr_of(3), addr_of(4));
    let entries = vec![
        // Alice pays 100 for Alice, Bob and Carol: 34/33/33 in address order from seq 0.
        signed(&g, 1, 0, 100, equal(&[1, 2, 3]), 4),
        // Bob pays 61 for Carol (40) and Dan (21).
        signed(
            &g,
            2,
            0,
            61,
            Split::Exact(vec![(c, bits(40)), (d, bits(21))]),
            4,
        ),
        // Carol pays 7 for everyone: 1 each and 3 left over.
        signed(&g, 3, 0, 7, equal(&[1, 2, 3, 4]), 4),
    ];
    let ledger = TabLedger::fold(g.clone(), &entries).unwrap();
    assert_eq!(ledger.len(), 3);

    // Work the expected balances out from the shares.
    let mut expect: BTreeMap<Address, i128> = [a, b, c, d].iter().map(|m| (*m, 0)).collect();
    for e in &entries {
        for (who, share) in e.expense.debtors().unwrap() {
            *expect.get_mut(&who).unwrap() -= i128::from(share.bits());
            *expect.get_mut(&e.expense.payer).unwrap() += i128::from(share.bits());
        }
    }
    let balances = ledger.balances();
    assert_eq!(balances.len(), 4);
    for bal in &balances {
        assert_eq!(bal.net_bits, expect[&bal.member]);
    }
    assert_eq!(balances.iter().map(|b| b.net_bits).sum::<i128>(), 0);
    assert!(balances.windows(2).all(|w| w[0].member < w[1].member));
    // Alice is owed what Bob and Carol owe her for the first entry, less her share of the
    // third.
    let first = entries[0].expense.debtors().unwrap();
    let third = entries[2].expense.shares().unwrap();
    let owed: i128 = first.iter().map(|(_, s)| i128::from(s.bits())).sum();
    let owes = i128::from(third.iter().find(|(m, _)| *m == a).unwrap().1.bits());
    assert_eq!(ledger.balance_of(&a), owed - owes);

    // Any order of the same entries gives the same balances and the same state id.
    let orders = [[2, 1, 0], [1, 0, 2], [0, 2, 1]];
    for order in orders {
        let shuffled: Vec<&SignedExpense> = order.iter().map(|i| &entries[*i]).collect();
        let other = TabLedger::fold(g.clone(), shuffled).unwrap();
        assert_eq!(other.balances(), balances);
        assert_eq!(other.state_id(), ledger.state_id());
    }
    let fewer = TabLedger::fold(g.clone(), &entries[..2]).unwrap();
    assert_ne!(fewer.state_id(), ledger.state_id());
    assert_eq!(fewer.balances().iter().map(|b| b.net_bits).sum::<i128>(), 0);

    // Settling the ledger brings everyone to zero.
    let plan = ledger.settlement().unwrap();
    assert_eq!(plan.method, SettlementMethod::Exact);
    assert_settles(&balances, &plan);
}

#[test]
fn ledger_refuses_duplicates_reused_numbers_unsigned_and_foreign_entries() {
    let g = group_of(3);
    let first = signed(&g, 1, 0, 90, equal(&[1, 2, 3]), 3);
    let mut ledger = TabLedger::new(g.clone());
    ledger.apply(&first).unwrap();
    let before = ledger.balances();

    assert_eq!(ledger.apply(&first), Err(TabError::DuplicateEntry));
    // The same payer and number with different content is a different entry and is refused.
    let clash = signed(&g, 1, 0, 60, equal(&[1, 2]), 3);
    assert_eq!(
        ledger.apply(&clash),
        Err(TabError::SequenceReused {
            payer: addr_of(1),
            seq: 0
        })
    );
    // Another payer may use the same number.
    ledger
        .apply(&signed(&g, 2, 0, 30, equal(&[1, 2]), 3))
        .unwrap();
    let after_two = ledger.balances();
    assert_ne!(after_two, before);

    // Missing a debtor's signature.
    let e = Expense::new(g.id, addr_of(1), 1, bits(30), equal(&[2, 3]), "", 0).unwrap();
    let mut partial = SignedExpense::new(e);
    partial.sign(&seed(1)).unwrap();
    partial.sign(&seed(2)).unwrap();
    assert_eq!(
        ledger.apply(&partial),
        Err(TabError::MissingSignature(addr_of(3)))
    );
    // Signed by everyone it names, but one of them isn't in the group.
    let wide = group_of(4);
    let with_dan = signed(&wide, 1, 2, 30, equal(&[2, 4]), 4);
    assert_eq!(
        ledger.apply(&with_dan),
        Err(TabError::NotAMember(addr_of(4)))
    );
    // For another group.
    let other = Group::create("Other", addr_of(1), "member 1", 9, [3; 16]).unwrap();
    let mut other = other;
    other.add_member(addr_of(2), "member 2").unwrap();
    let foreign = signed(&other, 1, 5, 30, equal(&[1, 2]), 2);
    assert_eq!(ledger.apply(&foreign), Err(TabError::WrongGroup));

    // Every refusal left the ledger as it was.
    assert_eq!(ledger.balances(), after_two);
    assert_eq!(ledger.len(), 2);
}

#[test]
fn balances_too_large_to_pay_are_refused_not_wrapped() {
    let g = group_of(2);
    let mut ledger = TabLedger::new(g.clone());
    let all = Split::Exact(vec![(addr_of(2), bits(u64::MAX))]);
    ledger
        .apply(&signed(&g, 1, 0, u64::MAX, all.clone(), 2))
        .unwrap();
    ledger.apply(&signed(&g, 1, 1, u64::MAX, all, 2)).unwrap();
    // The ledger itself holds the sum without wrapping, and still sums to zero.
    let owed = 2 * i128::from(u64::MAX);
    assert_eq!(ledger.balance_of(&addr_of(1)), owed);
    assert_eq!(ledger.balance_of(&addr_of(2)), -owed);
    // But no payment can carry more than 64 bits' worth.
    assert_eq!(ledger.settlement(), Err(TabError::Overflow));

    assert_eq!(
        settle_balances(&bal(&[(1, i128::MAX), (2, i128::MAX)])),
        Err(TabError::Overflow)
    );
    let edge = i128::from(u64::MAX);
    let plan = settle_balances(&bal(&[(1, edge), (2, -edge)])).unwrap();
    assert_eq!(plan.transfers[0].amount, bits(u64::MAX));
    // A Bundle whose payments don't fit in one total is refused.
    let two = [
        SettlementTransfer {
            from: fake(1),
            to: fake(2),
            amount: bits(u64::MAX),
        },
        SettlementTransfer {
            from: fake(1),
            to: fake(3),
            amount: bits(1),
        },
    ];
    assert_eq!(settlement_bundles(&two), Err(TabError::Overflow));
    let one = settlement_bundles(&two[..1]).unwrap();
    assert_eq!(one[0].max_xcr_debit(bits(10)), Err(TabError::Overflow));
}

#[test]
fn settlement_inputs_are_checked() {
    assert_eq!(settle_balances(&[]).unwrap().transfers, vec![]);
    assert_eq!(
        settle_balances(&bal(&[(1, 0), (2, 0)])).unwrap().transfers,
        vec![]
    );
    assert_eq!(
        settle_balances(&bal(&[(1, 5), (2, -4)])),
        Err(TabError::Unbalanced)
    );
    assert_eq!(
        settle_balances(&bal(&[(1, 5), (1, -5)])),
        Err(TabError::DuplicateParticipant)
    );
    let plan = settle_balances(&bal(&[(1, 5), (2, -5), (3, 0)])).unwrap();
    assert_eq!(
        plan.transfers,
        vec![SettlementTransfer {
            from: fake(2),
            to: fake(1),
            amount: bits(5)
        }]
    );
}

#[test]
fn exact_settlement_beats_greedy_when_balances_pair_up() {
    // 7 owes 7 and {6, 4} owe 10: three payments. Greedy pairs the largest debtor (7) with
    // the largest creditor (10) first and needs four.
    let balances = bal(&[(1, 10), (2, 7), (3, -7), (4, -6), (5, -4)]);
    let plan = settle_balances(&balances).unwrap();
    assert_eq!(plan.method, SettlementMethod::Exact);
    assert_eq!(plan.transfers.len(), 3);
    assert_settles(&balances, &plan);
    let pay = |from: u8, to: u8, amount: u64| SettlementTransfer {
        from: fake(from),
        to: fake(to),
        amount: bits(amount),
    };
    assert_eq!(
        plan.transfers,
        vec![pay(3, 2, 7), pay(4, 1, 6), pay(5, 1, 4)]
    );

    let members: Vec<(Address, i128)> = balances.iter().map(|b| (b.member, b.net_bits)).collect();
    let mut greedy = Vec::new();
    greedy_transfers(&members, &mut greedy);
    assert_eq!(greedy.len(), 4);
}

/// The largest number of zero-sum groups `values` divide into, by trying every way of
/// choosing the group that holds the first remaining member. Independent of the solver.
fn most_zero_sum_groups(values: &[i128]) -> usize {
    fn go(values: &[i128], left: u32) -> Option<usize> {
        if left == 0 {
            return Some(0);
        }
        let first = left.trailing_zeros();
        let others = left & !(1 << first);
        let mut best = None;
        // Every subset of the others, joined with the first.
        let mut sub = others;
        loop {
            let group = sub | (1 << first);
            let sum: i128 = (0..values.len())
                .filter(|i| group & (1 << i) != 0)
                .map(|i| values[i])
                .sum();
            if sum == 0
                && let Some(rest) = go(values, left & !group)
            {
                best = best.max(Some(rest + 1));
            }
            if sub == 0 {
                break;
            }
            sub = (sub - 1) & others;
        }
        best
    }
    go(values, (1u32 << values.len()) - 1).unwrap()
}

#[test]
fn exact_settlement_uses_the_fewest_payments_possible() {
    // A fixed pseudo-random sequence, so the cases are the same on every run.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for case in 0..300 {
        let n = 2 + (next() % 8) as usize;
        // Small values, so that subsets summing to zero are common.
        let mut values: Vec<i128> = (0..n - 1).map(|_| i128::from(next() % 9) - 4).collect();
        values.push(-values.iter().sum::<i128>());
        let balances: Vec<Balance> = values
            .iter()
            .enumerate()
            .map(|(i, v)| Balance {
                member: fake(i as u8 + 1),
                net_bits: *v,
            })
            .collect();
        let plan = settle_balances(&balances).unwrap();
        assert_eq!(plan.method, SettlementMethod::Exact);
        assert_settles(&balances, &plan);

        let open: Vec<i128> = values.iter().copied().filter(|v| *v != 0).collect();
        let fewest = open.len() - most_zero_sum_groups(&open);
        assert_eq!(plan.transfers.len(), fewest, "case {case}: {values:?}");

        // The same balances in another order give the same plan.
        let mut reversed = balances.clone();
        reversed.reverse();
        assert_eq!(settle_balances(&reversed).unwrap(), plan);
        reversed.rotate_left(n / 2);
        assert_eq!(settle_balances(&reversed).unwrap(), plan);
    }
}

#[test]
fn exact_settlement_runs_at_its_bound_and_greedy_takes_over_above_it() {
    // Sixteen members: eight pairs that cancel, hidden among each other.
    let mut at_bound = Vec::new();
    for i in 0..8u8 {
        at_bound.push((i + 1, i128::from(i) * 3 + 10));
        at_bound.push((i + 20, -(i128::from(i) * 3 + 10)));
    }
    let balances = bal(&at_bound);
    assert_eq!(balances.len(), EXACT_SETTLEMENT_MAX_MEMBERS);
    let plan = settle_balances(&balances).unwrap();
    assert_eq!(plan.method, SettlementMethod::Exact);
    assert_eq!(plan.transfers.len(), 8);
    assert_settles(&balances, &plan);

    // One more pair and the search is no longer attempted.
    at_bound.push((100, 5));
    at_bound.push((101, -5));
    // Members with nothing owed don't count towards the bound.
    at_bound.push((102, 0));
    let balances = bal(&at_bound);
    let plan = settle_balances(&balances).unwrap();
    assert_eq!(plan.method, SettlementMethod::Greedy);
    assert!(plan.transfers.len() <= 17);
    assert_settles(&balances, &plan);
    let mut shuffled = balances.clone();
    shuffled.reverse();
    shuffled.rotate_left(5);
    assert_eq!(settle_balances(&shuffled).unwrap(), plan);

    // A full group of 32 with uneven balances still settles within m - 1 payments.
    let mut wide: Vec<(u8, i128)> = (1..=31u8).map(|i| (i, i128::from(i) * 7 - 100)).collect();
    wide.push((32, -wide.iter().map(|(_, v)| *v).sum::<i128>()));
    let balances = bal(&wide);
    let plan = settle_balances(&balances).unwrap();
    assert_eq!(plan.method, SettlementMethod::Greedy);
    assert!(plan.transfers.len() <= 31);
    assert_settles(&balances, &plan);
}

#[test]
fn bundles_are_one_per_payer_and_at_most_sixteen_steps() {
    // Wallets 2 and 3 owe wallet 1; wallet 3 also owes wallet 4.
    let pay = |from: u8, to: Address, amount: u64| SettlementTransfer {
        from: addr_of(from),
        to,
        amount: bits(amount),
    };
    let transfers = vec![
        pay(3, addr_of(4), 5),
        pay(2, addr_of(1), 30),
        pay(3, addr_of(1), 20),
    ];
    let bundles = settlement_bundles(&transfers).unwrap();
    assert_eq!(bundles.len(), 2);
    assert!(bundles[0].payer < bundles[1].payer);
    // The same payments in another order give the same bundles.
    let mut reordered = transfers.clone();
    reordered.reverse();
    assert_eq!(settlement_bundles(&reordered).unwrap(), bundles);

    let carol = bundles.iter().find(|b| b.payer == addr_of(3)).unwrap();
    assert_eq!(carol.part, 0);
    assert_eq!(carol.transfers.len(), 2);
    assert!(carol.transfers[0].to < carol.transfers[1].to);
    assert_eq!(carol.total().unwrap(), bits(25));
    let fee = bits(10);
    assert_eq!(carol.max_xcr_debit(fee).unwrap(), bits(35));

    // The salt depends on the group, the ledger state, the payer and the part, and on
    // nothing else: the same settlement always signs to the same Bundle id.
    let (group_id, state) = (Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32]));
    let salt = carol.salt(&group_id, &state);
    assert_eq!(salt, carol.salt(&group_id, &state));
    assert_ne!(salt, carol.salt(&group_id, &Hash32::from_bytes([3; 32])));
    assert_ne!(salt, carol.salt(&state, &state));
    let bob = bundles.iter().find(|b| b.payer == addr_of(2)).unwrap();
    assert_ne!(salt, bob.salt(&group_id, &state));

    // Only the payer's wallet signs it, and what it signs is an ordinary Bundle.
    assert_eq!(
        carol.sign(&crate::TEST_CHAIN, &seed(2), fee, salt),
        Err(TabError::NotThePayer)
    );
    let (sender, pubkey, ops_bytes, batch_id, sig) =
        carol.sign(&crate::TEST_CHAIN, &seed(3), fee, salt).unwrap();
    assert_eq!(sender, addr_of(3));
    assert_eq!(decode_bundle_ops(&ops_bytes).unwrap(), carol.ops());
    assert_eq!(
        batch_id,
        bundle_digest(
            &crate::TEST_CHAIN,
            &sender,
            &ops_bytes,
            bits(35),
            fee,
            &salt
        )
    );
    assert!(verify_bundle_or_lane_sig(&pubkey, &sender, &batch_id, &sig));
    let (.., again, _) = carol.sign(&crate::TEST_CHAIN, &seed(3), fee, salt).unwrap();
    assert_eq!(again, batch_id);

    // Twenty recipients: sixteen in the first Bundle and four in the second.
    let many: Vec<SettlementTransfer> = (1..=20u8)
        .rev()
        .map(|i| pay(2, fake(i), u64::from(i)))
        .collect();
    let split = settlement_bundles(&many).unwrap();
    assert_eq!(split.len(), 2);
    assert_eq!(
        (split[0].part, split[0].transfers.len()),
        (0, MAX_BUNDLE_STEPS)
    );
    assert_eq!((split[1].part, split[1].transfers.len()), (1, 4));
    assert_eq!(split[0].transfers[0].to, fake(1));
    assert_eq!(split[1].transfers[3].to, fake(20));
    assert_ne!(
        split[0].salt(&group_id, &state),
        split[1].salt(&group_id, &state)
    );
    assert!(decode_bundle_ops(&crate::encode_bundle_ops(&split[0].ops())).is_some());

    // Two payments between the same pair become one step; empty ones are refused.
    let twice = [pay(2, addr_of(1), 3), pay(2, addr_of(1), 4)];
    let merged = settlement_bundles(&twice).unwrap();
    assert_eq!(merged[0].transfers, vec![pay(2, addr_of(1), 7)]);
    assert_eq!(
        settlement_bundles(&[pay(2, addr_of(1), 0)]),
        Err(TabError::BadTransfer)
    );
    assert_eq!(
        settlement_bundles(&[pay(2, addr_of(2), 1)]),
        Err(TabError::BadTransfer)
    );
    assert_eq!(settlement_bundles(&[]).unwrap(), vec![]);
}

#[test]
fn a_tab_from_first_expense_to_recorded_settlement() {
    let g = group_of(3);
    let (a, b, c) = (addr_of(1), addr_of(2), addr_of(3));
    let mut tab = GroupTab::new(g.clone());
    assert_eq!(tab.next_seq(&a).unwrap(), 0);

    // Alice pays 90 for all three; it counts only once Bob and Carol have signed.
    let e = Expense::new(g.id, a, 0, bits(90), equal(&[1, 2, 3]), "dinner", 10).unwrap();
    let mut entry = SignedExpense::new(e);
    entry.sign(&seed(1)).unwrap();
    assert_eq!(tab.record(&entry).unwrap(), Recorded::New);
    assert_eq!(tab.record(&entry).unwrap(), Recorded::Unchanged);
    assert_eq!(tab.pending().len(), 1);
    assert!(tab.ledger().unwrap().is_empty());
    assert_eq!(tab.next_seq(&a).unwrap(), 1);

    let from_bob = Countersignature::sign(&seed(2), &entry.expense).unwrap();
    assert_eq!(
        tab.countersign(&from_bob).unwrap(),
        Recorded::MoreSignatures(1)
    );
    assert_eq!(tab.countersign(&from_bob).unwrap(), Recorded::Unchanged);
    let mut carols = entry.clone();
    carols.sign(&seed(3)).unwrap();
    assert_eq!(tab.record(&carols).unwrap(), Recorded::MoreSignatures(1));
    assert!(tab.pending().is_empty());

    // A countersignature for an entry this device lacks, or for another group, is refused.
    let unknown = Expense::new(g.id, a, 9, bits(30), equal(&[2, 3]), "", 0).unwrap();
    let stray = Countersignature::sign(&seed(2), &unknown).unwrap();
    assert_eq!(tab.countersign(&stray), Err(TabError::UnknownEntry));
    let mut elsewhere = stray.clone();
    elsewhere.group_id = Hash32::ZERO;
    assert_eq!(tab.countersign(&elsewhere), Err(TabError::WrongGroup));
    // So is a second entry under a number the payer already used.
    let mut reuse =
        SignedExpense::new(Expense::new(g.id, a, 0, bits(50), equal(&[1, 2]), "", 11).unwrap());
    reuse.sign(&seed(1)).unwrap();
    assert_eq!(
        tab.record(&reuse),
        Err(TabError::SequenceReused { payer: a, seq: 0 })
    );

    let ledger = tab.ledger().unwrap();
    assert_eq!(ledger.balance_of(&a), 60);
    assert_eq!(ledger.balance_of(&b), -30);
    assert_eq!(ledger.balance_of(&c), -30);
    let plan = ledger.settlement().unwrap();
    assert_eq!(plan.transfers.len(), 2);
    let bundles = settlement_bundles(&plan.transfers).unwrap();
    assert_eq!(bundles.len(), 2, "two payers, so two Bundles");

    // Bob pays on chain, then records it; it counts once Alice confirms.
    let bobs = bundles.iter().find(|x| x.payer == b).unwrap();
    let salt = bobs.salt(&g.id, &ledger.state_id());
    let (.., bundle_id, _) = bobs
        .sign(&crate::TEST_CHAIN, &seed(2), bits(10), salt)
        .unwrap();
    let terms = bobs.terms(bits(10), salt).unwrap();
    let paid = Expense::settlement(
        g.id,
        &bobs.transfers[0],
        tab.next_seq(&b).unwrap(),
        bundle_id,
        terms.clone(),
        20,
    )
    .unwrap();
    assert_eq!(
        paid.kind,
        ExpenseKind::Settlement {
            bundle_id,
            terms: terms.clone()
        }
    );
    // Alice can see from the entry alone that the Bundle pays her what it says, and refuses an
    // entry whose Bundle pays her less, pays someone else, or is not the Bundle it names.
    assert_eq!(
        paid.check_settlement_bundle(&crate::TEST_CHAIN),
        Ok(bundle_id)
    );
    let pays = |to: Address, amount: Amount| {
        let mut e = paid.clone();
        let ops_bytes = encode_bundle_ops(&[BundleOp::TransferXcr { to, amount }]);
        let max_xcr_debit = amount.checked_add(bits(10)).unwrap();
        e.kind = ExpenseKind::Settlement {
            bundle_id: bundle_digest(
                &crate::TEST_CHAIN,
                &b,
                &ops_bytes,
                max_xcr_debit,
                bits(10),
                &salt,
            ),
            terms: BundleTerms {
                ops_bytes,
                max_xcr_debit,
                fee: bits(10),
                salt,
            },
        };
        e.check_settlement_bundle(&crate::TEST_CHAIN)
    };
    assert!(pays(a, paid.amount).is_ok());
    assert_eq!(
        pays(a, bits(paid.amount.bits() - 1)),
        Err(TabError::SettlementBundleMismatch)
    );
    assert_eq!(
        pays(c, paid.amount),
        Err(TabError::SettlementBundleMismatch)
    );
    let mut renamed = paid.clone();
    if let ExpenseKind::Settlement { bundle_id, .. } = &mut renamed.kind {
        *bundle_id = Hash32::from_bytes([7; 32]);
    }
    assert_eq!(
        renamed.check_settlement_bundle(&crate::TEST_CHAIN),
        Err(TabError::SettlementBundleMismatch)
    );
    // An entry round-trips through its code with its terms.
    let code = SignedExpense::new(paid.clone()).to_code();
    assert_eq!(SignedExpense::from_code(&code).unwrap().expense, paid);
    let mut paid = SignedExpense::new(paid);
    paid.sign(&seed(2)).unwrap();
    tab.record(&paid).unwrap();
    assert_eq!(
        tab.ledger().unwrap().balance_of(&b),
        -30,
        "not confirmed yet"
    );
    // A pending entry can be dropped; a complete one can't.
    let mut scratch = tab.clone();
    assert!(scratch.discard_pending(&paid.id()));
    assert!(!scratch.discard_pending(&entry.id()));
    assert_eq!(scratch.entries().len(), 1);

    let from_alice = Countersignature::sign(&seed(1), &paid.expense).unwrap();
    tab.countersign(&from_alice).unwrap();
    let ledger = tab.ledger().unwrap();
    assert_eq!(ledger.balance_of(&b), 0);
    assert_eq!(ledger.balance_of(&a), 30);
    assert_eq!(ledger.balance_of(&c), -30);
    let rest = ledger.settlement().unwrap();
    assert_eq!(
        rest.transfers,
        vec![SettlementTransfer {
            from: c,
            to: a,
            amount: bits(30)
        }]
    );
    // The state changed, so Carol's Bundle gets a different salt than it had before.
    let carols = &settlement_bundles(&rest.transfers).unwrap()[0];
    assert_ne!(carols.salt(&g.id, &ledger.state_id()), salt);
}

#[test]
fn the_book_is_sealed_to_its_wallet_and_finds_groups() {
    let g = group_of(3);
    let mut book = GroupTabBook::default();
    assert_eq!(book.resolve(""), Err(TabError::NoSuchGroup));
    assert_eq!(book.add_group(&g).unwrap(), 3);
    assert_eq!(book.resolve(""), Ok(g.id));
    let mut wider = g.clone();
    wider.add_member(addr_of(4), "member 4").unwrap();
    assert_eq!(book.add_group(&wider).unwrap(), 1);
    assert_eq!(book.tab(&g.id).unwrap().group.members().len(), 4);

    let other = Group::create("Flat", addr_of(1), "me", 3, [9; 16]).unwrap();
    book.add_group(&other).unwrap();
    assert_eq!(book.resolve(""), Err(TabError::AmbiguousGroup));
    assert_eq!(book.resolve("lisbon TRIP"), Ok(g.id));
    assert_eq!(book.resolve(&other.id.to_hex()[..8]), Ok(other.id));
    assert_eq!(
        book.resolve(&other.id.to_hex()[..3]),
        Err(TabError::NoSuchGroup)
    );
    assert_eq!(book.resolve("nope"), Err(TabError::NoSuchGroup));

    let complete = signed(&wider, 1, 0, 90, equal(&[1, 2, 3]), 3);
    let mut pending = SignedExpense::new(
        Expense::new(g.id, addr_of(2), 0, bits(40), equal(&[2, 4]), "", 50).unwrap(),
    );
    pending.sign(&seed(2)).unwrap();
    let tab = book.tab_mut(&g.id).unwrap();
    tab.record(&pending).unwrap();
    tab.record(&complete).unwrap();
    // Kept in order of time whatever order they were recorded in.
    assert_eq!(tab.entries()[0].id(), pending.id());

    let sealed = book.seal(&seed(1), [5; 32]);
    assert_eq!(GroupTabBook::open(&sealed, &seed(1)).unwrap(), book);
    assert_eq!(
        GroupTabBook::open(&sealed, &seed(2)),
        Err(TabError::BadBook)
    );
    let mut damaged = sealed.clone();
    damaged[40] ^= 1;
    assert_eq!(
        GroupTabBook::open(&damaged, &seed(1)),
        Err(TabError::BadBook)
    );
    assert!(!sealed.windows(11).any(|w| w == b"Lisbon trip"));

    let dir = std::env::temp_dir().join(format!("xcr_group_tabs_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("wallet.grouptabs");
    assert_eq!(
        GroupTabBook::load(&path, &seed(1)).unwrap(),
        GroupTabBook::default()
    );
    book.save(&path, &seed(1)).unwrap();
    assert_eq!(GroupTabBook::load(&path, &seed(1)).unwrap(), book);
    // A book that is there but can't be opened is an error, never an empty book.
    assert!(GroupTabBook::load(&path, &seed(2)).is_err());
    fs::write(&path, b"junk").unwrap();
    assert!(GroupTabBook::load(&path, &seed(1)).is_err());
    let _ = fs::remove_dir_all(&dir);
}
