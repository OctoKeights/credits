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

const CHAIN: ChainDomain = ChainDomain::new("xcr-test", Hash32::ZERO);
/// The seal before the ones these tests build.
const PREV: Hash32 = Hash32([0x9a; 32]);

struct Bench {
    rules: RuleSchedule,
    seed: Hash32,
    keys: Vec<Keypair>,
    dag: EpochShareDag,
    meta: BTreeMap<Address, (PublicKey, PublicKey)>,
}

fn mine(b: &Bench, author: Address, from_nonce: u64) -> ComputeShare {
    let r0 = b.rules.rules_at(EpochId(0));
    ComputeShare::mine_cpu_share(
        EpochId(0),
        &b.seed,
        author,
        None,
        vec![],
        from_nonce,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    )
}

fn nonce_of(share: &ComputeShare) -> u64 {
    match &share.work {
        WorkProof::CpuVm { nonce, .. } => *nonce,
        _ => unreachable!("a CPU share"),
    }
}

/// A Share-DAG for epoch 0 holding one share from each of `authors` miners.
fn bench(authors: u8) -> Bench {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32::from_bytes([0x5e; 32]);
    let keys: Vec<Keypair> = (0..authors)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x30 + i; 32]))
        .collect();
    let mut b = Bench {
        dag: new_share_dag(&rules, EpochId(0), seed),
        rules,
        seed,
        keys,
        meta: BTreeMap::new(),
    };
    for i in 0..b.keys.len() {
        let (address, pk) = (b.keys[i].address(), b.keys[i].public_key());
        let share = mine(&b, address, 0);
        assert_eq!(b.dag.upsert_best_cpu_share(share), Ok(true));
        b.meta.insert(address, (pk, pk));
    }
    b
}

fn body_of(b: &Bench, shares: SealShares, time_unix: u64, fees: u64) -> SealBody {
    let verified = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares)
        .expect("the bench's shares verify");
    let settled_fees = Amount::from_bits(fees);
    let place = SealPlace {
        rules: &b.rules,
        epoch: EpochId(0),
        epoch_seed: b.seed,
        prev_seal_id: Hash32::ZERO,
        endurance: SecurityEndurancePool::new(),
        supply: Default::default(),
    };
    let (header, next_committee) = header_of(
        &place,
        time_unix,
        &[],
        &SealReserves::default(),
        settled_fees,
        &shares,
        &verified,
    );
    let id = seal_header_id(&CHAIN, &header);
    SealBody {
        proposal: SealProposal {
            epoch: EpochId(0),
            round: 0,
            valid_round: None,
            seal_id: id,
            proposer: b.keys[0].address(),
            signature: Vec::new(),
        },
        time_unix,
        ops: Vec::new(),
        reserves: SealReserves::default(),
        settled_fees,
        authors: author_shares(&shares, |a| verified.author_weight(a)),
        shares,
        verified,
        header,
        next_committee,
    }
}

/// The id of a seal with these parts, following [`PREV`] and with a fixed outcome.
#[allow(clippy::too_many_arguments)]
fn id_of(
    chain: &ChainDomain,
    epoch: EpochId,
    seed: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> Hash32 {
    seal_header_id(
        chain,
        &header_with(epoch, seed, time_unix, ops, reserves, fees, shares),
    )
}

#[allow(clippy::too_many_arguments)]
fn header_with(
    epoch: EpochId,
    seed: &Hash32,
    time_unix: u64,
    ops: &[Hash32],
    reserves: &SealReserves,
    fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> SealHeader {
    SealHeader {
        epoch,
        epoch_seed: *seed,
        prev_seal_id: PREV,
        time_unix,
        body_digest: seal_body_digest(ops, reserves, fees, shares),
        next_epoch_seed: Hash32([0x11; 32]),
        next_committee_root: Hash32([0x22; 32]),
        endurance_after: Amount::from_bits(33),
    }
}

/// What a validator knows once it has held the bench's shares for longer than the grace.
fn settled_knowledge(b: &Bench) -> KnownWork {
    let mut known = KnownWork::default();
    let t0 = Instant::now();
    let grace = Duration::from_millis(200);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0, grace);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace, grace);
    known
}

const NOW: u64 = 1_800_000_000;

fn verdict(b: &Bench, known: &KnownWork, body: &SealBody, first: bool, fees_seen: i64) -> Verdict {
    judge_seal(
        body,
        first,
        NOW,
        NOW - 60,
        Some(Duration::from_secs(60)),
        known,
        &b.dag,
        &b.meta,
        fees_seen,
    )
}

#[test]
fn the_seal_id_changes_with_any_part_of_the_seal() {
    let b = bench(2);
    let shares = select_seal_shares(&b.dag, &b.meta);
    let fees = Amount::from_bits(7);
    // The contract operations a seal runs, and the order it runs them in, are part of it.
    let ops = [Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32])];
    let swapped = [ops[1], ops[0]];
    // So is what the seal reserves for them.
    let none = SealReserves::default();
    let pocket = SealReserves {
        pockets: vec![(Address::from_bytes([4; 32]), 2)],
        stealth: Vec::new(),
        pool: None,
    };
    let later = SealReserves {
        pockets: vec![(Address::from_bytes([4; 32]), 3)],
        stealth: Vec::new(),
        pool: None,
    };
    let output = SealReserves {
        pockets: Vec::new(),
        stealth: vec![(Address::from_bytes([4; 32]), Amount::from_bits(2))],
        pool: None,
    };
    let id = id_of(&CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares);
    assert_eq!(
        id,
        id_of(&CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares)
    );

    let other_seed = Hash32::from_bytes([0x5f; 32]);
    let mut reordered = shares.clone();
    reordered.reverse();
    let mut repaid = shares.clone();
    repaid[0].2 = repaid[1].2;
    let mut reweighted = shares.clone();
    reweighted[0].0.verified_weight += 1;
    for different in [
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &pocket,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &later,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &output,
            fees,
            &shares,
        ),
        id_of(
            &ChainDomain::new("xcr-other", Hash32::ZERO),
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &shares,
        ),
        id_of(&CHAIN, EpochId(1), &b.seed, NOW, &ops, &none, fees, &shares),
        id_of(
            &CHAIN,
            EpochId(0),
            &other_seed,
            NOW,
            &ops,
            &none,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW + 1,
            &ops,
            &none,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            Amount::from_bits(8),
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops[..1],
            &none,
            fees,
            &shares,
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &swapped,
            &none,
            fees,
            &shares,
        ),
        id_of(&CHAIN, EpochId(0), &b.seed, NOW, &[], &none, fees, &shares),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &shares[..1],
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &reordered,
        ),
        id_of(&CHAIN, EpochId(0), &b.seed, NOW, &ops, &none, fees, &repaid),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &none,
            fees,
            &reweighted,
        ),
    ] {
        assert_ne!(id, different);
    }
    // The id also commits to the network's genesis, the seal before and what the seal leads to:
    // the next epoch's seed and committee and the Endurance Pool.
    let header = header_with(EpochId(0), &b.seed, NOW, &ops, &none, fees, &shares);
    assert_eq!(seal_header_id(&CHAIN, &header), id);
    let other_genesis = ChainDomain::new(CHAIN.chain_id, Hash32([1; 32]));
    assert_ne!(seal_header_id(&other_genesis, &header), id);
    for change in [
        |h: &mut SealHeader| h.prev_seal_id = Hash32::ZERO,
        |h: &mut SealHeader| h.next_epoch_seed = Hash32([0x12; 32]),
        |h: &mut SealHeader| h.next_committee_root = Hash32([0x23; 32]),
        |h: &mut SealHeader| h.endurance_after = Amount::from_bits(34),
    ] {
        let mut changed = header.clone();
        change(&mut changed);
        assert_ne!(seal_header_id(&CHAIN, &changed), id);
    }
    assert_ne!(
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &pocket,
            fees,
            &shares
        ),
        id_of(
            &CHAIN,
            EpochId(0),
            &b.seed,
            NOW,
            &ops,
            &later,
            fees,
            &shares
        )
    );
}

#[test]
fn a_proposer_seals_every_share_it_holds_when_they_fit() {
    let b = bench(3);
    let shares = select_seal_shares(&b.dag, &b.meta);
    assert_eq!(shares.len(), 3);
    let authors: BTreeSet<Address> = shares.iter().map(|(s, _, _)| s.author).collect();
    assert_eq!(authors.len(), 3);
    for (share, author_pk, reward_pk) in &shares {
        assert_eq!(b.meta[&share.author], (*author_pk, *reward_pk));
    }
    assert!(verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares).is_ok());
}

fn address(n: u8) -> Address {
    Address::from_bytes([n; 32])
}

/// When an epoch's shares don't all fit, the proposer's choice and the validators' check
/// are the same rule: every author it leaves out is one a validator accepts as left out,
/// and no author it included could have been dropped instead.
#[test]
fn an_author_is_left_out_only_when_its_shares_did_not_fit() {
    // 300 authors of two shares each: 600 shares against a limit of 512.
    let mut per_author = BTreeMap::new();
    for n in 0..300u16 {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        per_author.insert(
            Address::from_bytes(bytes),
            AuthorShares {
                weight: 1_000 + u64::from(n % 7),
                count: 2,
                bytes: 400,
            },
        );
    }
    let chosen = choose_authors(&per_author);
    assert_eq!(chosen.len(), MAX_EPOCH_SEAL_SHARES / 2);
    let included: BTreeMap<Address, AuthorShares> = per_author
        .iter()
        .filter(|(a, _)| chosen.contains(a))
        .map(|(a, per)| (*a, *per))
        .collect();
    let lightest_in = included.values().map(|per| per.weight).min().unwrap();
    for (author, per) in &per_author {
        if chosen.contains(author) {
            continue;
        }
        assert!(
            per.weight <= lightest_in,
            "only the lightest authors are left out"
        );
        assert!(omission_is_justified(&included, author, *per));
    }
    // A proposer that drops one of the heaviest authors to make room for anyone else is
    // caught: that author would have fitted when its turn came.
    let (heaviest, per) = included
        .iter()
        .max_by_key(|(_, per)| per.weight)
        .map(|(a, per)| (*a, *per))
        .unwrap();
    let mut censored = included.clone();
    censored.remove(&heaviest);
    assert!(!omission_is_justified(&censored, &heaviest, per));
}

#[test]
fn a_seal_with_room_may_leave_nobody_out() {
    let mut included = BTreeMap::new();
    included.insert(
        address(1),
        AuthorShares {
            weight: 900,
            count: 2,
            bytes: 500,
        },
    );
    let light = AuthorShares {
        weight: 1,
        count: 1,
        bytes: 250,
    };
    assert!(!omission_is_justified(&included, &address(2), light));

    // Full by size rather than by count.
    included.insert(
        address(3),
        AuthorShares {
            weight: 800,
            count: 2,
            bytes: MAX_SEAL_SHARES_WIRE_BYTES - 600,
        },
    );
    assert!(omission_is_justified(&included, &address(2), light));
    // But an author heavier than those was considered first, when the seal was empty.
    let heavy = AuthorShares {
        weight: 5_000,
        ..light
    };
    assert!(!omission_is_justified(&included, &address(2), heavy));
}

#[test]
fn work_counts_as_known_only_after_the_grace_period() {
    let mut b = bench(2);
    let grace = Duration::from_millis(200);
    let t0 = Instant::now();
    let mut known = KnownWork::default();
    known.refresh(EpochId(0), &b.dag, &b.meta, t0, grace);
    assert!(known.authors.values().all(|w| w.settled == 0));
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace / 2, grace);
    assert!(known.authors.values().all(|w| w.settled == 0));
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace, grace);
    let author = b.keys[0].address();
    let first_weight = b.dag.worker_weight(&author);
    assert_eq!(known.authors[&author].settled, first_weight);

    // More work from the author: the new total is not insisted on until it too has aged,
    // but the old one still is.
    let first = b
        .dag
        .shares()
        .iter()
        .find(|s| s.author == author)
        .unwrap()
        .clone();
    let second = mine(&b, author, nonce_of(&first) + 1);
    assert_eq!(b.dag.upsert_best_cpu_share(second), Ok(true));
    let more = b.dag.worker_weight(&author);
    assert!(more > first_weight);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace * 2, grace);
    assert_eq!(known.authors[&author].settled, first_weight);
    known.refresh(EpochId(0), &b.dag, &b.meta, t0 + grace * 3, grace);
    assert_eq!(known.authors[&author].settled, more);

    // A new epoch starts from nothing.
    let next = new_share_dag(&b.rules, EpochId(1), b.seed);
    known.refresh(EpochId(1), &next, &BTreeMap::new(), t0 + grace * 4, grace);
    assert!(known.authors.is_empty());
}

#[test]
fn a_validator_votes_for_a_seal_that_credits_all_the_work_it_knows() {
    let b = bench(3);
    let known = settled_knowledge(&b);
    let body = body_of(&b, select_seal_shares(&b.dag, &b.meta), NOW, 0);
    assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Valid);
}

#[test]
fn a_validator_refuses_a_seal_that_leaves_out_a_miner_it_knows() {
    let b = bench(3);
    let known = settled_knowledge(&b);
    let censored_author = b.keys[2].address();
    let shares: SealShares = select_seal_shares(&b.dag, &b.meta)
        .into_iter()
        .filter(|(s, _, _)| s.author != censored_author)
        .collect();
    let body = body_of(&b, shares, NOW, 0);
    assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Invalid);

    // A miner this validator has only just heard of may be missing: the proposer may
    // honestly not have its share yet.
    let mut fresh = KnownWork::default();
    fresh.refresh(
        EpochId(0),
        &b.dag,
        &b.meta,
        Instant::now(),
        Duration::from_secs(2),
    );
    assert_eq!(verdict(&b, &fresh, &body, true, 0), Verdict::Valid);
}

#[test]
fn a_validator_refuses_a_seal_that_credits_a_miner_with_less_than_it_knows() {
    let mut b = bench(2);
    let author = b.keys[1].address();
    let first = b
        .dag
        .shares()
        .iter()
        .find(|s| s.author == author)
        .unwrap()
        .clone();
    let second = mine(&b, author, nonce_of(&first) + 1);
    assert_eq!(b.dag.upsert_best_cpu_share(second.clone()), Ok(true));
    let known = settled_knowledge(&b);
    let shares: SealShares = select_seal_shares(&b.dag, &b.meta)
        .into_iter()
        .filter(|(s, _, _)| s.id != second.id)
        .collect();
    assert_eq!(shares.len(), 2);
    let body = body_of(&b, shares, NOW, 0);
    assert_eq!(verdict(&b, &known, &body, true, 0), Verdict::Invalid);
}

#[test]
fn a_validator_checks_the_time_a_seal_carries() {
    let b = bench(2);
    let known = settled_knowledge(&b);
    let shares = select_seal_shares(&b.dag, &b.meta);
    let at = |time| body_of(&b, shares.clone(), time, 0);

    // Not earlier than the last seal (which `verdict` puts a minute ago), nor far ahead.
    assert_eq!(
        verdict(&b, &known, &at(NOW - 61), true, 0),
        Verdict::Invalid
    );
    assert_eq!(
        verdict(&b, &known, &at(NOW - 61), false, 0),
        Verdict::Invalid
    );
    assert_eq!(
        verdict(&b, &known, &at(NOW + SEAL_TIME_MAX_AHEAD_SECS + 1), true, 0),
        Verdict::Invalid
    );
    assert_eq!(
        verdict(&b, &known, &at(NOW + SEAL_TIME_MAX_AHEAD_SECS), true, 0),
        Verdict::Valid
    );
    // A new proposal must be recent. One proposed again in a later round keeps the time
    // the committee accepted when it was first proposed.
    let stale = at(NOW - SEAL_TIME_MAX_BEHIND_SECS - 1);
    assert_eq!(verdict(&b, &known, &stale, true, 0), Verdict::Invalid);
    assert_eq!(verdict(&b, &known, &stale, false, 0), Verdict::Valid);
    assert_eq!(
        verdict(&b, &known, &at(NOW - SEAL_TIME_MAX_BEHIND_SECS), true, 0),
        Verdict::Valid
    );
}

/// Proves CLAIM-SAFE-10.
#[test]
fn consensus_time_moves_at_least_a_second_and_at_most_three_epochs_per_seal() {
    use xcr_kernel::seal::{proposed_seal_time, seal_time_cap_secs};
    let b = bench(2);
    let known = settled_knowledge(&b);
    let shares = select_seal_shares(&b.dag, &b.meta);
    let at = |time| body_of(&b, shares.clone(), time, 0);
    let epoch = Duration::from_secs(60);
    let judge_under = |body: &SealBody, now: u64, last: u64, cap_epoch: Option<Duration>| {
        judge_seal(body, true, now, last, cap_epoch, &known, &b.dag, &b.meta, 0)
    };
    let judge = |body: &SealBody, now: u64, last: u64, epoch: Duration| {
        judge_under(body, now, last, Some(epoch))
    };
    let cap = seal_time_cap_secs(60_000);
    assert_eq!(cap, 180, "three 60-second epochs");

    // The floor: a seal must take a later second than the last one.
    let last = NOW - 5;
    assert_eq!(judge(&at(last), NOW, last, epoch), Verdict::Invalid);
    assert_eq!(judge(&at(last + 1), NOW, last, epoch), Verdict::Valid);
    // Test networks with sub-second epochs keep only "not earlier".
    let fast = Duration::from_millis(700);
    assert_eq!(judge(&at(last), NOW, last, fast), Verdict::Valid);
    assert_eq!(judge(&at(last - 1), NOW, last, fast), Verdict::Invalid);

    // The cap: a quorum whose clocks were all moved a day ahead still can't move consensus
    // time more than three epochs in one seal, even when the seal matches their clocks.
    let last = NOW;
    let spoofed_now = NOW + 86_400;
    assert_eq!(
        judge(&at(spoofed_now), spoofed_now, last, epoch),
        Verdict::Invalid
    );
    assert_eq!(
        judge(&at(last + cap + 1), spoofed_now, last, epoch),
        Verdict::Invalid
    );
    // After a halt (or against such clocks), a seal dated exactly at the cap is consensus time
    // catching up: it may be far behind the clock. One short of the cap may not.
    assert_eq!(
        judge(&at(last + cap), spoofed_now, last, epoch),
        Verdict::Valid
    );
    assert_eq!(
        judge(&at(last + cap - 1), spoofed_now, last, epoch),
        Verdict::Invalid
    );
    // The proposer dates its seals by the same rule, so its committee accepts them.
    for now in [last, last + 1, last + 60, last + cap, spoofed_now] {
        let t = proposed_seal_time(now, last, Some(60_000));
        assert!(t > last && t <= last + cap, "{now} -> {t}");
        assert_eq!(judge(&at(t), now, last, epoch), Verdict::Valid, "{now}");
    }

    // Where the rules leave the cap off (the practice network before its second entry), the
    // old rule stands: not earlier than the last seal, and as far ahead as the clocks say.
    assert_eq!(
        judge_under(&at(spoofed_now), spoofed_now, last, None),
        Verdict::Valid
    );
    assert_eq!(judge_under(&at(last), NOW, last, None), Verdict::Valid);
    assert_eq!(
        judge_under(&at(last - 1), NOW, last, None),
        Verdict::Invalid
    );
    assert_eq!(proposed_seal_time(spoofed_now, last, None), spoofed_now);
    // The rule table turns it on where this release says.
    for net in [NetworkProfile::Mainnet, NetworkProfile::LocalDevnet] {
        assert!(
            RuleSchedule::for_network(net)
                .rules_at(EpochId(0))
                .seal_time_cap
        );
    }
    let practice = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    assert!(!practice.rules_at(EpochId(0)).seal_time_cap);
    assert!(
        practice
            .rules_at(xcr_consensus::PRACTICE_SUPPLY_FLOOR_EPOCH)
            .seal_time_cap
    );
}

#[test]
fn a_validator_only_settles_fees_it_has_seen_paid() {
    let b = bench(2);
    let known = settled_knowledge(&b);
    let body = body_of(&b, select_seal_shares(&b.dag, &b.meta), NOW, 500);
    assert_eq!(verdict(&b, &known, &body, true, 499), Verdict::AwaitingFees);
    assert_eq!(verdict(&b, &known, &body, true, -3), Verdict::AwaitingFees);
    assert_eq!(verdict(&b, &known, &body, true, 500), Verdict::Valid);
    assert_eq!(verdict(&b, &known, &body, true, 9_000), Verdict::Valid);
}

/// Whoever builds a seal can't credit an author (itself, say) with more shares than every
/// node keeps for an author.
#[test]
fn a_seal_cannot_credit_an_author_with_more_shares_than_nodes_keep() {
    let b = bench(2);
    let (address, pk) = (b.keys[0].address(), b.keys[0].public_key());
    let mut shares = select_seal_shares(&b.dag, &b.meta);
    let mut last = shares
        .iter()
        .find(|(s, _, _)| s.author == address)
        .map(|(s, _, _)| s.clone())
        .unwrap();
    for extra in 1..=MAX_CPU_SHARES_PER_WORKER {
        last = mine(&b, address, nonce_of(&last) + 1);
        shares.push((last.clone(), pk, pk));
        let result = verify_seal_shares(&b.rules, EpochId(0), &b.seed, &[], &shares);
        assert_eq!(result.is_ok(), extra < MAX_CPU_SHARES_PER_WORKER);
    }
}

#[test]
fn a_validators_votes_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("xcr_seal_votes_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(load_seal_safety_state(&dir), None);
    let id = Hash32::from_bytes([9; 32]);
    let mut state = SealSafetyState {
        epoch: EpochId(41),
        locked: Some((1, id)),
        signed: BTreeMap::new(),
    };
    state.signed.insert((0, SealVoteKind::Prevote), None);
    state.signed.insert((1, SealVoteKind::Prevote), Some(id));
    save_seal_safety_state(&dir, &state).unwrap();
    assert_eq!(load_seal_safety_state(&dir), Some(state.clone()));
    state.signed.insert((1, SealVoteKind::Precommit), Some(id));
    save_seal_safety_state(&dir, &state).unwrap();
    assert_eq!(load_seal_safety_state(&dir), Some(state));
    // A damaged file is not mistaken for a record of votes.
    fs::write(dir.join(SEAL_VOTES_FILE), [1, 2, 3]).unwrap();
    assert_eq!(load_seal_safety_state(&dir), None);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round_timeouts_follow_the_epoch_length() {
    let fast = seal_timeouts(Duration::from_millis(700));
    assert_eq!(
        (fast.propose_ms, fast.prevote_ms, fast.precommit_ms),
        (400, 150, 150)
    );
    let mainnet = seal_timeouts(Duration::from_secs(60));
    assert_eq!(
        (
            mainnet.propose_ms,
            mainnet.prevote_ms,
            mainnet.round_delta_ms
        ),
        (3_000, 1_000, 500)
    );
    assert_eq!(
        known_work_grace(Duration::from_secs(60)),
        Duration::from_secs(2)
    );
    assert_eq!(
        known_work_grace(Duration::from_millis(800)),
        Duration::from_millis(200)
    );
}
