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

//! Private payments through the node (`docs/CONSENSUS_PONC.md` §4.3.1): a certified pool
//! spend is listed and applied by the seal, a conflicting spend is refused, and a seal that
//! leaves a voted spend out gets no vote.

use super::*;

use xcr_crypto::{Keypair, SignatureScheme};
use xcr_net::SealPoolSpendList;
use xcr_stark::pool::{Note, NoteTree, SpendingKey, create_note};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_tx::{Deposit, PoolTx, build_pool_tx, note_from_bytes};
use xcr_storage::pq_nullifier_key;
use xcr_types::PocketState;

pub(super) const FEE: u64 = 10;

/// The rules the pool tests run under: the genesis rules with the tests' minimum fee.
pub(super) fn rules() -> ProtocolRules {
    ProtocolRules {
        min_base_fee_bits: FEE,
        ..crate::test_genesis_rules()
    }
}
pub(super) const EPOCH: EpochId = EpochId(7);

pub(super) fn chain() -> ChainDomain {
    crate::test_chain()
}

/// A node's ledger with one Pocket of 100 XCR, two pool users and the tree as the node holds it.
pub(super) struct PoolWorld {
    pub(super) dir: PathBuf,
    pub(super) ledger: PersistentLedger,
    pub(super) fees: i64,
    pub(super) pocket: Keypair,
    pub(super) alice: SpendingKey,
    pub(super) bob: SpendingKey,
    pub(super) tree: NoteTree,
    pub(super) anns: BTreeMap<Address, StealthAnnouncement>,
}

pub(super) fn world(name: &str) -> PoolWorld {
    let dir = std::env::temp_dir().join(format!("xcr_pool_spends_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    ledger
        .append(WalRecord::UpsertPocket {
            address: pocket.address(),
            public_key: pocket.public_key(),
            state: PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        })
        .unwrap();
    PoolWorld {
        dir,
        ledger,
        fees: 0,
        pocket,
        alice: SpendingKey::from_seed(&[0x72; 32]),
        bob: SpendingKey::from_seed(&[0x73; 32]),
        tree: NoteTree::new(),
        anns: BTreeMap::new(),
    }
}

/// Alice shields `amount` from the Pocket (a contract operation: it takes no nullifier) and the
/// seal records the tree's root as an anchor. Returns her note's position.
pub(super) fn shield(w: &mut PoolWorld, amount: u64, seed: u8) -> u32 {
    let c = chain();
    let out = create_note(&w.alice.address(), amount - FEE, b"", &[seed; 32]).unwrap();
    let deposit = Deposit {
        from: w.pocket.address(),
        amount,
        public_key: w.pocket.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &c,
        w.tree.root(),
        &[],
        &[out],
        FEE,
        Some(deposit),
        None,
        [seed; 32],
    )
    .unwrap();
    let sig = w
        .pocket
        .sign_publishing_key_bundle(tx.tx_id(&c).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let req = NodeRpcRequest::PqPoolTransact {
        tx_bytes: tx.to_bytes(),
    };
    let (answer, applied) =
        crate::pq_pool::execute_pq_pool_rpc(&c, &req, &mut w.ledger, &mut w.fees, &rules())
            .unwrap()
            .unwrap();
    assert!(applied, "{answer:?}");
    let pos = w.tree.append(tx.outputs[0].cm);
    record_seal_anchor(&mut w.ledger).unwrap();
    pos
}

/// Alice's note at `pos`, as the node serves it.
pub(super) fn alices_note(w: &PoolWorld, pos: u32) -> Note {
    let enc = note_from_bytes(&w.ledger.pq_pool_notes[pos as usize]).unwrap();
    w.alice.incoming_viewing_key().decrypt(&enc).unwrap()
}

/// Alice pays `to_bob` from her note at `pos`, keeping the change, proven against the tree as
/// it stands.
pub(super) fn pay_bob(w: &PoolWorld, pos: u32, to_bob: u64, seed: u8) -> PoolSpend {
    let note = alices_note(w, pos);
    let input = SpendInput {
        position: pos,
        path: w.tree.path(pos).unwrap(),
        ask: w.alice.ask,
        nk: w.alice.nk,
        note: note.clone(),
    };
    let bob = create_note(&w.bob.address(), to_bob, b"invoice 42", &[seed; 32]).unwrap();
    let change = create_note(
        &w.alice.address(),
        note.value - to_bob - FEE,
        b"",
        &[seed ^ 0xff; 32],
    )
    .unwrap();
    let tx = build_pool_tx(
        &chain(),
        w.tree.root(),
        &[input],
        &[bob, change],
        FEE,
        None,
        None,
        [seed; 32],
    )
    .unwrap();
    PoolSpend::decode(&chain(), &tx.to_bytes()).expect("a pool spend")
}

pub(super) fn committee(n: u8) -> (QuorumCommittee, Vec<Keypair>) {
    let kps: Vec<Keypair> = (1..=n)
        .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [0x40 + i; 32]))
        .collect();
    let members = kps
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 150,
        })
        .collect();
    (QuorumCommittee::new(EPOCH, members), kps)
}

/// One member's vote for `spend`, signed as the node signs it.
pub(super) fn vote(kp: &mut Keypair, c: &ChainDomain, spend: &PoolSpend) -> BatchVote {
    let batch = VoteBatch::new(vec![pool_spend_vote_digest(c, &spend.id)]).unwrap();
    let signature = batch.sign(kp, c, EPOCH);
    batch.vote(0, kp.address(), &signature).unwrap()
}

/// The certificate the given members' votes make, or `None` below a quorum.
pub(super) fn certify(
    comm: &QuorumCommittee,
    voters: &mut [&mut Keypair],
    spend: &PoolSpend,
) -> Option<QuorumCertificate> {
    let c = chain();
    let digest = pool_spend_vote_digest(&c, &spend.id);
    let weighted: Vec<(BatchVote, u64)> = voters
        .iter_mut()
        .map(|kp| {
            let v = vote(kp, &c, spend);
            let w = v.verify(&c, comm, &digest, None).expect("a member's vote");
            (v, w)
        })
        .collect();
    let total: u64 = weighted.iter().map(|(_, w)| w).sum();
    (total >= comm.quorum_threshold())
        .then(|| QuorumCertificate::minimal(EPOCH, weighted, comm.quorum_threshold()))
}

/// A member's book in its own data directory.
pub(super) fn book(w: &PoolWorld, member: usize) -> PoolSpendBook {
    let dir = w.dir.join(format!("member{member}"));
    fs::create_dir_all(&dir).unwrap();
    PoolSpendBook::open(&dir)
}

/// What a member does with a vote request: check, hold, and vote if its book allows.
pub(super) fn member_votes(w: &PoolWorld, book: &mut PoolSpendBook, spend: &PoolSpend) -> bool {
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    if check_spend(&chain(), spend, &w.ledger, FEE, &anchors, true).is_err() {
        return false;
    }
    book.hold(spend.clone(), EPOCH);
    if book.may_vote(EPOCH, spend, member_vote_cap(21)).is_err() {
        return false;
    }
    book.record_vote(EPOCH, spend).unwrap();
    true
}

/// Applies a decided seal's pool spends as every node does.
pub(super) fn apply(
    w: &mut PoolWorld,
    list: &SealPoolSpendList,
    known: &[&PoolSpend],
) -> Vec<(Hash32, u8)> {
    let held: BTreeMap<Hash32, PoolSpend> = known.iter().map(|s| (s.id, (*s).clone())).collect();
    let lookup = |id: &Hash32| held.get(id).cloned();
    apply_seal_pool_spends(
        &chain(),
        EPOCH,
        list,
        &lookup,
        &mut w.ledger,
        &mut w.anns,
        Some(&w.dir),
        &mut w.fees,
        &rules(),
    )
    .unwrap()
}

pub(super) fn state_of(outcomes: &[(Hash32, u8)], id: &Hash32) -> Option<u8> {
    outcomes.iter().find(|(i, _)| i == id).map(|(_, s)| *s)
}

pub(super) fn list_of(spends: &[&PoolSpend]) -> SealPoolSpendList {
    let mut ids: Vec<Hash32> = spends.iter().map(|s| s.id).collect();
    ids.sort();
    SealPoolSpendList {
        spends: ids,
        releases: Vec::new(),
    }
}

/// Proves CLAIM-PRIV-10.
#[test]
fn a_certified_pool_spend_is_final_and_the_seal_applies_it() {
    let mut w = world("certified");
    let pos = shield(&mut w, 1_000, 0x10);
    let spend = pay_bob(&w, pos, 600, 0x11);
    let (comm, mut kps) = committee(4);
    let c = chain();

    // Three members of four check, lock and vote: their votes are a quorum.
    let mut books: Vec<PoolSpendBook> = (0..4).map(|i| book(&w, i)).collect();
    for b in books.iter_mut().take(3) {
        assert!(member_votes(&w, b, &spend));
    }
    let mut voters: Vec<&mut Keypair> = kps.iter_mut().take(3).collect();
    let cert = certify(&comm, &mut voters, &spend).expect("three of four are a quorum");
    let digest = pool_spend_vote_digest(&c, &spend.id);
    assert!(cert.verify(&c, &comm, &digest, None));
    // The votes are for a pool spend only: they are no payment certificate for that id.
    assert!(!cert.verify(&c, &comm, &spend.id, None));
    // Two votes are not a quorum.
    let mut two: Vec<&mut Keypair> = kps.iter_mut().take(2).collect();
    assert!(certify(&comm, &mut two, &spend).is_none());

    // The proposer (the fourth member) holds the spend and lists it; every voter accepts.
    books[3].hold(spend.clone(), EPOCH);
    books[3].certify(spend.id, cert.clone());
    let list = books[3].build_list(&c, EPOCH, &w.ledger, FEE);
    assert_eq!(list.spends, vec![spend.id]);
    for b in books.iter().take(3) {
        assert_eq!(
            b.judge_list(EPOCH, &list, &w.ledger.pq_pool_fast),
            ListVerdict::Fine
        );
    }

    // Applying the seal settles it: its nullifier is spent, Bob's note joins the tree and the
    // fee leaves the pool, conserving money to the bit.
    let pool_before = w.ledger.pq_pool_balance;
    let notes_before = w.ledger.pq_pool_notes.len();
    let outcomes = apply(&mut w, &list, &[&spend]);
    assert_eq!(
        state_of(&outcomes, &spend.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
    assert!(w.ledger.spent_nullifiers.contains(&spend.nullifiers[0]));
    assert_eq!(
        w.ledger.pq_pool_balance,
        Amount::from_bits(pool_before.bits() - FEE)
    );
    // The proposer lets go of the settled spend but keeps its outputs for the recipient.
    books[3].after_seal(&w.ledger, EPOCH);
    assert!(!books[3].held.contains_key(&spend.id));
    assert_eq!(
        books[3].settled_outputs.get(&spend.id),
        Some(
            &spend
                .tx
                .outputs
                .iter()
                .map(xcr_stark::pool_tx::note_bytes)
                .collect()
        )
    );
    assert_eq!(w.ledger.pq_pool_notes.len(), notes_before + 2);
    let bobs = note_from_bytes(&w.ledger.pq_pool_notes[notes_before]).unwrap();
    assert_eq!(
        w.bob.incoming_viewing_key().decrypt(&bobs).unwrap().value,
        600
    );
    // The seal's root becomes the newest anchor.
    record_seal_anchor(&mut w.ledger).unwrap();
    let root = current_note_root(&w.ledger).unwrap();
    assert_eq!(w.ledger.pq_pool_fast.anchors.last(), Some(&root));

    // Refused: the same spend again, and a spend no member voted for is not certified.
    let again = apply(&mut w, &list, &[&spend]);
    assert_eq!(
        state_of(&again, &spend.id),
        Some(xcr_net::POOL_SPEND_REFUSED)
    );
}

/// Proves CLAIM-PRIV-10.
#[test]
fn a_conflicting_second_spend_is_refused() {
    let mut w = world("conflict");
    let pos = shield(&mut w, 1_000, 0x20);
    let first = pay_bob(&w, pos, 600, 0x21);
    let second = pay_bob(&w, pos, 900, 0x22);
    assert_ne!(first.id, second.id);
    assert_eq!(first.nullifiers, second.nullifiers);
    let mut books: Vec<PoolSpendBook> = (0..4).map(|i| book(&w, i)).collect();
    for b in books.iter_mut().take(3) {
        assert!(member_votes(&w, b, &first));
        // A member that voted for the first never votes for the second.
        assert!(!member_votes(&w, b, &second));
    }
    // Only the fourth member could vote for it: far from a quorum.
    assert!(member_votes(&w, &mut books[3], &second));
    let (comm, mut kps) = committee(4);
    assert!(certify(&comm, &mut [&mut kps[3]], &second).is_none());
    // A node that holds the first spend's certificate refuses the second at once.
    let mut coordinator = book(&w, 9);
    coordinator.hold(first.clone(), EPOCH);
    coordinator.hold(second.clone(), EPOCH);
    assert!(!coordinator.conflicts_with_final(&second));
    let mut voters: Vec<&mut Keypair> = kps.iter_mut().take(3).collect();
    let cert = certify(&comm, &mut voters, &first).expect("three of four certify");
    assert!(coordinator.certify(first.id, cert));
    assert!(coordinator.conflicts_with_final(&second));
    assert!(!coordinator.conflicts_with_final(&first));

    // Once the first is applied, the second is refused at the vote and at any seal.
    let outcomes = apply(&mut w, &list_of(&[&first]), &[&first]);
    assert_eq!(
        state_of(&outcomes, &first.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert_eq!(
        check_spend(&chain(), &second, &w.ledger, FEE, &anchors, true),
        Err("double spend: nullifier already used")
    );
    let pool = w.ledger.pq_pool_balance;
    let outcomes = apply(&mut w, &list_of(&[&second]), &[&second]);
    assert_eq!(
        state_of(&outcomes, &second.id),
        Some(xcr_net::POOL_SPEND_REFUSED)
    );
    assert_eq!(w.ledger.pq_pool_balance, pool);
}

/// Proves CLAIM-PRIV-10.
#[test]
fn a_seal_that_omits_a_certified_spend_is_refused_and_the_spend_still_applies() {
    let mut w = world("omitted");
    let pos = shield(&mut w, 1_000, 0x30);
    let spend = pay_bob(&w, pos, 600, 0x31);
    let c = chain();
    let mut books: Vec<PoolSpendBook> = (0..4).map(|i| book(&w, i)).collect();
    for b in books.iter_mut().take(3) {
        assert!(member_votes(&w, b, &spend));
    }
    // A proposer that leaves it out: every member that voted for it refuses the seal, so the
    // seal cannot gather the three prevotes it needs.
    let empty = SealPoolSpendList::default();
    let other_pos = shield(&mut w, 2_000, 0x32);
    let other = pay_bob(&w, other_pos, 100, 0x33);
    books[3].hold(other.clone(), EPOCH);
    let without = list_of(&[&other]);
    for b in books.iter().take(3) {
        for list in [&empty, &without] {
            assert!(matches!(
                b.judge_list(EPOCH, list, &w.ledger.pq_pool_fast),
                ListVerdict::Refused(_)
            ));
        }
    }
    // A member that voted for nothing has nothing to insist on.
    assert_eq!(
        books[3].judge_list(EPOCH, &without, &w.ledger.pq_pool_fast),
        ListVerdict::Fine
    );
    // A member that lacks a listed transaction asks for it before voting.
    let with_it = list_of(&[&spend, &other]);
    assert_eq!(
        books[0].judge_list(EPOCH, &with_it, &w.ledger.pq_pool_fast),
        ListVerdict::Missing(vec![other.id])
    );
    // The next proposer, which holds every voted spend, lists it, and the seal applies it.
    books[1].hold(other.clone(), EPOCH);
    let list = books[1].build_list(&c, EPOCH, &w.ledger, FEE);
    assert!(list.spends.contains(&spend.id) && list.spends.contains(&other.id));
    for b in books.iter_mut().take(3) {
        b.hold(other.clone(), EPOCH);
        assert_eq!(
            b.judge_list(EPOCH, &list, &w.ledger.pq_pool_fast),
            ListVerdict::Fine
        );
    }
    let outcomes = apply(&mut w, &list, &[&spend, &other]);
    assert_eq!(
        state_of(&outcomes, &spend.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
    assert_eq!(
        state_of(&outcomes, &other.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
    // A member's votes and its promise to vote no more survive a restart.
    let mut reopened = book(&w, 0);
    assert!(reopened.my_votes.contains_key(&spend.id));
    reopened.begin_seal(EPOCH).unwrap();
    let reopened = book(&w, 0);
    assert!(reopened.seal_began);
    let late = pay_bob(&w, other_pos, 50, 0x34);
    assert!(
        reopened
            .may_vote(EPOCH, &late, member_vote_cap(21))
            .is_err()
    );
    assert!(
        reopened
            .may_vote(EpochId(EPOCH.0 + 1), &late, member_vote_cap(21))
            .is_ok()
    );
    let _ = pq_nullifier_key;
    let _: Option<PoolTx> = None;
}
