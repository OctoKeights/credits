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

struct Miners {
    rules: RuleSchedule,
    seed: Hash32,
    /// A desktop miner: node key `node`, rewards to its separate wallet key `wallet`.
    node: Keypair,
    wallet: Keypair,
    /// A miner whose share commits to no reward address, so it pays its own key.
    solo: Keypair,
    thief: Keypair,
    bound_share: ComputeShare,
    solo_share: ComputeShare,
}

fn miners() -> Miners {
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32::from_bytes([0x7a; 32]);
    let r0 = rules.rules_at(EpochId(0));
    let key = |b| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [b; 32]);
    let (node, wallet, solo, thief) = (key(0x71), key(0x72), key(0x73), key(0x74));
    let mine = |author: Address, reward| {
        ComputeShare::mine_cpu_share(
            EpochId(0),
            &seed,
            author,
            reward,
            vec![],
            0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        )
    };
    let bound_share = mine(node.address(), Some(wallet.address()));
    let solo_share = mine(solo.address(), None);
    Miners {
        rules,
        seed,
        node,
        wallet,
        solo,
        thief,
        bound_share,
        solo_share,
    }
}

/// Applies a seal of `sealed` for epoch 0 to a fresh ledger at `dir/wal`.
fn seal(
    m: &mut Miners,
    dir: &Path,
    wal: &str,
    sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> (io::Result<()>, PersistentLedger) {
    let mut ledger = PersistentLedger::open(dir.join(wal)).unwrap();
    let (mut epoch, mut epoch_seed) = (EpochId(0), m.seed);
    let mut dag = new_share_dag(&m.rules, epoch, epoch_seed);
    let mut meta = BTreeMap::new();
    let mut fees = 0i64;
    let mut pool = SecurityEndurancePool::new();
    let mut committee = None;
    let mut started = Instant::now();
    let mut mined = false;
    let mut anns = BTreeMap::new();
    let mut last_shares = Vec::new();
    let result = apply_epoch_seal(
        &mut m.rules,
        EpochId(0),
        Amount::ZERO,
        1_800_000_000,
        sealed,
        &mut epoch,
        &mut epoch_seed,
        &mut dag,
        &mut meta,
        &mut fees,
        &mut pool,
        &mut ledger,
        &mut anns,
        Some(dir),
        &mut committee,
        &mut last_shares,
        &mut started,
        &mut mined,
    );
    (result, ledger)
}

fn balance(ledger: &PersistentLedger, who: &Keypair) -> Amount {
    ledger
        .pockets
        .get(&who.address())
        .map_or(Amount::ZERO, |p| p.state.balance)
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A relaying peer swaps its own key in as the reward key of shares it passes on. Every
/// swapped copy is refused, before or after the honest one arrives, and the epoch then pays
/// the desktop miner's wallet and the solo miner's own key, and the thief nothing.
#[test]
fn a_relayed_share_with_a_swapped_reward_key_is_refused_and_the_miner_is_still_paid() {
    let mut m = miners();
    let mut dag = new_share_dag(&m.rules, EpochId(0), m.seed);
    let mut meta = BTreeMap::new();
    let mut take =
        |dag: &mut EpochShareDag, share: &ComputeShare, author: &Keypair, reward: &Keypair| {
            take_peer_share(
                &m.rules,
                EpochId(0),
                dag,
                &mut meta,
                share,
                author.public_key(),
                reward.public_key(),
            )
        };

    // The swapped copies arrive first: refused, and nothing is recorded for the authors.
    assert!(!take(&mut dag, &m.bound_share, &m.node, &m.thief));
    assert!(!take(&mut dag, &m.solo_share, &m.solo, &m.thief));
    // Naming the node key instead of the wallet the work commits to is refused too.
    assert!(!take(&mut dag, &m.bound_share, &m.node, &m.node));
    assert!(dag.shares().is_empty());

    // The honest copies are taken, and later swapped copies change nothing.
    assert!(take(&mut dag, &m.bound_share, &m.node, &m.wallet));
    assert!(take(&mut dag, &m.solo_share, &m.solo, &m.solo));
    assert!(!take(&mut dag, &m.bound_share, &m.node, &m.thief));
    assert!(!take(&mut dag, &m.solo_share, &m.solo, &m.thief));
    assert_eq!(
        meta.get(&m.node.address()),
        Some(&(m.node.public_key(), m.wallet.public_key()))
    );
    assert_eq!(
        meta.get(&m.solo.address()),
        Some(&(m.solo.public_key(), m.solo.public_key()))
    );

    // The seal built from what this node took pays the miners' chosen keys.
    let dir = temp_dir("xcr_reward_relay");
    let sealed = collect_ordered_shares(&dag, &meta);
    let (result, ledger) = seal(&mut m, &dir, "relay.wal", &sealed);
    result.expect("seal applies");
    assert!(balance(&ledger, &m.wallet) > Amount::ZERO);
    assert!(balance(&ledger, &m.solo) > Amount::ZERO);
    assert_eq!(balance(&ledger, &m.thief), Amount::ZERO);
    assert_eq!(balance(&ledger, &m.node), Amount::ZERO);
    let _ = fs::remove_dir_all(&dir);
}

/// Whoever builds a seal may choose which shares to seal, but not where their rewards go: a seal
/// paying a miner's reward to anyone else is refused, as is one naming two reward keys for
/// one author. The honest seal applies.
#[test]
fn a_seal_that_pays_someone_else_is_refused() {
    let mut m = miners();
    let dir = temp_dir("xcr_reward_seal");
    let (node, wallet, solo, thief) = (
        m.node.public_key(),
        m.wallet.public_key(),
        m.solo.public_key(),
        m.thief.public_key(),
    );
    let bound_share = m.bound_share.clone();
    let solo_share = m.solo_share.clone();
    let bound = move |reward| (bound_share.clone(), node, reward);
    let unbound = move |reward| (solo_share.clone(), solo, reward);

    for (name, sealed) in [
        ("bound.wal", vec![bound(thief), unbound(solo)]),
        ("unbound.wal", vec![bound(wallet), unbound(thief)]),
        // The wallet's work paid to the node key is still not where the miner chose.
        ("node.wal", vec![bound(node), unbound(solo)]),
    ] {
        let (result, ledger) = seal(&mut m, &dir, name, &sealed);
        assert!(
            result.is_err(),
            "{name}: a redirecting seal must be refused"
        );
        assert_eq!(balance(&ledger, &m.thief), Amount::ZERO);
    }

    // Two keys for one author: the second share is another of the same miner's.
    let r0 = m.rules.rules_at(EpochId(0));
    let second = (1..)
        .find_map(|n| {
            ComputeShare::try_cpu_share_at_nonce(
                EpochId(0),
                &m.seed,
                m.node.address(),
                Some(m.wallet.address()),
                vec![],
                n,
                r0.min_cpu_zero_bits,
                &r0.ponc_vm,
            )
        })
        .unwrap();
    let split = vec![bound(wallet), (second, node, thief)];
    assert!(seal(&mut m, &dir, "split.wal", &split).0.is_err());

    let (result, ledger) = seal(&mut m, &dir, "honest.wal", &[bound(wallet), unbound(solo)]);
    result.expect("the honest seal applies");
    assert!(balance(&ledger, &m.wallet) > Amount::ZERO);
    assert!(balance(&ledger, &m.solo) > Amount::ZERO);
    let _ = fs::remove_dir_all(&dir);
}

/// Before reward-bound shares are in force, any reward key may be named and reward-bound work
/// is refused; once they are, only the miner's choice is accepted.
#[test]
fn the_reward_key_check_follows_the_rule_table() {
    let m = miners();
    let on = *m.rules.rules_at(EpochId(0));
    assert!(on.reward_bound_shares);
    let off = ProtocolRules {
        reward_bound_shares: false,
        ..on
    };
    let (node, wallet, solo, thief) = (
        m.node.public_key(),
        m.wallet.public_key(),
        m.solo.public_key(),
        m.thief.public_key(),
    );
    assert!(share_reward_key_allowed(
        &on,
        &m.bound_share,
        &node,
        &wallet
    ));
    assert!(!share_reward_key_allowed(
        &on,
        &m.bound_share,
        &node,
        &thief
    ));
    assert!(share_reward_key_allowed(&on, &m.solo_share, &solo, &solo));
    assert!(!share_reward_key_allowed(&on, &m.solo_share, &solo, &thief));
    assert!(!share_reward_key_allowed(
        &off,
        &m.bound_share,
        &node,
        &wallet
    ));
    assert!(share_reward_key_allowed(&off, &m.solo_share, &solo, &thief));
    assert_eq!(own_share_reward(&on, &wallet), Some(m.wallet.address()));
    assert_eq!(own_share_reward(&off, &wallet), None);
}

/// Proves CLAIM-REL-02 (wiring).
/// On a network whose rules record the release handover, applying a seal writes its compute
/// into the ledger, by author, and a ledger reopened from its log (or compacted) holds the same
/// handover state under the same state root. A network whose rules don't record it writes
/// nothing.
#[test]
fn a_seal_records_its_compute_for_the_release_handover() {
    let mut m = miners();
    assert!(m.rules.rules_at(EpochId(0)).records_release_handover);
    assert!(
        RuleSchedule::for_network(NetworkProfile::Mainnet)
            .rules_at(EpochId(0))
            .records_release_handover
    );
    let dir = temp_dir("xcr_handover_seal");
    let sealed = vec![
        (
            m.bound_share.clone(),
            m.node.public_key(),
            m.wallet.public_key(),
        ),
        (
            m.solo_share.clone(),
            m.solo.public_key(),
            m.solo.public_key(),
        ),
    ];
    let (result, mut ledger) = seal(&mut m, &dir, "handover.wal", &sealed);
    result.expect("seal applies");
    let h = &ledger.release_handover;
    assert_eq!(h.summary.last_epoch, Some(0));
    assert_eq!(h.summary.day_seals, 1);
    assert_eq!(
        h.day_compute.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([m.node.address(), m.solo.address()])
    );
    assert_eq!(ledger.release_keys_retired_at_epoch(), None);
    let (state, root) = (ledger.release_handover.clone(), ledger.state_merkle_root());
    ledger.flush_wal().unwrap();
    drop(ledger);
    let mut reopened = PersistentLedger::open(dir.join("handover.wal")).unwrap();
    assert_eq!(reopened.release_handover, state);
    assert_eq!(reopened.state_merkle_root(), root);
    reopened.compact_checkpoint().unwrap();
    drop(reopened);
    let compacted = PersistentLedger::open(dir.join("handover.wal")).unwrap();
    assert_eq!(compacted.release_handover, state);
    assert_eq!(compacted.state_merkle_root(), root);

    // The practice network's rules don't record it.
    let mut testnet = Miners {
        rules: RuleSchedule::for_network(NetworkProfile::TestnetBeta),
        ..miners()
    };
    assert!(!testnet.rules.rules_at(EpochId(0)).records_release_handover);
    let (result, ledger) = seal(&mut testnet, &dir, "testnet.wal", &sealed);
    result.expect("seal applies");
    assert!(ledger.release_handover.is_empty());
    let _ = fs::remove_dir_all(&dir);
}
