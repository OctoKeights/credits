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

//! The rules of an epoch's work: its seed and difficulty, which shares a node takes and where
//! their rewards may go.

use std::collections::BTreeMap;

use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_ponc::{
    ComputeShare, DEFAULT_TARGET_EPOCH_SHARES, DIFFICULTY_Q8_ONE_BIT, EpochShareDag, WorkProof,
    digest_difficulty_q8,
};
use xcr_types::{Address, EpochId, Hash32};

/// The seed of `epoch`: fixed for Epoch 0, and otherwise drawn from the state root the previous
/// seal left.
pub fn derive_epoch_seed(
    network: NetworkProfile,
    epoch: EpochId,
    prev_state_root: &Hash32,
) -> Hash32 {
    if epoch == EpochId(0) {
        domain_hash(
            "XCR.MESH.EPOCH0_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                b"Credits-Fair-Genesis-Epoch-0",
            ],
        )
    } else {
        domain_hash(
            "XCR.MESH.NEXT_EPOCH_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                &epoch.0.to_le_bytes(),
                prev_state_root.as_bytes(),
            ],
        )
    }
}

/// The reward address this node's own shares commit to under `rules`: its reward key's, once
/// shares are reward-bound ([`ProtocolRules::reward_bound_shares`]).
pub fn own_share_reward(rules: &ProtocolRules, reward_pk: &PublicKey) -> Option<Address> {
    rules.reward_bound_shares.then(|| reward_pk.to_address())
}

/// Whether `share`'s rewards may be paid to `reward_pk` under `rules`. With reward-bound shares
/// ([`ProtocolRules::reward_bound_shares`]) only the miner chooses: a share whose work commits to
/// a reward address pays only the key with that address, and a share committing to none pays
/// only its author's own key. So no node that relays, syncs or seals a share can redirect it.
pub fn share_reward_key_allowed(
    rules: &ProtocolRules,
    share: &ComputeShare,
    author_pk: &PublicKey,
    reward_pk: &PublicKey,
) -> bool {
    match (rules.reward_bound_shares, share.reward) {
        (true, Some(reward)) => reward_pk.to_address() == reward,
        (true, None) => reward_pk == author_pk,
        // Before the rule, work committing to a reward address is a kind no node takes yet.
        (false, Some(_)) => false,
        (false, None) => true,
    }
}

/// Takes a share heard from a peer (gossip or catch-up sync) into the epoch's Share-DAG, and its
/// author and reward keys into `share_meta`, when: it's for `active_epoch`; `author_pk` is its
/// author's; its reward key is one its miner chose ([`share_reward_key_allowed`]); the keys match
/// those of the author's other shares this epoch; and its work verifies and improves the author's
/// best shares. Returns whether it was taken. A copy naming another reward key is refused without
/// touching the miner's entry, so the miner is still paid.
pub fn take_peer_share(
    rules: &RuleSchedule,
    active_epoch: EpochId,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    share: &ComputeShare,
    author_pk: PublicKey,
    reward_pk: PublicKey,
) -> bool {
    if share.epoch != active_epoch
        || author_pk.to_address() != share.author
        || !share_reward_key_allowed(rules.rules_at(share.epoch), share, &author_pk, &reward_pk)
        || share_meta
            .get(&share.author)
            .is_some_and(|keys| *keys != (author_pk, reward_pk))
        || share_dag.upsert_best_cpu_share(share.clone()) != Ok(true)
    {
        return false;
    }
    share_meta.insert(share.author, (author_pk, reward_pk));
    true
}

/// Stateless catch-up-safe `Q8.8` PoNC admission difficulty derived deterministically from
/// `rules` and the prior epoch's `prev_sealed` shares (`docs/LONG_TERM_SUSTAINABILITY.md` §3).
pub fn derive_epoch_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let floor_q8 = rules
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    if !rules.dynamic_ponc_difficulty || prev_sealed.len() <= DEFAULT_TARGET_EPOCH_SHARES {
        return floor_q8;
    }
    let mut cpu_q8s: Vec<u32> = prev_sealed
        .iter()
        .filter_map(|(sh, _, _)| match &sh.work {
            WorkProof::CpuVm { digest, .. } => Some(digest_difficulty_q8(digest)),
            _ => None,
        })
        .collect();
    if cpu_q8s.len() <= DEFAULT_TARGET_EPOCH_SHARES {
        return floor_q8;
    }
    cpu_q8s.sort_unstable_by(|a, b| b.cmp(a));
    let cutoff_q8 = cpu_q8s[DEFAULT_TARGET_EPOCH_SHARES - 1];
    floor_q8.saturating_add(cutoff_q8.saturating_sub(floor_q8) / 2)
}

/// An empty Share-DAG for `epoch`, checking shares with the PoNC difficulty, work-class cap, and
/// VM profile in force at that epoch given the prior epoch's `prev_sealed` shares.
pub fn new_share_dag_with_history(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: Hash32,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> EpochShareDag {
    let r = rules.rules_at(epoch);
    let min_q8 = derive_epoch_difficulty_q8(r, prev_sealed);
    EpochShareDag::new(epoch, seed, r.min_cpu_zero_bits, r.ponc_vm)
        .with_recursive_zk(r.recursive_zk_fold_enabled)
        .with_min_difficulty_q8(min_q8)
        .with_max_zk_share_bps(r.max_zk_work_share_bps)
}

/// An empty Share-DAG for `epoch`, checking shares with the base PoNC difficulty and VM profile in
/// force at that epoch.
pub fn new_share_dag(rules: &RuleSchedule, epoch: EpochId, seed: Hash32) -> EpochShareDag {
    new_share_dag_with_history(rules, epoch, seed, &[])
}
