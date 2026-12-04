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

//! **Group pledges: all-or-nothing funding (`PledgeVault`)**.
//!
//! People pool money towards a goal. It pays out only if the goal is reached, and otherwise every
//! pledge is refunded automatically. No platform cut and no custodian:
//! - A creator opens a group pledge `(group_pledge_id, beneficiary, title, goal_amount, deadline_unix)`.
//! - Backers pledge `XCR` into the protocol-enforced `PledgeVault`.
//! - If `total_pledged >= goal_amount`, settling transfers `total_pledged` to `beneficiary`.
//! - If `now_unix >= deadline_unix && total_pledged < goal_amount`, settling automatically refunds
//!   **100% of every backer's exact pledge** back into their `Spending Pocket` in one atomic WAL frame.

use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// The latest deadline a group pledge may have: one year after the seal that creates it. Money
/// pledged to it is locked until then, so an unbounded deadline would lock backers' money for
/// ever.
pub const MAX_GROUP_PLEDGE_SPAN_SECS: u64 = 365 * 86_400;

/// A group pledge created at `now_unix` may have this deadline: in the future, and at most
/// [`MAX_GROUP_PLEDGE_SPAN_SECS`] away.
pub const fn group_pledge_deadline_ok(now_unix: u64, deadline_unix: u64) -> bool {
    now_unix < deadline_unix && deadline_unix <= now_unix.saturating_add(MAX_GROUP_PLEDGE_SPAN_SECS)
}

/// Everything pledged so far, or `None` if the sum does not fit (a pledge that would make it so
/// is refused).
pub fn group_pledge_total(pledges: &[(Address, Amount)]) -> Option<Amount> {
    pledges
        .iter()
        .try_fold(Amount::ZERO, |s, (_, a)| s.checked_add(*a))
}

#[allow(clippy::too_many_arguments)]
pub fn group_pledge_create_digest(
    chain: &ChainDomain,
    creator: &Address,
    beneficiary: &Address,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.GROUP_PLEDGE.CREATE.V3",
        chain,
        &[
            creator.as_bytes(),
            beneficiary.as_bytes(),
            title.as_bytes(),
            &goal_amount.bits().to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Signs the creation of a group pledge; the creator pays `fee`, at least the network's
/// minimum.
#[allow(clippy::too_many_arguments)]
pub fn sign_group_pledge_create(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    beneficiary: &Address,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let t = title.trim();
    if t.is_empty() || t.len() > 48 || goal_amount.is_zero() {
        return Err("group pledge title must be 1..=48 bytes and goal_amount > 0");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let pk = kp.public_key();
    let group_pledge_id = group_pledge_create_digest(
        chain,
        &creator,
        beneficiary,
        t,
        goal_amount,
        deadline_unix,
        fee,
        &salt,
    );
    let sig_vec = crate::keys::sign_self_contained(&mut kp, group_pledge_id.as_bytes());
    let sig65 = sig_vec;
    Ok((creator, pk, group_pledge_id, sig65))
}

pub fn group_pledge_join_digest(
    chain: &ChainDomain,
    group_pledge_id: &Hash32,
    backer: &Address,
    amount: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.GROUP_PLEDGE.JOIN.V2",
        chain,
        &[
            group_pledge_id.as_bytes(),
            backer.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_group_pledge_join(
    chain: &ChainDomain,
    backer_master_seed: &[u8; 32],
    group_pledge_id: &Hash32,
    amount: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(backer_master_seed);
    let backer = kp.address();
    let pk = kp.public_key();
    let pledge_id = group_pledge_join_digest(chain, group_pledge_id, &backer, amount, fee, &salt);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, pledge_id.as_bytes());
    let sig65 = sig_vec;
    (backer, pk, pledge_id, sig65)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Signature;

    #[test]
    fn group_pledge_create_and_join_signatures_verify() {
        let (_, pk, cid, sig) = sign_group_pledge_create(
            &crate::TEST_CHAIN,
            &[0x19; 32],
            &Address::from_bytes([0x44; 32]),
            "Open Hardware NFC Wallet",
            Amount::from_credits(500).unwrap(),
            1_900_000_000,
            Amount::from_bits(500),
            [2u8; 16],
        )
        .unwrap();
        assert!(pk.verify(cid.as_bytes(), &Signature::from_bytes(&sig).unwrap()));

        let (_, b_pk, pid, p_sig) = sign_group_pledge_join(
            &crate::TEST_CHAIN,
            &[0x29; 32],
            &cid,
            Amount::from_credits(25).unwrap(),
            Amount::from_bits(500),
            [3u8; 16],
        );
        assert!(b_pk.verify(pid.as_bytes(), &Signature::from_bytes(&p_sig).unwrap()));
    }

    #[test]
    fn deadline_is_bounded_and_totals_never_wrap() {
        let now = 1_900_000_000;
        assert!(!group_pledge_deadline_ok(now, now));
        assert!(!group_pledge_deadline_ok(now, now - 1));
        assert!(group_pledge_deadline_ok(now, now + 1));
        assert!(group_pledge_deadline_ok(
            now,
            now + MAX_GROUP_PLEDGE_SPAN_SECS
        ));
        assert!(!group_pledge_deadline_ok(
            now,
            now + MAX_GROUP_PLEDGE_SPAN_SECS + 1
        ));
        assert!(!group_pledge_deadline_ok(now, u64::MAX));
        let a = Address::from_bytes([1; 32]);
        assert_eq!(
            group_pledge_total(&[(a, Amount::from_bits(2)), (a, Amount::from_bits(3))]),
            Some(Amount::from_bits(5))
        );
        assert_eq!(
            group_pledge_total(&[(a, Amount::from_bits(u64::MAX)), (a, Amount::from_bits(1))]),
            None
        );
    }
}
