// SPDX-License-Identifier: Apache-2.0

//! **Group pledges: all-or-nothing funding (`PledgeVault`)**.
//!
//! People pool money towards a goal. It pays out only if the goal is reached, and otherwise every
//! pledge is refunded automatically. No platform cut and no custodian:
//! - A creator opens a group pledge `(group_pledge_id, beneficiary, title, goal_amount, deadline_unix)`.
//! - Backers pledge `XCR` into the protocol-enforced `PledgeVault`.
//! - If `total_pledged >= goal_amount`, settling transfers `total_pledged` to `beneficiary`.
//! - If `now_unix >= deadline_unix && total_pledged < goal_amount`, settling automatically refunds
//!   **100% of every backer's exact pledge** back into their `Spending Pocket` in one atomic WAL frame.

use xcr_crypto::{PublicKey, domain_hash};
use xcr_types::{Address, Amount, Hash32};

pub fn group_pledge_create_digest(
    creator: &Address,
    beneficiary: &Address,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.GROUP_PLEDGE.CREATE.V1",
        &[
            creator.as_bytes(),
            beneficiary.as_bytes(),
            title.as_bytes(),
            &goal_amount.bits().to_le_bytes(),
            &deadline_unix.to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_group_pledge_create(
    master_seed: &[u8; 32],
    beneficiary: &Address,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let t = title.trim();
    if t.is_empty() || t.len() > 48 || goal_amount.is_zero() {
        return Err("group pledge title must be 1..=48 bytes and goal_amount > 0");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let creator = kp.address();
    let pk = kp.public_key();
    let group_pledge_id =
        group_pledge_create_digest(&creator, beneficiary, t, goal_amount, deadline_unix, &salt);
    let sig_vec = crate::wallet_keys::sign_self_contained(&mut kp, group_pledge_id.as_bytes());
    let sig65 = sig_vec;
    Ok((creator, pk, group_pledge_id, sig65))
}

pub fn group_pledge_join_digest(
    group_pledge_id: &Hash32,
    backer: &Address,
    amount: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.GROUP_PLEDGE.JOIN.V1",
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
    backer_master_seed: &[u8; 32],
    group_pledge_id: &Hash32,
    amount: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(backer_master_seed);
    let backer = kp.address();
    let pk = kp.public_key();
    let pledge_id = group_pledge_join_digest(group_pledge_id, &backer, amount, fee, &salt);
    let sig_vec = crate::wallet_keys::sign_self_contained(&mut kp, pledge_id.as_bytes());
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
            &[0x19; 32],
            &Address::from_bytes([0x44; 32]),
            "Open Hardware NFC Wallet",
            Amount::from_credits(500).unwrap(),
            1_900_000_000,
            [2u8; 16],
        )
        .unwrap();
        assert!(pk.verify(cid.as_bytes(), &Signature::from_bytes(&sig).unwrap()));

        let (_, b_pk, pid, p_sig) = sign_group_pledge_join(
            &[0x29; 32],
            &cid,
            Amount::from_credits(25).unwrap(),
            Amount::from_bits(500),
            [3u8; 16],
        );
        assert!(b_pk.verify(pid.as_bytes(), &Signature::from_bytes(&p_sig).unwrap()));
    }
}
