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

//! The rules for this feature live in [`xcr_contracts::key_rotation`], a crate that cannot reach
//! files, sockets, clocks or randomness. They are re-exported here so wallet code keeps one import
//! path.
//!
//! [`plan_key_change`] and [`plan_escape_registration`] build the two requests a wallet sends,
//! after checking what a wallet can check itself. Nodes refuse both until a signalled upgrade
//! switches key rotation on (`docs/KEY_ROTATION_PLAN.md`); until then, the way to retire an
//! exposed key is to move to a new wallet.

pub use xcr_contracts::key_rotation::*;

use xcr_contracts::keys::pocket_keypair;
use xcr_crypto::{KeyRotationCert, PublicKey};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32};

/// Signs the change of `account`'s key from the key of the wallet seed `current_seed` to the key
/// of `new_seed`, for the seal of `epoch`. `record` is the account's key record as the network
/// holds it (`GetKeyRecord`), `None` if its key never changed.
///
/// A wallet that has changed its key once must name its account: the address is still the hash
/// of the account's first key, not of the key the wallet now holds.
pub fn plan_key_change(
    chain: &ChainDomain,
    account: &Address,
    record: Option<&KeyRecord>,
    current_seed: &[u8; 32],
    new_seed: &[u8; 32],
    epoch: EpochId,
) -> Result<KeyRotationCert, String> {
    let current = pocket_keypair(current_seed).public_key();
    if !authorised_spend_key(account, record, &current) {
        return Err(format!(
            "this wallet's key is not the current key of account {}: open the wallet that \
             holds it, or name the account this wallet's key belongs to",
            account.short_hex()
        ));
    }
    if pocket_keypair(new_seed).public_key() == current {
        return Err("the new wallet holds the same key as the current one".to_owned());
    }
    if record.is_some_and(|r| r.escape_signed_only) {
        return Err(
            "this account accepts only key changes signed by its escape key; this wallet \
             signs with its current key"
                .to_owned(),
        );
    }
    let generation = match record {
        None => 1,
        Some(r) => r
            .generation
            .checked_add(1)
            .ok_or_else(|| "this account cannot change its key again".to_owned())?,
    };
    sign_key_rotation(chain, account, generation, current_seed, new_seed, epoch)
        .map_err(str::to_owned)
}

/// A signed escape key registration: what `RegisterEscapeKey` carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeRegistration {
    pub tx_id: Hash32,
    pub account: Address,
    pub pubkey: PublicKey,
    pub escape_root: Hash32,
    pub fee: Amount,
    pub escape_signed_only: bool,
    pub sig: Vec<u8>,
}

/// Signs registering the escape key derived from the wallet seed `seed` for the wallet's own
/// account, paying `fee`. With `escape_signed_only` the account takes key changes signed by the
/// escape key only, from then on. `record` is the account's key record (`GetKeyRecord`).
///
/// An escape key is registered once, before the account's key first changes.
pub fn plan_escape_registration(
    chain: &ChainDomain,
    seed: &[u8; 32],
    record: Option<&KeyRecord>,
    fee: Amount,
    escape_signed_only: bool,
) -> Result<EscapeRegistration, String> {
    if record.is_some_and(|r| r.escape_root.is_some()) {
        return Err("this account already has an escape key; it is registered once".to_owned());
    }
    if record.is_some() {
        return Err(
            "this account has changed its key: an escape key is registered before the first \
             change"
                .to_owned(),
        );
    }
    let escape = escape_keypair(seed).public_key();
    let (account, pubkey, tx_id, sig) =
        sign_escape_root_register(chain, seed, &escape, fee, escape_signed_only);
    Ok(EscapeRegistration {
        tx_id,
        account,
        pubkey,
        escape_root: escape.root,
        fee,
        escape_signed_only,
        sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainDomain = crate::TEST_CHAIN;
    const OLD: [u8; 32] = [1; 32];
    const NEW: [u8; 32] = [2; 32];

    #[test]
    fn a_wallet_builds_a_key_change_only_with_the_accounts_current_key() {
        let account = pocket_keypair(&OLD).address();
        let cert = plan_key_change(&CHAIN, &account, None, &OLD, &NEW, EpochId(3)).unwrap();
        assert_eq!(cert.generation, 1);
        assert_eq!(cert.new_pubkey, pocket_keypair(&NEW).public_key());
        let record = check_key_rotation(
            &CHAIN,
            &account,
            None,
            &cert,
            EpochId(3),
            &RotationLimits {
                max_future_epochs: 0,
                max_age_epochs: 0,
                allowed_new_schemes: &[xcr_contracts::keys::ACCOUNT_SCHEME],
                escape_signed_only: false,
            },
        )
        .unwrap();
        // After the change the old wallet can no longer build one; the new wallet can, naming
        // the account.
        assert!(
            plan_key_change(&CHAIN, &account, Some(&record), &OLD, &[3; 32], EpochId(4)).is_err()
        );
        let next =
            plan_key_change(&CHAIN, &account, Some(&record), &NEW, &[3; 32], EpochId(4)).unwrap();
        assert_eq!(next.generation, 2);
        assert!(plan_key_change(&CHAIN, &account, None, &OLD, &OLD, EpochId(3)).is_err());
        let escape_only = KeyRecord {
            escape_signed_only: true,
            ..record
        };
        assert!(
            plan_key_change(
                &CHAIN,
                &account,
                Some(&escape_only),
                &NEW,
                &[3; 32],
                EpochId(4)
            )
            .is_err()
        );
    }

    #[test]
    fn an_escape_key_is_registered_once_before_the_first_change() {
        let fee = Amount::from_bits(10);
        let reg = plan_escape_registration(&CHAIN, &OLD, None, fee, true).unwrap();
        assert_eq!(reg.account, pocket_keypair(&OLD).address());
        assert_eq!(reg.escape_root, escape_keypair(&OLD).public_key().root);
        assert!(
            check_escape_root_registration(
                &CHAIN,
                &reg.account,
                None,
                &reg.pubkey,
                &reg.escape_root,
                fee,
                true,
                &reg.sig
            )
            .is_ok()
        );
        let rotated = KeyRecord {
            generation: 1,
            active_pubkey: pocket_keypair(&NEW).public_key(),
            escape_root: None,
            escape_signed_only: false,
        };
        assert!(plan_escape_registration(&CHAIN, &OLD, Some(&rotated), fee, false).is_err());
    }
}
