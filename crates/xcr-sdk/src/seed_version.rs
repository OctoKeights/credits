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

//! Seed version marks ([`xcr_secrets::seed_version`]) and the check for a wallet file that gives
//! its seed away.

pub use xcr_secrets::seed_version::*;

/// `true` if `wallet_file` is a legacy one-slot keystore (`XCRENC01` / `XCRENC03`) whose
/// clear-text salt is the first 16 bytes of `seed`. Only earlier builds wrote such files, and
/// anyone holding one can check guesses at the seed offline, without the password.
#[must_use]
pub fn keystore_leaks_seed(wallet_file: &[u8], seed: &[u8; 32]) -> bool {
    (crate::keystore::is_one_slot_wallet_bytes(wallet_file)
        || crate::keystore::is_hardened_wallet_bytes(wallet_file))
        && wallet_file[8..24] == seed[..16]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::seal_legacy_xcrenc03;
    use crate::{decode_mnemonic_24, encode_mnemonic_24, seal_paired_wallet};

    #[test]
    fn the_mark_survives_the_recovery_words() {
        let seed = new_master_seed();
        let restored = decode_mnemonic_24(&encode_mnemonic_24(&seed)).unwrap();
        assert_eq!(restored, seed);
        assert!(is_current_seed(&restored));
    }

    #[test]
    fn keystores_from_earlier_builds_are_recognised() {
        let seed = [9u8; 32];
        let mut old_salt = [0u8; 16];
        old_salt.copy_from_slice(&seed[..16]);
        let old = seal_legacy_xcrenc03(&seed, "pw", old_salt, 1).unwrap();
        let fixed = seal_legacy_xcrenc03(&seed, "pw", [3u8; 16], 1).unwrap();
        assert!(keystore_leaks_seed(&old, &seed));
        assert!(!keystore_leaks_seed(&fixed, &seed));
        assert!(!keystore_leaks_seed(
            &seal_paired_wallet(&seed, "pw").unwrap(),
            &seed
        ));
        assert!(!keystore_leaks_seed(b"XCRSEED1", &seed));
    }
}
