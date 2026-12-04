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

//! Finding and replacing keys made by earlier builds, whose seeds came from the clock
//! (`docs/QUANTUM_READINESS.md` §3.4). Everything here works offline.

use std::net::SocketAddr;
use std::path::PathBuf;

use xcr_cli::{
    WalletFile, cli_check_seed, cli_move_to_new_wallet_with_seeds, cli_move_wallet,
    cli_release_keygen, load_wallet_seed_with_password, save_wallet_seed,
};
use xcr_sdk::{ZeroizingPassphrase, is_current_seed, new_master_seed, seal_legacy_xcrenc03};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr-seeds-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A UDP port nothing answers on, so RPCs fail quickly and nothing leaves the machine.
fn no_node() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

#[test]
fn check_seed_tells_old_wallets_from_new_ones() {
    let dir = temp_dir("check");
    let old = dir.join("old.wallet");
    let new = dir.join("new.wallet");
    save_wallet_seed(&WalletFile::new(&old), &[42u8; 32]).unwrap();
    save_wallet_seed(&WalletFile::new(&new), &new_master_seed()).unwrap();

    let o = cli_check_seed(&WalletFile::new(&old)).unwrap();
    assert!(!o.current);
    assert!(!o.file_leaks_seed, "a plain file has no salt");
    assert!(cli_check_seed(&WalletFile::new(&new)).unwrap().current);

    // Earlier builds used the first half of the seed as the keystore's clear-text salt.
    let leaky = dir.join("leaky.wallet");
    let seed = [42u8; 32];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&seed[..16]);
    std::fs::write(&leaky, seal_legacy_xcrenc03(&seed, "pw", salt, 1).unwrap()).unwrap();
    // The passphrase travels with the call. The check reports the file as it was found; opening
    // it also rewrites it in the current format, which keeps no salt derived from the seed.
    let l = cli_check_seed(&WalletFile::with_passphrase(&leaky, "pw".into())).unwrap();
    assert!(!l.current && l.file_leaks_seed);
    let upgraded = std::fs::read(&leaky).unwrap();
    assert!(xcr_sdk::is_paired_wallet_bytes(&upgraded));
    assert!(!xcr_sdk::keystore_leaks_seed(&upgraded, &seed));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn release_keygen_refuses_an_old_key_and_makes_a_new_one() {
    let dir = temp_dir("release");
    let old = dir.join("release-signing.wallet");
    save_wallet_seed(&WalletFile::new(&old), &[9u8; 32]).unwrap();
    let err = cli_release_keygen(&WalletFile::new(&old))
        .unwrap_err()
        .to_string();
    assert!(err.contains("earlier build"), "{err}");

    let fresh = dir.join("release-signing-v2.wallet");
    let pk = cli_release_keygen(&WalletFile::new(&fresh)).unwrap();
    assert_eq!(pk.len(), 64);
    assert!(cli_check_seed(&WalletFile::new(&fresh)).unwrap().current);
    // Running it again reads the same key back.
    assert_eq!(cli_release_keygen(&WalletFile::new(&fresh)).unwrap(), pk);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn moving_nothing_needs_no_network() {
    let a = [1u8; 32];
    let b = new_master_seed();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    assert_eq!(
        cli_move_to_new_wallet_with_seeds(&a, &b, fee, no_node()).unwrap(),
        Amount::ZERO,
        "a balance that only covers the fee moves nothing"
    );
    assert!(
        cli_move_to_new_wallet_with_seeds(&a, &a, Amount::from_bits(1_000), no_node()).is_err()
    );
}

#[test]
fn move_wallet_saves_the_new_wallet_first_and_reuses_it_on_retry() {
    let dir = temp_dir("move");
    let old = dir.join("old.wallet");
    let new = dir.join("new.wallet");
    save_wallet_seed(&WalletFile::new(&old), &[42u8; 32]).unwrap();

    let old_w = WalletFile::new(&old);
    let new_w = || WalletFile::with_passphrase(&new, ZeroizingPassphrase::from("pw"));
    // No node answers, so the move fails, but the new wallet is already saved and encrypted.
    assert!(cli_move_wallet(&old_w, &new_w(), no_node()).is_err());
    assert!(xcr_sdk::is_paired_wallet_bytes(
        &std::fs::read(&new).unwrap()
    ));
    let first = *load_wallet_seed_with_password(&new, Some("pw"))
        .unwrap()
        .as_bytes();
    assert!(is_current_seed(&first));
    assert!(
        load_wallet_seed_with_password(&new, None).is_err(),
        "never written in the clear"
    );

    // A retry moves the money to the same wallet, whose words were shown the first time.
    assert!(cli_move_wallet(&old_w, &new_w(), no_node()).is_err());
    let again = *load_wallet_seed_with_password(&new, Some("pw"))
        .unwrap()
        .as_bytes();
    assert_eq!(again, first);

    // An old wallet is never accepted as the new one.
    let also_old = dir.join("also-old.wallet");
    save_wallet_seed(&WalletFile::new(&also_old), &[43u8; 32]).unwrap();
    let err = cli_move_wallet(&old_w, &WalletFile::new(&also_old), no_node())
        .unwrap_err()
        .to_string();
    assert!(err.contains("earlier build"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
