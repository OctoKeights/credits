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

//! One wallet file, one recovery phrase: different keys on each network, so a payment signed on
//! the practice network can't be replayed on mainnet. The recovery words, Shamir backups and the
//! release key stay the master seed's, the same whichever network a command runs for.

use std::fs;

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_export_backup_words, cli_export_pocket_identity, cli_release_keygen, save_wallet_seed,
    set_cli_network,
};
use xcr_consensus::NetworkProfile;

#[test]
fn one_wallet_file_signs_with_each_networks_own_keys() {
    let dir = std::env::temp_dir().join(format!("xcr-per-network-keys-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wallet = dir.join("wallet.dat");
    let master = xcr_sdk::new_master_seed();
    save_wallet_seed(&WalletFile::new(&wallet), &master).unwrap();

    let mut seen = Vec::new();
    for network in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        set_cli_network(network);
        let (address, _) = cli_export_pocket_identity(&WalletFile::new(&wallet)).unwrap();
        let expected = xcr_sdk::pocket_keypair(&xcr_sdk::network_seed(&master, network)).address();
        assert_eq!(address, expected, "{network:?}");
        let (words, _) = cli_export_backup_words(&WalletFile::new(&wallet)).unwrap();
        let release = cli_release_keygen(&WalletFile::new(&wallet)).unwrap();
        seen.push((address, words, release));
    }
    // Each network has its own address...
    assert_ne!(seen[0].0, seen[1].0);
    assert_ne!(seen[0].0, seen[2].0);
    assert_ne!(seen[1].0, seen[2].0);
    // ...none of them the master seed's own (what wallets used before keys were per network)...
    let old = xcr_sdk::pocket_keypair(&master).address();
    assert!(seen.iter().all(|(a, _, _)| *a != old));
    // ...while the recovery words and the release key are the same everywhere.
    assert!(
        seen.iter()
            .all(|(_, w, r)| *w == seen[0].1 && *r == seen[0].2)
    );
    assert_eq!(seen[0].1, xcr_sdk::encode_mnemonic_24(&master));

    let _ = fs::remove_dir_all(&dir);
}
