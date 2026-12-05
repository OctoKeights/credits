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

//! `prove-address` and `tax-export` work from a wallet file alone, with no node.

use std::path::PathBuf;

use xcr_cli::WalletFile;
use xcr_cli::{cli_prove_address, cli_tax_export, save_wallet_seed};
use xcr_sdk::{EncryptedActivityLog, verify_ownership, wallet_keys::pocket_keypair};
use xcr_types::Amount;

fn temp_wallet(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("credit.wallet")
}

#[test]
fn a_wallet_proves_its_own_address() {
    let wallet = temp_wallet("prove");
    let seed = [5u8; 32];
    save_wallet_seed(&WalletFile::new(&wallet), &seed).unwrap();

    let (address, proof) =
        cli_prove_address(&WalletFile::new(&wallet), "ExampleX nonce 41").unwrap();
    // The address on the network this run is for (mainnet unless set).
    assert_eq!(
        address,
        pocket_keypair(&xcr_cli::cli_keys_seed(&seed)).address()
    );
    assert_eq!(
        verify_ownership(&xcr_cli::cli_chain(), &proof, "ExampleX nonce 41"),
        Ok(address)
    );
    assert!(cli_prove_address(&WalletFile::new(&wallet), "   ").is_err());
    let _ = std::fs::remove_dir_all(wallet.parent().unwrap());
}

#[test]
fn tax_export_reads_the_encrypted_history() {
    let wallet = temp_wallet("tax");
    let seed = [6u8; 32];
    save_wallet_seed(&WalletFile::new(&wallet), &seed).unwrap();

    let (csv, rows) = cli_tax_export(&WalletFile::new(&wallet), None).unwrap();
    assert_eq!((rows, csv.lines().count()), (0, 1), "header only");

    // The history is encrypted with the wallet's seed on the network in use.
    let keys = xcr_cli::cli_keys_seed(&seed);
    let history = wallet.with_extension("history");
    EncryptedActivityLog::append_and_persist(
        &history,
        &keys,
        "sent",
        Amount::from_credits(2).unwrap(),
        "tx_1",
        "rent, March",
    );
    EncryptedActivityLog::append_and_persist(
        &history,
        &keys,
        "received",
        Amount::from_chips(150).unwrap(),
        "address:00",
        "",
    );
    let (csv, rows) = cli_tax_export(&WalletFile::new(&wallet), None).unwrap();
    assert_eq!(rows, 2);
    assert!(csv.contains(",sent,out,-2.000000,tx_1,\"rent, March\"\r\n"));
    assert!(csv.contains(",received,in,1.500000,address:00,\r\n"));

    let (_, rows) = cli_tax_export(&WalletFile::new(&wallet), Some(1999)).unwrap();
    assert_eq!(rows, 0);
    let _ = std::fs::remove_dir_all(wallet.parent().unwrap());
}
