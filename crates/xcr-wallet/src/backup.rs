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

//! Backups of the seed: recovery words, the century plate and Shamir shares.

use crate::wallet_file::WalletFile;
use std::io;

use xcr_sdk::{
    ShamirShare, combine_secret_shamir, decode_mnemonic_24, encode_century_backup_uri,
    encode_mnemonic_24, format_backup_card_24, format_century_backup_plate, recover_century_backup,
    split_secret_shamir,
};
use xcr_types::Address;

use crate::stealth::cli_stealth_address;
use crate::wallet_file::{load_master_seed, save_wallet_seed};

/// Splits a wallet's master seed into `total_shares` `K-of-N` Shamir Guardian Shares.
pub fn cli_split_shamir_backup(
    wallet_path: &WalletFile,
    threshold: u8,
    total_shares: u8,
    entropy: [u8; 32],
) -> io::Result<Vec<ShamirShare>> {
    let seed = load_master_seed(wallet_path)?;
    split_secret_shamir(&seed, threshold, total_shares, &entropy)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// Reconstructs a wallet file from at least `K` comma-separated `xcrshare1_...` Guardian Share URIs.
pub fn cli_combine_shamir_backup(
    wallet_path: &WalletFile,
    share_uris: &[&str],
) -> io::Result<(Address, String)> {
    let mut parsed = Vec::with_capacity(share_uris.len());
    for u in share_uris {
        let s = ShamirShare::from_uri(u)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        parsed.push(s);
    }
    let rec = combine_secret_shamir(&parsed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    save_wallet_seed(wallet_path, rec.as_bytes())?;
    cli_stealth_address(wallet_path)
}

/// Exports the wallet's 24-word checksummed paper backup phrase and numbered recovery card.
pub fn cli_export_backup_words(wallet_path: &WalletFile) -> io::Result<(String, String)> {
    let seed = load_master_seed(wallet_path)?;
    Ok((encode_mnemonic_24(&seed), format_backup_card_24(&seed)))
}

/// Recovers a wallet file from a 24-word checksummed paper backup phrase.
pub fn cli_recover_from_words(
    wallet_path: &WalletFile,
    words_phrase: &str,
) -> io::Result<(Address, String)> {
    let seed = decode_mnemonic_24(words_phrase)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    save_wallet_seed(wallet_path, &seed)?;
    cli_stealth_address(wallet_path)
}

/// Exports the wallet's language-neutral `GF(256)` Reed-Solomon `RS(44, 36)` Century Backup plate and URI.
pub fn cli_export_century_backup(wallet_path: &WalletFile) -> io::Result<(String, String)> {
    let seed = load_master_seed(wallet_path)?;
    Ok((
        encode_century_backup_uri(&seed),
        format_century_backup_plate(&seed),
    ))
}

/// Recovers a wallet file from a language-neutral `RS(44, 36)` Century Backup plate or URI
/// (healing up to 8 `???` erasures or 4 silent group errors).
pub fn cli_recover_from_century_backup(
    wallet_path: &WalletFile,
    century_text: &str,
) -> io::Result<(Address, String)> {
    let seed = recover_century_backup(century_text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    save_wallet_seed(wallet_path, seed.as_bytes())?;
    cli_stealth_address(wallet_path)
}
