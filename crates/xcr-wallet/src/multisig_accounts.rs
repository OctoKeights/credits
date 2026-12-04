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

//! Multisig accounts: creating a policy, signing a share and combining shares.

use crate::wallet_file::WalletFile;
use std::io;

use xcr_sdk::{
    ColdReview, LocalHandleBook, MultisigShare, multisig_combine_cold_transfer,
    multisig_sign_cold_request, policy_from_uri, policy_to_uri,
};

use crate::cold_signing::{account_key_hex, parse_watch_pubkey_hex, read_cold_request};
use crate::helpers::{csv_items, invalid_input};
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

/// Builds a k-of-n multisig account from members' 66-hex hybrid pocket keys (from
/// `export-pubkey`). Returns the `xcrmsig1_` policy, the account's 66-hex watch-only key and
/// its address.
pub fn cli_multisig_create(
    threshold: u8,
    members_csv: &str,
) -> io::Result<(String, String, xcr_types::Address)> {
    let members = csv_items(members_csv)
        .map(|hex| {
            parse_watch_pubkey_hex(hex)
                .ok_or_else(|| invalid_input(format!("invalid 66-hex member key `{hex}`")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let policy = xcr_crypto::MultisigPolicy::new(threshold, members).ok_or_else(|| {
        invalid_input(format!(
            "need 1 <= threshold <= members <= {} distinct hybrid member keys",
            xcr_crypto::MAX_MULTISIG_MEMBERS
        ))
    })?;
    let account = policy.account_public_key();
    Ok((
        policy_to_uri(&policy),
        account_key_hex(&account),
        account.to_address(),
    ))
}

/// Checks and signs a cold request (`xcrunsigned2_`, or `xcrunsigned1_` with the recipient not
/// checked; whole or as QR parts) from a multisig account as one member, the wallet with
/// `seed`. Returns the review for the member's screen and the `xcrshare1_` share.
pub fn cli_multisig_sign_with_seed(
    seed: &[u8; 32],
    policy_uri: &str,
    request_text: &str,
    contacts: Option<&LocalHandleBook>,
) -> io::Result<(ColdReview, String)> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(request_text)?;
    multisig_sign_cold_request(&crate::cli_chain(), &policy, seed, &request, contacts)
        .map(|(review, share)| (review, share.to_uri()))
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

/// [`cli_multisig_sign_with_seed`] for the wallet at `wallet_path`, with its saved contacts.
pub fn cli_multisig_review_and_sign(
    wallet_path: &WalletFile,
    policy_uri: &str,
    request_text: &str,
) -> io::Result<(ColdReview, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let contacts = LocalHandleBook::load(&cli_sidecar_path(wallet_path, "aliases"));
    cli_multisig_sign_with_seed(&seed, policy_uri, request_text, Some(&contacts))
}

/// Signs a cold request from a multisig account as one member (this wallet) and returns the
/// `xcrshare1_` share ([`cli_multisig_review_and_sign`] also returns the review).
pub fn cli_multisig_sign(
    wallet_path: &WalletFile,
    policy_uri: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    cli_multisig_review_and_sign(wallet_path, policy_uri, unsigned_uri).map(|(_, share)| share)
}

/// Combines members' `xcrshare1_` signatures into the `xcrsigned2_` reply to a cold request
/// (`xcrunsigned2_` or `xcrunsigned1_`, whole or as QR parts).
pub fn cli_multisig_combine(
    policy_uri: &str,
    shares_csv: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let request = read_cold_request(unsigned_uri)?;
    let unsigned = request
        .transfer()
        .ok_or_else(|| invalid_input("not a cold transfer request"))?;
    let shares = csv_items(shares_csv)
        .map(|uri| {
            MultisigShare::from_uri(uri)
                .ok_or_else(|| invalid_input("invalid xcrshare1_ signature"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    multisig_combine_cold_transfer(&crate::cli_chain(), &policy, unsigned, &shares)
        .map(|signed| signed.to_uri())
        .map_err(invalid_input)
}
