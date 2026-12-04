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

//! The account key every contract authorization is signed with: how it derives from a wallet
//! seed, how it signs, and how anyone checks the signature.

use xcr_crypto::{Keypair, PublicKey, SignatureScheme, domain_hash};
use xcr_types::{Address, Hash32};

/// Domain tag for the public pocket (spending and signing) key.
pub const POCKET_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// The pocket key's 32-byte secret seed.
pub fn pocket_secret(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(POCKET_KEY_TAG, &[master_seed]).0
}

/// Signature scheme of every wallet account: hybrid Schnorr25519 + ML-DSA-65, both required
/// (`docs/QUANTUM_READINESS.md` D1, D2). Mainnet refuses to register accounts of any other scheme.
pub const ACCOUNT_SCHEME: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;

/// The wallet's pocket keypair: its public address and the key that signs its transactions.
pub fn pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(ACCOUNT_SCHEME, pocket_secret(master_seed))
}

/// The Schnorr-only pocket keypair that wallets used before hybrid accounts. Same seed, different
/// address: kept only so funds still held at old testnet addresses can be swept to the new one.
pub fn legacy_pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(
        SignatureScheme::PocketSchnorr25519,
        pocket_secret(master_seed),
    )
}

/// Signs `message` so that anyone can check it from the signer's 33-byte public key alone, with
/// no chain state: hybrid Schnorr + ML-DSA-65 keys embed their key bundle (5,359 bytes), other
/// keys produce their normal signature. Used for contract authorizations and for offline
/// instruments (checks, swap offers, vouchers) that are verified before or without the chain.
pub fn sign_self_contained(kp: &mut Keypair, message: &[u8]) -> Vec<u8> {
    kp.sign_publishing_key_bundle(message)
        .unwrap_or_else(|| kp.sign(message))
        .to_bytes()
}

/// Checks a [`sign_self_contained`] signature `sig65` over `digest`: `pubkey` must hash to
/// `owner` and verify the signature.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_pocket_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
pub fn verify_pocket_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    verify_pocket_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        owner,
        digest,
        sig65,
    )
}

/// [`verify_pocket_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `owner` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_pocket_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, owner, pubkey, digest, sig65)
}
