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

//! Pure safe Rust cryptographic foundation for Credits (`XCR`):
//! - **RFC 6234 SHA-256** & domain-separated key derivation (`domain_hash`)
//! - **RFC 9106 Argon2id** memory-hard password hashing over **RFC 7693 BLAKE2b** (`argon2`,
//!   `blake2b`), checked against the RFC test vectors; used for wallet keystores and cash-link PINs
//! - **FIPS 202 SHA-3 / SHAKE** (`keccak`), verified against the full NIST CAVP vector set
//! - **FIPS 204 ML-DSA** lattice signatures (`ml_dsa`), verified against the NIST ACVP vectors
//! - **Hybrid Schnorr25519 + ML-DSA-65 account signatures** (`hybrid`): both halves required,
//!   hash-of-key-bundle addresses (`docs/QUANTUM_READINESS.md` D2, D4)
//! - **RFC 7748 X25519 ECDH** unlinkable **Stealth Addresses** (`XCR.STEALTH.V1`) with 1-byte view tags
//! - **RFC 8032 Twisted Edwards Curve25519** & prime-order `Scalar` field (`edwards`)
//! - **RFC 8391-style WOTS+ (`w = 16`) hash-based one-time signatures** under height-10 Merkle
//!   trees, with multi-scheme account abstraction (`PocketSchnorr25519`, `Ed25519`,
//!   `WotsPlusMerkle`)

#![forbid(unsafe_code)]

pub mod account_keys;
pub mod address_text;
pub mod aead;
pub mod argon2;
pub mod blake2b;
pub mod chacha20poly1305;
pub mod ct;
pub mod edwards;
pub mod hash_sig;
pub mod hybrid;
pub mod keccak;
pub mod ml_dsa;
pub mod ml_kem;
pub mod multisig;
pub mod os_random;
pub mod sha256;
pub mod stealth;
pub mod wots;
pub mod x25519;

pub use account_keys::{
    EphemeralLeafStore, Keypair, OneTimeLeafStore, OneTimeSignError, PublicKey, Signature,
    SignatureScheme, WOTS_MAX_SIGNATURES, WOTS_MERKLE_HEIGHT, WOTS_SIGNATURE_BYTES,
};
pub use address_text::{
    WORD_ADDRESS, WORD_NODE, WORD_PRIVATE, WORD_SHIELDED, address_text_checksum,
    format_address_text, format_node_address, format_payable_address, format_private_address,
    format_shielded_address, is_node_address_text, parse_address_text, parse_node_address,
    parse_payable_address,
};
pub use aead::{
    AuthenticatedPeer, HANDSHAKE_VERSION, HandshakeAuth, HandshakeAuthError, HandshakeInit,
    HandshakeResp, InitiatorHandshake, PeerIdentity, ResponderHandshake, SessionCipher,
    handshake_network_id,
};
pub use argon2::{Argon2Error, Argon2Params, Argon2Variant, argon2, argon2id};
pub use blake2b::{Blake2b, blake2b_512, blake2b_into};
pub use ct::{ct_eq_slice, zeroize_bytes, zeroize_slice};
pub use edwards::{
    EdwardsPoint, PrecomputedPointTable, Scalar, schnorr_sign, schnorr_sign_hedged, schnorr_verify,
};
pub use hash_sig::{
    FORS_SIGNATURE_BYTES, ForsStatelessKeypair, ForsStatelessPublicKey, ForsStatelessSignature,
    KeyRotationCert, RotationAuth,
};
pub use hybrid::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_CONTEXT, HYBRID_SIGNATURE_BYTES,
    HYBRID_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle, SpendSignatureError, verify_account_spend,
};
pub use keccak::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, ShakeReader, keccak_f1600,
    sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256,
};
pub use ml_dsa::{
    ML_DSA_44, ML_DSA_65, ML_DSA_87, MlDsaError, MlDsaParams, MlDsaSecretKey,
    PreparedMlDsaPublicKey,
};
pub use ml_kem::{
    ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_KEM_SHARED_SECRET_BYTES, MlKemDecapsulationKey,
    MlKemError, MlKemParams, PreparedMlKemDecapsKey,
};
pub use multisig::{MAX_MULTISIG_MEMBERS, MAX_MULTISIG_SIGNATURE_BYTES, MultisigPolicy};
pub use os_random::{os_random_16, os_random_32, os_random_fill};
pub use sha256::{
    SHA256_IV, Sha256, chain_domain_hash, domain_hash, sha256, sha256_compress_words,
};
pub use stealth::{
    MAX_STEALTH_MEMO_BYTES, STEALTH_KEM_CT_BYTES, STEALTH_KEM_EK_BYTES, STEALTH_META_ADDRESS_BYTES,
    STEALTH_URI_MAX_LEN, STEALTH_VIEW_KEY_BYTES, StealthKeypair, StealthMetaAddress, StealthOutput,
    StealthViewKey, decrypt_stealth_memo, derive_stealth_output,
    derive_stealth_output_with_memo_key, one_time_address_for, open_legacy_stealth_memo_v1,
    open_stealth_memo, parse_stealth_short_code, seal_stealth_memo, stealth_address_id,
    verify_stealth_claim,
};
pub use x25519::{x25519, x25519_basepoint};

mod release_probe;

pub use release_probe::release_probe;

#[cfg(test)]
mod tests;

/// The network the crate's unit tests sign for.
#[cfg(test)]
pub(crate) const TEST_CHAIN: xcr_types::ChainDomain =
    xcr_types::ChainDomain::new("xcr-crypto-test", xcr_types::Hash32([0x2c; 32]));
