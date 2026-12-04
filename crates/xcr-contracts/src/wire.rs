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

//! Field codecs for the domain types (addresses, hashes, amounts, keys, signatures), plus
//! everything in [`xcr_codec::wire`]. Message and record tables import from here.

use xcr_crypto::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle, Keypair, PublicKey,
    STEALTH_KEM_CT_BYTES, SignatureScheme,
};
use xcr_types::{Address, Amount, EpochId, Hash32};

pub use xcr_codec::wire::*;

/// A 32-byte account address.
pub struct Addr;
impl Codec<Address> for Addr {
    fn put(&self, value: &Address, out: &mut Vec<u8>) {
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Address> {
        take_n(bytes, pos).map(Address::from_bytes)
    }
    fn len(&self, _: &Address) -> usize {
        32
    }
    fn sample(&self, s: &mut Sampler) -> Address {
        Address::from_bytes(Raw.sample(s))
    }
}

/// A 32-byte hash or id.
pub struct Hash;
impl Codec<Hash32> for Hash {
    fn put(&self, value: &Hash32, out: &mut Vec<u8>) {
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Hash32> {
        take_n(bytes, pos).map(Hash32::from_bytes)
    }
    fn len(&self, _: &Hash32) -> usize {
        32
    }
    fn sample(&self, s: &mut Sampler) -> Hash32 {
        Hash32::from_bytes(Raw.sample(s))
    }
}

/// An amount, as its `u64` bits.
pub struct Amt;
impl Codec<Amount> for Amt {
    fn put(&self, value: &Amount, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.bits().to_le_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Amount> {
        U64.take(bytes, pos).map(Amount::from_bits)
    }
    fn len(&self, _: &Amount) -> usize {
        8
    }
    fn sample(&self, s: &mut Sampler) -> Amount {
        Amount::from_bits(s.next())
    }
}

/// An epoch number, as a `u64`.
pub struct Epoch;
impl Codec<EpochId> for Epoch {
    fn put(&self, value: &EpochId, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.0.to_le_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<EpochId> {
        U64.take(bytes, pos).map(EpochId)
    }
    fn len(&self, _: &EpochId) -> usize {
        8
    }
    fn sample(&self, s: &mut Sampler) -> EpochId {
        EpochId(s.next())
    }
}

/// A signature scheme byte; an unknown scheme is refused.
pub struct Scheme;
impl Codec<SignatureScheme> for Scheme {
    fn put(&self, value: &SignatureScheme, out: &mut Vec<u8>) {
        out.push(*value as u8);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SignatureScheme> {
        SignatureScheme::from_u8(U8.take(bytes, pos)?)
    }
    fn len(&self, _: &SignatureScheme) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> SignatureScheme {
        loop {
            if let Some(scheme) = SignatureScheme::from_u8((s.next() % 8) as u8) {
                return scheme;
            }
        }
    }
}

/// A public key: scheme byte, then the 32-byte key root.
pub struct Pubkey;
impl Codec<PublicKey> for Pubkey {
    fn put(&self, value: &PublicKey, out: &mut Vec<u8>) {
        Scheme.put(&value.scheme, out);
        Hash.put(&value.merkle_root, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
        let scheme = Scheme.take(bytes, pos)?;
        let merkle_root = Hash.take(bytes, pos)?;
        Some(PublicKey {
            scheme,
            merkle_root,
        })
    }
    fn len(&self, _: &PublicKey) -> usize {
        33
    }
    fn sample(&self, s: &mut Sampler) -> PublicKey {
        PublicKey {
            scheme: Scheme.sample(s),
            merkle_root: Hash.sample(s),
        }
    }
}

/// An account signature: 65 bytes for Schnorr keys, 3,375 or 5,359 bytes for hybrid
/// Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` item 6).
pub struct Sig;
impl Codec<Vec<u8>> for Sig {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 65,
            SampleMode::Largest => HYBRID_SIGNATURE_WITH_KEY_BYTES,
        };
        s.bytes(len)
    }
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
pub struct Kem;
impl Codec<Vec<u8>> for Kem {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        ExactBytes(STEALTH_KEM_CT_BYTES).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        ExactBytes(STEALTH_KEM_CT_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        s.bytes(STEALTH_KEM_CT_BYTES)
    }
}

/// A hybrid account's key bundle: its two public keys, refused unless the first is a valid
/// curve point.
pub struct Bundle;
impl Codec<HybridKeyBundle> for Bundle {
    fn put(&self, value: &HybridKeyBundle, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.to_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<HybridKeyBundle> {
        let raw: [u8; HYBRID_KEY_BUNDLE_BYTES] = take_n(bytes, pos)?;
        HybridKeyBundle::from_bytes(&raw)
    }
    fn len(&self, _: &HybridKeyBundle) -> usize {
        HYBRID_KEY_BUNDLE_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> HybridKeyBundle {
        let mut seed = [0u8; 32];
        s.fill(&mut seed);
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed)
            .hybrid_key_bundle()
            .expect("a hybrid key has a bundle")
            .clone()
    }
}

/// A 32-byte slot that is usually unset. Unset (all zero) is the single byte 0; a set slot is
/// the byte 1 and its 32 bytes. A set slot of all zeros is refused, so each value has one form.
pub struct ZeroIsUnset;
impl Codec<Hash32> for ZeroIsUnset {
    fn put(&self, value: &Hash32, out: &mut Vec<u8>) {
        if *value == Hash32::ZERO {
            out.push(0);
        } else {
            out.push(1);
            out.extend_from_slice(value.as_bytes());
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Hash32> {
        match U8.take(bytes, pos)? {
            0 => Some(Hash32::ZERO),
            1 => Hash.take(bytes, pos).filter(|h| *h != Hash32::ZERO),
            _ => None,
        }
    }
    fn len(&self, value: &Hash32) -> usize {
        if *value == Hash32::ZERO { 1 } else { 33 }
    }
    fn sample(&self, s: &mut Sampler) -> Hash32 {
        match s.mode {
            SampleMode::Smallest => Hash32::ZERO,
            _ => Hash.sample(s),
        }
    }
}
