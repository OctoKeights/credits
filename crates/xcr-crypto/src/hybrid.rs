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

//! **Hybrid Schnorr25519 + ML-DSA-65 account signatures** (`docs/QUANTUM_READINESS.md` D2, D4, §6.1).
//!
//! - **Both halves required (D2):** a [`crate::Signature::Hybrid`] is valid only if the
//!   edwards25519 Schnorr signature **and** the FIPS 204 ML-DSA-65 signature both verify. A
//!   classical attacker must break ML-DSA, a quantum attacker must also break ML-DSA, and a bug
//!   in our self-written ML-DSA still leaves today's classical security in place.
//! - **Hash-of-key-bundle addresses (D4):** the on-chain [`crate::PublicKey`] stores only
//!   [`HybridKeyBundle::commitment`], a 32-byte hash of `schnorr_pk ‖ ml_dsa_pk`. The 1,984-byte
//!   bundle is published once (embedded in a signature, normally on first spend) and kept in
//!   chain state, so later transactions carry only the two signatures.
//! - **Cross-binding:** both halves sign `commitment ‖ message`, so neither half can be lifted
//!   onto a different bundle that happens to share the other half's key. ML-DSA additionally
//!   uses the FIPS 204 context string [`HYBRID_ML_DSA_CONTEXT`].

use core::fmt;
use std::sync::OnceLock;

use xcr_types::Hash32;

use crate::edwards::{EdwardsPoint, Scalar, schnorr_verify};
use crate::ml_dsa::{ML_DSA_65, MlDsaSecretKey, PreparedMlDsaPublicKey};
use crate::{SignatureScheme, domain_hash, os_random_32};

/// Schnorr (edwards25519) public key length inside a [`HybridKeyBundle`].
pub const HYBRID_SCHNORR_PK_BYTES: usize = 32;
/// ML-DSA-65 public key length inside a [`HybridKeyBundle`].
pub const HYBRID_ML_DSA_PK_BYTES: usize = 1_952;
/// Encoded [`HybridKeyBundle`] length (`1,984` bytes).
pub const HYBRID_KEY_BUNDLE_BYTES: usize = HYBRID_SCHNORR_PK_BYTES + HYBRID_ML_DSA_PK_BYTES;
/// ML-DSA-65 signature length.
pub const HYBRID_ML_DSA_SIG_BYTES: usize = 3_309;
/// Encoded hybrid signature without an embedded key bundle:
/// scheme (1) + Schnorr (64) + ML-DSA-65 (3,309) + bundle flag (1) = `3,375` bytes.
pub const HYBRID_SIGNATURE_BYTES: usize = 1 + 64 + HYBRID_ML_DSA_SIG_BYTES + 1;
/// Encoded hybrid signature that also publishes the key bundle (`5,359` bytes).
pub const HYBRID_SIGNATURE_WITH_KEY_BYTES: usize = HYBRID_SIGNATURE_BYTES + HYBRID_KEY_BUNDLE_BYTES;
/// FIPS 204 context string separating Credits account signatures from any other ML-DSA use.
pub const HYBRID_ML_DSA_CONTEXT: &[u8] = b"XCR.HYBRID.ACCOUNT.V1";

const KEY_BUNDLE_TAG: &str = "XCR.HYBRID.KEY_BUNDLE.V1";
const ML_DSA_XI_TAG: &str = "XCR.HYBRID.ML_DSA_XI.V1";
const SCHNORR_SK_TAG: &str = "XCR.FAST_SIG.SK.V2";

/// The full public key material of a hybrid account: Schnorr key ‖ ML-DSA-65 key.
///
/// Lazily caches the pre-expanded [`PreparedMlDsaPublicKey`] on first verification so subsequent
/// signature checks on the same account or validator key bundle run ~3.5x faster.
#[derive(Clone)]
pub struct HybridKeyBundle {
    schnorr_pk: [u8; HYBRID_SCHNORR_PK_BYTES],
    ml_dsa_pk: Box<[u8]>,
    prepared_ml_dsa: OnceLock<PreparedMlDsaPublicKey>,
}

impl PartialEq for HybridKeyBundle {
    fn eq(&self, other: &Self) -> bool {
        self.schnorr_pk == other.schnorr_pk && self.ml_dsa_pk == other.ml_dsa_pk
    }
}

impl Eq for HybridKeyBundle {}

impl HybridKeyBundle {
    /// Builds a bundle, rejecting a wrong-length ML-DSA key or a Schnorr key that isn't a valid
    /// curve point.
    pub fn from_parts(schnorr_pk: [u8; HYBRID_SCHNORR_PK_BYTES], ml_dsa_pk: &[u8]) -> Option<Self> {
        if ml_dsa_pk.len() != HYBRID_ML_DSA_PK_BYTES
            || !EdwardsPoint::from_bytes(&schnorr_pk).is_some_and(|p| p.is_prime_order())
        {
            return None;
        }
        Some(Self {
            schnorr_pk,
            ml_dsa_pk: ml_dsa_pk.into(),
            prepared_ml_dsa: OnceLock::new(),
        })
    }

    #[inline]
    pub const fn schnorr_public_key(&self) -> &[u8; HYBRID_SCHNORR_PK_BYTES] {
        &self.schnorr_pk
    }

    #[inline]
    pub fn ml_dsa_public_key(&self) -> &[u8] {
        &self.ml_dsa_pk
    }

    /// Returns the cached [`PreparedMlDsaPublicKey`] for this bundle's ML-DSA-65 half.
    #[inline]
    pub fn prepared_ml_dsa_key(&self) -> &PreparedMlDsaPublicKey {
        self.prepared_ml_dsa.get_or_init(|| {
            ML_DSA_65
                .prepare_public_key(&self.ml_dsa_pk)
                .expect("HybridKeyBundle enforces ML-DSA-65 public key length")
        })
    }

    /// The 32-byte value stored on-chain as the account's [`crate::PublicKey::merkle_root`] and
    /// hashed into its address (D4).
    pub fn commitment(&self) -> Hash32 {
        domain_hash(
            KEY_BUNDLE_TAG,
            &[
                &[SignatureScheme::HybridSchnorr25519MlDsa65 as u8],
                &self.schnorr_pk,
                &self.ml_dsa_pk,
            ],
        )
    }

    /// `schnorr_pk (32) ‖ ml_dsa_pk (1,952)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_KEY_BUNDLE_BYTES);
        out.extend_from_slice(&self.schnorr_pk);
        out.extend_from_slice(&self.ml_dsa_pk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HYBRID_KEY_BUNDLE_BYTES {
            return None;
        }
        let mut schnorr_pk = [0u8; HYBRID_SCHNORR_PK_BYTES];
        schnorr_pk.copy_from_slice(&bytes[..HYBRID_SCHNORR_PK_BYTES]);
        Self::from_parts(schnorr_pk, &bytes[HYBRID_SCHNORR_PK_BYTES..])
    }
}

impl fmt::Debug for HybridKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyBundle")
            .field("commitment", &self.commitment().to_hex())
            .finish_non_exhaustive()
    }
}

/// Secret half of a hybrid account key. Both halves are zeroized on drop.
#[derive(Clone)]
pub(crate) struct HybridSecret {
    schnorr_secret: Scalar,
    ml_dsa_sk: MlDsaSecretKey,
    bundle: HybridKeyBundle,
    commitment: Hash32,
}

impl Drop for HybridSecret {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.schnorr_secret.0);
    }
}

impl HybridSecret {
    /// Deterministically derives both halves from a 32-byte master seed, so a wallet restored
    /// from its 24-word backup regains the same hybrid account.
    pub(crate) fn from_seed(master_seed: &[u8; 32]) -> Self {
        let schnorr_secret = Scalar::hash_from_parts(
            SCHNORR_SK_TAG,
            &[
                &[SignatureScheme::HybridSchnorr25519MlDsa65 as u8],
                master_seed,
            ],
        );
        let schnorr_pk = EdwardsPoint::mul_basepoint_ct(&schnorr_secret).to_bytes();
        let mut xi = domain_hash(ML_DSA_XI_TAG, &[master_seed]).0;
        let (ml_dsa_pk, ml_dsa_sk) = ML_DSA_65.keygen_internal(&xi);
        xi.fill(0);
        core::hint::black_box(&xi);
        let bundle = HybridKeyBundle::from_parts(schnorr_pk, &ml_dsa_pk)
            .expect("freshly generated hybrid key bundle is well-formed");
        let commitment = bundle.commitment();
        Self {
            schnorr_secret,
            ml_dsa_sk,
            bundle,
            commitment,
        }
    }

    #[inline]
    pub(crate) const fn bundle(&self) -> &HybridKeyBundle {
        &self.bundle
    }

    #[inline]
    pub(crate) const fn commitment(&self) -> Hash32 {
        self.commitment
    }

    /// Produces `(schnorr_sig64, ml_dsa_sig)` over `commitment ‖ message`. Both classical Schnorr
    /// and post-quantum ML-DSA-65 signing are hedged by mixing secret key material, `bound`, and
    /// fresh operating-system randomness so neither VM-snapshot RNG replay nor physical fault
    /// glitches can induce nonce reuse.
    pub(crate) fn sign(&self, message: &[u8]) -> ([u8; 64], Box<[u8]>) {
        let bound = bound_message(&self.commitment, message);
        let mut aux_schnorr = os_random_32();
        let sig64 = crate::edwards::schnorr_sign_hedged(
            &self.schnorr_secret,
            &self.bundle.schnorr_pk,
            &bound,
            &aux_schnorr,
        );
        crate::zeroize_bytes(&mut aux_schnorr);

        let mut raw_os = os_random_32();
        let mut hedged_ml_rnd = domain_hash(
            "XCR.HYBRID.MLDSA_RND.V1",
            &[&self.ml_dsa_sk.as_bytes()[..64], &bound, &raw_os],
        )
        .0;
        crate::zeroize_bytes(&mut raw_os);
        let ml_dsa_sig = ML_DSA_65
            .sign(
                self.ml_dsa_sk.as_bytes(),
                &bound,
                HYBRID_ML_DSA_CONTEXT,
                &hedged_ml_rnd,
            )
            .expect("ML-DSA-65 secret key and context have valid lengths");
        crate::zeroize_bytes(&mut hedged_ml_rnd);
        (sig64, ml_dsa_sig.into_boxed_slice())
    }
}

/// Verifies both halves of a hybrid signature against `bundle`, after checking that `bundle`
/// is the one committed to by `expected_commitment`. Returns `true` only if **both** verify.
pub(crate) fn verify_hybrid(
    expected_commitment: &Hash32,
    bundle: &HybridKeyBundle,
    message: &[u8],
    sig64: &[u8; 64],
    ml_dsa_sig: &[u8],
) -> bool {
    if !crate::ct_eq_slice(
        bundle.commitment().as_bytes(),
        expected_commitment.as_bytes(),
    ) || ml_dsa_sig.len() != HYBRID_ML_DSA_SIG_BYTES
    {
        return false;
    }
    let bound = bound_message(expected_commitment, message);
    let schnorr_ok = schnorr_verify(&bundle.schnorr_pk, &bound, sig64);
    let ml_dsa_ok = ML_DSA_65.verify_prepared(
        bundle.prepared_ml_dsa_key(),
        &bound,
        HYBRID_ML_DSA_CONTEXT,
        ml_dsa_sig,
    );
    schnorr_ok & ml_dsa_ok
}

fn bound_message(commitment: &Hash32, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + message.len());
    out.extend_from_slice(commitment.as_bytes());
    out.extend_from_slice(message);
    out
}

/// Why [`verify_account_spend`] rejected a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendSignatureError {
    /// The signature doesn't verify for this account.
    Invalid,
    /// A hybrid account has no key bundle in chain state yet, and this signature doesn't
    /// publish one. The wallet should re-sign with
    /// [`crate::Keypair::sign_publishing_key_bundle`].
    KeyBundleRequired,
}

impl fmt::Display for SpendSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid account signature",
            Self::KeyBundleRequired => {
                "hybrid account key bundle not yet on chain: re-sign publishing the key bundle"
            }
        })
    }
}

impl std::error::Error for SpendSignatureError {}

/// The single rule every ledger uses to check an account's spend signature (D4).
///
/// - **Non-hybrid accounts:** plain [`crate::PublicKey::verify`].
/// - **Hybrid account with a bundle in chain state (`stored_bundle`):** both halves are checked
///   against it. A signature that also embeds a bundle must embed the same one.
/// - **Hybrid account with no stored bundle:** only a signature that publishes a bundle
///   matching the account's commitment is accepted.
///
/// On success returns the bundle the caller must now persist (`Some` only on the first
/// accepted spend of a hybrid account), so later spends can omit it.
pub fn verify_account_spend<'s>(
    public_key: &crate::PublicKey,
    message: &[u8],
    signature: &'s crate::Signature,
    stored_bundle: Option<&HybridKeyBundle>,
) -> Result<Option<&'s HybridKeyBundle>, SpendSignatureError> {
    if public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65 {
        return if public_key.verify(message, signature) {
            Ok(None)
        } else {
            Err(SpendSignatureError::Invalid)
        };
    }
    match stored_bundle {
        Some(bundle) => {
            if public_key.verify_with_key_bundle(message, signature, bundle) {
                Ok(None)
            } else {
                Err(SpendSignatureError::Invalid)
            }
        }
        None => match signature.hybrid_key_bundle() {
            None => Err(SpendSignatureError::KeyBundleRequired),
            Some(embedded) if public_key.verify(message, signature) => Ok(Some(embedded)),
            Some(_) => Err(SpendSignatureError::Invalid),
        },
    }
}
