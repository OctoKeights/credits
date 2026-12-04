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

//! **Mutually authenticated hybrid transport handshake (version 2)** and the **replay-protected
//! AEAD session cipher** it keys (`docs/QUANTUM_READINESS.md` §6.4).
//!
//! Two peers set up a session in four flights:
//!
//! | # | Direction | Packet | Carries |
//! |---|-----------|--------|---------|
//! | 1 | initiator -> responder | [`HandshakeInit`], 1,249 B | version, network id, a fresh X25519 key and a fresh ML-KEM-768 encapsulation key |
//! | 2 | responder -> initiator | [`HandshakeResp`], 1,121 B | version, a fresh X25519 key and the ML-KEM-768 ciphertext |
//! | 3 | initiator -> responder | [`HandshakeAuth`], 5,422 B | static X25519 key, hybrid key bundle, hybrid signature over the transcript, key confirmation |
//! | 4 | responder -> initiator | [`HandshakeAuth`], 5,422 B | the same from the responder, over the transcript including flight 3 |
//!
//! - **Secrecy:** the session keys mix the ephemeral X25519 result, the ML-KEM-768 (FIPS 203)
//!   secret and three X25519 results involving the static keys, over the whole transcript. They
//!   stay secret unless both X25519 and ML-KEM are broken, and a static key stolen later never
//!   decrypts past sessions.
//! - **Identity:** a peer is its hybrid validator key (Schnorr over edwards25519 **and**
//!   ML-DSA-65, FIPS 204). Each side sends its whole [`HybridKeyBundle`] and signs, with both
//!   halves, a transcript that covers the version, the network, both sides' fresh keys, the KEM
//!   key and ciphertext and its own keys; the responder's also covers everything the initiator
//!   sent in flight 3. The peer's address is computed from the bundle that verified, never taken
//!   from a separate field. Nothing that is signed can be used again in another handshake,
//!   because every signature covers the other side's fresh keys.
//! - **No downgrade:** there is one version and one signature format. No flight carries a
//!   signature scheme or a choice of algorithms, a key of any other scheme can't be expressed
//!   on the wire, and the version-1 packets are no longer parsed.
//! - **Cheap for the responder until the initiator has proven itself:** flight 1 costs the
//!   responder one ML-KEM encapsulation and two X25519 operations, and its answer is smaller
//!   than what it received. It checks a signature, and signs, only after flight 3 shows a key
//!   confirmation that needs the secret from flights 1 and 2, which a sender with a forged
//!   source address never sees.
//!
//! The session cipher gives every packet an 8-byte nonce and a ChaCha20-Poly1305 tag, rejects
//! replays with a 1,024-packet sliding window, and ratchets its keys every `2^20` packets.

use xcr_types::{Address, Hash32};

use crate::hybrid::{HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_SIG_BYTES, verify_hybrid};
use crate::{
    HybridKeyBundle, Keypair, PublicKey, Signature, SignatureScheme, ct_eq_slice, domain_hash,
    x25519, x25519_basepoint, zeroize_bytes,
};

/// Persistent cryptographic node identity: the hybrid (Schnorr + ML-DSA-65) validator signing
/// key that is the node's identity on the network, and an X25519 static transport key that
/// the validator key vouches for in every handshake.
#[derive(Clone)]
pub struct PeerIdentity {
    master_seed: [u8; 32],
    static_secret: [u8; 32],
    static_pub: [u8; 32],
    validator_kp: Keypair,
}

impl Drop for PeerIdentity {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_seed);
        zeroize_bytes(&mut self.static_secret);
    }
}

impl PeerIdentity {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let static_secret = domain_hash("XCR.P2P.NOISE_STATIC_SK.V1", &[&master_seed]).0;
        let static_pub = x25519_basepoint(&static_secret);
        let val_seed = domain_hash("XCR.P2P.VALIDATOR_SK.V1", &[&master_seed]).0;
        // Validators sign votes with hybrid Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` §6.3).
        let validator_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, val_seed);
        Self {
            master_seed,
            static_secret,
            static_pub,
            validator_kp,
        }
    }

    #[inline]
    pub const fn master_seed(&self) -> &[u8; 32] {
        &self.master_seed
    }

    #[inline]
    pub const fn static_pub(&self) -> [u8; 32] {
        self.static_pub
    }

    #[inline]
    pub const fn validator_public_key(&self) -> PublicKey {
        self.validator_kp.public_key()
    }

    /// The validator key's full public key material, which peers need to check its votes.
    pub fn validator_key_bundle(&self) -> &crate::HybridKeyBundle {
        self.validator_kp
            .hybrid_key_bundle()
            .expect("validator keys are hybrid")
    }

    #[inline]
    pub fn address(&self) -> Address {
        self.validator_kp.address()
    }

    #[inline]
    pub fn validator_keypair_mut(&mut self) -> &mut Keypair {
        &mut self.validator_kp
    }

    #[inline]
    pub fn validator_keypair_clone(&self) -> Keypair {
        self.validator_kp.clone()
    }

    /// Signs a handshake transcript with both halves of the hybrid validator key.
    fn sign_transcript(&self, transcript: &Hash32) -> ([u8; 64], Box<[u8]>) {
        match self.validator_kp.clone().sign(transcript.as_bytes()) {
            Signature::Hybrid {
                sig64, ml_dsa_sig, ..
            } => (sig64, ml_dsa_sig),
            _ => unreachable!("validator keys are hybrid"),
        }
    }
}

/// Version of the transport handshake: the first byte of every flight, and part of what both
/// sides sign. Version 1 (two flights, with a signature that could be replayed and a key of
/// any scheme) is retired; its packets are not parsed. A peer speaking any other version gets
/// no answer, and there is nothing to negotiate.
pub const HANDSHAKE_VERSION: u8 = 2;

/// Post-quantum KEM used by the transport handshake (`docs/QUANTUM_READINESS.md` item 8, §6.4).
const HANDSHAKE_KEM: crate::MlKemParams = crate::ML_KEM_768;
/// ML-KEM-768 encapsulation key carried in [`HandshakeInit`].
pub const HANDSHAKE_KEM_EK_BYTES: usize = HANDSHAKE_KEM.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext carried in [`HandshakeResp`].
pub const HANDSHAKE_KEM_CT_BYTES: usize = HANDSHAKE_KEM.ciphertext_bytes;

/// The network a handshake is for: the chain id and which run of that network (two runs of
/// the practice network share a chain id). It is sent in flight 1 and is part of what both
/// sides sign, so a handshake from one network is refused on another and nothing signed for
/// one network means anything on another.
pub fn handshake_network_id(chain_id: &str, run: u32) -> Hash32 {
    domain_hash(
        "XCR.HS.V2.NETWORK",
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    )
}

/// Flight 1 (`initiator -> responder`): the network the initiator is on and its fresh keys.
/// It names no identity and carries no signature, so there is nothing in it worth replaying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeInit {
    pub network_id: Hash32,
    pub ephemeral_pub: [u8; 32],
    pub kem_encapsulation_key: Vec<u8>,
}

impl HandshakeInit {
    /// Exact length of the flight (`1,249` bytes).
    pub const WIRE_LEN: usize = 1 + 32 + 32 + HANDSHAKE_KEM_EK_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(HANDSHAKE_VERSION);
        out.extend_from_slice(self.network_id.as_bytes());
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.kem_encapsulation_key);
        out
    }

    /// Parses flight 1: this version, the exact length, and a valid ML-KEM-768 encapsulation
    /// key (FIPS 203 §7.2).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        let init = Self {
            network_id: Hash32(bytes[1..33].try_into().ok()?),
            ephemeral_pub: bytes[33..65].try_into().ok()?,
            kem_encapsulation_key: bytes[65..].to_vec(),
        };
        HANDSHAKE_KEM
            .check_encapsulation_key(&init.kem_encapsulation_key)
            .then_some(init)
    }
}

/// Flight 2 (`responder -> initiator`): the responder's fresh X25519 key and its ML-KEM-768
/// ciphertext. Smaller than flight 1, so answering a forged source address amplifies nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeResp {
    pub ephemeral_pub: [u8; 32],
    pub kem_ciphertext: Vec<u8>,
}

impl HandshakeResp {
    /// Exact length of the flight (`1,121` bytes): with the transport and frame headers it fits
    /// one datagram.
    pub const WIRE_LEN: usize = 1 + 32 + HANDSHAKE_KEM_CT_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(HANDSHAKE_VERSION);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.kem_ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        Some(Self {
            ephemeral_pub: bytes[1..33].try_into().ok()?,
            kem_ciphertext: bytes[33..].to_vec(),
        })
    }
}

/// Flights 3 and 4: one side's identity and its proof. The same layout serves both directions;
/// what is signed differs, so a flight from one direction is never valid in the other.
///
/// The signature has no scheme byte and no optional parts: it is always a Schnorr signature
/// and an ML-DSA-65 signature by the keys in `key_bundle`, and both must verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeAuth {
    /// The sender's static X25519 key, which its validator key vouches for by signing it.
    pub static_pub: [u8; 32],
    /// The sender's [`HybridKeyBundle`], as sent. It is parsed only once `confirm` matches.
    pub key_bundle: Vec<u8>,
    /// Schnorr (edwards25519) half of the signature over the transcript.
    pub schnorr_signature: [u8; 64],
    /// ML-DSA-65 half of the signature over the transcript.
    pub ml_dsa_signature: Vec<u8>,
    /// Key confirmation: shows the sender holds this handshake's secret, and covers the whole
    /// flight, so a changed or misdirected flight is dropped before any signature is checked.
    pub confirm: [u8; 32],
}

impl HandshakeAuth {
    /// Exact length of the flight (`5,422` bytes).
    pub const WIRE_LEN: usize =
        1 + 32 + HYBRID_KEY_BUNDLE_BYTES + 64 + HYBRID_ML_DSA_SIG_BYTES + 32;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(HANDSHAKE_VERSION);
        out.extend_from_slice(&self.static_pub);
        out.extend_from_slice(&self.key_bundle);
        out.extend_from_slice(&self.schnorr_signature);
        out.extend_from_slice(&self.ml_dsa_signature);
        out.extend_from_slice(&self.confirm);
        out
    }

    /// Parses the layout only (version and exact length). The proof is checked by
    /// [`ResponderHandshake::finish`] or [`InitiatorHandshake::finish`], which know the
    /// transcript.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        let bundle_end = 33 + HYBRID_KEY_BUNDLE_BYTES;
        let sig_end = bundle_end + 64;
        let ml_dsa_end = sig_end + HYBRID_ML_DSA_SIG_BYTES;
        Some(Self {
            static_pub: bytes[1..33].try_into().ok()?,
            key_bundle: bytes[33..bundle_end].to_vec(),
            schnorr_signature: bytes[bundle_end..sig_end].try_into().ok()?,
            ml_dsa_signature: bytes[sig_end..ml_dsa_end].to_vec(),
            confirm: bytes[ml_dsa_end..].try_into().ok()?,
        })
    }
}

/// A peer whose identity a finished handshake has proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    /// The peer's hybrid validator key. Its address is the peer's identity on the network.
    pub validator_pubkey: PublicKey,
    /// The full key material behind `validator_pubkey`, as proven in the handshake.
    pub key_bundle: HybridKeyBundle,
    /// The peer's static X25519 key, signed by its validator key in this handshake.
    pub static_pub: [u8; 32],
}

impl AuthenticatedPeer {
    /// The peer's identity: the address of its hybrid validator key.
    #[inline]
    pub fn address(&self) -> Address {
        self.validator_pubkey.to_address()
    }
}

/// Why a [`HandshakeAuth`] flight was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeAuthError {
    /// The key confirmation doesn't match: the flight is forged, stale or for another
    /// handshake. The handshake it was offered to is untouched and can still finish.
    NotForThisHandshake,
    /// The key confirmation matches, so the flight came from the peer this key exchange was
    /// run with, but its identity proof is invalid. The handshake must be abandoned.
    BadProof,
}

impl core::fmt::Display for HandshakeAuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotForThisHandshake => "handshake flight is not for this handshake",
            Self::BadProof => "handshake identity proof is invalid",
        })
    }
}

impl std::error::Error for HandshakeAuthError {}

/// Which side of the handshake an identity proof is from.
#[derive(Clone, Copy)]
enum Role {
    Initiator,
    Responder,
}

/// Hash of flights 1 and 2: the version, the network and every fresh key of both sides.
fn exchange_transcript(init: &HandshakeInit, resp: &HandshakeResp) -> Hash32 {
    domain_hash(
        "XCR.HS.V2.TRANSCRIPT.EXCHANGE",
        &[
            &[HANDSHAKE_VERSION],
            init.network_id.as_bytes(),
            &init.ephemeral_pub,
            &init.kem_encapsulation_key,
            &resp.ephemeral_pub,
            &resp.kem_ciphertext,
        ],
    )
}

/// The secret both sides hold after flights 1 and 2. Nobody else can compute it without
/// breaking both X25519 and ML-KEM-768.
fn exchange_secret(exchange: &Hash32, dh_ee: &[u8; 32], kem_ss: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.HS.V2.SECRET", &[exchange.as_bytes(), dh_ee, kem_ss]).0
}

/// What `role` signs: everything before its flight (`previous`), and the static key and key
/// bundle it claims. For the initiator `previous` is [`exchange_transcript`]; for the
/// responder it is [`signed_transcript`] of the initiator's flight, so the responder's
/// signature also covers the initiator's identity and proof.
fn auth_transcript(
    role: Role,
    previous: &Hash32,
    static_pub: &[u8; 32],
    key_bundle: &[u8],
) -> Hash32 {
    let tag = match role {
        Role::Initiator => "XCR.HS.V2.AUTH.INITIATOR",
        Role::Responder => "XCR.HS.V2.AUTH.RESPONDER",
    };
    domain_hash(tag, &[previous.as_bytes(), static_pub, key_bundle])
}

/// The transcript after an identity flight: what was signed, and the signature itself.
fn signed_transcript(signed: &Hash32, auth: &HandshakeAuth) -> Hash32 {
    domain_hash(
        "XCR.HS.V2.TRANSCRIPT.SIGNED",
        &[
            signed.as_bytes(),
            &auth.schnorr_signature,
            &auth.ml_dsa_signature,
        ],
    )
}

/// The initiator's key confirmation in flight 3.
fn initiator_confirm(secret: &[u8; 32], after_initiator: &Hash32) -> [u8; 32] {
    domain_hash(
        "XCR.HS.V2.CONFIRM.INITIATOR",
        &[secret, after_initiator.as_bytes()],
    )
    .0
}

/// Builds `local`'s identity flight over `previous`, with the confirmation left to the caller.
fn prove_identity(local: &PeerIdentity, role: Role, previous: &Hash32) -> (HandshakeAuth, Hash32) {
    let key_bundle = local.validator_key_bundle().to_bytes();
    let signed = auth_transcript(role, previous, &local.static_pub, &key_bundle);
    let (schnorr_signature, ml_dsa_signature) = local.sign_transcript(&signed);
    let auth = HandshakeAuth {
        static_pub: local.static_pub,
        key_bundle,
        schnorr_signature,
        ml_dsa_signature: ml_dsa_signature.into_vec(),
        confirm: [0u8; 32],
    };
    let after = signed_transcript(&signed, &auth);
    (auth, after)
}

/// Checks the identity proof in `auth` over `signed`: the bundle must be well formed, and both
/// the Schnorr and the ML-DSA-65 signature must verify under its keys. The peer's public key
/// is computed from the bundle that verified.
fn verify_identity(signed: &Hash32, auth: &HandshakeAuth) -> Option<AuthenticatedPeer> {
    let key_bundle = HybridKeyBundle::from_bytes(&auth.key_bundle)?;
    let commitment = key_bundle.commitment();
    if !verify_hybrid(
        &commitment,
        &key_bundle,
        signed.as_bytes(),
        &auth.schnorr_signature,
        &auth.ml_dsa_signature,
    ) {
        return None;
    }
    Some(AuthenticatedPeer {
        validator_pubkey: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: commitment,
        },
        key_bundle,
        static_pub: auth.static_pub,
    })
}

struct SessionKeys {
    i2r: [u8; 32],
    r2i: [u8; 32],
    session_id: Hash32,
    confirm: [u8; 32],
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.i2r);
        zeroize_bytes(&mut self.r2i);
    }
}

/// Derives the session keys from the exchange secret (ephemeral X25519 and ML-KEM-768), the
/// three X25519 results involving the static keys, and the whole transcript including both
/// identity proofs. Returns `None` if a static X25519 result is all-zero (RFC 7748 §6.1).
fn derive_session_keys(
    secret: &[u8; 32],
    transcript: &Hash32,
    mut static_dh: [[u8; 32]; 3],
) -> Option<SessionKeys> {
    let low_order = static_dh
        .iter()
        .fold(false, |bad, dh| bad | ct_eq_slice(dh, &[0u8; 32]));
    let mut prk = domain_hash(
        "XCR.HS.V2.PRK",
        &[
            secret,
            transcript.as_bytes(),
            &static_dh[0],
            &static_dh[1],
            &static_dh[2],
        ],
    )
    .0;
    for dh in &mut static_dh {
        zeroize_bytes(dh);
    }
    let keys = SessionKeys {
        i2r: domain_hash("XCR.HS.V2.KEY.I2R", &[&prk]).0,
        r2i: domain_hash("XCR.HS.V2.KEY.R2I", &[&prk]).0,
        session_id: domain_hash("XCR.HS.V2.SESSION_ID", &[&prk]),
        confirm: domain_hash("XCR.HS.V2.CONFIRM.RESPONDER", &[&prk]).0,
    };
    zeroize_bytes(&mut prk);
    (!low_order).then_some(keys)
}

/// What the initiator keeps between answering flight 2 and receiving flight 4.
struct AwaitingResponderAuth {
    secret: [u8; 32],
    /// [`signed_transcript`] of our own flight 3.
    transcript: Hash32,
    responder_ephemeral: [u8; 32],
}

impl Drop for AwaitingResponderAuth {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

/// The initiator's side of one handshake, from flight 1 until flight 4 arrives.
pub struct InitiatorHandshake {
    eph_secret: [u8; 32],
    kem_dk: crate::MlKemDecapsulationKey,
    init_msg: HandshakeInit,
    awaiting_auth: Option<AwaitingResponderAuth>,
}

impl Drop for InitiatorHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
    }
}

impl InitiatorHandshake {
    /// Starts a handshake on the network `network_id` ([`handshake_network_id`]) and returns
    /// flight 1. `ephemeral_entropy` must be fresh and unpredictable for every call.
    pub fn start(
        local: &PeerIdentity,
        network_id: &Hash32,
        ephemeral_entropy: &[u8; 32],
    ) -> (Self, HandshakeInit) {
        let eph_secret = domain_hash(
            "XCR.HS.V2.INITIATOR_EPH_SK",
            &[local.master_seed(), ephemeral_entropy],
        )
        .0;
        let ephemeral_pub = x25519_basepoint(&eph_secret);
        // A fresh ML-KEM-768 key pair per handshake gives the session post-quantum forward
        // secrecy: recorded traffic stays confidential even if X25519 is later broken.
        let mut kem_d = domain_hash("XCR.HS.V2.KEM_D", &[local.master_seed(), ephemeral_entropy]).0;
        let mut kem_z = domain_hash("XCR.HS.V2.KEM_Z", &[local.master_seed(), ephemeral_entropy]).0;
        let (kem_ek, kem_dk) = HANDSHAKE_KEM.keygen_internal(&kem_d, &kem_z);
        zeroize_bytes(&mut kem_d);
        zeroize_bytes(&mut kem_z);
        let init_msg = HandshakeInit {
            network_id: *network_id,
            ephemeral_pub,
            kem_encapsulation_key: kem_ek,
        };
        (
            Self {
                eph_secret,
                kem_dk,
                init_msg: init_msg.clone(),
                awaiting_auth: None,
            },
            init_msg,
        )
    }

    /// The fresh X25519 key sent in flight 1. When two peers dial each other at once, the one
    /// whose key is smaller stays the initiator.
    #[inline]
    pub const fn ephemeral_pub(&self) -> &[u8; 32] {
        &self.init_msg.ephemeral_pub
    }

    /// `true` once flight 2 has been answered with flight 3.
    #[inline]
    pub const fn answered(&self) -> bool {
        self.awaiting_auth.is_some()
    }

    /// Takes the responder's flight 2 and returns flight 3: our identity, signed over the
    /// whole exchange. Only the first flight 2 is answered, so a peer can't make us sign more
    /// than once per handshake; returns `None` for any later one, and for an all-zero X25519
    /// result (RFC 7748 §6.1).
    pub fn answer(&mut self, local: &PeerIdentity, resp: &HandshakeResp) -> Option<HandshakeAuth> {
        if self.awaiting_auth.is_some() {
            return None;
        }
        // A tampered ciphertext decapsulates to an unrelated secret (implicit rejection), so
        // the responder then finds our key confirmation wrong and drops flight 3.
        let mut kem_ss = HANDSHAKE_KEM
            .decapsulate(&self.kem_dk, &resp.kem_ciphertext)
            .ok()?;
        let mut dh_ee = x25519(&self.eph_secret, &resp.ephemeral_pub);
        if ct_eq_slice(&dh_ee, &[0u8; 32]) {
            zeroize_bytes(&mut kem_ss);
            return None;
        }
        let exchange = exchange_transcript(&self.init_msg, resp);
        let secret = exchange_secret(&exchange, &dh_ee, &kem_ss);
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);

        let (mut auth, transcript) = prove_identity(local, Role::Initiator, &exchange);
        auth.confirm = initiator_confirm(&secret, &transcript);
        self.awaiting_auth = Some(AwaitingResponderAuth {
            secret,
            transcript,
            responder_ephemeral: resp.ephemeral_pub,
        });
        Some(auth)
    }

    /// Takes the responder's flight 4. On success the responder is proven to hold the hybrid
    /// key in the returned [`AuthenticatedPeer`], for this handshake and no other.
    pub fn finish(
        &self,
        local: &PeerIdentity,
        auth: &HandshakeAuth,
    ) -> Result<(SessionCipher, AuthenticatedPeer), HandshakeAuthError> {
        let Some(awaiting) = &self.awaiting_auth else {
            return Err(HandshakeAuthError::NotForThisHandshake);
        };
        let signed = auth_transcript(
            Role::Responder,
            &awaiting.transcript,
            &auth.static_pub,
            &auth.key_bundle,
        );
        let transcript = signed_transcript(&signed, auth);
        let keys = derive_session_keys(
            &awaiting.secret,
            &transcript,
            [
                x25519(&self.eph_secret, &auth.static_pub),
                x25519(&local.static_secret, &awaiting.responder_ephemeral),
                x25519(&local.static_secret, &auth.static_pub),
            ],
        )
        .filter(|keys| ct_eq_slice(&keys.confirm, &auth.confirm))
        .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let peer = verify_identity(&signed, auth).ok_or(HandshakeAuthError::BadProof)?;
        Ok((
            SessionCipher::new(keys.session_id, keys.i2r, keys.r2i),
            peer,
        ))
    }
}

/// The responder's side of one handshake, from answering flight 1 until flight 3 arrives.
/// It holds no identity for the initiator and no session: until flight 3 proves one, the
/// initiator is just a source address.
pub struct ResponderHandshake {
    eph_secret: [u8; 32],
    secret: [u8; 32],
    /// [`exchange_transcript`] of flights 1 and 2.
    transcript: Hash32,
    initiator_ephemeral: [u8; 32],
}

impl Drop for ResponderHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
        zeroize_bytes(&mut self.secret);
    }
}

impl ResponderHandshake {
    /// Answers flight 1 with flight 2. `init` must come from [`HandshakeInit::from_bytes`].
    /// Returns `None` if the initiator is on another network, its ML-KEM encapsulation key is
    /// invalid, or the X25519 result is all-zero (RFC 7748 §6.1). `ephemeral_entropy` must be
    /// fresh and unpredictable for every call.
    pub fn accept(
        local: &PeerIdentity,
        network_id: &Hash32,
        init: &HandshakeInit,
        ephemeral_entropy: &[u8; 32],
    ) -> Option<(Self, HandshakeResp)> {
        if init.network_id != *network_id {
            return None;
        }
        let mut eph_secret = domain_hash(
            "XCR.HS.V2.RESPONDER_EPH_SK",
            &[local.master_seed(), ephemeral_entropy, &init.ephemeral_pub],
        )
        .0;
        let mut kem_m = domain_hash(
            "XCR.HS.V2.KEM_M",
            &[local.master_seed(), ephemeral_entropy, &init.ephemeral_pub],
        )
        .0;
        let encapsulated = HANDSHAKE_KEM.encapsulate_internal(&init.kem_encapsulation_key, &kem_m);
        zeroize_bytes(&mut kem_m);
        let Ok((mut kem_ss, kem_ciphertext)) = encapsulated else {
            zeroize_bytes(&mut eph_secret);
            return None;
        };
        let mut dh_ee = x25519(&eph_secret, &init.ephemeral_pub);
        if ct_eq_slice(&dh_ee, &[0u8; 32]) {
            zeroize_bytes(&mut kem_ss);
            zeroize_bytes(&mut eph_secret);
            return None;
        }
        let resp = HandshakeResp {
            ephemeral_pub: x25519_basepoint(&eph_secret),
            kem_ciphertext,
        };
        let transcript = exchange_transcript(init, &resp);
        let secret = exchange_secret(&transcript, &dh_ee, &kem_ss);
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);
        Some((
            Self {
                eph_secret,
                secret,
                transcript,
                initiator_ephemeral: init.ephemeral_pub,
            },
            resp,
        ))
    }

    /// `true` if `auth` carries the key confirmation of this handshake: its sender ran flights
    /// 1 and 2 with us and received our answer. Costs two hashes of the flight.
    pub fn confirms(&self, auth: &HandshakeAuth) -> bool {
        let signed = auth_transcript(
            Role::Initiator,
            &self.transcript,
            &auth.static_pub,
            &auth.key_bundle,
        );
        ct_eq_slice(
            &initiator_confirm(&self.secret, &signed_transcript(&signed, auth)),
            &auth.confirm,
        )
    }

    /// Takes the initiator's flight 3 and returns the session, our flight 4 and the proven
    /// initiator. The key confirmation is checked first, then the initiator's hybrid signature
    /// over the transcript; only then do we sign.
    pub fn finish(
        &self,
        local: &PeerIdentity,
        auth: &HandshakeAuth,
    ) -> Result<(SessionCipher, HandshakeAuth, AuthenticatedPeer), HandshakeAuthError> {
        if !self.confirms(auth) {
            return Err(HandshakeAuthError::NotForThisHandshake);
        }
        let signed = auth_transcript(
            Role::Initiator,
            &self.transcript,
            &auth.static_pub,
            &auth.key_bundle,
        );
        let peer = verify_identity(&signed, auth).ok_or(HandshakeAuthError::BadProof)?;
        let after_initiator = signed_transcript(&signed, auth);
        let static_dh = [
            x25519(&local.static_secret, &self.initiator_ephemeral),
            x25519(&self.eph_secret, &auth.static_pub),
            x25519(&local.static_secret, &auth.static_pub),
        ];
        // A static key that gives an all-zero result adds nothing to the keys: refuse it
        // before signing anything.
        if static_dh.iter().any(|dh| ct_eq_slice(dh, &[0u8; 32])) {
            return Err(HandshakeAuthError::BadProof);
        }

        let (mut reply, transcript) = prove_identity(local, Role::Responder, &after_initiator);
        let keys = derive_session_keys(&self.secret, &transcript, static_dh)
            .ok_or(HandshakeAuthError::BadProof)?;
        reply.confirm = keys.confirm;
        // The responder transmits with the `r2i` key and receives with the `i2r` key.
        Ok((
            SessionCipher::new(keys.session_id, keys.r2i, keys.i2r),
            reply,
            peer,
        ))
    }
}

/// Sliding anti-replay window width in packets (`16 * 64 = 1,024`).
pub const REPLAY_WINDOW_PACKETS: u64 = 1_024;

/// Automatic symmetric chain-ratchet interval (`2^20 = 1,048,576` packets per key epoch).
pub const REKEY_INTERVAL: u64 = 1 << 20;

/// Maximum forward epoch jump accepted on a single unauthenticated datagram before Poly1305 check.
const MAX_SKIPPED_REKEY_EPOCHS: u64 = 4;

#[inline]
fn ratchet_session_key(session_id: &Hash32, current_key: &[u8; 32], next_epoch: u64) -> [u8; 32] {
    domain_hash(
        "XCR.P2P.SESSION_REKEY.V1",
        &[
            session_id.as_bytes(),
            current_key,
            &next_epoch.to_le_bytes(),
        ],
    )
    .0
}

/// Directional AEAD session cipher with a 1,024-packet (`[u64; 16]`) anti-replay sliding window
/// and automatic forward-secret symmetric key ratcheting every `REKEY_INTERVAL` (`1 << 20`) packets.
#[derive(Clone, Debug)]
pub struct SessionCipher {
    pub session_id: Hash32,
    tx_key: [u8; 32],
    tx_epoch: u64,
    rx_key: [u8; 32],
    rx_epoch: u64,
    prev_rx_key: Option<(u64, [u8; 32])>,
    next_tx_nonce: u64,
    highest_rx_nonce: u64,
    rx_window_bitmap: [u64; 16],
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.tx_key);
        zeroize_bytes(&mut self.rx_key);
        if let Some((_, ref mut prev)) = self.prev_rx_key {
            zeroize_bytes(prev);
        }
    }
}

impl SessionCipher {
    pub const fn new(session_id: Hash32, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            session_id,
            tx_key,
            tx_epoch: 0,
            rx_key,
            rx_epoch: 0,
            prev_rx_key: None,
            next_tx_nonce: 1,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    #[inline]
    fn advance_tx_ratchet(&mut self, target_epoch: u64) {
        while self.tx_epoch < target_epoch {
            let next_epoch = self.tx_epoch + 1;
            let next_key = ratchet_session_key(&self.session_id, &self.tx_key, next_epoch);
            crate::zeroize_slice(&mut self.tx_key[..]);
            self.tx_key = next_key;
            self.tx_epoch = next_epoch;
        }
    }

    /// Encrypts `plaintext` into `[nonce: 8B][ciphertext: NB][tag: 16B]` with
    /// ChaCha20-Poly1305 (RFC 8439). The 12-byte AEAD nonce is four zero bytes then the
    /// packet nonce, and the session id is the associated data, so a packet can't be moved
    /// between sessions.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = self.next_tx_nonce;
        self.next_tx_nonce = self.next_tx_nonce.wrapping_add(1);
        let target_epoch = nonce / REKEY_INTERVAL;
        if target_epoch > self.tx_epoch {
            self.advance_tx_ratchet(target_epoch);
        }

        let mut out = Vec::with_capacity(24 + plaintext.len());
        out.extend_from_slice(&nonce.to_le_bytes());
        out.extend_from_slice(plaintext);
        let tag = crate::chacha20poly1305::seal_in_place(
            &self.tx_key,
            &aead_nonce(nonce),
            self.session_id.as_bytes(),
            &mut out[8..],
        );
        out.extend_from_slice(&tag);
        out
    }

    /// Authenticates, checks the 1,024-packet anti-replay window, ratchets across `REKEY_INTERVAL`
    /// boundaries without an extra RTT, and decrypts `packet`.
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 24 {
            return None;
        }
        let nonce = u64::from_le_bytes(packet[0..8].try_into().ok()?);
        if nonce == 0 {
            return None;
        }
        let ct_end = packet.len() - 16;
        let tag: [u8; 16] = packet[ct_end..].try_into().ok()?;

        // 1. Check 1,024-packet anti-replay window BEFORE mutating state:
        if nonce <= self.highest_rx_nonce {
            let delta = self.highest_rx_nonce - nonce;
            if delta >= REPLAY_WINDOW_PACKETS {
                return None;
            }
            let word = (delta >> 6) as usize;
            let bit = delta & 63;
            if ((self.rx_window_bitmap[word] >> bit) & 1) == 1 {
                return None; // Replay!
            }
        }

        // 2. Resolve epoch key without mutating state until Poly1305 tag succeeds:
        let pkt_epoch = nonce / REKEY_INTERVAL;
        let mut stepped_prev: Option<(u64, [u8; 32])> = None;
        let candidate_key = if pkt_epoch == self.rx_epoch {
            self.rx_key
        } else if pkt_epoch < self.rx_epoch {
            let (prev_ep, prev_k) = self.prev_rx_key?;
            if prev_ep != pkt_epoch {
                return None;
            }
            prev_k
        } else {
            if pkt_epoch - self.rx_epoch > MAX_SKIPPED_REKEY_EPOCHS {
                return None;
            }
            let mut cur_ep = self.rx_epoch;
            let mut cur_k = self.rx_key;
            while cur_ep < pkt_epoch {
                let next_ep = cur_ep + 1;
                let next_k = ratchet_session_key(&self.session_id, &cur_k, next_ep);
                if next_ep == pkt_epoch {
                    stepped_prev = Some((cur_ep, cur_k));
                } else {
                    crate::zeroize_slice(&mut cur_k[..]);
                }
                cur_k = next_k;
                cur_ep = next_ep;
            }
            cur_k
        };

        let mut plaintext = packet[8..ct_end].to_vec();
        if !crate::chacha20poly1305::open_in_place(
            &candidate_key,
            &aead_nonce(nonce),
            self.session_id.as_bytes(),
            &mut plaintext,
            &tag,
        ) {
            return None;
        }

        // 3. Commit ratcheted key epoch (only after authentication):
        if pkt_epoch > self.rx_epoch {
            if let Some((_, ref mut old_prev)) = self.prev_rx_key {
                crate::zeroize_slice(&mut old_prev[..]);
            }
            self.prev_rx_key = stepped_prev;
            crate::zeroize_slice(&mut self.rx_key[..]);
            self.rx_key = candidate_key;
            self.rx_epoch = pkt_epoch;
        }

        // 4. Update sliding 1,024-bit (`[u64; 16]`) replay bitmap:
        if nonce > self.highest_rx_nonce {
            let shift = nonce - self.highest_rx_nonce;
            if shift >= REPLAY_WINDOW_PACKETS {
                self.rx_window_bitmap = [0u64; 16];
                self.rx_window_bitmap[0] = 1;
            } else {
                let word_shift = (shift >> 6) as usize;
                let bit_shift = (shift & 63) as u32;
                for i in (0..16).rev() {
                    if i < word_shift {
                        self.rx_window_bitmap[i] = 0;
                    } else {
                        let mut v = self.rx_window_bitmap[i - word_shift] << bit_shift;
                        if bit_shift > 0 && i > word_shift {
                            v |= self.rx_window_bitmap[i - word_shift - 1] >> (64 - bit_shift);
                        }
                        self.rx_window_bitmap[i] = v;
                    }
                }
                self.rx_window_bitmap[0] |= 1;
            }
            self.highest_rx_nonce = nonce;
        } else {
            let delta = self.highest_rx_nonce - nonce;
            self.rx_window_bitmap[(delta >> 6) as usize] |= 1u64 << (delta & 63);
        }

        // 5. Erase `prev_rx_key` once the 1,024-packet replay window has completely passed the epoch boundary:
        if self.rx_epoch > 0
            && self.highest_rx_nonce >= (self.rx_epoch * REKEY_INTERVAL) + REPLAY_WINDOW_PACKETS
            && let Some((_, ref mut old_prev)) = self.prev_rx_key
        {
            crate::zeroize_slice(&mut old_prev[..]);
            self.prev_rx_key = None;
        }

        Some(plaintext)
    }
}

fn aead_nonce(nonce: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce.to_le_bytes());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Hash32 {
        handshake_network_id("xcr-handshake-test", 1)
    }

    /// Flights 1 and 2 between `initiator` and `responder`, each parsed from its wire bytes.
    fn exchange(
        initiator: &PeerIdentity,
        responder: &PeerIdentity,
        tag: u8,
    ) -> (InitiatorHandshake, ResponderHandshake, HandshakeResp) {
        let (state, init) = InitiatorHandshake::start(initiator, &net(), &[tag; 32]);
        let init = HandshakeInit::from_bytes(&init.to_bytes()).unwrap();
        let (pending, resp) =
            ResponderHandshake::accept(responder, &net(), &init, &[tag ^ 0xff; 32]).unwrap();
        let resp = HandshakeResp::from_bytes(&resp.to_bytes()).unwrap();
        (state, pending, resp)
    }

    /// Recomputes the key confirmation of a flight 3 that `sender` altered. `sender` ran
    /// flights 1 and 2 itself, so it holds the secret; only the signature check can stop it.
    fn reconfirm_flight3(
        sender: &InitiatorHandshake,
        resp: &HandshakeResp,
        mut auth: HandshakeAuth,
    ) -> HandshakeAuth {
        let signed = flight3_signed(sender, resp, &auth.static_pub, &auth.key_bundle);
        let secret = &sender.awaiting_auth.as_ref().unwrap().secret;
        auth.confirm = initiator_confirm(secret, &signed_transcript(&signed, &auth));
        auth
    }

    /// What an initiator claiming `key_bundle` and `static_pub` has to sign in `sender`'s
    /// handshake, where flight 2 was `resp`.
    fn flight3_signed(
        sender: &InitiatorHandshake,
        resp: &HandshakeResp,
        static_pub: &[u8; 32],
        key_bundle: &[u8],
    ) -> Hash32 {
        let exchange = exchange_transcript(&sender.init_msg, resp);
        auth_transcript(Role::Initiator, &exchange, static_pub, key_bundle)
    }

    /// Recomputes the key confirmation of a flight 4 that the responder `me` altered. `me` ran
    /// flights 1 and 2 itself and uses its own static key, so only the signature check can
    /// stop it.
    fn reconfirm_flight4(
        pending: &ResponderHandshake,
        me: &PeerIdentity,
        flight3: &HandshakeAuth,
        mut reply: HandshakeAuth,
    ) -> HandshakeAuth {
        let signed = flight4_signed(pending, flight3, &reply.static_pub, &reply.key_bundle);
        let keys = derive_session_keys(
            &pending.secret,
            &signed_transcript(&signed, &reply),
            [
                x25519(&me.static_secret, &pending.initiator_ephemeral),
                x25519(&pending.eph_secret, &flight3.static_pub),
                x25519(&me.static_secret, &flight3.static_pub),
            ],
        )
        .unwrap();
        reply.confirm = keys.confirm;
        reply
    }

    /// What a responder claiming `key_bundle` and `static_pub` has to sign after `flight3`.
    fn flight4_signed(
        pending: &ResponderHandshake,
        flight3: &HandshakeAuth,
        static_pub: &[u8; 32],
        key_bundle: &[u8],
    ) -> Hash32 {
        let signed_i = auth_transcript(
            Role::Initiator,
            &pending.transcript,
            &flight3.static_pub,
            &flight3.key_bundle,
        );
        auth_transcript(
            Role::Responder,
            &signed_transcript(&signed_i, flight3),
            static_pub,
            key_bundle,
        )
    }

    #[test]
    fn four_flights_prove_both_hybrid_identities_and_key_one_session() {
        let alice = PeerIdentity::from_seed([0x11; 32]);
        let bob = PeerIdentity::from_seed([0x22; 32]);
        assert_eq!(HandshakeInit::WIRE_LEN, 1_249);
        assert_eq!(HandshakeResp::WIRE_LEN, 1_121);
        assert_eq!(HandshakeAuth::WIRE_LEN, 5_422);

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[0xa1; 32]);
        assert_eq!(init.to_bytes().len(), HandshakeInit::WIRE_LEN);
        let init = HandshakeInit::from_bytes(&init.to_bytes()).unwrap();
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[0xb2; 32]).unwrap();
        // The responder answers with less than it received, and learns nothing about who asked.
        assert_eq!(resp.to_bytes().len(), HandshakeResp::WIRE_LEN);
        assert!(resp.to_bytes().len() < init.to_bytes().len());

        let resp = HandshakeResp::from_bytes(&resp.to_bytes()).unwrap();
        assert!(!state.answered());
        let flight3 = state.answer(&alice, &resp).unwrap();
        assert!(state.answered());
        assert_eq!(flight3.to_bytes().len(), HandshakeAuth::WIRE_LEN);
        let flight3 = HandshakeAuth::from_bytes(&flight3.to_bytes()).unwrap();

        assert!(pending.confirms(&flight3));
        let (mut bob_cipher, flight4, seen_by_bob) = pending.finish(&bob, &flight3).unwrap();
        assert_eq!(seen_by_bob.address(), alice.address());
        assert_eq!(seen_by_bob.validator_pubkey, alice.validator_public_key());
        assert_eq!(&seen_by_bob.key_bundle, alice.validator_key_bundle());
        assert_eq!(seen_by_bob.static_pub, alice.static_pub());

        let flight4 = HandshakeAuth::from_bytes(&flight4.to_bytes()).unwrap();
        let (mut alice_cipher, seen_by_alice) = state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen_by_alice.address(), bob.address());
        assert_eq!(&seen_by_alice.key_bundle, bob.validator_key_bundle());
        assert_eq!(seen_by_alice.static_pub, bob.static_pub());
        assert_eq!(alice_cipher.session_id, bob_cipher.session_id);

        // Both directions decrypt, out of order, exactly once.
        let pkt1 = alice_cipher.seal(b"hello-encrypted-mesh");
        let pkt2 = alice_cipher.seal(b"second-out-of-order-datagram");
        assert_eq!(
            bob_cipher.open(&pkt2).unwrap(),
            b"second-out-of-order-datagram"
        );
        assert_eq!(bob_cipher.open(&pkt1).unwrap(), b"hello-encrypted-mesh");
        assert!(bob_cipher.open(&pkt1).is_none());
        assert!(bob_cipher.open(&pkt2).is_none());
        let back = bob_cipher.seal(b"and-back");
        assert_eq!(alice_cipher.open(&back).unwrap(), b"and-back");
        // A packet is never accepted by the side that sent it.
        let own = alice_cipher.seal(b"mine");
        assert!(alice_cipher.open(&own).is_none());

        // The ML-KEM secret and the X25519 result are both in the keys: changing either one
        // changes the secret the confirmations and session keys are derived from.
        let t = Hash32::from_bytes([7; 32]);
        assert_ne!(
            exchange_secret(&t, &[1; 32], &[2; 32]),
            exchange_secret(&t, &[1; 32], &[3; 32])
        );
        assert_ne!(
            exchange_secret(&t, &[1; 32], &[2; 32]),
            exchange_secret(&t, &[9; 32], &[2; 32])
        );
    }

    #[test]
    fn a_forged_half_of_the_hybrid_proof_never_impersonates_an_identity() {
        let alice = PeerIdentity::from_seed([0x41; 32]);
        let bob = PeerIdentity::from_seed([0x42; 32]);
        let mallory = PeerIdentity::from_seed([0x4d; 32]);
        let alice_bundle = alice.validator_key_bundle().to_bytes();

        // Mallory runs flights 1 and 2 with Bob herself, so every key confirmation below is
        // right and only the identity proof can stop her claiming to be Alice.
        let (mut state, pending, resp) = exchange(&mallory, &bob, 1);
        let honest = state.answer(&mallory, &resp).unwrap();
        let signed = flight3_signed(&state, &resp, &mallory.static_pub, &alice_bundle);
        let (alice_schnorr, alice_ml_dsa) = alice.sign_transcript(&signed);
        let (mallory_schnorr, mallory_ml_dsa) = mallory.sign_transcript(&signed);
        let claim = |schnorr: [u8; 64], ml_dsa: &[u8]| {
            reconfirm_flight3(
                &state,
                &resp,
                HandshakeAuth {
                    static_pub: mallory.static_pub,
                    key_bundle: alice_bundle.clone(),
                    schnorr_signature: schnorr,
                    ml_dsa_signature: ml_dsa.to_vec(),
                    confirm: [0; 32],
                },
            )
        };

        // Alice's key bundle with Mallory's own signature.
        let forged = claim(mallory_schnorr, &mallory_ml_dsa);
        assert!(pending.confirms(&forged));
        assert_eq!(
            pending.finish(&bob, &forged).unwrap_err(),
            HandshakeAuthError::BadProof
        );
        // The classical half forged (here: really Alice's Schnorr signature, as an attacker
        // who has broken the curve would produce), the ML-DSA half not Alice's.
        for ml_dsa in [&mallory_ml_dsa[..], &[0u8; HYBRID_ML_DSA_SIG_BYTES][..]] {
            assert_eq!(
                pending
                    .finish(&bob, &claim(alice_schnorr, ml_dsa))
                    .unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        // The ML-DSA half valid, the classical half not Alice's.
        for schnorr in [mallory_schnorr, [0u8; 64]] {
            assert_eq!(
                pending
                    .finish(&bob, &claim(schnorr, &alice_ml_dsa))
                    .unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        // Alice's real signature from a handshake of her own, moved into this one.
        let (mut alice_state, _, alice_resp) = exchange(&alice, &bob, 2);
        let alice_elsewhere = alice_state.answer(&alice, &alice_resp).unwrap();
        let replayed = reconfirm_flight3(
            &state,
            &resp,
            HandshakeAuth {
                static_pub: mallory.static_pub,
                ..alice_elsewhere.clone()
            },
        );
        assert_eq!(
            pending.finish(&bob, &replayed).unwrap_err(),
            HandshakeAuthError::BadProof
        );
        // Offered unchanged, it doesn't even carry this handshake's key confirmation.
        assert_eq!(
            pending.finish(&bob, &alice_elsewhere).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );
        // Only both halves together are Alice, which shows each rejection above was for the
        // missing half and nothing else.
        let (_, _, seen) = pending
            .finish(&bob, &claim(alice_schnorr, &alice_ml_dsa))
            .unwrap();
        assert_eq!(seen.address(), alice.address());
        // And Mallory's honest flight makes her Mallory, never Alice.
        let (_, _, seen) = pending.finish(&bob, &honest).unwrap();
        assert_eq!(seen.address(), mallory.address());
        assert_ne!(seen.address(), alice.address());

        // The same for a responder: Mallory answers Alice and claims to be Bob.
        let bob_bundle = bob.validator_key_bundle().to_bytes();
        let (mut state, pending, resp) = exchange(&alice, &mallory, 3);
        let flight3 = state.answer(&alice, &resp).unwrap();
        let signed = flight4_signed(&pending, &flight3, &mallory.static_pub, &bob_bundle);
        let (bob_schnorr, bob_ml_dsa) = bob.sign_transcript(&signed);
        let (mallory_schnorr, mallory_ml_dsa) = mallory.sign_transcript(&signed);
        let claim = |schnorr: [u8; 64], ml_dsa: &[u8]| {
            reconfirm_flight4(
                &pending,
                &mallory,
                &flight3,
                HandshakeAuth {
                    static_pub: mallory.static_pub,
                    key_bundle: bob_bundle.clone(),
                    schnorr_signature: schnorr,
                    ml_dsa_signature: ml_dsa.to_vec(),
                    confirm: [0; 32],
                },
            )
        };
        for (schnorr, ml_dsa) in [
            (mallory_schnorr, &mallory_ml_dsa[..]),
            (bob_schnorr, &mallory_ml_dsa[..]),
            (mallory_schnorr, &bob_ml_dsa[..]),
        ] {
            assert_eq!(
                state.finish(&alice, &claim(schnorr, ml_dsa)).unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        // Bob's real flight 4 from another handshake with Alice, moved into this one.
        let (mut other, other_pending, other_resp) = exchange(&alice, &bob, 4);
        let other_flight3 = other.answer(&alice, &other_resp).unwrap();
        let (_, bob_elsewhere, _) = other_pending.finish(&bob, &other_flight3).unwrap();
        let replayed = reconfirm_flight4(
            &pending,
            &mallory,
            &flight3,
            HandshakeAuth {
                static_pub: mallory.static_pub,
                ..bob_elsewhere.clone()
            },
        );
        assert_eq!(
            state.finish(&alice, &replayed).unwrap_err(),
            HandshakeAuthError::BadProof
        );
        assert_eq!(
            state.finish(&alice, &bob_elsewhere).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );
        let (_, seen) = state
            .finish(&alice, &claim(bob_schnorr, &bob_ml_dsa))
            .unwrap();
        assert_eq!(seen.address(), bob.address());
    }

    #[test]
    fn the_identity_is_the_address_of_the_key_bundle_that_signed() {
        let alice = PeerIdentity::from_seed([0x51; 32]);
        let bob = PeerIdentity::from_seed([0x52; 32]);
        let (mut state, pending, resp) = exchange(&alice, &bob, 1);
        let flight3 = state.answer(&alice, &resp).unwrap();

        // There is no separate identity field to lie in: the address comes from the bundle.
        let (_, _, seen) = pending.finish(&bob, &flight3).unwrap();
        let from_bundle = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: HybridKeyBundle::from_bytes(&flight3.key_bundle)
                .unwrap()
                .commitment(),
        };
        assert_eq!(seen.validator_pubkey, from_bundle);
        assert_eq!(seen.address(), from_bundle.to_address());

        // Alice's real signature under a bundle that differs in one byte of either key is a
        // different key, which didn't sign: refused, not accepted as some other identity.
        for at in [0, 40, HYBRID_KEY_BUNDLE_BYTES - 1] {
            let mut other_key = flight3.clone();
            other_key.key_bundle[at] ^= 1;
            assert_eq!(
                pending
                    .finish(&bob, &reconfirm_flight3(&state, &resp, other_key))
                    .unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        // A key of any other scheme can't be put on the wire: the flight has one exact
        // length, with no scheme byte. A classical key and 65-byte signature don't parse.
        assert!(HandshakeAuth::from_bytes(&[HANDSHAKE_VERSION; 1 + 32 + 33 + 65 + 32]).is_none());
        let mut too_long = flight3.to_bytes();
        too_long.push(0);
        assert!(HandshakeAuth::from_bytes(&too_long).is_none());
        assert!(HandshakeAuth::from_bytes(&too_long[..too_long.len() - 2]).is_none());
    }

    #[test]
    fn tampering_with_any_flight_is_rejected_and_the_real_flight_still_finishes() {
        let alice = PeerIdentity::from_seed([0x61; 32]);
        let bob = PeerIdentity::from_seed([0x62; 32]);

        // Flights 1 and 2 carry no signature of their own; a change to either leaves the two
        // sides with different transcripts, so the first key confirmation fails.
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        for change in 0..3 {
            let mut seen_init = init.clone();
            match change {
                0 => seen_init.ephemeral_pub[3] ^= 1,
                1 => {
                    // Another valid encapsulation key in place of Alice's.
                    let (_, other) = InitiatorHandshake::start(&alice, &net(), &[9; 32]);
                    seen_init.kem_encapsulation_key = other.kem_encapsulation_key;
                }
                _ => {}
            }
            let (pending, mut resp) =
                ResponderHandshake::accept(&bob, &net(), &seen_init, &[2; 32]).unwrap();
            if change == 2 {
                resp.kem_ciphertext[10] ^= 1;
            }
            let (mut copy, _) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
            let flight3 = copy.answer(&alice, &resp).unwrap();
            assert!(!pending.confirms(&flight3));
            assert_eq!(
                pending.finish(&bob, &flight3).unwrap_err(),
                HandshakeAuthError::NotForThisHandshake
            );
        }
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[2; 32]).unwrap();
        let mut changed_resp = resp.clone();
        changed_resp.ephemeral_pub[0] ^= 1;
        let (mut copy, _) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let flight3 = copy.answer(&alice, &changed_resp).unwrap();
        assert_eq!(
            pending.finish(&bob, &flight3).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );

        // Flight 3: a change anywhere fails the key confirmation, before any signature check.
        let flight3 = state.answer(&alice, &resp).unwrap();
        let bytes = flight3.to_bytes();
        let ends = [
            1,
            33,
            33 + HYBRID_KEY_BUNDLE_BYTES,
            97 + HYBRID_KEY_BUNDLE_BYTES,
            bytes.len() - 32,
            bytes.len(),
        ];
        for field in ends.windows(2) {
            for at in [field[0], field[1] - 1] {
                let mut changed = bytes.clone();
                changed[at] ^= 0x40;
                let changed = HandshakeAuth::from_bytes(&changed).unwrap();
                assert_eq!(
                    pending.finish(&bob, &changed).unwrap_err(),
                    HandshakeAuthError::NotForThisHandshake,
                    "flight 3 byte {at}"
                );
            }
        }
        // Flight 3 is not a flight 4, even for the handshake it belongs to.
        assert_eq!(
            state.finish(&alice, &flight3).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );

        // The forgeries left the pending handshake intact: the real flight 3 finishes it.
        let (mut bob_cipher, flight4, _) = pending.finish(&bob, &flight3).unwrap();

        // Flight 4: the same, checked by the initiator.
        let bytes = flight4.to_bytes();
        for field in ends.windows(2) {
            for at in [field[0], field[1] - 1] {
                let mut changed = bytes.clone();
                changed[at] ^= 0x40;
                let changed = HandshakeAuth::from_bytes(&changed).unwrap();
                assert_eq!(
                    state.finish(&alice, &changed).unwrap_err(),
                    HandshakeAuthError::NotForThisHandshake,
                    "flight 4 byte {at}"
                );
            }
        }
        // Flight 4 is not a flight 3.
        assert!(!pending.confirms(&flight4));
        let (mut alice_cipher, seen) = state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen.address(), bob.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"intact")).unwrap(),
            b"intact"
        );
    }

    #[test]
    fn nothing_from_one_handshake_is_accepted_in_another() {
        let alice = PeerIdentity::from_seed([0x71; 32]);
        let bob = PeerIdentity::from_seed([0x72; 32]);

        let (mut first, first_pending, first_resp) = exchange(&alice, &bob, 1);
        let first_flight3 = first.answer(&alice, &first_resp).unwrap();
        let (_, first_flight4, _) = first_pending.finish(&bob, &first_flight3).unwrap();

        // A recorded flight 1 can be sent again, but the responder answers with fresh keys and
        // learns no identity from it; the recorded flight 3 then proves nothing.
        let init = first.init_msg.clone();
        let (replayed_pending, replayed_resp) =
            ResponderHandshake::accept(&bob, &net(), &init, &[0x77; 32]).unwrap();
        assert_ne!(replayed_resp, first_resp);
        assert!(!replayed_pending.confirms(&first_flight3));
        assert_eq!(
            replayed_pending.finish(&bob, &first_flight3).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );

        // Nor do recorded flights 3 and 4 fit a later handshake between the same two peers.
        let (mut second, second_pending, second_resp) = exchange(&alice, &bob, 2);
        assert_eq!(
            second_pending.finish(&bob, &first_flight3).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );
        // Before flight 2 has been answered there is nothing a flight 4 could finish.
        assert_eq!(
            second.finish(&alice, &first_flight4).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );
        let second_flight3 = second.answer(&alice, &second_resp).unwrap();
        assert_eq!(
            second.finish(&alice, &first_flight4).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );
        // A second flight 2 is never answered: one signature per handshake.
        assert!(second.answer(&alice, &second_resp).is_none());
        assert!(second.answer(&alice, &first_resp).is_none());

        // Two finished handshakes between the same peers share no keys.
        let (second_cipher, _, _) = second_pending.finish(&bob, &second_flight3).unwrap();
        let (first_cipher, _, _) = first_pending.finish(&bob, &first_flight3).unwrap();
        assert_ne!(first_cipher.session_id, second_cipher.session_id);
    }

    #[test]
    fn handshakes_are_bound_to_one_version_and_one_network() {
        let alice = PeerIdentity::from_seed([0x81; 32]);
        let bob = PeerIdentity::from_seed([0x82; 32]);
        assert_ne!(
            handshake_network_id("xcr-mainnet", 1),
            handshake_network_id("xcr-testnet", 1)
        );
        assert_ne!(
            handshake_network_id("xcr-testnet", 1),
            handshake_network_id("xcr-testnet", 2)
        );

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[2; 32]).unwrap();
        let flight3 = state.answer(&alice, &resp).unwrap();

        // Every flight starts with the version, and no other version is parsed.
        assert_eq!(HANDSHAKE_VERSION, 2);
        let flights = [init.to_bytes(), resp.to_bytes(), flight3.to_bytes()];
        for version in [0u8, 1, 3, 0xff] {
            let reversioned = flights.clone().map(|mut bytes| {
                bytes[0] = version;
                bytes
            });
            assert!(HandshakeInit::from_bytes(&reversioned[0]).is_none());
            assert!(HandshakeResp::from_bytes(&reversioned[1]).is_none());
            assert!(HandshakeAuth::from_bytes(&reversioned[2]).is_none());
        }
        // The version-1 flights (6,674 and 6,578 bytes) parse as nothing.
        for len in [6_674usize, 6_578] {
            let mut old = vec![0x5a; len];
            for first in [0x5a, HANDSHAKE_VERSION] {
                old[0] = first;
                assert!(HandshakeInit::from_bytes(&old).is_none());
                assert!(HandshakeResp::from_bytes(&old).is_none());
                assert!(HandshakeAuth::from_bytes(&old).is_none());
            }
        }

        // A responder on another network, or another run of this one, doesn't answer.
        let elsewhere = handshake_network_id("xcr-handshake-test", 2);
        assert!(ResponderHandshake::accept(&bob, &elsewhere, &init, &[2; 32]).is_none());
        // If the network id is rewritten on the way so that the responder does answer, the two
        // sides signed different transcripts and the handshake fails.
        let mut rewritten = init.clone();
        rewritten.network_id = elsewhere;
        let (other_pending, other_resp) =
            ResponderHandshake::accept(&bob, &elsewhere, &rewritten, &[2; 32]).unwrap();
        let (mut copy, _) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let other_flight3 = copy.answer(&alice, &other_resp).unwrap();
        assert_eq!(
            other_pending.finish(&bob, &other_flight3).unwrap_err(),
            HandshakeAuthError::NotForThisHandshake
        );
        assert!(pending.finish(&bob, &flight3).is_ok());
    }

    /// Even a flight 3 whose key confirmation is right (someone who holds this handshake's
    /// secret) is refused unless BOTH halves of the hybrid identity signature verify: a valid
    /// Schnorr half with a broken ML-DSA-65 half, or the reverse, gives `BadProof`.
    #[test]
    fn handshake_identity_needs_both_signature_halves() {
        let alice = PeerIdentity::from_seed([0xa1; 32]);
        let bob = PeerIdentity::from_seed([0xa2; 32]);
        for schnorr in [true, false] {
            let (mut state, pending, resp) = exchange(&alice, &bob, 0x41);
            let mut flight3 = state.answer(&alice, &resp).unwrap();
            if schnorr {
                flight3.schnorr_signature[33] ^= 1;
            } else {
                flight3.ml_dsa_signature[7] ^= 1;
            }
            // Re-seal the key confirmation over the altered flight, as a holder of the
            // handshake secret could.
            let signed = auth_transcript(
                Role::Initiator,
                &pending.transcript,
                &flight3.static_pub,
                &flight3.key_bundle,
            );
            flight3.confirm =
                initiator_confirm(&pending.secret, &signed_transcript(&signed, &flight3));
            assert!(pending.confirms(&flight3));
            assert_eq!(
                pending.finish(&bob, &flight3).unwrap_err(),
                HandshakeAuthError::BadProof,
                "schnorr broken: {schnorr}"
            );
            assert!(verify_identity(&signed, &flight3).is_none());
        }
        // The untouched flight 3 still completes.
        let (mut state, pending, resp) = exchange(&alice, &bob, 0x42);
        let flight3 = state.answer(&alice, &resp).unwrap();
        assert!(pending.finish(&bob, &flight3).is_ok());
    }

    #[test]
    fn handshake_rejects_invalid_kem_keys_and_rfc7748_low_order_x25519_points() {
        let alice = PeerIdentity::from_seed([0x91; 32]);
        let bob = PeerIdentity::from_seed([0x92; 32]);

        // A flight 1 whose ML-KEM key fails the FIPS 203 modulus check is refused at parsing.
        let (_, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let mut bad_ek = init.to_bytes();
        bad_ek[65..67].copy_from_slice(&[0xff, 0xff]);
        assert!(HandshakeInit::from_bytes(&bad_ek).is_none());

        let mut low_order_one = [0u8; 32];
        low_order_one[0] = 1; // order-2 Curve25519 point -> clamped x25519 outputs [0u8; 32]
        for bad_pt in [[0u8; 32], low_order_one] {
            // Flight 1 with a low-order ephemeral key gets no answer.
            let (_, mut bad_init) = InitiatorHandshake::start(&alice, &net(), &[0x10; 32]);
            bad_init.ephemeral_pub = bad_pt;
            let parsed = HandshakeInit::from_bytes(&bad_init.to_bytes()).unwrap();
            assert!(ResponderHandshake::accept(&bob, &net(), &parsed, &[0x20; 32]).is_none());

            // Flight 2 with one is ignored, and the genuine flight 2 is still answered.
            let (mut state, pending, resp) = exchange(&alice, &bob, 0x11);
            let mut bad_resp = resp.clone();
            bad_resp.ephemeral_pub = bad_pt;
            assert!(state.answer(&alice, &bad_resp).is_none());
            assert!(!state.answered());
            let flight3 = state.answer(&alice, &resp).unwrap();
            let (_, flight4, _) = pending.finish(&bob, &flight3).unwrap();
            assert!(state.finish(&alice, &flight4).is_ok());

            // A properly signed flight 3 vouching for a low-order static key is refused.
            let mut weak_alice = alice.clone();
            weak_alice.static_pub = bad_pt;
            let (mut state, pending, resp) = exchange(&weak_alice, &bob, 0x12);
            let flight3 = state.answer(&weak_alice, &resp).unwrap();
            assert!(pending.confirms(&flight3));
            assert_eq!(
                pending.finish(&bob, &flight3).unwrap_err(),
                HandshakeAuthError::BadProof
            );

            // So is a flight 4 doing the same.
            let mut weak_bob = bob.clone();
            weak_bob.static_pub = bad_pt;
            let (mut state, pending, resp) = exchange(&alice, &weak_bob, 0x13);
            let flight3 = state.answer(&alice, &resp).unwrap();
            let (_, flight4, _) = pending.finish(&weak_bob, &flight3).unwrap();
            assert!(state.finish(&alice, &flight4).is_err());
        }
    }

    #[test]
    fn wide_1024_packet_replay_window_accepts_large_out_of_order_bursts() {
        let sid = Hash32::from_bytes([0x7a; 32]);
        let mut tx = SessionCipher::new(sid, [0x11; 32], [0x22; 32]);
        let mut rx = SessionCipher::new(sid, [0x22; 32], [0x11; 32]);

        // Seal 800 packets (> 12x wider than legacy 64-packet window) and deliver completely reversed:
        let burst: Vec<(usize, Vec<u8>)> = (0..800usize)
            .map(|i| (i, tx.seal(&i.to_le_bytes())))
            .collect();
        for (idx, pkt) in burst.iter().rev() {
            let plain = rx
                .open(pkt)
                .expect("out-of-order packet within 1024 window");
            assert_eq!(plain, idx.to_le_bytes());
            // Immediate replay is rejected across every 64-bit word of `[u64; 16]`:
            assert!(rx.open(pkt).is_none());
        }

        // Exact boundary check: jump ahead by 1,024 packets (`800 -> 1,824`):
        // Nonce 801 (`delta = 1825 - 801 = 1024`) falls outside window; Nonce 802 (`delta = 1023`) is inside!
        let mut tail = Vec::new();
        for n in 801..=1_825u64 {
            tail.push((n, tx.seal(&n.to_le_bytes())));
        }
        let (_, ref pkt_1825) = tail.last().unwrap().clone();
        assert_eq!(rx.open(pkt_1825).unwrap(), 1_825u64.to_le_bytes());

        let (n_801, ref pkt_801) = tail[0]; // nonce 801, delta = 1024 -> too old!
        let (n_802, ref pkt_802) = tail[1]; // nonce 802, delta = 1023 -> accepted!
        assert_eq!(n_801, 801);
        assert_eq!(n_802, 802);
        assert!(rx.open(pkt_801).is_none());
        assert_eq!(rx.open(pkt_802).unwrap(), 802u64.to_le_bytes());
        assert!(rx.open(pkt_802).is_none());
    }

    #[test]
    fn symmetric_chain_ratchet_rotates_keys_and_decrypts_out_of_order_across_boundary() {
        let sid = Hash32::from_bytes([0x9c; 32]);
        let initial_k = [0x55; 32];
        let mut tx = SessionCipher::new(sid, initial_k, [0x66; 32]);
        let mut rx = SessionCipher::new(sid, [0x66; 32], initial_k);

        // Fast-forward `tx.next_tx_nonce` right before `REKEY_INTERVAL` (`1 << 20`):
        tx.next_tx_nonce = REKEY_INTERVAL - 4;
        // Sync `rx` near the boundary with one authentic epoch-0 packet (`REKEY_INTERVAL - 4`):
        let p_sync = tx.seal(b"epoch0-sync");
        assert_eq!(rx.open(&p_sync).unwrap(), b"epoch0-sync");
        assert_eq!(tx.tx_epoch, 0);
        assert_eq!(rx.rx_epoch, 0);

        // Seal 3 more packets in epoch 0 (`REKEY_INTERVAL - 3 ..= REKEY_INTERVAL - 1`)
        // and 4 packets in epoch 1 (`REKEY_INTERVAL ..= REKEY_INTERVAL + 3`):
        let p_e0_a = tx.seal(b"e0-minus-3");
        let p_e0_b = tx.seal(b"e0-minus-2");
        let p_e0_last = tx.seal(b"e0-last");
        assert_eq!(tx.tx_epoch, 0);
        assert_eq!(tx.tx_key, initial_k);

        let p_e1_first = tx.seal(b"e1-first");
        let p_e1_second = tx.seal(b"e1-second");
        assert_eq!(tx.tx_epoch, 1);
        assert_ne!(tx.tx_key, initial_k);

        // Forged packet claiming huge future epoch (`nonce = u64::MAX`) or bad tag in epoch 1
        // MUST NOT mutate `rx` state:
        let mut forged_far = p_e1_first.clone();
        forged_far[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(rx.open(&forged_far).is_none());
        let mut forged_e1 = p_e1_first.clone();
        forged_e1[10] ^= 0xff;
        assert!(rx.open(&forged_e1).is_none());
        assert_eq!(rx.rx_epoch, 0);
        assert!(rx.prev_rx_key.is_none());

        // Deliver epoch-1 packets BEFORE the delayed epoch-0 packets (no extra RTT!):
        assert_eq!(rx.open(&p_e1_second).unwrap(), b"e1-second");
        assert_eq!(rx.rx_epoch, 1);
        assert!(rx.prev_rx_key.is_some());
        assert_eq!(rx.open(&p_e1_first).unwrap(), b"e1-first");

        // Delayed epoch-0 packets still inside the 1,024-packet window decrypt cleanly via `prev_rx_key`:
        assert_eq!(rx.open(&p_e0_last).unwrap(), b"e0-last");
        assert_eq!(rx.open(&p_e0_a).unwrap(), b"e0-minus-3");
        assert_eq!(rx.open(&p_e0_b).unwrap(), b"e0-minus-2");
        assert!(rx.open(&p_e0_last).is_none());

        // Once `highest_rx_nonce` advances >= `REKEY_INTERVAL + 1,024`, `prev_rx_key` is zeroized & dropped:
        tx.next_tx_nonce = REKEY_INTERVAL + REPLAY_WINDOW_PACKETS;
        let p_past_window = tx.seal(b"window-past-boundary");
        assert_eq!(rx.open(&p_past_window).unwrap(), b"window-past-boundary");
        assert!(rx.prev_rx_key.is_none());
    }
}
