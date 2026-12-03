// SPDX-License-Identifier: Apache-2.0

//! **Noise-XX-Inspired Mutual X25519 + ML-KEM-768 Hybrid Handshake** & **Replay-Protected AEAD Session
//! Cipher**. The handshake mixes a fresh ML-KEM-768 (FIPS 203) shared secret into the session
//! keys alongside four X25519 results, so recorded traffic stays confidential unless both are
//! broken (`docs/QUANTUM_READINESS.md` item 8). Peer authentication itself is still classical.
//!
//! Provides Stage-1 open-internet transport security in pure safe `#![forbid(unsafe_code)]` Rust:
//! - **Forward Secrecy + Mutual Authentication:** Combines ephemeral-ephemeral (`ee`),
//!   ephemeral-static (`ie_rs`, `is_re`), and static-static (`ss`) Curve25519 Diffie-Hellman shared
//!   secrets so compromising a static disk key later never decrypts past sessions.
//! - **Constant-Time MAC & 64-Packet Sliding Replay Window:** Every encrypted P2P datagram carries
//!   an 8-byte monotonic nonce and 16-byte Encrypt-then-MAC tag verified without timing branches,
//!   rejecting out-of-window or replayed UDP datagrams.

use xcr_types::{Address, Hash32};

use crate::{
    Keypair, PublicKey, SignatureScheme, ct_eq_slice, domain_hash, x25519, x25519_basepoint,
    zeroize_bytes,
};

/// Persistent cryptographic node identity combining an X25519 static transport keypair
/// and an edwards25519 Schnorr validator signing keypair.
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
}

/// Post-quantum KEM used by the transport handshake (`docs/QUANTUM_READINESS.md` item 8, §6.4).
const HANDSHAKE_KEM: crate::MlKemParams = crate::ML_KEM_768;
/// ML-KEM-768 encapsulation key carried in [`HandshakeInit`].
pub const HANDSHAKE_KEM_EK_BYTES: usize = HANDSHAKE_KEM.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext carried in [`HandshakeResp`].
pub const HANDSHAKE_KEM_CT_BYTES: usize = HANDSHAKE_KEM.ciphertext_bytes;
/// Longest validator signature a handshake flight may carry (hybrid, with its key bundle).
pub const HANDSHAKE_MAX_SIGNATURE_BYTES: usize = crate::HYBRID_SIGNATURE_WITH_KEY_BYTES;

/// Signs `digest` with `local`'s validator key so it verifies from the 33-byte public key alone
/// (hybrid keys embed their key bundle).
fn sign_validator_proof(local: &PeerIdentity, digest: &Hash32) -> Vec<u8> {
    let mut kp = local.validator_keypair_clone();
    kp.sign_publishing_key_bundle(digest.as_bytes())
        .unwrap_or_else(|| kp.sign(digest.as_bytes()))
        .to_bytes()
}

/// `true` if `signature` proves ownership of `validator_pubkey` over `digest`.
fn verify_validator_proof(validator_pubkey: &PublicKey, digest: &Hash32, signature: &[u8]) -> bool {
    signature.len() <= HANDSHAKE_MAX_SIGNATURE_BYTES
        && crate::Signature::from_bytes(signature)
            .is_some_and(|sig| validator_pubkey.verify(digest.as_bytes(), &sig))
}

fn push_sig(out: &mut Vec<u8>, sig: &[u8]) {
    out.extend_from_slice(&(sig.len() as u16).to_le_bytes());
    out.extend_from_slice(sig);
}

/// Splits `bytes[at..]` into a length-prefixed signature followed by exactly a 32-byte MAC.
fn take_sig_and_mac(bytes: &[u8], at: usize) -> Option<(Vec<u8>, [u8; 32])> {
    let len = u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize;
    if len > HANDSHAKE_MAX_SIGNATURE_BYTES || bytes.len() != at + 2 + len + 32 {
        return None;
    }
    let sig = bytes[at + 2..at + 2 + len].to_vec();
    let mac = bytes[at + 2 + len..].try_into().ok()?;
    Some((sig, mac))
}

/// First handshake flight (`Initiator -> Responder`, about 6.7 KB): static and ephemeral X25519
/// keys, the validator key and a signature proving it, and a fresh ML-KEM-768 encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeInit {
    pub static_pub: [u8; 32],
    pub ephemeral_pub: [u8; 32],
    pub validator_pubkey: PublicKey,
    pub kem_encapsulation_key: Vec<u8>,
    /// Validator-key signature over this flight's keys (proves the validator identity).
    pub validator_signature: Vec<u8>,
    pub binding_mac: [u8; 32],
}

impl HandshakeInit {
    /// Length of the flight with a hybrid validator signature that embeds its key bundle.
    pub const HYBRID_WIRE_LEN: usize =
        97 + HANDSHAKE_KEM_EK_BYTES + 2 + HANDSHAKE_MAX_SIGNATURE_BYTES + 32;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HYBRID_WIRE_LEN);
        out.extend_from_slice(&self.static_pub);
        out.extend_from_slice(&self.ephemeral_pub);
        out.push(self.validator_pubkey.scheme as u8);
        out.extend_from_slice(self.validator_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.kem_encapsulation_key);
        push_sig(&mut out, &self.validator_signature);
        out.extend_from_slice(&self.binding_mac);
        out
    }

    /// Parses and checks an `Init`: a valid ML-KEM-768 encapsulation key (FIPS 203 §7.2), a
    /// matching binding hash, and a validator signature proving ownership of the claimed key.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let ek_end = 97 + HANDSHAKE_KEM_EK_BYTES;
        if bytes.len() < ek_end + 2 + 32 {
            return None;
        }
        let scheme = SignatureScheme::from_u8(bytes[64])?;
        let (validator_signature, binding_mac) = take_sig_and_mac(bytes, ek_end)?;
        let init = Self {
            static_pub: bytes[0..32].try_into().ok()?,
            ephemeral_pub: bytes[32..64].try_into().ok()?,
            validator_pubkey: PublicKey {
                scheme,
                merkle_root: Hash32(bytes[65..97].try_into().ok()?),
            },
            kem_encapsulation_key: bytes[97..ek_end].to_vec(),
            validator_signature,
            binding_mac,
        };
        if !HANDSHAKE_KEM.check_encapsulation_key(&init.kem_encapsulation_key)
            || !ct_eq(&init.expected_binding_mac(), &init.binding_mac)
            || !verify_validator_proof(
                &init.validator_pubkey,
                &init.auth_digest(),
                &init.validator_signature,
            )
        {
            return None;
        }
        Some(init)
    }

    fn expected_binding_mac(&self) -> [u8; 32] {
        domain_hash(
            "XCR.NOISE.INIT_BIND.V3",
            &[
                &self.static_pub,
                &self.ephemeral_pub,
                &[self.validator_pubkey.scheme as u8],
                self.validator_pubkey.merkle_root.as_bytes(),
                &self.kem_encapsulation_key,
            ],
        )
        .0
    }

    /// What the initiator's validator key signs: its static, ephemeral and KEM keys, so the
    /// validator identity is bound to the transport keys that complete the handshake.
    fn auth_digest(&self) -> Hash32 {
        domain_hash(
            "XCR.NOISE.INIT_AUTH.V1",
            &[
                &self.static_pub,
                &self.ephemeral_pub,
                &[self.validator_pubkey.scheme as u8],
                self.validator_pubkey.merkle_root.as_bytes(),
                &self.kem_encapsulation_key,
            ],
        )
    }
}

/// Second handshake flight (`Responder -> Initiator`, about 6.6 KB): the responder's keys, its
/// ML-KEM-768 ciphertext, a validator signature over the whole exchange, and the key
/// confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeResp {
    pub static_pub: [u8; 32],
    pub ephemeral_pub: [u8; 32],
    pub validator_pubkey: PublicKey,
    pub kem_ciphertext: Vec<u8>,
    /// Validator-key signature over the initiator's flight and this one (proves the identity
    /// for this handshake only).
    pub validator_signature: Vec<u8>,
    pub confirm_mac: [u8; 32],
}

impl HandshakeResp {
    /// Length of the flight with a hybrid validator signature that embeds its key bundle.
    pub const HYBRID_WIRE_LEN: usize =
        97 + HANDSHAKE_KEM_CT_BYTES + 2 + HANDSHAKE_MAX_SIGNATURE_BYTES + 32;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HYBRID_WIRE_LEN);
        out.extend_from_slice(&self.static_pub);
        out.extend_from_slice(&self.ephemeral_pub);
        out.push(self.validator_pubkey.scheme as u8);
        out.extend_from_slice(self.validator_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.kem_ciphertext);
        push_sig(&mut out, &self.validator_signature);
        out.extend_from_slice(&self.confirm_mac);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let ct_end = 97 + HANDSHAKE_KEM_CT_BYTES;
        if bytes.len() < ct_end + 2 + 32 {
            return None;
        }
        let scheme = SignatureScheme::from_u8(bytes[64])?;
        let (validator_signature, confirm_mac) = take_sig_and_mac(bytes, ct_end)?;
        Some(Self {
            static_pub: bytes[0..32].try_into().ok()?,
            ephemeral_pub: bytes[32..64].try_into().ok()?,
            validator_pubkey: PublicKey {
                scheme,
                merkle_root: Hash32(bytes[65..97].try_into().ok()?),
            },
            kem_ciphertext: bytes[97..ct_end].to_vec(),
            validator_signature,
            confirm_mac,
        })
    }

    /// What the responder's validator key signs: the initiator's whole flight (fresh for every
    /// handshake) and the responder's keys and ciphertext.
    fn auth_digest(&self, init: &HandshakeInit) -> Hash32 {
        domain_hash(
            "XCR.NOISE.RESP_AUTH.V1",
            &[
                &init.to_bytes(),
                &self.static_pub,
                &self.ephemeral_pub,
                &[self.validator_pubkey.scheme as u8],
                self.validator_pubkey.merkle_root.as_bytes(),
                &self.kem_ciphertext,
            ],
        )
    }
}

/// Ephemeral state retained by the handshake initiator while awaiting `HandshakeResp`.
pub struct InitiatorHandshake {
    eph_secret: [u8; 32],
    kem_dk: crate::MlKemDecapsulationKey,
    init_msg: HandshakeInit,
}

impl Drop for InitiatorHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
    }
}

impl InitiatorHandshake {
    pub fn start(local: &PeerIdentity, ephemeral_entropy: &[u8; 32]) -> (Self, HandshakeInit) {
        let eph_secret = domain_hash(
            "XCR.NOISE.EPH_SK.V1",
            &[local.master_seed(), ephemeral_entropy],
        )
        .0;
        let ephemeral_pub = x25519_basepoint(&eph_secret);
        // A fresh ML-KEM-768 key pair per handshake gives the session post-quantum forward
        // secrecy: recorded traffic stays confidential even if X25519 is later broken.
        let mut kem_d = domain_hash(
            "XCR.NOISE.KEM_D.V1",
            &[local.master_seed(), ephemeral_entropy],
        )
        .0;
        let mut kem_z = domain_hash(
            "XCR.NOISE.KEM_Z.V1",
            &[local.master_seed(), ephemeral_entropy],
        )
        .0;
        let (kem_ek, kem_dk) = HANDSHAKE_KEM.keygen_internal(&kem_d, &kem_z);
        zeroize_bytes(&mut kem_d);
        zeroize_bytes(&mut kem_z);
        let mut init_msg = HandshakeInit {
            static_pub: local.static_pub,
            ephemeral_pub,
            validator_pubkey: local.validator_public_key(),
            kem_encapsulation_key: kem_ek,
            validator_signature: Vec::new(),
            binding_mac: [0u8; 32],
        };
        init_msg.binding_mac = init_msg.expected_binding_mac();
        init_msg.validator_signature = sign_validator_proof(local, &init_msg.auth_digest());
        (
            Self {
                eph_secret,
                kem_dk,
                init_msg: init_msg.clone(),
            },
            init_msg,
        )
    }

    /// Completes the hybrid handshake upon receiving `HandshakeResp`: checks the responder's
    /// validator signature and the key confirmation, and returns an encrypted `SessionCipher`.
    pub fn complete(
        self,
        local: &PeerIdentity,
        resp: &HandshakeResp,
    ) -> Option<(SessionCipher, PublicKey, [u8; 32])> {
        if !verify_validator_proof(
            &resp.validator_pubkey,
            &resp.auth_digest(&self.init_msg),
            &resp.validator_signature,
        ) {
            return None;
        }
        // A tampered ciphertext decapsulates to an unrelated secret (implicit rejection), so the
        // key confirmation below fails.
        let mut kem_ss = HANDSHAKE_KEM
            .decapsulate(&self.kem_dk, &resp.kem_ciphertext)
            .ok()?;
        let mut dh_ee = x25519(&self.eph_secret, &resp.ephemeral_pub);
        let mut dh_ie_rs = x25519(&self.eph_secret, &resp.static_pub);
        let mut dh_is_re = x25519(&local.static_secret, &resp.ephemeral_pub);
        let mut dh_ss = x25519(&local.static_secret, &resp.static_pub);

        let low_order = ct_eq_slice(&dh_ee, &[0u8; 32])
            | ct_eq_slice(&dh_ie_rs, &[0u8; 32])
            | ct_eq_slice(&dh_is_re, &[0u8; 32])
            | ct_eq_slice(&dh_ss, &[0u8; 32]);
        if low_order {
            zeroize_bytes(&mut kem_ss);
            zeroize_bytes(&mut dh_ee);
            zeroize_bytes(&mut dh_ie_rs);
            zeroize_bytes(&mut dh_is_re);
            zeroize_bytes(&mut dh_ss);
            return None;
        }

        let keys = derive_session_keys(
            &self.init_msg,
            resp,
            &[&dh_ee, &dh_ie_rs, &dh_is_re, &dh_ss],
            &kem_ss,
        );
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);
        zeroize_bytes(&mut dh_ie_rs);
        zeroize_bytes(&mut dh_is_re);
        zeroize_bytes(&mut dh_ss);
        if !ct_eq(&keys.confirm, &resp.confirm_mac) {
            return None;
        }
        let cipher = SessionCipher::new(keys.session_id, keys.i2r, keys.r2i);
        Some((cipher, resp.validator_pubkey, resp.static_pub))
    }
}

/// Responder side of the hybrid handshake. `init` must come from [`HandshakeInit::from_bytes`],
/// which checks the initiator's validator signature. Returns `None` if the initiator's ML-KEM
/// encapsulation key is invalid or any X25519 output is all-zero (RFC 7748 §6.1).
pub fn accept_handshake(
    local: &PeerIdentity,
    init: &HandshakeInit,
    ephemeral_entropy: &[u8; 32],
) -> Option<(SessionCipher, HandshakeResp, PublicKey, [u8; 32])> {
    let mut resp_eph_sk = domain_hash(
        "XCR.NOISE.RESP_EPH_SK.V1",
        &[local.master_seed(), ephemeral_entropy, &init.ephemeral_pub],
    )
    .0;
    let resp_eph_pub = x25519_basepoint(&resp_eph_sk);
    let mut kem_m = domain_hash(
        "XCR.NOISE.KEM_M.V1",
        &[local.master_seed(), ephemeral_entropy, &init.ephemeral_pub],
    )
    .0;
    let encapsulated = HANDSHAKE_KEM.encapsulate_internal(&init.kem_encapsulation_key, &kem_m);
    zeroize_bytes(&mut kem_m);
    let Ok((mut kem_ss, kem_ciphertext)) = encapsulated else {
        zeroize_bytes(&mut resp_eph_sk);
        return None;
    };

    let mut dh_ee = x25519(&resp_eph_sk, &init.ephemeral_pub);
    let mut dh_ie_rs = x25519(&local.static_secret, &init.ephemeral_pub);
    let mut dh_is_re = x25519(&resp_eph_sk, &init.static_pub);
    let mut dh_ss = x25519(&local.static_secret, &init.static_pub);
    zeroize_bytes(&mut resp_eph_sk);

    let low_order = ct_eq_slice(&dh_ee, &[0u8; 32])
        | ct_eq_slice(&dh_ie_rs, &[0u8; 32])
        | ct_eq_slice(&dh_is_re, &[0u8; 32])
        | ct_eq_slice(&dh_ss, &[0u8; 32]);
    if low_order {
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);
        zeroize_bytes(&mut dh_ie_rs);
        zeroize_bytes(&mut dh_is_re);
        zeroize_bytes(&mut dh_ss);
        return None;
    }

    let mut resp = HandshakeResp {
        static_pub: local.static_pub,
        ephemeral_pub: resp_eph_pub,
        validator_pubkey: local.validator_public_key(),
        kem_ciphertext,
        validator_signature: Vec::new(),
        confirm_mac: [0u8; 32],
    };
    resp.validator_signature = sign_validator_proof(local, &resp.auth_digest(init));
    let keys = derive_session_keys(
        init,
        &resp,
        &[&dh_ee, &dh_ie_rs, &dh_is_re, &dh_ss],
        &kem_ss,
    );
    zeroize_bytes(&mut kem_ss);
    zeroize_bytes(&mut dh_ee);
    zeroize_bytes(&mut dh_ie_rs);
    zeroize_bytes(&mut dh_is_re);
    zeroize_bytes(&mut dh_ss);
    resp.confirm_mac = keys.confirm;
    // Responder transmits with `r2i_key` and receives with `i2r_key`:
    let cipher = SessionCipher::new(keys.session_id, keys.r2i, keys.i2r);
    Some((cipher, resp, init.validator_pubkey, init.static_pub))
}

struct SessionKeys {
    i2r: [u8; 32],
    r2i: [u8; 32],
    session_id: Hash32,
    confirm: [u8; 32],
}

/// Mixes the four X25519 results **and** the ML-KEM-768 secret over the full transcript, so the
/// session keys stay secret unless both X25519 and ML-KEM are broken. The responder's signature
/// and confirmation MAC are not part of the transcript.
fn derive_session_keys(
    init: &HandshakeInit,
    resp: &HandshakeResp,
    dh: &[&[u8; 32]; 4],
    kem_ss: &[u8; 32],
) -> SessionKeys {
    let init_bytes = init.to_bytes();
    let master_prk = domain_hash(
        "XCR.NOISE.PRK.V4",
        &[
            &init_bytes,
            &resp.static_pub,
            &resp.ephemeral_pub,
            &[resp.validator_pubkey.scheme as u8],
            resp.validator_pubkey.merkle_root.as_bytes(),
            &resp.kem_ciphertext,
            dh[0],
            dh[1],
            dh[2],
            dh[3],
            kem_ss,
        ],
    );
    SessionKeys {
        i2r: domain_hash("XCR.NOISE.I2R.V1", &[master_prk.as_bytes()]).0,
        r2i: domain_hash("XCR.NOISE.R2I.V1", &[master_prk.as_bytes()]).0,
        session_id: domain_hash("XCR.NOISE.SID.V1", &[master_prk.as_bytes()]),
        confirm: domain_hash("XCR.NOISE.CONFIRM.V1", &[master_prk.as_bytes()]).0,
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
            self.tx_key.fill(0);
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
                    cur_k.fill(0);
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
                old_prev.fill(0);
            }
            self.prev_rx_key = stepped_prev;
            self.rx_key.fill(0);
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
            old_prev.fill(0);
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

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshakes_prove_the_claimed_validator_identity() {
        let alice = PeerIdentity::from_seed([0x41; 32]);
        let bob = PeerIdentity::from_seed([0x42; 32]);
        let mallory = PeerIdentity::from_seed([0x4d; 32]);

        // Mallory uses her own transport keys but claims Alice's validator key, copying the
        // signature from one of Alice's real Inits. The binding hash is recomputed so only the
        // signature check can catch it.
        let (_, alice_init) = InitiatorHandshake::start(&alice, &[1; 32]);
        let (_, mut forged) = InitiatorHandshake::start(&mallory, &[2; 32]);
        forged.validator_pubkey = alice.validator_public_key();
        forged.validator_signature = alice_init.validator_signature.clone();
        forged.binding_mac = forged.expected_binding_mac();
        assert!(HandshakeInit::from_bytes(&forged.to_bytes()).is_none());
        // Without any signature, also refused.
        forged.validator_signature.clear();
        assert!(HandshakeInit::from_bytes(&forged.to_bytes()).is_none());
        // The genuine Init is accepted.
        assert!(HandshakeInit::from_bytes(&alice_init.to_bytes()).is_some());

        // A responder posing as Bob, replaying Bob's signature from another handshake, is
        // rejected by the initiator.
        let (state, init) = InitiatorHandshake::start(&alice, &[3; 32]);
        let (_, other_init) = InitiatorHandshake::start(&alice, &[4; 32]);
        let (_, bob_resp_elsewhere, _, _) = accept_handshake(&bob, &other_init, &[5; 32]).unwrap();
        let (_, mut mallory_resp, _, _) = accept_handshake(&mallory, &init, &[6; 32]).unwrap();
        mallory_resp.validator_pubkey = bob.validator_public_key();
        mallory_resp.validator_signature = bob_resp_elsewhere.validator_signature;
        assert!(state.complete(&alice, &mallory_resp).is_none());

        // Bob's genuine response completes, and Alice learns Bob's proven validator key.
        let (state, init) = InitiatorHandshake::start(&alice, &[7; 32]);
        let parsed = HandshakeInit::from_bytes(&init.to_bytes()).unwrap();
        let (_, resp, seen_by_bob, _) = accept_handshake(&bob, &parsed, &[8; 32]).unwrap();
        assert_eq!(seen_by_bob, alice.validator_public_key());
        let parsed_resp = HandshakeResp::from_bytes(&resp.to_bytes()).unwrap();
        let (_, seen_by_alice, _) = state.complete(&alice, &parsed_resp).unwrap();
        assert_eq!(seen_by_alice, bob.validator_public_key());
    }

    #[test]
    fn hybrid_handshake_mixes_ml_kem_and_rejects_tampered_kem_data() {
        let alice = PeerIdentity::from_seed([0x31; 32]);
        let bob = PeerIdentity::from_seed([0x32; 32]);
        assert_eq!(HandshakeInit::HYBRID_WIRE_LEN, 6_674);
        assert_eq!(HandshakeResp::HYBRID_WIRE_LEN, 6_578);

        let (state, init) = InitiatorHandshake::start(&alice, &[0x01; 32]);
        let init_bytes = init.to_bytes();
        assert_eq!(init_bytes.len(), HandshakeInit::HYBRID_WIRE_LEN);

        // An Init whose ML-KEM key fails the FIPS 203 modulus check, or whose key was swapped
        // without updating the binding hash, is refused.
        let mut bad_ek = init_bytes.clone();
        bad_ek[97..99].copy_from_slice(&[0xff, 0xff]);
        assert!(HandshakeInit::from_bytes(&bad_ek).is_none());
        let (_, other) = InitiatorHandshake::start(&alice, &[0x02; 32]);
        let mut swapped = init_bytes.clone();
        swapped[97..97 + HANDSHAKE_KEM_EK_BYTES].copy_from_slice(&other.kem_encapsulation_key);
        assert!(HandshakeInit::from_bytes(&swapped).is_none());

        let parsed = HandshakeInit::from_bytes(&init_bytes).unwrap();
        let (bob_cipher, resp, _, _) = accept_handshake(&bob, &parsed, &[0x03; 32]).unwrap();
        assert_eq!(resp.to_bytes().len(), HandshakeResp::HYBRID_WIRE_LEN);

        // A tampered KEM ciphertext makes the initiator reject the handshake.
        let mut tampered = resp.clone();
        tampered.kem_ciphertext[10] ^= 1;
        let (state_copy, _) = InitiatorHandshake::start(&alice, &[0x01; 32]);
        assert!(state_copy.complete(&alice, &tampered).is_none());

        // Untampered, both sides agree, and the session differs from a pure-X25519 derivation
        // because the ML-KEM secret is mixed in.
        let (alice_cipher, _, _) = state.complete(&alice, &resp).unwrap();
        assert_eq!(alice_cipher.session_id, bob_cipher.session_id);
        let keys_without_kem = derive_session_keys(
            &parsed,
            &resp,
            &[&[0; 32], &[0; 32], &[0; 32], &[0; 32]],
            &[0; 32],
        );
        assert_ne!(keys_without_kem.session_id, alice_cipher.session_id);
    }

    #[test]
    fn noise_quadruple_dh_handshake_aead_and_replay_rejection() {
        let alice = PeerIdentity::from_seed([0x11; 32]);
        let bob = PeerIdentity::from_seed([0x22; 32]);

        let (init_state, init_wire) = InitiatorHandshake::start(&alice, &[0xa1; 32]);
        let parsed_init = HandshakeInit::from_bytes(&init_wire.to_bytes()).unwrap();

        let (mut bob_cipher, resp_wire, init_pk_seen_by_bob, _) =
            accept_handshake(&bob, &parsed_init, &[0xb2; 32]).unwrap();
        assert_eq!(init_pk_seen_by_bob, alice.validator_public_key());

        let parsed_resp = HandshakeResp::from_bytes(&resp_wire.to_bytes()).unwrap();
        let (mut alice_cipher, resp_pk_seen_by_alice, _) =
            init_state.complete(&alice, &parsed_resp).unwrap();
        assert_eq!(resp_pk_seen_by_alice, bob.validator_public_key());
        assert_eq!(alice_cipher.session_id, bob_cipher.session_id);

        let pkt1 = alice_cipher.seal(b"hello-encrypted-mesh");
        let pkt2 = alice_cipher.seal(b"second-out-of-order-datagram");

        // Receive out of order (pkt2 then pkt1) — sliding window accepts both ONCE:
        assert_eq!(
            bob_cipher.open(&pkt2).unwrap(),
            b"second-out-of-order-datagram"
        );
        assert_eq!(bob_cipher.open(&pkt1).unwrap(), b"hello-encrypted-mesh");

        // Replaying either packet is immediately rejected!
        assert!(bob_cipher.open(&pkt1).is_none());
        assert!(bob_cipher.open(&pkt2).is_none());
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

    #[test]
    fn handshake_rejects_rfc7748_low_order_x25519_points() {
        let alice = PeerIdentity::from_seed([0x61; 32]);
        let bob = PeerIdentity::from_seed([0x62; 32]);

        let mut low_order_one = [0u8; 32];
        low_order_one[0] = 1; // order-2 Curve25519 point -> clamped x25519 outputs [0u8; 32]
        for bad_pt in [[0u8; 32], low_order_one] {
            // Re-signed Init carrying a low-order X25519 ephemeral key MUST be rejected by responder:
            let (_, mut bad_init) = InitiatorHandshake::start(&alice, &[0x10; 32]);
            bad_init.ephemeral_pub = bad_pt;
            bad_init.binding_mac = bad_init.expected_binding_mac();
            bad_init.validator_signature = sign_validator_proof(&alice, &bad_init.auth_digest());
            let parsed = HandshakeInit::from_bytes(&bad_init.to_bytes()).unwrap();
            assert!(accept_handshake(&bob, &parsed, &[0x20; 32]).is_none());

            // Re-signed Resp carrying a low-order X25519 ephemeral key MUST be rejected by initiator:
            let (state, good_init) = InitiatorHandshake::start(&alice, &[0x11; 32]);
            let (_, mut bad_resp, _, _) = accept_handshake(&bob, &good_init, &[0x21; 32]).unwrap();
            bad_resp.ephemeral_pub = bad_pt;
            bad_resp.validator_signature =
                sign_validator_proof(&bob, &bad_resp.auth_digest(&good_init));
            assert!(state.complete(&alice, &bad_resp).is_none());
        }
    }
}
