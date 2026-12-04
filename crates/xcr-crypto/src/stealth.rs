// SPDX-License-Identifier: Apache-2.0

//! Stealth addresses: unlinkable one-time receiving addresses with 1-byte view tags.

use crate::account_keys::{Keypair, PublicKey, Signature, SignatureScheme};
use crate::ct::{ct_eq_slice, zeroize_bytes};
use crate::hybrid::HYBRID_SIGNATURE_WITH_KEY_BYTES;
use crate::ml_kem::{ML_KEM_768, PreparedMlKemDecapsKey};
use crate::sha256::{chain_domain_hash, domain_hash};
use crate::x25519::{x25519, x25519_basepoint};
use xcr_types::{Address, ChainDomain, Hash32};

/// Public stealth address shareable on invoices, profiles and QR codes (`xcrstealth2_...`).
///
/// Quantum-safe (`docs/QUANTUM_READINESS.md` item 9, §6.5): the sender derives each output's shared
/// secret from **both** an X25519 exchange with `scan_pub` and an ML-KEM-768 encapsulation to
/// `scan_kem_ek`, so outputs stay unlinkable unless both are broken. `spend_pub` is the
/// commitment of a hybrid Schnorr + ML-DSA-65 spend key, so claims need both signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMetaAddress {
    pub scan_pub: [u8; 32],
    /// ML-KEM-768 encapsulation key (1,184 bytes).
    pub scan_kem_ek: Vec<u8>,
    /// Commitment to the hybrid spend key bundle (`HybridKeyBundle::commitment`).
    pub spend_pub: [u8; 32],
}

/// ML-KEM-768 encapsulation key length inside a [`StealthMetaAddress`].
pub const STEALTH_KEM_EK_BYTES: usize = ML_KEM_768.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext length inside a [`StealthOutput`].
pub const STEALTH_KEM_CT_BYTES: usize = ML_KEM_768.ciphertext_bytes;
/// Encoded meta-address length: `scan_pub ‖ scan_kem_ek ‖ spend_pub` (1,248 bytes).
pub const STEALTH_META_ADDRESS_BYTES: usize = 32 + STEALTH_KEM_EK_BYTES + 32;
/// Length of an `xcrstealth2_` URI (2,508 characters): the most any field holding one may store.
pub const STEALTH_URI_MAX_LEN: usize = 12 + 2 * STEALTH_META_ADDRESS_BYTES;

impl StealthMetaAddress {
    pub const URI_PREFIX: &'static str = "xcrstealth2_";

    /// `scan_pub ‖ scan_kem_ek ‖ spend_pub`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STEALTH_META_ADDRESS_BYTES);
        out.extend_from_slice(&self.scan_pub);
        out.extend_from_slice(&self.scan_kem_ek);
        out.extend_from_slice(&self.spend_pub);
        out
    }

    /// Parses `scan_pub ‖ scan_kem_ek ‖ spend_pub`, rejecting an invalid ML-KEM key.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_META_ADDRESS_BYTES {
            return None;
        }
        let ek_end = 32 + STEALTH_KEM_EK_BYTES;
        let meta = Self {
            scan_pub: bytes[..32].try_into().ok()?,
            scan_kem_ek: bytes[32..ek_end].to_vec(),
            spend_pub: bytes[ek_end..].try_into().ok()?,
        };
        ML_KEM_768
            .check_encapsulation_key(&meta.scan_kem_ek)
            .then_some(meta)
    }

    /// Formats this meta-address as a shareable `xcrstealth2_<hex>` URI (2,508 characters).
    pub fn to_uri(&self) -> String {
        let bytes = self.to_bytes();
        let mut out = String::with_capacity(Self::URI_PREFIX.len() + bytes.len() * 2);
        out.push_str(Self::URI_PREFIX);
        xcr_types::hex_encode_into(&mut out, &bytes);
        out
    }

    /// Parses a shareable `xcrstealth2_<hex>` URI.
    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.strip_prefix(Self::URI_PREFIX)?;
        if hex_part.len() != STEALTH_META_ADDRESS_BYTES * 2 {
            return None;
        }
        let bytes = xcr_types::decode_hex_vec(hex_part)?;
        Self::from_bytes(&bytes)
    }

    /// Prefix of a short code: the 32-byte id of a published meta-address, small enough for an
    /// instantly scannable QR code.
    pub const SHORT_CODE_PREFIX: &'static str = "xcrsid1_";

    /// Content address of this meta-address. Nodes store published addresses under it, and a
    /// payer checks that whatever a node returns hashes to it, so a node can't substitute its own.
    pub fn id(&self) -> Hash32 {
        stealth_address_id(&self.to_bytes())
    }

    /// `xcrsid1_<64-hex id>`: a short stand-in for this address once it has been published.
    pub fn short_code(&self) -> String {
        format!("{}{}", Self::SHORT_CODE_PREFIX, self.id().to_hex())
    }
}

/// The id of an encoded meta-address (`StealthMetaAddress::to_bytes`): its short-code content address.
pub fn stealth_address_id(meta_bytes: &[u8]) -> Hash32 {
    domain_hash("XCR.STEALTH.ADDRESS_ID.V1", &[meta_bytes])
}

/// Parses an `xcrsid1_<64-hex>` short code into the id it names.
pub fn parse_stealth_short_code(code: &str) -> Option<Hash32> {
    let hex = code
        .trim()
        .strip_prefix(StealthMetaAddress::SHORT_CODE_PREFIX)?;
    (hex.len() == 64).then(|| xcr_types::decode_hex_array::<32>(hex).map(Hash32))?
}

/// On-chain stealth output header: the sender's ephemeral X25519 key, the ML-KEM-768 ciphertext
/// to the recipient, a 1-byte view tag for fast filtering, and the one-time address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutput {
    pub ephemeral_pub: [u8; 32],
    /// ML-KEM-768 ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    pub view_tag: u8,
    pub one_time_address: Address,
}

/// Recipient's private stealth keys: X25519 + ML-KEM-768 scanning keys and a hybrid spend key.
#[derive(Clone)]
pub struct StealthKeypair {
    scan_secret: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    spend_seed: [u8; 32],
    spend_kp: Keypair,
    meta: StealthMetaAddress,
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.spend_seed);
    }
}

/// Combines both shared secrets with the transcript into the output's key-derivation value.
pub(crate) fn stealth_kdf(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.SHARED.V2",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            spend_pub,
        ],
    )
}

/// Derives an independent 32-byte memo encryption key from `(x25519_shared, kem_shared)` so
/// publishing `kdf` on-chain when claiming a stealth output NEVER reveals encrypted memo contents!
pub(crate) fn stealth_memo_key(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> [u8; 32] {
    domain_hash(
        "XCR.STEALTH.MEMO_KEY.V2",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            spend_pub,
        ],
    )
    .0
}

pub(crate) fn one_time_address(spend_pub: &[u8; 32], kdf: &[u8; 32]) -> Address {
    Address(domain_hash("XCR.STEALTH.OT_ADDR.V2", &[spend_pub, kdf]).0)
}

pub(crate) fn claim_message(
    chain: &ChainDomain,
    one_time_address: &Address,
    claimant_pocket: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.STEALTH.CLAIM_MSG.V3",
        chain,
        &[one_time_address.as_bytes(), claimant_pocket.as_bytes()],
    )
}

/// The scanning secrets a stealth seed derives: the X25519 scan secret and the ML-KEM-768 key
/// generation seeds `(d, z)`.
fn scan_key_material(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    (
        domain_hash("XCR.STEALTH.SCAN_SK.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_D.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_Z.V1", &[seed]).0,
    )
}

/// The spend key commitment (`spend_pub`) a stealth seed derives.
fn spend_pub_for_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
    let spend_pub = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed)
        .public_key()
        .merkle_root
        .0;
    zeroize_bytes(&mut spend_seed);
    spend_pub
}

/// Scans one announced output with the scanning keys: recomputes the shared secret from both the
/// X25519 exchange and ML-KEM decapsulation, filters on the view tag and checks the one-time
/// address. Returns `(kdf, memo_key)` on a match.
fn open_output(
    scan_secret: &[u8; 32],
    prepared_kem_dk: &PreparedMlKemDecapsKey,
    spend_pub: &[u8; 32],
    output: &StealthOutput,
) -> Option<([u8; 32], [u8; 32])> {
    let mut shared = x25519(scan_secret, &output.ephemeral_pub);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let mut kem_shared = ML_KEM_768
        .decapsulate_prepared(prepared_kem_dk, &output.kem_ciphertext)
        .ok()?;
    let kdf = stealth_kdf(
        &shared,
        &kem_shared,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        spend_pub,
    );
    if kdf.0[0] != output.view_tag || one_time_address(spend_pub, &kdf.0) != output.one_time_address
    {
        zeroize_bytes(&mut shared);
        zeroize_bytes(&mut kem_shared);
        return None;
    }
    let memo_key = stealth_memo_key(
        &shared,
        &kem_shared,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        spend_pub,
    );
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    Some((kdf.0, memo_key))
}

/// Encoded [`StealthViewKey`] length: `scan_secret ‖ kem_d ‖ kem_z ‖ spend_pub` (128 bytes).
pub const STEALTH_VIEW_KEY_BYTES: usize = 128;

/// **Watch-only stealth keys**: the scanning half of a [`StealthKeypair`], without the spend key.
///
/// A device holding it finds the payments sent to the stealth address, reads their memos and
/// learns each output's claim witness (`kdf`), but can't claim anything: a claim needs a hybrid
/// signature by the spend key ([`StealthKeypair::sign_claim`]), which stays on the device that
/// holds the seed. It does reveal which payments are yours, so it is private, not public.
#[derive(Clone)]
pub struct StealthViewKey {
    scan_secret: [u8; 32],
    kem_d: [u8; 32],
    kem_z: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    meta: StealthMetaAddress,
}

impl Drop for StealthViewKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.kem_d);
        zeroize_bytes(&mut self.kem_z);
    }
}

impl StealthViewKey {
    /// The view key of the [`StealthKeypair`] with the same `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (scan_secret, kem_d, kem_z) = scan_key_material(seed);
        Self::from_parts(scan_secret, kem_d, kem_z, spend_pub_for_seed(seed))
    }

    fn from_parts(
        scan_secret: [u8; 32],
        kem_d: [u8; 32],
        kem_z: [u8; 32],
        spend_pub: [u8; 32],
    ) -> Self {
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        Self {
            meta: StealthMetaAddress {
                scan_pub: x25519_basepoint(&scan_secret),
                scan_kem_ek,
                spend_pub,
            },
            scan_secret,
            kem_d,
            kem_z,
            prepared_kem_dk,
        }
    }

    /// `scan_secret ‖ kem_d ‖ kem_z ‖ spend_pub`. Secret: whoever holds it sees your payments.
    pub fn to_bytes(&self) -> [u8; STEALTH_VIEW_KEY_BYTES] {
        let mut out = [0u8; STEALTH_VIEW_KEY_BYTES];
        out[..32].copy_from_slice(&self.scan_secret);
        out[32..64].copy_from_slice(&self.kem_d);
        out[64..96].copy_from_slice(&self.kem_z);
        out[96..].copy_from_slice(&self.meta.spend_pub);
        out
    }

    /// Parses [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_VIEW_KEY_BYTES {
            return None;
        }
        let part = |i: usize| -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
            out
        };
        Some(Self::from_parts(part(0), part(1), part(2), part(3)))
    }

    /// The stealth address these keys scan for.
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// Commitment to the spend key that claims what these keys find.
    pub fn spend_pub(&self) -> [u8; 32] {
        self.meta.spend_pub
    }

    /// [`StealthKeypair::scan_and_open_with_memo_key`] with the view key alone.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(
            &self.scan_secret,
            &self.prepared_kem_dk,
            &self.meta.spend_pub,
            output,
        )
    }
}

impl StealthKeypair {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (scan_secret, mut kem_d, mut kem_z) = scan_key_material(seed);
        let scan_pub = x25519_basepoint(&scan_secret);
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        kem_d.fill(0);
        kem_z.fill(0);
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        let spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
        let spend_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
        let spend_pub = spend_kp.public_key().merkle_root.0;
        Self {
            scan_secret,
            prepared_kem_dk,
            spend_seed,
            spend_kp,
            meta: StealthMetaAddress {
                scan_pub,
                scan_kem_ek,
                spend_pub,
            },
        }
    }

    #[inline]
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// [`Self::scan_and_open`] for many outputs at once, spread across the machine's cores.
    /// Uses [`PreparedMlKemDecapsKey`] so `H(ek)`, `byte_decode`, and `Shake128` matrix `Â`
    /// sampling are precomputed once instead of repeated per output.
    pub fn scan_and_open_many(&self, outputs: &[StealthOutput]) -> Vec<Option<[u8; 32]>> {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16);
        if outputs.len() < 16 || threads == 1 {
            return outputs.iter().map(|o| self.scan_and_open(o)).collect();
        }
        let chunk = outputs.len().div_ceil(threads);
        std::thread::scope(|s| {
            let handles: Vec<_> = outputs
                .chunks(chunk)
                .map(|c| {
                    s.spawn(move || c.iter().map(|o| self.scan_and_open(o)).collect::<Vec<_>>())
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect()
        })
    }

    /// Scans an announced output and returns `(kdf, memo_key)` on a match, where `memo_key` is
    /// cryptographically separated from `kdf` so on-chain claim proofs never expose encrypted memos.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(
            &self.scan_secret,
            &self.prepared_kem_dk,
            &self.meta.spend_pub,
            output,
        )
    }

    /// Scans an announced output: recomputes the shared secret from both the X25519 exchange
    /// and ML-KEM decapsulation, filters on the view tag, checks the one-time address, and
    /// returns the `kdf` witness on a match.
    pub fn scan_and_open(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        self.scan_and_open_with_memo_key(output).map(|(kdf, _)| kdf)
    }

    /// Parallel batch version of [`Self::scan_and_open_with_memo_key`].
    pub fn scan_and_open_many_with_memo_key(
        &self,
        outputs: &[StealthOutput],
    ) -> Vec<Option<([u8; 32], [u8; 32])>> {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16);
        if outputs.len() < 16 || threads == 1 {
            return outputs
                .iter()
                .map(|o| self.scan_and_open_with_memo_key(o))
                .collect();
        }
        let chunk = outputs.len().div_ceil(threads);
        std::thread::scope(|s| {
            let handles: Vec<_> = outputs
                .chunks(chunk)
                .map(|c| {
                    s.spawn(move || {
                        c.iter()
                            .map(|o| self.scan_and_open_with_memo_key(o))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect()
        })
    }

    /// Scans an output and returns its one-time spending seed on a match.
    pub fn scan_output(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        let kdf = self.scan_and_open(output)?;
        Some(domain_hash("XCR.STEALTH.OT_SPEND_SEED.V2", &[&self.spend_seed, &kdf]).0)
    }

    /// Signs the claim sweeping `one_time_address` into `claimant_pocket` with the hybrid spend
    /// key. The signature embeds the spend key bundle (5,359 bytes), so it verifies from the
    /// 32-byte `spend_pub` alone.
    pub fn sign_claim(
        &self,
        chain: &ChainDomain,
        one_time_address: &Address,
        claimant_pocket: &Address,
    ) -> Vec<u8> {
        let msg = claim_message(chain, one_time_address, claimant_pocket);
        let mut kp = self.spend_kp.clone();
        kp.sign_publishing_key_bundle(msg.as_bytes())
            .expect("stealth spend keys are hybrid")
            .to_bytes()
    }
}

/// Verifies a stealth claim: `one_time_address` must be derived from `(spend_pub, kdf)`, and
/// `claim_signature` must be a valid hybrid (Schnorr **and** ML-DSA-65) signature by the spend key
/// committed to by `spend_pub`. Even the sender, who knows `kdf`, can't claim.
pub fn verify_stealth_claim(
    chain: &ChainDomain,
    one_time_address: &Address,
    claimant_pocket: &Address,
    spend_pub: &[u8; 32],
    kdf: &[u8; 32],
    claim_signature: &[u8],
) -> bool {
    if one_time_address_for(spend_pub, kdf) != *one_time_address
        || claim_signature.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES
    {
        return false;
    }
    let spend_key = PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32(*spend_pub),
    };
    let msg = claim_message(chain, one_time_address, claimant_pocket);
    Signature::from_bytes(claim_signature).is_some_and(|sig| spend_key.verify(msg.as_bytes(), &sig))
}

/// The one-time address for `(spend_pub, kdf)`.
pub fn one_time_address_for(spend_pub: &[u8; 32], kdf: &[u8; 32]) -> Address {
    one_time_address(spend_pub, kdf)
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns `(output, kdf, memo_key)` where `memo_key` is cryptographically independent of the
/// on-chain claim witness `kdf`.
pub fn derive_stealth_output_with_memo_key(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
    let mut ephemeral_secret = domain_hash("XCR.STEALTH.EPH_SK.V1", &[ephemeral_seed]).0;
    let ephemeral_pub = x25519_basepoint(&ephemeral_secret);
    let mut shared = x25519(&ephemeral_secret, &recipient.scan_pub);
    zeroize_bytes(&mut ephemeral_secret);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let mut kem_m = domain_hash("XCR.STEALTH.KEM_M.V1", &[ephemeral_seed]).0;
    let encapsulated = ML_KEM_768.encapsulate_internal(&recipient.scan_kem_ek, &kem_m);
    zeroize_bytes(&mut kem_m);
    let (mut kem_shared, kem_ciphertext) = encapsulated.ok()?;
    let kdf = stealth_kdf(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.spend_pub,
    );
    let memo_key = stealth_memo_key(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.spend_pub,
    );
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    Some((
        StealthOutput {
            ephemeral_pub,
            kem_ciphertext,
            view_tag: kdf.0[0],
            one_time_address: one_time_address(&recipient.spend_pub, &kdf.0),
        },
        kdf.0,
        memo_key,
    ))
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns it with the `kdf` witness. `None` if the recipient's ML-KEM or X25519 key is invalid.
pub fn derive_stealth_output(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32])> {
    derive_stealth_output_with_memo_key(recipient, ephemeral_seed).map(|(out, kdf, _)| (out, kdf))
}

/// Maximum UTF-8 byte length of an end-to-end encrypted stealth payment memo (`64` bytes).
pub const MAX_STEALTH_MEMO_BYTES: usize = 64;

/// Encrypts a short invoice/receipt memo (`<= 64` UTF-8 bytes) using the ephemeral X25519 stealth
/// shared `kdf` (`[ciphertext (1..=64B) || mac16 (16B)]`). Returns empty `Vec` if `memo` is empty.
pub fn encrypt_stealth_memo(kdf: &[u8; 32], memo: &str) -> Vec<u8> {
    let trimmed = memo.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut end = trimmed.len().min(MAX_STEALTH_MEMO_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let pt = &trimmed.as_bytes()[..end];
    if pt.is_empty() {
        return Vec::new();
    }
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[1u8]]).0;
    let mut ct = Vec::with_capacity(pt.len() + 16);
    for (i, &b) in pt.iter().enumerate() {
        let k = if i < 32 { ks0[i] } else { ks1[i - 32] };
        ct.push(b ^ k);
    }
    let mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[kdf, &ct]).0;
    ct.extend_from_slice(&mac[..16]);
    ct
}

/// Authenticates and decrypts an end-to-end encrypted stealth payment memo using `kdf`.
pub fn decrypt_stealth_memo(kdf: &[u8; 32], sealed: &[u8]) -> Option<String> {
    if sealed.len() < 17 || sealed.len() > MAX_STEALTH_MEMO_BYTES + 16 {
        return None;
    }
    let ct_len = sealed.len() - 16;
    let ct = &sealed[..ct_len];
    let tag = &sealed[ct_len..];
    let expected_mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[kdf, ct]).0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        return None;
    }
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[1u8]]).0;
    let mut pt = Vec::with_capacity(ct_len);
    for (i, &b) in ct.iter().enumerate() {
        let k = if i < 32 { ks0[i] } else { ks1[i - 32] };
        pt.push(b ^ k);
    }
    String::from_utf8(pt).ok()
}
