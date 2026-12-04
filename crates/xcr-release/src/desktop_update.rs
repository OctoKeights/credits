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

//! Cryptographically Signed **Desktop Auto-Update Manifest (`XCR_UPDATE_V1`)**.
//!
//! Protects self-custody desktop users against server, CDN, or repository compromise:
//! 1. **Offline Curve25519 Schnorr Signature (`XCR.DESKTOP.UPDATE_MANIFEST.V1`):** Every update
//!    manifest is signed by an offline release keypair and verified against a hardcoded 32-byte
//!    `EdwardsPoint` public key compiled directly inside `xcr-desktop`.
//! 2. **End-to-End SHA-256 Binary Verification:** Downloaded `.exe` / binary bytes must match the
//!    signed `sha256_hex` (constant-time `ct_eq_slice`) before replacing the installed executable.
//! 3. **Protocol info (`XCR.DESKTOP.UPDATE_MANIFEST.V2`):** A release can say which protocol
//!    version it implements and the epoch by which it is required. These ride on extra lines with
//!    their own signature (`schnorr_sig_v2`) over every field, so the V1 lines and V1 signature
//!    stay exactly as they were. Apps built before V2 skip lines they don't know, so they still
//!    parse, verify and install new releases.
//! 4. **Quantum-safe signature (`XCR.DESKTOP.UPDATE_MANIFEST.V3`):** Every release also carries
//!    a signature under the pinned quantum-safe release key (`hybrid_sig_v3`), over every field
//!    and the key's commitment (`hybrid_commitment_v3`). The key is either one
//!    `HybridSchnorr25519MlDsa65` key or a `k`-of-`n` policy of such keys
//!    ([`crate::ReleaseAuthority`]). This signature is **required**: a manifest without it, or
//!    with one under any other key, is refused, so breaking the classical key alone is not enough
//!    to push an update. Apps built before V3 skip the two extra lines and keep working.

use xcr_crypto::{
    EdwardsPoint, Keypair, MAX_MULTISIG_SIGNATURE_BYTES, Scalar, Signature, SignatureScheme,
    ct_eq_slice, domain_hash, schnorr_sign, sha256,
};
use xcr_types::Hash32;

use crate::release_authority::ReleaseAuthority;

pub const UPDATE_MANIFEST_FORMAT: &str = "XCR_UPDATE_V1";

/// Protocol version assumed for a manifest that carries no V2 fields.
pub const DEFAULT_PROTOCOL_VERSION: u16 = 1;

const DOMAIN_V1: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V1";
const DOMAIN_V2: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V2";
const DOMAIN_V3: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V3";

/// Derives the deterministic Curve25519 release-signing `(Scalar, pubkey_bytes32)` from a 32-byte seed.
pub fn derive_release_signing_keypair(master_seed: &[u8; 32]) -> (Scalar, [u8; 32]) {
    let secret = Scalar::hash_from_parts("XCR.RELEASE.SIGNING_KEY.V1", &[master_seed]);
    let pub_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
    (secret, pub_bytes)
}

/// Derives the deterministic post-quantum `HybridSchnorr25519MlDsa65` release-signing keypair
/// and 32-byte key-bundle commitment from a 32-byte seed (`docs/QUANTUM_READINESS.md` item 15).
pub fn derive_hybrid_release_keypair(master_seed: &[u8; 32]) -> (Keypair, [u8; 32]) {
    let sub_seed = domain_hash("XCR.RELEASE.HYBRID_KEY.V1", &[master_seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, sub_seed);
    let commitment = kp.public_key().merkle_root.0;
    (kp, commitment)
}

/// The protocol a release implements and when it must be installed by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseProtocol {
    pub protocol_version: u16,
    pub required_by_epoch: Option<u64>,
}

impl Default for ReleaseProtocol {
    fn default() -> Self {
        Self {
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            required_by_epoch: None,
        }
    }
}

/// Signed release metadata fetched by `xcr-desktop` during background update checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopUpdateManifest {
    pub version: String,
    pub build_number: u64,
    pub windows_x86_64_url: String,
    pub windows_x86_64_sha256: [u8; 32],
    pub notes: String,
    /// V1 signature over the five fields above.
    pub schnorr_sig: [u8; 64],
    /// Protocol version this release implements ([`DEFAULT_PROTOCOL_VERSION`] for V1-only manifests).
    pub protocol_version: u16,
    /// Epoch by which this release must be installed, if any.
    pub required_by_epoch: Option<u64>,
    /// V2 signature over every field. Must be present whenever the protocol fields say anything.
    pub schnorr_sig_v2: Option<[u8; 64]>,
    /// Commitment of the quantum-safe release key that signed `hybrid_sig_v3`. `None` only while
    /// a manifest is still being signed; such a manifest never verifies.
    pub hybrid_commitment_v3: Option<[u8; 32]>,
    /// V3 signature under the quantum-safe release key, carrying its own key material: one
    /// hybrid signature with its key bundle, or a `k`-of-`n` multisig signature.
    pub hybrid_sig_v3: Option<Vec<u8>>,
    /// Optional signed macOS Apple Silicon (`aarch64-apple-darwin`) `(https_url, sha256)`.
    pub macos_aarch64: Option<(String, [u8; 32])>,
    /// Optional signed macOS Intel (`x86_64-apple-darwin`) `(https_url, sha256)`.
    pub macos_x86_64: Option<(String, [u8; 32])>,
    /// Optional signed Linux x86-64 (`x86_64-unknown-linux-gnu`) `(https_url, sha256)`.
    pub linux_x86_64: Option<(String, [u8; 32])>,
}

impl DesktopUpdateManifest {
    /// Formats the canonical artifact version string (`<major>.<minor>.<build>.<sha>`, e.g. `0.4.113.fe2b71f`),
    /// returning `self.version` directly when it already carries build/SHA metadata or appending `.build_number` for legacy manifests.
    pub fn display_version(&self) -> String {
        if self.version.split('.').count() >= 4 || self.version.contains('+') {
            self.version.clone()
        } else {
            format!("{}.{}", self.version, self.build_number)
        }
    }

    /// Computes the domain-separated 32-byte message bound into `schnorr_sig` (V1 fields only).
    pub fn signing_digest(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
    ) -> Hash32 {
        domain_hash(
            DOMAIN_V1,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
            ],
        )
    }

    /// Computes the domain-separated 32-byte message bound into `schnorr_sig_v2` (every field).
    pub fn signing_digest_v2(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
        protocol: ReleaseProtocol,
    ) -> Hash32 {
        // Tag byte so "no required epoch" and "required by epoch 0" never hash the same.
        let mut epoch = [0u8; 9];
        if let Some(e) = protocol.required_by_epoch {
            epoch[0] = 1;
            epoch[1..].copy_from_slice(&e.to_le_bytes());
        }
        domain_hash(
            DOMAIN_V2,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
                &protocol.protocol_version.to_le_bytes(),
                &epoch,
            ],
        )
    }

    /// Computes the domain-separated 32-byte message bound into `hybrid_sig_v3` (every V1/V2 field
    /// plus `hybrid_commitment`).
    pub fn signing_digest_v3(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
        protocol: ReleaseProtocol,
        hybrid_commitment: &[u8; 32],
    ) -> Hash32 {
        let mut epoch = [0u8; 9];
        if let Some(e) = protocol.required_by_epoch {
            epoch[0] = 1;
            epoch[1..].copy_from_slice(&e.to_le_bytes());
        }
        domain_hash(
            DOMAIN_V3,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
                &protocol.protocol_version.to_le_bytes(),
                &epoch,
                hybrid_commitment,
            ],
        )
    }

    /// The protocol fields of this manifest.
    pub fn protocol(&self) -> ReleaseProtocol {
        ReleaseProtocol {
            protocol_version: self.protocol_version,
            required_by_epoch: self.required_by_epoch,
        }
    }

    /// Signs a new `DesktopUpdateManifest` for `binary_bytes` using `master_seed`, with the
    /// default protocol fields (protocol version 1, no required epoch).
    pub fn sign_for_binary(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
    ) -> (Self, ReleaseAuthority) {
        Self::sign_for_binary_with_protocol(
            master_seed,
            version,
            build_number,
            windows_x86_64_url,
            notes,
            binary_bytes,
            ReleaseProtocol::default(),
        )
    }

    /// Signs a complete `DesktopUpdateManifest` for `binary_bytes` as the single signer holding
    /// `master_seed`: the V1 and V2 classical signatures and the V3 quantum-safe one. Returns the
    /// manifest and the authority it verifies under.
    pub fn sign_for_binary_with_protocol(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
        protocol: ReleaseProtocol,
    ) -> (Self, ReleaseAuthority) {
        let (mut manifest, _) = Self::sign_classical_for_binary(
            master_seed,
            version,
            build_number,
            windows_x86_64_url,
            notes,
            binary_bytes,
            protocol,
        );
        manifest.attach_v3_hybrid(master_seed);
        (manifest, ReleaseAuthority::single_signer(master_seed))
    }

    /// The first step of a `k`-of-`n` release: builds the manifest with its V1 and V2 classical
    /// signatures and no V3 signature yet, returning it with the classical public key. It
    /// verifies only after the policy's members sign [`Self::authority_signing_digest`] and the
    /// combined signature is attached with [`Self::attach_authority_signature`].
    pub fn sign_classical_for_binary(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
        protocol: ReleaseProtocol,
    ) -> (Self, [u8; 32]) {
        let version = version.into();
        let windows_x86_64_url = windows_x86_64_url.into();
        let notes = notes.into();
        let windows_x86_64_sha256 = sha256(binary_bytes);
        let (secret, pub_bytes) = derive_release_signing_keypair(master_seed);
        let digest = Self::signing_digest(
            &version,
            build_number,
            &windows_x86_64_url,
            &windows_x86_64_sha256,
            &notes,
        );
        let schnorr_sig = schnorr_sign(&secret, &pub_bytes, digest.as_bytes());
        let digest_v2 = Self::signing_digest_v2(
            &version,
            build_number,
            &windows_x86_64_url,
            &windows_x86_64_sha256,
            &notes,
            protocol,
        );
        let schnorr_sig_v2 = schnorr_sign(&secret, &pub_bytes, digest_v2.as_bytes());
        (
            Self {
                version,
                build_number,
                windows_x86_64_url,
                windows_x86_64_sha256,
                notes,
                schnorr_sig,
                protocol_version: protocol.protocol_version,
                required_by_epoch: protocol.required_by_epoch,
                schnorr_sig_v2: Some(schnorr_sig_v2),
                hybrid_commitment_v3: None,
                hybrid_sig_v3: None,
                macos_aarch64: None,
                macos_x86_64: None,
                linux_x86_64: None,
            },
            pub_bytes,
        )
    }

    #[inline]
    pub const fn has_multi_os_artifacts(&self) -> bool {
        self.macos_aarch64.is_some() || self.macos_x86_64.is_some() || self.linux_x86_64.is_some()
    }

    fn multi_os_extension_digest(&self) -> Hash32 {
        let encode_opt = |opt: &Option<(String, [u8; 32])>| -> Vec<u8> {
            match opt {
                None => vec![0u8],
                Some((u, h)) => {
                    let mut v = Vec::with_capacity(1 + 4 + u.len() + 32);
                    v.push(1u8);
                    v.extend_from_slice(&(u.len() as u32).to_le_bytes());
                    v.extend_from_slice(u.as_bytes());
                    v.extend_from_slice(h);
                    v
                }
            }
        };
        let ma = encode_opt(&self.macos_aarch64);
        let mx = encode_opt(&self.macos_x86_64);
        let lx = encode_opt(&self.linux_x86_64);
        domain_hash("XCR.DESKTOP.UPDATE_MANIFEST.MULTI_OS.V1", &[&ma, &mx, &lx])
    }

    fn effective_digest_v2(&self) -> Hash32 {
        let base = Self::signing_digest_v2(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
            self.protocol(),
        );
        if self.has_multi_os_artifacts() {
            let ext = self.multi_os_extension_digest();
            domain_hash(
                "XCR.DESKTOP.UPDATE_MANIFEST.V2.MULTI",
                &[base.as_bytes(), ext.as_bytes()],
            )
        } else {
            base
        }
    }

    fn effective_digest_v3(&self, hybrid_commitment: &[u8; 32]) -> Hash32 {
        let base = Self::signing_digest_v3(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
            self.protocol(),
            hybrid_commitment,
        );
        if self.has_multi_os_artifacts() {
            let ext = self.multi_os_extension_digest();
            domain_hash(
                "XCR.DESKTOP.UPDATE_MANIFEST.V3.MULTI",
                &[base.as_bytes(), ext.as_bytes()],
            )
        } else {
            base
        }
    }

    /// Re-signs V2 and V3 as the single signer holding `master_seed`, after attaching macOS or
    /// Linux artifacts.
    pub fn resign_multi_os(&mut self, master_seed: &[u8; 32]) {
        self.resign_classical(master_seed);
        self.attach_v3_hybrid(master_seed);
    }

    /// Re-signs V2 after attaching macOS or Linux artifacts and drops the V3 signature, which no
    /// longer covers the manifest. A `k`-of-`n` policy then signs the new
    /// [`Self::authority_signing_digest`].
    pub fn resign_classical(&mut self, master_seed: &[u8; 32]) {
        let (secret, pub_bytes) = derive_release_signing_keypair(master_seed);
        let d2 = self.effective_digest_v2();
        self.schnorr_sig_v2 = Some(schnorr_sign(&secret, &pub_bytes, d2.as_bytes()));
        self.hybrid_commitment_v3 = None;
        self.hybrid_sig_v3 = None;
    }

    /// Returns `(https_url, sha256)` for `(os, arch)` (`("windows","x86_64")`, `("macos","aarch64")`,
    /// `("macos","x86_64")`, or `("linux","x86_64")`).
    pub fn artifact_for_os_arch(&self, os: &str, arch: &str) -> Option<(&str, &[u8; 32])> {
        match (os, arch) {
            ("windows", "x86_64") => Some((&self.windows_x86_64_url, &self.windows_x86_64_sha256)),
            ("macos", "aarch64") => self.macos_aarch64.as_ref().map(|(u, h)| (u.as_str(), h)),
            ("macos", "x86_64") => self.macos_x86_64.as_ref().map(|(u, h)| (u.as_str(), h)),
            ("linux", "x86_64") => self.linux_x86_64.as_ref().map(|(u, h)| (u.as_str(), h)),
            _ => None,
        }
    }

    /// Verifies the manifest under `authority` AND the SHA-256 digest of `downloaded_bytes` for
    /// `(os, arch)`.
    pub fn verify_downloaded_binary_for_os_arch(
        &self,
        os: &str,
        arch: &str,
        authority: &ReleaseAuthority,
        downloaded_bytes: &[u8],
    ) -> bool {
        if !self.verify(authority) {
            return false;
        }
        let Some((url, expected_sha)) = self.artifact_for_os_arch(os, arch) else {
            return false;
        };
        if !url.starts_with("https://") {
            return false;
        }
        let actual_hash = sha256(downloaded_bytes);
        ct_eq_slice(&actual_hash, expected_sha)
    }

    /// Signs V3 as the single signer holding `hybrid_seed`, returning that signer's key
    /// commitment. `hybrid_seed` may differ from the seed behind the classical signatures.
    pub fn attach_v3_hybrid(&mut self, hybrid_seed: &[u8; 32]) -> [u8; 32] {
        let (mut kp, commitment) = derive_hybrid_release_keypair(hybrid_seed);
        let digest_v3 = self.effective_digest_v3(&commitment);
        let sig = kp
            .sign_publishing_key_bundle(digest_v3.as_bytes())
            .expect("hybrid release keypair publishes bundle");
        self.hybrid_commitment_v3 = Some(commitment);
        self.hybrid_sig_v3 = Some(sig.to_bytes());
        commitment
    }

    /// The message the quantum-safe release key signs: every field of the manifest, bound to
    /// that key's commitment. Each member of a `k`-of-`n` policy signs this with
    /// `MultisigPolicy::sign_share`.
    pub fn authority_signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        self.effective_digest_v3(authority.commitment())
    }

    /// Attaches a finished quantum-safe signature (for a `k`-of-`n` policy, the combined one).
    /// Returns `false` and changes nothing unless the manifest then verifies under `authority`.
    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        let mut signed = self.clone();
        signed.hybrid_commitment_v3 = Some(*authority.commitment());
        signed.hybrid_sig_v3 = Some(signature.to_bytes());
        if !signed.verify(authority) {
            return false;
        }
        *self = signed;
        true
    }

    fn urls_are_https(&self) -> bool {
        self.windows_x86_64_url.starts_with("https://")
            && [&self.macos_aarch64, &self.macos_x86_64, &self.linux_x86_64]
                .into_iter()
                .flatten()
                .all(|(u, _)| u.starts_with("https://"))
    }

    /// Checks the V3 signature: it must be present, name `authority`'s quantum-safe key, and
    /// verify under it.
    fn verify_authority_signature(&self, authority: &ReleaseAuthority) -> bool {
        let (Some(comm), Some(sig_bytes)) = (&self.hybrid_commitment_v3, &self.hybrid_sig_v3)
        else {
            return false;
        };
        if !ct_eq_slice(comm, authority.commitment()) {
            return false;
        }
        let digest_v3 = self.authority_signing_digest(authority);
        authority.verify_quantum_safe(digest_v3.as_bytes(), sig_bytes)
    }

    /// Checks the classical V1 signature and, when present, the V2 one. Without a V2 signature
    /// the protocol fields must be the defaults, so they can't be set unsigned.
    fn verify_classical_signatures(&self, authority: &ReleaseAuthority) -> bool {
        let digest = Self::signing_digest(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
        );
        if !authority.verify_classical(digest.as_bytes(), &self.schnorr_sig) {
            return false;
        }
        match &self.schnorr_sig_v2 {
            Some(sig_v2) => {
                authority.verify_classical(self.effective_digest_v2().as_bytes(), sig_v2)
            }
            None => self.protocol() == ReleaseProtocol::default() && !self.has_multi_os_artifacts(),
        }
    }

    /// Verifies the manifest under `authority`. All of these must hold:
    ///
    /// - the V1 classical signature is valid, and so is the V2 one when present;
    /// - the V3 quantum-safe signature is present, names `authority`'s key and is valid;
    /// - every download URL is `https`.
    ///
    /// There is no way to verify a manifest against the classical key alone.
    pub fn verify(&self, authority: &ReleaseAuthority) -> bool {
        !self.version.is_empty()
            && self.urls_are_https()
            && self.verify_classical_signatures(authority)
            && self.verify_authority_signature(authority)
    }

    /// Verifies the manifest under `authority` AND the SHA-256 digest of the Windows binary
    /// `downloaded_bytes`.
    pub fn verify_downloaded_binary(
        &self,
        authority: &ReleaseAuthority,
        downloaded_bytes: &[u8],
    ) -> bool {
        if !self.verify(authority) {
            return false;
        }
        let actual_hash = sha256(downloaded_bytes);
        ct_eq_slice(&actual_hash, &self.windows_x86_64_sha256)
    }

    /// Encodes the signed manifest as deterministic line-oriented UTF-8 text.
    ///
    /// The V1 lines come first and are byte-for-byte what V1 writers produced. The V2 lines follow
    /// only when there is a V2 signature to cover them.
    pub fn to_manifest_text(&self) -> String {
        let sha_hex = Hash32(self.windows_x86_64_sha256).to_hex();
        let sig_lo = Hash32::from_bytes(self.schnorr_sig[..32].try_into().unwrap()).to_hex();
        let sig_hi = Hash32::from_bytes(self.schnorr_sig[32..].try_into().unwrap()).to_hex();
        let clean_notes = self.notes.replace(['\r', '\n'], " ");
        let mut text = format!(
            "format={UPDATE_MANIFEST_FORMAT}\nversion={}\nbuild_number={}\nwindows_x86_64_url={}\nwindows_x86_64_sha256={sha_hex}\nwindows_x86_64_sig={sig_lo}{sig_hi}\nnotes={clean_notes}\n",
            self.version, self.build_number, self.windows_x86_64_url
        );
        if let Some(sig_v2) = &self.schnorr_sig_v2 {
            text.push_str(&format!("protocol_version={}\n", self.protocol_version));
            if let Some(epoch) = self.required_by_epoch {
                text.push_str(&format!("required_by_epoch={epoch}\n"));
            }
            text.push_str("schnorr_sig_v2=");
            xcr_codec::hex::hex_encode_into(&mut text, sig_v2);
            text.push('\n');
        }
        if let Some((u, h)) = &self.macos_aarch64 {
            text.push_str(&format!(
                "macos_aarch64_url={u}\nmacos_aarch64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let Some((u, h)) = &self.macos_x86_64 {
            text.push_str(&format!(
                "macos_x86_64_url={u}\nmacos_x86_64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let Some((u, h)) = &self.linux_x86_64 {
            text.push_str(&format!(
                "linux_x86_64_url={u}\nlinux_x86_64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let (Some(comm_v3), Some(sig_v3)) = (&self.hybrid_commitment_v3, &self.hybrid_sig_v3) {
            text.push_str("hybrid_commitment_v3=");
            xcr_codec::hex::hex_encode_into(&mut text, comm_v3);
            text.push('\n');
            text.push_str("hybrid_sig_v3=");
            xcr_codec::hex::hex_encode_into(&mut text, sig_v3);
            text.push('\n');
        }
        text
    }

    /// Parses a `DesktopUpdateManifest` from UTF-8 manifest text (does not verify signatures yet).
    ///
    /// Rejects a manifest that has any V2 line but no `schnorr_sig_v2` or no `protocol_version`,
    /// or a partial/malformed V3 hybrid block. Unknown lines are skipped, as V1 parsers do.
    pub fn from_manifest_text(text: &str) -> Option<Self> {
        let mut fmt_ok = false;
        let mut version = String::new();
        let mut build_number = None;
        let mut url = String::new();
        let mut sha_bytes = None;
        let mut sig_bytes = None;
        let mut notes = String::new();
        let mut protocol_version = None;
        let mut required_by_epoch = None;
        let mut sig_v2 = None;
        let mut hybrid_commitment_v3 = None;
        let mut hybrid_sig_v3 = None;
        let mut macos_aarch64_url = None;
        let mut macos_aarch64_sha = None;
        let mut macos_x86_64_url = None;
        let mut macos_x86_64_sha = None;
        let mut linux_x86_64_url = None;
        let mut linux_x86_64_sha = None;

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(v) = line.strip_prefix("format=") {
                fmt_ok = v.trim() == UPDATE_MANIFEST_FORMAT;
            } else if let Some(v) = line.strip_prefix("version=") {
                version = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("build_number=") {
                build_number = v.trim().parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("windows_x86_64_url=") {
                url = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("windows_x86_64_sha256=") {
                sha_bytes = decode_hex_32(v.trim());
            } else if let Some(v) = line.strip_prefix("windows_x86_64_sig=") {
                sig_bytes = decode_hex_64(v.trim());
            } else if let Some(v) = line.strip_prefix("notes=") {
                notes = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("protocol_version=") {
                protocol_version = Some(v.trim().parse::<u16>().ok()?);
            } else if let Some(v) = line.strip_prefix("required_by_epoch=") {
                required_by_epoch = Some(v.trim().parse::<u64>().ok()?);
            } else if let Some(v) = line.strip_prefix("schnorr_sig_v2=") {
                sig_v2 = Some(decode_hex_64(v.trim())?);
            } else if let Some(v) = line.strip_prefix("macos_aarch64_url=") {
                macos_aarch64_url = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("macos_aarch64_sha256=") {
                macos_aarch64_sha = Some(decode_hex_32(v.trim())?);
            } else if let Some(v) = line.strip_prefix("macos_x86_64_url=") {
                macos_x86_64_url = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("macos_x86_64_sha256=") {
                macos_x86_64_sha = Some(decode_hex_32(v.trim())?);
            } else if let Some(v) = line.strip_prefix("linux_x86_64_url=") {
                linux_x86_64_url = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("linux_x86_64_sha256=") {
                linux_x86_64_sha = Some(decode_hex_32(v.trim())?);
            } else if let Some(v) = line.strip_prefix("hybrid_commitment_v3=") {
                hybrid_commitment_v3 = Some(decode_hex_32(v.trim())?);
            } else if let Some(v) = line.strip_prefix("hybrid_sig_v3=") {
                let raw = xcr_codec::hex::hex_decode(v.trim())?;
                let quantum_safe = raw
                    .first()
                    .and_then(|b| SignatureScheme::from_u8(*b))
                    .is_some_and(SignatureScheme::is_quantum_safe_account);
                if !quantum_safe || raw.len() > MAX_MULTISIG_SIGNATURE_BYTES {
                    return None;
                }
                hybrid_sig_v3 = Some(raw);
            }
        }

        if !fmt_ok || version.is_empty() || url.is_empty() {
            return None;
        }
        if macos_aarch64_url.is_some() != macos_aarch64_sha.is_some()
            || macos_x86_64_url.is_some() != macos_x86_64_sha.is_some()
            || linux_x86_64_url.is_some() != linux_x86_64_sha.is_some()
        {
            return None;
        }
        let macos_aarch64 = macos_aarch64_url.zip(macos_aarch64_sha);
        let macos_x86_64 = macos_x86_64_url.zip(macos_x86_64_sha);
        let linux_x86_64 = linux_x86_64_url.zip(linux_x86_64_sha);
        let has_multi = macos_aarch64.is_some() || macos_x86_64.is_some() || linux_x86_64.is_some();
        let has_v2 = protocol_version.is_some()
            || required_by_epoch.is_some()
            || sig_v2.is_some()
            || has_multi;
        if has_v2 && (sig_v2.is_none() || protocol_version.is_none()) {
            return None;
        }
        if hybrid_commitment_v3.is_some() != hybrid_sig_v3.is_some() {
            return None;
        }
        Some(Self {
            version,
            build_number: build_number?,
            windows_x86_64_url: url,
            windows_x86_64_sha256: sha_bytes?,
            notes,
            schnorr_sig: sig_bytes?,
            protocol_version: protocol_version.unwrap_or(DEFAULT_PROTOCOL_VERSION),
            required_by_epoch,
            schnorr_sig_v2: sig_v2,
            hybrid_commitment_v3,
            hybrid_sig_v3,
            macos_aarch64,
            macos_x86_64,
            linux_x86_64,
        })
    }
}

pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    xcr_codec::hex::hex_decode_array::<32>(hex)
}

pub fn decode_hex_64(hex: &str) -> Option<[u8; 64]> {
    xcr_codec::hex::hex_decode_array::<64>(hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{MultisigPolicy, schnorr_verify};

    const SEED: [u8; 32] = [0x3c; 32];
    const FAKE_EXE: &[u8] = b"MZ\x90\x00-credits-desktop-release-binary-payload";
    const URL: &str = "https://github.com/xcr-org/xcr-credits/releases/download/v0.4.0-testnet/xcr-desktop-windows-x86_64.exe";

    fn sign_v2(protocol: ReleaseProtocol) -> (DesktopUpdateManifest, ReleaseAuthority) {
        DesktopUpdateManifest::sign_for_binary_with_protocol(
            &SEED,
            "0.4.120.abc1234",
            120,
            URL,
            "Protocol upgrade",
            FAKE_EXE,
            protocol,
        )
    }

    fn drop_lines(text: &str, prefixes: &[&str]) -> String {
        text.lines()
            .filter(|l| !prefixes.iter().any(|p| l.starts_with(p)))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    /// The manifest text as V1 writers produced it, copied from the pre-V2 `to_manifest_text`.
    fn v1_writer_text(m: &DesktopUpdateManifest) -> String {
        let sha_hex = Hash32(m.windows_x86_64_sha256).to_hex();
        let sig_lo = Hash32::from_bytes(m.schnorr_sig[..32].try_into().unwrap()).to_hex();
        let sig_hi = Hash32::from_bytes(m.schnorr_sig[32..].try_into().unwrap()).to_hex();
        let clean_notes = m.notes.replace(['\r', '\n'], " ");
        format!(
            "format={UPDATE_MANIFEST_FORMAT}\nversion={}\nbuild_number={}\nwindows_x86_64_url={}\nwindows_x86_64_sha256={sha_hex}\nwindows_x86_64_sig={sig_lo}{sig_hi}\nnotes={clean_notes}\n",
            m.version, m.build_number, m.windows_x86_64_url
        )
    }

    /// What an installed (pre-V2) app does with manifest text: a copy of the V1 parser and V1
    /// `verify_signature`, which together decide whether the old updater accepts a release.
    fn v1_app_accepts(text: &str, pk: &[u8; 32]) -> bool {
        let mut fmt_ok = false;
        let mut version = String::new();
        let mut build_number = None;
        let mut url = String::new();
        let mut sha_bytes = None;
        let mut sig_bytes = None;
        let mut notes = String::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(v) = line.strip_prefix("format=") {
                fmt_ok = v.trim() == UPDATE_MANIFEST_FORMAT;
            } else if let Some(v) = line.strip_prefix("version=") {
                version = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("build_number=") {
                build_number = v.trim().parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("windows_x86_64_url=") {
                url = v.trim().to_owned();
            } else if let Some(v) = line.strip_prefix("windows_x86_64_sha256=") {
                sha_bytes = decode_hex_32(v.trim());
            } else if let Some(v) = line.strip_prefix("windows_x86_64_sig=") {
                sig_bytes = decode_hex_64(v.trim());
            } else if let Some(v) = line.strip_prefix("notes=") {
                notes = v.trim().to_owned();
            }
        }
        if !fmt_ok || version.is_empty() || url.is_empty() {
            return false;
        }
        let (Some(build_number), Some(sha), Some(sig)) = (build_number, sha_bytes, sig_bytes)
        else {
            return false;
        };
        if !url.starts_with("https://") {
            return false;
        }
        let digest =
            DesktopUpdateManifest::signing_digest(&version, build_number, &url, &sha, &notes);
        schnorr_verify(pk, digest.as_bytes(), &sig)
    }

    #[test]
    fn signed_desktop_update_manifest_roundtrips_and_rejects_any_tampering() {
        let (manifest, authority) = DesktopUpdateManifest::sign_for_binary(
            &SEED,
            "0.4.113.fe2b71f",
            113,
            URL,
            "Safety Vault & Auto-Updater",
            FAKE_EXE,
        );
        assert_eq!(manifest.display_version(), "0.4.113.fe2b71f");
        assert_eq!(manifest.protocol(), ReleaseProtocol::default());

        let text = manifest.to_manifest_text();
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse manifest");
        assert_eq!(parsed, manifest);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));

        // 1. Tampered binary byte must be rejected:
        let mut corrupted_exe = FAKE_EXE.to_vec();
        corrupted_exe[10] ^= 0x01;
        assert!(!parsed.verify_downloaded_binary(&authority, &corrupted_exe));

        // 2. Wrong/attacker signing key must be rejected:
        assert!(!parsed.verify(&ReleaseAuthority::single_signer(&[0x99; 32])));

        // 3. Tampered URL in manifest must fail verification:
        let mut hijacked = parsed.clone();
        hijacked.windows_x86_64_url = String::from("https://evil.example/malware.exe");
        assert!(!hijacked.verify(&authority));
    }

    #[test]
    fn v2_manifest_roundtrips_and_verifies() {
        let protocol = ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        };
        let (manifest, authority) = sign_v2(protocol);
        let text = manifest.to_manifest_text();
        assert!(text.starts_with("format=XCR_UPDATE_V1\n"));
        assert!(text.contains("\nprotocol_version=2\n"));
        assert!(text.contains("\nrequired_by_epoch=4321\n"));
        assert!(text.contains("\nschnorr_sig_v2="));
        // The V1 block is exactly what a V1 writer would have produced.
        assert!(text.starts_with(&v1_writer_text(&manifest)));

        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse v2");
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.protocol(), protocol);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));

        // No required epoch: the line is left out and the manifest still round-trips.
        let (plain, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 3,
            required_by_epoch: None,
        });
        let text = plain.to_manifest_text();
        assert!(!text.contains("required_by_epoch="));
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse v2");
        assert_eq!(parsed, plain);
        assert!(parsed.verify(&authority));
    }

    #[test]
    fn tampered_protocol_fields_fail_verification() {
        let (manifest, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        });

        let mut m = manifest.clone();
        m.protocol_version = 3;
        assert!(!m.verify(&authority));

        let mut m = manifest.clone();
        m.required_by_epoch = Some(4_322);
        assert!(!m.verify(&authority));

        let mut m = manifest.clone();
        m.required_by_epoch = None;
        assert!(!m.verify(&authority));

        let mut m = manifest.clone();
        m.required_by_epoch = Some(0);
        assert!(!m.verify(&authority));

        // Same tampering, done to the text an attacker would actually serve.
        let text = manifest.to_manifest_text();
        for forged in [
            text.replace("protocol_version=2", "protocol_version=1"),
            text.replace("required_by_epoch=4321", "required_by_epoch=999999"),
            drop_lines(&text, &["required_by_epoch="]),
        ] {
            let parsed = DesktopUpdateManifest::from_manifest_text(&forged).expect("still parses");
            assert!(!parsed.verify(&authority));
        }

        // Signing for "no epoch" must not verify as "epoch 0", and the other way round.
        let (no_epoch, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: None,
        });
        let mut m = no_epoch;
        m.required_by_epoch = Some(0);
        assert!(!m.verify(&authority));
    }

    /// The downgrade the quantum-safe signature exists to stop: someone who can forge the
    /// classical signatures (here, by holding the classical key) serves a manifest without V3.
    #[test]
    fn a_manifest_without_the_quantum_safe_signature_is_refused() {
        let (manifest, authority) = sign_v2(ReleaseProtocol::default());

        // Exactly what a V1-only publisher wrote, with a valid V1 signature.
        let v1_text = v1_writer_text(&manifest);
        let v1_only = DesktopUpdateManifest::from_manifest_text(&v1_text).expect("parse v1");
        assert!(v1_app_accepts(&v1_text, authority.classical_pubkey()));
        assert!(!v1_only.verify(&authority));
        assert!(!v1_only.verify_downloaded_binary(&authority, FAKE_EXE));
        assert!(
            !v1_only
                .verify_downloaded_binary_for_os_arch("windows", "x86_64", &authority, FAKE_EXE)
        );

        // V1 and V2 both valid, V3 lines stripped.
        let stripped = drop_lines(
            &manifest.to_manifest_text(),
            &["hybrid_commitment_v3=", "hybrid_sig_v3="],
        );
        let v2_only = DesktopUpdateManifest::from_manifest_text(&stripped).expect("parse v2");
        assert!(!v2_only.verify(&authority));

        // A malicious binary signed with the real classical key and the attacker's own
        // quantum-safe key, naming either key's commitment.
        let malware: &[u8] = b"MZ\x90\x00-not-the-real-release";
        let (mut forged, _) = DesktopUpdateManifest::sign_classical_for_binary(
            &SEED,
            "0.4.121.bad0bad",
            121,
            URL,
            "Totally legitimate",
            malware,
            ReleaseProtocol::default(),
        );
        assert!(!forged.verify(&authority));
        forged.attach_v3_hybrid(&[0x99; 32]);
        assert!(!forged.verify(&authority));
        forged.hybrid_commitment_v3 = Some(*authority.commitment());
        assert!(!forged.verify(&authority));
        assert!(!forged.verify_downloaded_binary(&authority, malware));
    }

    #[test]
    fn v2_fields_without_v2_signature_are_rejected() {
        let (manifest, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        });
        let text = manifest.to_manifest_text();

        // Signature line stripped: the parser refuses the manifest outright.
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(&text, &["schnorr_sig_v2="]))
                .is_none()
        );
        // Protocol lines added to a V1-only manifest, unsigned: refused.
        let mut v1_plus = v1_writer_text(&manifest);
        v1_plus.push_str("required_by_epoch=10\n");
        assert!(DesktopUpdateManifest::from_manifest_text(&v1_plus).is_none());
        // A V2 signature with no protocol_version line: refused.
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(&text, &["protocol_version="]))
                .is_none()
        );
        // Malformed V2 values: refused rather than silently defaulted.
        for bad in [
            text.replace("protocol_version=2", "protocol_version=70000"),
            text.replace("required_by_epoch=4321", "required_by_epoch=soon"),
            text.replace("schnorr_sig_v2=", "schnorr_sig_v2=zz"),
        ] {
            assert!(DesktopUpdateManifest::from_manifest_text(&bad).is_none());
        }

        // The same rule holds on the struct: protocol fields set without a V2 signature fail.
        let mut m = manifest;
        m.schnorr_sig_v2 = None;
        assert!(!m.verify(&authority));
    }

    #[test]
    fn v2_manifest_is_accepted_by_v1_rules() {
        let (manifest, authority) = sign_v2(ReleaseProtocol {
            protocol_version: 2,
            required_by_epoch: Some(4_321),
        });
        let text = manifest.to_manifest_text();
        assert!(v1_app_accepts(&text, authority.classical_pubkey()));

        // Sanity: the copied V1 rules do reject a bad V1 signature.
        let (_, attacker_pk) = derive_release_signing_keypair(&[0x99; 32]);
        assert!(!v1_app_accepts(&text, &attacker_pk));
    }

    /// Flips one bit in the Schnorr half (`schnorr = true`) or the ML-DSA-65 half of an encoded
    /// single-signer hybrid signature (`[scheme][Schnorr 64][ML-DSA-65 3,309][flag][bundle]`).
    fn break_half(sig: &mut [u8], schnorr: bool) {
        sig[if schnorr { 1 + 33 } else { 1 + 64 + 7 }] ^= 1;
    }

    /// A desktop update needs the classical signature AND both halves of the V3 hybrid one.
    #[test]
    fn a_desktop_update_needs_the_classical_signature_and_both_hybrid_halves() {
        let (manifest, authority) = DesktopUpdateManifest::sign_for_binary(
            &SEED,
            "0.5.201.abcdef2",
            201,
            URL,
            "both halves",
            FAKE_EXE,
        );
        assert!(manifest.verify(&authority));
        for schnorr in [true, false] {
            let mut m = manifest.clone();
            break_half(m.hybrid_sig_v3.as_mut().unwrap(), schnorr);
            assert!(!m.verify(&authority), "hybrid schnorr broken: {schnorr}");
        }
        let mut m = manifest.clone();
        m.schnorr_sig[33] ^= 1;
        assert!(!m.verify(&authority), "classical broken");
    }

    #[test]
    fn v3_signature_covers_every_field_and_both_halves_must_hold() {
        let protocol = ReleaseProtocol {
            protocol_version: 3,
            required_by_epoch: Some(9_000),
        };
        let (mut manifest, authority) = DesktopUpdateManifest::sign_for_binary_with_protocol(
            &SEED,
            "0.5.200.abcdef1",
            200,
            URL,
            "Post-quantum hybrid release signing",
            FAKE_EXE,
            protocol,
        );
        manifest.linux_x86_64 = Some((
            "https://github.com/xcr-org/xcr-credits/releases/download/v0.5.0/xcr-desktop-linux"
                .to_owned(),
            sha256(b"linux build"),
        ));
        assert!(!manifest.verify(&authority));
        manifest.resign_multi_os(&SEED);

        let text = manifest.to_manifest_text();
        assert!(text.contains("\nhybrid_commitment_v3="));
        assert!(text.contains("\nhybrid_sig_v3="));
        assert!(v1_app_accepts(&text, authority.classical_pubkey()));

        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse v3 manifest");
        assert_eq!(parsed, manifest);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));
        assert!(parsed.verify_downloaded_binary_for_os_arch(
            "linux",
            "x86_64",
            &authority,
            b"linux build"
        ));
        assert!(
            !parsed.verify_downloaded_binary_for_os_arch("linux", "x86_64", &authority, FAKE_EXE)
        );

        // The right classical key with someone else's quantum-safe key, and the reverse.
        let other = ReleaseAuthority::single_signer(&[0x77; 32]);
        let mixed_a =
            ReleaseAuthority::new(*authority.classical_pubkey(), *other.quantum_safe_key())
                .unwrap();
        let mixed_b =
            ReleaseAuthority::new(*other.classical_pubkey(), *authority.quantum_safe_key())
                .unwrap();
        assert!(!parsed.verify(&mixed_a));
        assert!(!parsed.verify(&mixed_b));

        // Corrupting the Schnorr half, the ML-DSA-65 half or the key bundle must fail.
        for idx in [10usize, 500usize, 3_500usize] {
            let mut tampered = parsed.clone();
            tampered.hybrid_sig_v3.as_mut().unwrap()[idx] ^= 0x01;
            assert!(!tampered.verify(&authority));
        }

        // A V3-covered field changed after signing, with V1 and V2 re-signed by the classical key.
        let mut swapped = parsed.clone();
        swapped.linux_x86_64.as_mut().unwrap().1 = sha256(b"another linux build");
        let v3 = (swapped.hybrid_commitment_v3, swapped.hybrid_sig_v3.clone());
        swapped.resign_classical(&SEED);
        (swapped.hybrid_commitment_v3, swapped.hybrid_sig_v3) = v3;
        assert!(!swapped.verify(&authority));

        // Stripping one of the two V3 lines must be rejected by the parser:
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(&text, &["hybrid_sig_v3="]))
                .is_none()
        );
        assert!(
            DesktopUpdateManifest::from_manifest_text(&drop_lines(
                &text,
                &["hybrid_commitment_v3="]
            ))
            .is_none()
        );
        // A classical signature can't be passed off as the V3 one.
        let classical_as_v3 = text
            .lines()
            .map(|l| {
                if l.starts_with("hybrid_sig_v3=") {
                    format!("hybrid_sig_v3=00{}\n", "11".repeat(64))
                } else {
                    format!("{l}\n")
                }
            })
            .collect::<String>();
        assert!(DesktopUpdateManifest::from_manifest_text(&classical_as_v3).is_none());
    }

    #[test]
    fn a_threshold_release_needs_k_members_of_the_pinned_policy() {
        let member =
            |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
        let (mut a, mut b, mut c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let (manifest, classical_pk) = DesktopUpdateManifest::sign_classical_for_binary(
            &SEED,
            "0.6.0.1234567",
            300,
            URL,
            "Threshold-signed release",
            FAKE_EXE,
            ReleaseProtocol {
                protocol_version: 4,
                required_by_epoch: None,
            },
        );
        let authority = ReleaseAuthority::threshold(classical_pk, &policy).unwrap();
        assert!(!manifest.verify(&authority));

        let digest = manifest.authority_signing_digest(&authority);
        let share_a = policy.sign_share(&mut a, digest.as_bytes()).unwrap();
        let share_c = policy.sign_share(&mut c, digest.as_bytes()).unwrap();

        // One member is not enough, and one member's signature is not a policy signature.
        let mut one = manifest.clone();
        assert!(!one.attach_authority_signature(&authority, &share_a.1));
        assert_eq!(one, manifest);

        let combined = policy
            .combine(&[share_a, share_c], digest.as_bytes())
            .unwrap();
        let mut signed = manifest.clone();
        assert!(signed.attach_authority_signature(&authority, &combined));

        let text = signed.to_manifest_text();
        let parsed = DesktopUpdateManifest::from_manifest_text(&text).expect("parse threshold");
        assert_eq!(parsed, signed);
        assert!(parsed.verify(&authority));
        assert!(parsed.verify_downloaded_binary(&authority, FAKE_EXE));
        assert!(v1_app_accepts(&text, authority.classical_pubkey()));

        // The classical signer acting alone, even with a hybrid key of their own, is refused.
        assert!(!parsed.verify(&ReleaseAuthority::single_signer(&SEED)));
        let mut solo = manifest.clone();
        solo.attach_v3_hybrid(&SEED);
        assert!(!solo.verify(&authority));

        // Two members of a different policy are refused.
        let mut d = member(4);
        let other = MultisigPolicy::new(2, vec![b.public_key(), d.public_key()]).unwrap();
        let other_authority = ReleaseAuthority::threshold(classical_pk, &other).unwrap();
        let other_digest = manifest.authority_signing_digest(&other_authority);
        let other_sig = other
            .combine(
                &[
                    other.sign_share(&mut b, other_digest.as_bytes()).unwrap(),
                    other.sign_share(&mut d, other_digest.as_bytes()).unwrap(),
                ],
                other_digest.as_bytes(),
            )
            .unwrap();
        let mut wrong_policy = manifest.clone();
        assert!(!wrong_policy.attach_authority_signature(&authority, &other_sig));
        wrong_policy.hybrid_commitment_v3 = Some(*authority.commitment());
        wrong_policy.hybrid_sig_v3 = Some(other_sig.to_bytes());
        assert!(!wrong_policy.verify(&authority));
    }
}
