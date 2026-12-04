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

//! The signed list of a release's download archives (`XCR_ARCHIVES_V1`).
//!
//! The install scripts (`scripts/install.sh`, `scripts/install.ps1`,
//! `scripts/redeploy-testnet-node.sh`) download a release archive from GitHub. A `.sha256` file
//! next to it only catches a damaged download: whoever can change the release can change both.
//! This manifest names every archive of one release (its target, file name and SHA-256), the
//! release tag and the channel it is published on, and is signed by the release authority with
//! the same two signatures as a desktop update manifest ([`crate::DesktopUpdateManifest`]):
//!
//! 1. a classical Curve25519 Schnorr signature under the release key, and
//! 2. a quantum-safe signature under the pinned authority key: one `HybridSchnorr25519MlDsa65`
//!    key or a `k`-of-`n` policy of such keys ([`ReleaseAuthority`]), over every field and the
//!    authority's key commitment.
//!
//! Both are required. `xcr-cli release-archives-sign` makes one on the machine that holds the
//! release keys (with `release-cosign` and `release-combine` for a `k`-of-`n` policy), and the
//! small `xcr-release-verify` program checks one before an installer unpacks anything.
//!
//! The text form is canonical: [`ReleaseArchiveManifest::from_manifest_text`] accepts only the
//! exact text [`ReleaseArchiveManifest::to_manifest_text`] writes, so there is one spelling of
//! every manifest and nothing unsigned can ride along.

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{
    MAX_MULTISIG_SIGNATURE_BYTES, Signature, SignatureScheme, ct_eq_slice, domain_hash,
    schnorr_sign, sha256,
};
use xcr_types::Hash32;

use crate::desktop_update::{
    decode_hex_32, decode_hex_64, derive_hybrid_release_keypair, derive_release_signing_keypair,
};
use crate::release_authority::ReleaseAuthority;

/// First line of every archive manifest.
pub const ARCHIVE_MANIFEST_FORMAT: &str = "XCR_ARCHIVES_V1";

/// Most archives one manifest may list.
pub const MAX_RELEASE_ARCHIVES: usize = 32;

/// Longest tag, channel, target or file name.
pub const MAX_ARCHIVE_NAME_BYTES: usize = 128;

const DOMAIN_BODY: &str = "XCR.RELEASE.ARCHIVES.V1";
const DOMAIN_CLASSICAL: &str = "XCR.RELEASE.ARCHIVES.CLASSICAL.V1";
const DOMAIN_AUTHORITY: &str = "XCR.RELEASE.ARCHIVES.AUTHORITY.V1";

/// One download of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseArchive {
    /// What it installs on, for example `linux-x86_64`, `windows-x86_64` or
    /// `node-linux-aarch64`.
    pub target: String,
    /// The file name as published next to the release, for example
    /// `credits-v0.5.6-linux-x86_64.tar.gz`. Never a path.
    pub file_name: String,
    pub sha256: [u8; 32],
}

/// Why an archive was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveCheckError {
    /// The signatures don't hold under the authority, or one is missing.
    BadSignature,
    /// The manifest is for another channel than the one asked for.
    WrongChannel,
    /// The manifest is for another release than the one asked for.
    WrongTag,
    /// The manifest lists no archive for this target.
    NoSuchTarget,
    /// The downloaded file is not the archive the manifest names.
    DigestMismatch,
}

impl core::fmt::Display for ArchiveCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BadSignature => {
                "the archive manifest is not signed by the release authority (it needs a valid classical signature and a valid quantum-safe signature under the pinned key)"
            }
            Self::WrongChannel => "the archive manifest is for another channel",
            Self::WrongTag => "the archive manifest is for another release",
            Self::NoSuchTarget => "the archive manifest lists no archive for this target",
            Self::DigestMismatch => {
                "the downloaded archive does not match the SHA-256 in the signed manifest"
            }
        })
    }
}

/// Letters, digits and `.`, `_`, `-`, not starting with `.` or `-`: safe in a URL path segment,
/// a file name and a shell word.
fn is_plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ARCHIVE_NAME_BYTES
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The signed list of a release's archives. See the module documentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseArchiveManifest {
    tag: String,
    channel: String,
    /// Sorted by target, one entry per target.
    archives: Vec<ReleaseArchive>,
    /// Classical signature over [`Self::classical_signing_digest`].
    pub classical_sig: Option<[u8; 64]>,
    /// Commitment of the quantum-safe key that made `authority_sig`.
    pub authority_commitment: Option<[u8; 32]>,
    /// Quantum-safe signature over [`Self::authority_signing_digest`], with its key material.
    pub authority_sig: Option<Vec<u8>>,
}

impl ReleaseArchiveManifest {
    /// An unsigned manifest. `None` unless the tag, the channel, every target and every file
    /// name are plain names (letters, digits, `.`, `_`, `-`), there is at least one archive and
    /// at most [`MAX_RELEASE_ARCHIVES`], and no target or file name appears twice.
    pub fn new(
        tag: impl Into<String>,
        channel: impl Into<String>,
        mut archives: Vec<ReleaseArchive>,
    ) -> Option<Self> {
        let (tag, channel) = (tag.into(), channel.into());
        if !is_plain_name(&tag)
            || !is_plain_name(&channel)
            || archives.is_empty()
            || archives.len() > MAX_RELEASE_ARCHIVES
            || !archives
                .iter()
                .all(|a| is_plain_name(&a.target) && is_plain_name(&a.file_name))
        {
            return None;
        }
        archives.sort_by(|a, b| a.target.cmp(&b.target));
        let mut names: Vec<&str> = archives.iter().map(|a| a.file_name.as_str()).collect();
        names.sort_unstable();
        if archives.windows(2).any(|w| w[0].target == w[1].target)
            || names.windows(2).any(|w| w[0] == w[1])
        {
            return None;
        }
        Some(Self {
            tag,
            channel,
            archives,
            classical_sig: None,
            authority_commitment: None,
            authority_sig: None,
        })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn channel(&self) -> &str {
        &self.channel
    }

    pub fn archives(&self) -> &[ReleaseArchive] {
        &self.archives
    }

    /// The archive for `target`, if the manifest lists one.
    pub fn archive(&self, target: &str) -> Option<&ReleaseArchive> {
        self.archives.iter().find(|a| a.target == target)
    }

    fn body_digest(&self) -> Hash32 {
        let count = (self.archives.len() as u32).to_le_bytes();
        let mut parts: Vec<&[u8]> = vec![self.tag.as_bytes(), self.channel.as_bytes(), &count];
        for a in &self.archives {
            parts.extend([a.target.as_bytes(), a.file_name.as_bytes(), &a.sha256[..]]);
        }
        domain_hash(DOMAIN_BODY, &parts)
    }

    /// What the classical release key signs.
    pub fn classical_signing_digest(&self) -> Hash32 {
        domain_hash(DOMAIN_CLASSICAL, &[self.body_digest().as_bytes()])
    }

    /// What the quantum-safe authority key signs: every field, bound to that key's commitment.
    /// Each member of a `k`-of-`n` policy signs this with `MultisigPolicy::sign_share`.
    pub fn authority_signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        self.digest_for_commitment(authority.commitment())
    }

    fn digest_for_commitment(&self, commitment: &[u8; 32]) -> Hash32 {
        domain_hash(
            DOMAIN_AUTHORITY,
            &[self.body_digest().as_bytes(), commitment],
        )
    }

    /// Adds the classical signature of the release key held in `master_seed`, and drops any
    /// quantum-safe signature (a `k`-of-`n` policy then signs with `release-cosign`).
    pub fn sign_classical(&mut self, master_seed: &[u8; 32]) {
        let (secret, public) = derive_release_signing_keypair(master_seed);
        let digest = self.classical_signing_digest();
        self.classical_sig = Some(schnorr_sign(&secret, &public, digest.as_bytes()));
        self.authority_commitment = None;
        self.authority_sig = None;
    }

    /// Signs both halves as the single release signer holding `master_seed`, and returns that
    /// signer's authority.
    pub fn sign_single(&mut self, master_seed: &[u8; 32]) -> ReleaseAuthority {
        self.sign_classical(master_seed);
        let (mut keypair, commitment) = derive_hybrid_release_keypair(master_seed);
        let digest = self.digest_for_commitment(&commitment);
        let sig = keypair
            .sign_publishing_key_bundle(digest.as_bytes())
            .expect("hybrid release keypair publishes its bundle");
        self.authority_commitment = Some(commitment);
        self.authority_sig = Some(sig.to_bytes());
        ReleaseAuthority::single_signer(master_seed)
    }

    /// Attaches a finished quantum-safe signature (for a `k`-of-`n` policy, the combined one).
    /// Returns `false` and changes nothing unless the manifest then verifies under `authority`.
    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        let mut signed = self.clone();
        signed.authority_commitment = Some(*authority.commitment());
        signed.authority_sig = Some(signature.to_bytes());
        if !signed.verify(authority) {
            return false;
        }
        *self = signed;
        true
    }

    /// `true` only when both signatures are present and valid under `authority`, and the
    /// quantum-safe one names `authority`'s key. There is no way to accept one signature alone.
    pub fn verify(&self, authority: &ReleaseAuthority) -> bool {
        let (Some(classical), Some(commitment), Some(sig)) = (
            &self.classical_sig,
            &self.authority_commitment,
            &self.authority_sig,
        ) else {
            return false;
        };
        authority.verify_classical(self.classical_signing_digest().as_bytes(), classical)
            && ct_eq_slice(commitment, authority.commitment())
            && authority
                .verify_quantum_safe(self.authority_signing_digest(authority).as_bytes(), sig)
    }

    /// Everything an installer checks before it unpacks `archive_bytes`: the manifest is signed
    /// by `authority`, it is for `channel` and `tag` when they are given, it lists an archive for
    /// `target`, and `archive_bytes` hash to that archive's SHA-256.
    pub fn check_archive(
        &self,
        authority: &ReleaseAuthority,
        expect: &ArchiveExpectation<'_>,
        archive_bytes: &[u8],
    ) -> Result<&ReleaseArchive, ArchiveCheckError> {
        let archive = self.check_listing(authority, expect)?;
        if !ct_eq_slice(&sha256(archive_bytes), &archive.sha256) {
            return Err(ArchiveCheckError::DigestMismatch);
        }
        Ok(archive)
    }

    /// [`Self::check_archive`] before the download: the signatures, the channel and tag, and
    /// that the manifest lists `target`. Returns the archive to download.
    pub fn check_listing(
        &self,
        authority: &ReleaseAuthority,
        expect: &ArchiveExpectation<'_>,
    ) -> Result<&ReleaseArchive, ArchiveCheckError> {
        if !self.verify(authority) {
            return Err(ArchiveCheckError::BadSignature);
        }
        if expect.channel.is_some_and(|c| c != self.channel) {
            return Err(ArchiveCheckError::WrongChannel);
        }
        if expect.tag.is_some_and(|t| t != self.tag) {
            return Err(ArchiveCheckError::WrongTag);
        }
        self.archive(expect.target)
            .ok_or(ArchiveCheckError::NoSuchTarget)
    }

    /// The canonical text form.
    pub fn to_manifest_text(&self) -> String {
        let mut text = format!(
            "format={ARCHIVE_MANIFEST_FORMAT}\ntag={}\nchannel={}\n",
            self.tag, self.channel
        );
        for a in &self.archives {
            text.push_str(&format!(
                "archive={} {} {}\n",
                a.target,
                a.file_name,
                hex_encode(&a.sha256)
            ));
        }
        if let Some(sig) = &self.classical_sig {
            text.push_str(&format!("classical_sig={}\n", hex_encode(sig)));
        }
        if let (Some(commitment), Some(sig)) = (&self.authority_commitment, &self.authority_sig) {
            text.push_str(&format!(
                "authority_commitment={}\nauthority_sig={}\n",
                hex_encode(commitment),
                hex_encode(sig)
            ));
        }
        text
    }

    /// Parses the canonical text form, signed or not. Does not check the signatures. Refuses
    /// anything [`Self::to_manifest_text`] would not have written byte for byte: unknown or
    /// repeated lines, other orders, upper-case hex, Windows line endings.
    pub fn from_manifest_text(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != format!("format={ARCHIVE_MANIFEST_FORMAT}") {
            return None;
        }
        let tag = lines.next()?.strip_prefix("tag=")?;
        let channel = lines.next()?.strip_prefix("channel=")?;
        let mut archives = Vec::new();
        let (mut classical_sig, mut authority_commitment, mut authority_sig) = (None, None, None);
        for line in lines {
            if let Some(rest) = line.strip_prefix("archive=") {
                if classical_sig.is_some() || archives.len() >= MAX_RELEASE_ARCHIVES {
                    return None;
                }
                let mut fields = rest.split(' ');
                let (target, file_name, sha) = (fields.next()?, fields.next()?, fields.next()?);
                if fields.next().is_some() {
                    return None;
                }
                archives.push(ReleaseArchive {
                    target: target.to_owned(),
                    file_name: file_name.to_owned(),
                    sha256: decode_hex_32(sha)?,
                });
            } else if let Some(v) = line.strip_prefix("classical_sig=") {
                classical_sig = Some(decode_hex_64(v)?);
            } else if let Some(v) = line.strip_prefix("authority_commitment=") {
                authority_commitment = Some(decode_hex_32(v)?);
            } else {
                let raw = hex_decode(line.strip_prefix("authority_sig=")?)?;
                let quantum_safe = raw
                    .first()
                    .and_then(|b| SignatureScheme::from_u8(*b))
                    .is_some_and(SignatureScheme::is_quantum_safe_account);
                if !quantum_safe || raw.len() > MAX_MULTISIG_SIGNATURE_BYTES {
                    return None;
                }
                authority_sig = Some(raw);
            }
        }
        if authority_commitment.is_some() != authority_sig.is_some() {
            return None;
        }
        let mut manifest = Self::new(tag, channel, archives)?;
        manifest.classical_sig = classical_sig;
        manifest.authority_commitment = authority_commitment;
        manifest.authority_sig = authority_sig;
        (manifest.to_manifest_text() == text).then_some(manifest)
    }
}

/// What an installer expects of the manifest it downloaded.
#[derive(Clone, Copy, Debug)]
pub struct ArchiveExpectation<'a> {
    /// The archive the installer needs, for example `linux-x86_64`.
    pub target: &'a str,
    /// The channel the installer asked for, if it asked for one.
    pub channel: Option<&'a str>,
    /// The release tag the installer asked for, if it asked for one.
    pub tag: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, MultisigPolicy};

    const SEED: [u8; 32] = [7; 32];

    fn archive_bytes(target: &str) -> Vec<u8> {
        format!("archive bytes for {target}").into_bytes()
    }

    fn unsigned() -> ReleaseArchiveManifest {
        let archives = ["windows-x86_64", "linux-x86_64", "node-linux-aarch64"]
            .into_iter()
            .map(|t| ReleaseArchive {
                target: t.to_owned(),
                file_name: format!("credits-v0.5.6-testnet-{t}.tar.gz"),
                sha256: sha256(&archive_bytes(t)),
            })
            .collect();
        ReleaseArchiveManifest::new("v0.5.6-testnet", "testnet", archives).unwrap()
    }

    fn signed() -> (ReleaseArchiveManifest, ReleaseAuthority) {
        let mut m = unsigned();
        let authority = m.sign_single(&SEED);
        (m, authority)
    }

    fn expect<'a>(target: &'a str) -> ArchiveExpectation<'a> {
        ArchiveExpectation {
            target,
            channel: Some("testnet"),
            tag: None,
        }
    }

    /// Flips one bit in the Schnorr half (`schnorr = true`) or the ML-DSA-65 half of an encoded
    /// single-signer hybrid signature (`[scheme][Schnorr 64][ML-DSA-65 3,309][flag][bundle]`).
    fn break_half(sig: &mut [u8], schnorr: bool) {
        sig[if schnorr { 1 + 33 } else { 1 + 64 + 7 }] ^= 1;
    }

    /// The archive manifest needs the classical signature AND both halves of the quantum-safe
    /// hybrid signature.
    #[test]
    fn an_archive_manifest_needs_the_classical_signature_and_both_hybrid_halves() {
        let (m, authority) = signed();
        assert!(m.verify(&authority));
        for schnorr in [true, false] {
            let mut broken = m.clone();
            break_half(broken.authority_sig.as_mut().unwrap(), schnorr);
            assert!(
                !broken.verify(&authority),
                "hybrid schnorr broken: {schnorr}"
            );
        }
        let mut broken = m.clone();
        broken.classical_sig.as_mut().unwrap()[33] ^= 1;
        assert!(!broken.verify(&authority), "classical broken");
    }

    #[test]
    fn a_signed_manifest_round_trips_and_lets_each_archive_through() {
        let (m, authority) = signed();
        let text = m.to_manifest_text();
        let parsed = ReleaseArchiveManifest::from_manifest_text(&text).unwrap();
        assert_eq!(parsed, m);
        assert!(parsed.verify(&authority));
        for t in ["windows-x86_64", "linux-x86_64", "node-linux-aarch64"] {
            let a = parsed
                .check_archive(&authority, &expect(t), &archive_bytes(t))
                .unwrap();
            assert_eq!(a.file_name, format!("credits-v0.5.6-testnet-{t}.tar.gz"));
        }
        // Sorted by target, whatever order they were given in.
        let targets: Vec<&str> = m.archives().iter().map(|a| a.target.as_str()).collect();
        assert_eq!(
            targets,
            ["linux-x86_64", "node-linux-aarch64", "windows-x86_64"]
        );
    }

    #[test]
    fn a_tampered_archive_is_refused() {
        let (m, authority) = signed();
        let mut bytes = archive_bytes("linux-x86_64");
        bytes.push(0);
        assert_eq!(
            m.check_archive(&authority, &expect("linux-x86_64"), &bytes),
            Err(ArchiveCheckError::DigestMismatch)
        );
        // Another target's archive is not this one.
        assert_eq!(
            m.check_archive(
                &authority,
                &expect("linux-x86_64"),
                &archive_bytes("windows-x86_64")
            ),
            Err(ArchiveCheckError::DigestMismatch)
        );
    }

    #[test]
    fn every_tampered_field_breaks_the_signatures() {
        let (m, authority) = signed();
        let text = m.to_manifest_text();
        let linux_sha = hex_encode(&sha256(&archive_bytes("linux-x86_64")));
        let edits = [
            ("tag=v0.5.6-testnet", "tag=v0.5.7-testnet"),
            ("channel=testnet", "channel=mainnet"),
            (
                "credits-v0.5.6-testnet-linux-x86_64.tar.gz",
                "credits-v0.5.6-testnet-linux-x86_64.tar.gzz",
            ),
            ("archive=linux-x86_64 ", "archive=linux-aarch64 "),
            (linux_sha.as_str(), &"ab".repeat(32)),
        ];
        for (from, to) in edits {
            let tampered = text.replacen(from, to, 1);
            assert_ne!(tampered, text, "{from}");
            let parsed = ReleaseArchiveManifest::from_manifest_text(&tampered).unwrap();
            assert!(!parsed.verify(&authority), "{from} -> {to}");
            assert_eq!(
                parsed.check_listing(
                    &authority,
                    &ArchiveExpectation {
                        target: "windows-x86_64",
                        channel: None,
                        tag: None
                    }
                ),
                Err(ArchiveCheckError::BadSignature)
            );
        }
        // Adding an archive the authority never signed.
        let added = text.replacen(
            "classical_sig=",
            &format!("archive=zz-evil evil.tar.gz {linux_sha}\nclassical_sig="),
            1,
        );
        let parsed = ReleaseArchiveManifest::from_manifest_text(&added).unwrap();
        assert!(!parsed.verify(&authority));
        // Dropping one.
        let dropped: String = text
            .lines()
            .filter(|l| !l.starts_with("archive=node-linux-aarch64"))
            .map(|l| format!("{l}\n"))
            .collect();
        let parsed = ReleaseArchiveManifest::from_manifest_text(&dropped).unwrap();
        assert!(!parsed.verify(&authority));
    }

    #[test]
    fn a_wrong_authority_is_refused() {
        let (m, _) = signed();
        let other = ReleaseAuthority::single_signer(&[8; 32]);
        assert_eq!(
            m.check_archive(
                &other,
                &expect("linux-x86_64"),
                &archive_bytes("linux-x86_64")
            ),
            Err(ArchiveCheckError::BadSignature)
        );
        // Re-signed by another key: refused under the real one.
        let mut forged = unsigned();
        forged.sign_single(&[8; 32]);
        let (_, authority) = signed();
        assert!(!forged.verify(&authority));
        // The classical half of the real key with someone else's quantum-safe half.
        let mut mixed = unsigned();
        mixed.sign_single(&[8; 32]);
        mixed.classical_sig = signed().0.classical_sig;
        assert!(!mixed.verify(&authority));
        // The quantum-safe half alone, or the classical half alone, is not enough.
        let (mut no_classical, _) = signed();
        no_classical.classical_sig = None;
        assert!(!no_classical.verify(&authority));
        let mut classical_only = unsigned();
        classical_only.sign_classical(&SEED);
        assert!(!classical_only.verify(&authority));
        // The official authority (a placeholder until it is pinned) did not sign this.
        assert!(!signed().0.verify(&ReleaseAuthority::official()));
    }

    #[test]
    fn a_wrong_target_channel_or_tag_is_refused() {
        let (m, authority) = signed();
        let bytes = archive_bytes("linux-x86_64");
        let refused = |e: ArchiveExpectation<'_>| m.check_archive(&authority, &e, &bytes);
        assert_eq!(
            refused(expect("linux-aarch64")),
            Err(ArchiveCheckError::NoSuchTarget)
        );
        assert_eq!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: Some("mainnet"),
                tag: None
            }),
            Err(ArchiveCheckError::WrongChannel)
        );
        assert_eq!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: None,
                tag: Some("v0.5.5-testnet")
            }),
            Err(ArchiveCheckError::WrongTag)
        );
        assert!(
            refused(ArchiveExpectation {
                target: "linux-x86_64",
                channel: Some("testnet"),
                tag: Some("v0.5.6-testnet")
            })
            .is_ok()
        );
    }

    #[test]
    fn only_the_canonical_text_parses() {
        let (m, _) = signed();
        let text = m.to_manifest_text();
        assert!(ReleaseArchiveManifest::from_manifest_text(&text).is_some());
        let bad = [
            text.replace('\n', "\r\n"),
            text.trim_end().to_owned(),
            format!("{text}extra=1\n"),
            format!("# comment\n{text}"),
            text.replacen("channel=testnet\n", "channel=testnet\nchannel=testnet\n", 1),
            text.to_uppercase(),
            text.replacen("format=XCR_ARCHIVES_V1", "format=XCR_ARCHIVES_V2", 1),
        ];
        for b in bad {
            assert!(
                ReleaseArchiveManifest::from_manifest_text(&b).is_none(),
                "{b}"
            );
        }
        // Names that could escape a URL, a folder or a shell word.
        for name in [
            "../x.tar.gz",
            "a/b.tar.gz",
            "a b",
            ".hidden",
            "-rf",
            "x$(id)",
            "",
        ] {
            let a = ReleaseArchive {
                target: "linux-x86_64".into(),
                file_name: name.into(),
                sha256: [0; 32],
            };
            assert!(
                ReleaseArchiveManifest::new("v1", "testnet", vec![a]).is_none(),
                "{name}"
            );
        }
        let twice = |t1: &str, n1: &str, t2: &str, n2: &str| {
            let a = |t: &str, n: &str| ReleaseArchive {
                target: t.into(),
                file_name: n.into(),
                sha256: [0; 32],
            };
            ReleaseArchiveManifest::new("v1", "testnet", vec![a(t1, n1), a(t2, n2)])
        };
        assert!(twice("a", "x", "a", "y").is_none());
        assert!(twice("a", "x", "b", "x").is_none());
        assert!(twice("a", "x", "b", "y").is_some());
    }

    #[test]
    fn a_threshold_authority_needs_k_members() {
        let member =
            |s: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]);
        let (mut a, mut b, c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let (_, classical) = derive_release_signing_keypair(&SEED);
        let authority = ReleaseAuthority::threshold(classical, &policy).unwrap();

        let mut m = unsigned();
        m.sign_classical(&SEED);
        assert!(!m.verify(&authority));
        let digest = m.authority_signing_digest(&authority);
        let share_a = policy.sign_share(&mut a, digest.as_bytes()).unwrap();
        let share_b = policy.sign_share(&mut b, digest.as_bytes()).unwrap();
        // One member's own signature is not the policy's.
        assert!(!m.clone().attach_authority_signature(&authority, &share_a.1));
        let full = policy
            .combine(&[share_a, share_b], digest.as_bytes())
            .unwrap();
        assert!(m.attach_authority_signature(&authority, &full));
        assert!(m.verify(&authority));
        let parsed = ReleaseArchiveManifest::from_manifest_text(&m.to_manifest_text()).unwrap();
        assert!(parsed.verify(&authority));
    }
}
