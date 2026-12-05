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

//! CLI helpers for the release authority: printing a signer's keys, building a `k`-of-`n`
//! release policy, and co-signing a desktop or node release manifest as one of its members
//! (`release-keygen`, `release-policy`, `release-cosign`, `release-combine`). The same steps
//! co-sign an archive manifest made by `release-archives-sign --policy`.
//!
//! A `k`-of-`n` release goes like this:
//!
//! 1. Each member runs `release-keygen` on their own offline wallet and sends the others their
//!    quantum-safe key.
//! 2. Anyone runs `release-policy` with those keys. It prints the policy to share with the
//!    members and the authority key to pin in `xcr_sdk::OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`.
//! 3. For each release, the holder of the classical key runs `release-sign --policy` or
//!    `node-release-sign`, `k` members each run `release-cosign` on that manifest, and anyone
//!    runs `release-combine` with their replies.
//!
//! A policy is replaced the same way (`docs/UPGRADES.md` §11): anyone runs `release-policy`
//! with the new members and `--replaces <classical>:<authority>` naming the current authority,
//! which writes an unsigned replacement to `--out`; `k` members of the current policy run
//! `release-cosign` on that file and anyone runs `release-combine`. A member who has died
//! takes part through the Shamir shares of their release wallet (`combine-backup`). When the
//! current authority is a single founder key, `release-policy` signs the replacement with
//! `--wallet` straight away. Nodes take the signed file through `node-release-seed`.

use std::fs;
use std::io;
use std::path::Path;
use xcr_wallet::WalletFile;

use xcr_crypto::{MultisigPolicy, PublicKey};
use xcr_sdk::{
    DesktopUpdateManifest, MAX_RELEASE_POLICY_THRESHOLD, MultisigShare, NodeReleaseManifest,
    OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, ReleaseArchiveManifest, ReleaseAuthority,
    ReleasePolicyRotation, derive_hybrid_release_keypair, policy_from_uri, policy_to_uri,
};
use xcr_types::Hash32;

use xcr_wallet::load_master_seed;

pub(crate) fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn refused(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

/// Loads the release wallet at `wallet_path`, refusing one made by an earlier build.
pub fn load_release_seed(wallet_path: &xcr_wallet::WalletFile) -> io::Result<[u8; 32]> {
    let seed = load_master_seed(wallet_path)?;
    if !xcr_sdk::is_current_seed(&seed) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} was made by an earlier build and its key can be guessed; move it aside and run release-keygen again to make a new one",
                wallet_path.display()
            ),
        ));
    }
    Ok(seed)
}

/// The authority of the release wallet at `wallet_path` signing on its own. Its
/// `authority_key_hex` is also this wallet's member key in a `k`-of-`n` policy.
pub fn cli_release_authority(wallet_path: &WalletFile) -> io::Result<ReleaseAuthority> {
    Ok(ReleaseAuthority::single_signer(&load_release_seed(
        wallet_path,
    )?))
}

/// The authority a manifest is checked against: the official one, or the one named by
/// `classical_pubkey_hex` (64 hex) and `authority_key_hex` (66 hex) together. Naming only one of
/// the two is refused, so a custom classical key can never be paired with "any" quantum-safe key.
pub fn release_authority_from_args(
    classical_pubkey_hex: Option<&str>,
    authority_key_hex: Option<&str>,
) -> io::Result<ReleaseAuthority> {
    let classical = classical_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let quantum_safe = authority_key_hex.map(str::trim).filter(|s| !s.is_empty());
    match (classical, quantum_safe) {
        (None, None) => Ok(ReleaseAuthority::official()),
        (Some(c), Some(q)) => ReleaseAuthority::from_hex(c, q).ok_or_else(|| {
            invalid_input(
                "--pubkey must be 64 hex and --authority 66 hex (04 or 05, then the key commitment)",
            )
        }),
        _ => Err(invalid_input(
            "give both --pubkey and --authority, or neither to use the official release keys",
        )),
    }
}

fn parse_member_key(hex66: &str) -> Option<PublicKey> {
    let raw = xcr_sdk::hex::hex_decode_array::<33>(hex66.trim())?;
    (raw[0] == xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65 as u8).then(|| PublicKey {
        scheme: xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32(raw[1..].try_into().expect("33 - 1 bytes")),
    })
}

/// Builds a `k`-of-`n` release policy from the members' quantum-safe keys (each as printed by
/// `release-keygen`). `classical_pubkey_hex` is the classical release key, the official one when
/// `None`. Returns the policy to share with the members and the authority to pin.
pub fn cli_release_policy(
    threshold: u8,
    members_csv: &str,
    classical_pubkey_hex: Option<&str>,
) -> io::Result<(String, ReleaseAuthority)> {
    let members = members_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|hex| {
            parse_member_key(hex)
                .ok_or_else(|| invalid_input(format!("invalid 66-hex member key `{hex}`")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let policy = MultisigPolicy::new(threshold, members).ok_or_else(|| {
        invalid_input(format!(
            "need 1 <= threshold <= members <= {} distinct member keys",
            xcr_crypto::MAX_MULTISIG_MEMBERS
        ))
    })?;
    let votes = xcr_sdk::release_approval_threshold(policy.members().len())
        .ok_or_else(|| invalid_input("a release key needs between 2 and 8 members"))?;
    if policy.threshold() != votes {
        return Err(invalid_input(format!(
            "a group of {} approves an updated version with {votes} keys",
            policy.members().len()
        )));
    }
    if usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD {
        return Err(invalid_input(format!(
            "a release policy may require at most {MAX_RELEASE_POLICY_THRESHOLD} signatures"
        )));
    }
    let classical = classical_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX);
    let classical = xcr_sdk::decode_hex_32(classical)
        .ok_or_else(|| invalid_input("--pubkey must be 64 hexadecimal characters"))?;
    let authority = ReleaseAuthority::threshold(classical, &policy)
        .ok_or_else(|| invalid_input("--pubkey is not a valid classical release key"))?;
    Ok((policy_to_uri(&policy), authority))
}

/// What a key custodian is doing to the list of authentication keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodianKeyAction {
    /// Add one key custodian authentication key.
    Create,
    /// Replace one key custodian authentication key with another.
    Update,
    /// Drop one key custodian authentication key.
    Remove,
}

/// The member list after `action`. Create appends `key`. Update replaces `key` with `new_key`.
/// Remove drops `key`. The result is 2 to 8 distinct keys, one seat different from `members_csv`.
pub fn custodian_member_list(
    action: CustodianKeyAction,
    members_csv: &str,
    key: &str,
    new_key: &str,
) -> io::Result<String> {
    let mut members = members_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(canonical_member_key)
        .collect::<io::Result<Vec<_>>>()?;
    let key = canonical_member_key(key)?;
    match action {
        CustodianKeyAction::Create => {
            if members.iter().any(|m| m == &key) {
                return Err(invalid_input("that key is already on the list"));
            }
            members.push(key);
        }
        CustodianKeyAction::Update => {
            let new_key = canonical_member_key(new_key)?;
            if new_key == key {
                return Err(invalid_input("the updated key is the same key"));
            }
            if members.iter().any(|m| m == &new_key) {
                return Err(invalid_input("the updated key is already on the list"));
            }
            let Some(slot) = members.iter_mut().find(|m| *m == &key) else {
                return Err(invalid_input("that key is not on the list"));
            };
            *slot = new_key;
        }
        CustodianKeyAction::Remove => {
            let before = members.len();
            members.retain(|m| m != &key);
            if members.len() == before {
                return Err(invalid_input("that key is not on the list"));
            }
        }
    }
    if xcr_sdk::release_approval_threshold(members.len()).is_none() {
        return Err(invalid_input(
            "the list needs between 2 and 8 key custodian authentication keys",
        ));
    }
    Ok(members.join(","))
}

fn canonical_member_key(hex: &str) -> io::Result<String> {
    let hex = hex.trim().to_ascii_lowercase();
    if parse_member_key(&hex).is_none() {
        return Err(invalid_input(
            "a key custodian authentication key is 66 hex characters and starts with 04",
        ));
    }
    Ok(hex)
}

/// A replacement for the release authority named by `replaces` (`<64-hex classical>:<66-hex
/// authority>`): the `k`-of-`n` policy of `members_csv`, with `next_classical_hex` as its
/// classical key. Returns the replacement's text: unsigned when the current authority is a
/// policy (its members then run `release-cosign` and `release-combine` on it), and signed with
/// the release wallet at `wallet_path` when it is a single founder key.
pub fn cli_release_policy_rotation(
    replaces: &str,
    threshold: u8,
    members_csv: &str,
    next_classical_hex: Option<&str>,
    reason: &str,
    wallet_path: &WalletFile,
) -> io::Result<String> {
    let (classical, authority) = replaces.split_once(':').ok_or_else(|| {
        invalid_input("--replaces must be <64-hex classical key>:<66-hex authority key>")
    })?;
    let previous = release_authority_from_args(Some(classical), Some(authority))?;
    let (policy_uri, next) = cli_release_policy(threshold, members_csv, next_classical_hex)?;
    let policy = policy_from_uri(&policy_uri).ok_or_else(|| invalid_input("invalid policy"))?;
    let mut rotation =
        ReleasePolicyRotation::draft(previous, *next.classical_pubkey(), policy, reason)
            .ok_or_else(|| {
                invalid_input(
                    "a replacement approves updated versions with more than half the new group",
                )
            })?;
    if !previous.is_threshold() && !rotation.sign_as_single_signer(&load_release_seed(wallet_path)?)
    {
        return Err(refused(
            "the current authority is a single key, and --wallet does not hold it",
        ));
    }
    Ok(rotation.to_text())
}

/// A release manifest of either kind, or a replacement release policy, as read from a file.
enum AnyManifest {
    Desktop(Box<DesktopUpdateManifest>),
    Node(Box<NodeReleaseManifest>),
    Archives(Box<ReleaseArchiveManifest>),
    Rotation(Box<ReleasePolicyRotation>),
}

impl AnyManifest {
    fn read(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        if let Some(m) = DesktopUpdateManifest::from_manifest_text(&text) {
            return Ok(Self::Desktop(Box::new(m)));
        }
        if let Some(m) = ReleaseArchiveManifest::from_manifest_text(&text) {
            return Ok(Self::Archives(Box::new(m)));
        }
        if let Some(r) = ReleasePolicyRotation::from_text(&text) {
            return Ok(Self::Rotation(Box::new(r)));
        }
        NodeReleaseManifest::from_manifest_text(&text)
            .map(|m| Self::Node(Box::new(m)))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} is not a manifest for an updated version",
                        path.display()
                    ),
                )
            })
    }

    fn signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        match self {
            Self::Desktop(m) => m.authority_signing_digest(authority),
            Self::Node(m) => m.authority_signing_digest(),
            Self::Archives(m) => m.authority_signing_digest(authority),
            Self::Rotation(r) => r.signing_digest(),
        }
    }

    /// What a member is about to put their name to.
    fn describe(&self) -> String {
        match self {
            Self::Desktop(m) => {
                let mut out = format!(
                    "Desktop release {} (build {}, protocol v{})\n  windows-x86_64 {} sha256 {}",
                    m.display_version(),
                    m.build_number,
                    m.protocol_version,
                    m.windows_x86_64_url,
                    Hash32(m.windows_x86_64_sha256).to_hex()
                );
                for (label, artifact) in [
                    ("macos-aarch64", &m.macos_aarch64),
                    ("macos-x86_64", &m.macos_x86_64),
                    ("linux-x86_64", &m.linux_x86_64),
                ] {
                    if let Some((url, sha)) = artifact {
                        out.push_str(&format!(
                            "\n  {label} {url} sha256 {}",
                            Hash32(*sha).to_hex()
                        ));
                    }
                }
                out
            }
            Self::Archives(m) => {
                let mut out = format!("Release archives of {} on channel {}", m.tag(), m.channel());
                for a in m.archives() {
                    out.push_str(&format!(
                        "\n  {} {} sha256 {}",
                        a.target,
                        a.file_name,
                        Hash32(a.sha256).to_hex()
                    ));
                }
                out
            }
            Self::Rotation(r) => format!(
                "Replacement release policy: {} of {} members, classical key {}\n  replaces {}:{}\n  reason: {}",
                r.next_policy.threshold(),
                r.next_policy.members().len(),
                xcr_sdk::hex::hex_encode(&r.next_classical_pubkey),
                r.previous.classical_pubkey_hex(),
                r.previous.authority_key_hex(),
                r.reason
            ),
            Self::Node(m) => {
                let mut out = format!(
                    "Node release {} (build {}, protocol v{})",
                    m.version, m.build_number, m.protocol_version
                );
                for (target, art) in &m.artifacts {
                    out.push_str(&format!(
                        "\n  {} {} bytes sha256 {}",
                        target.as_str(),
                        art.byte_len,
                        Hash32(art.sha256).to_hex()
                    ));
                }
                out
            }
        }
    }
}

fn threshold_authority(
    policy_uri: &str,
    classical_pubkey_hex: Option<&str>,
) -> io::Result<(MultisigPolicy, ReleaseAuthority)> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let classical = classical_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX);
    let classical = xcr_sdk::decode_hex_32(classical)
        .ok_or_else(|| invalid_input("--pubkey must be 64 hexadecimal characters"))?;
    let authority = ReleaseAuthority::threshold(classical, &policy).ok_or_else(|| {
        invalid_input(format!(
            "a release policy may require at most {MAX_RELEASE_POLICY_THRESHOLD} signatures"
        ))
    })?;
    Ok((policy, authority))
}

/// Signs the manifest at `manifest_path` as one member of the release policy, with the release
/// wallet at `wallet_path`. Returns a description of what was signed and the `xcrshare1_` reply
/// to send to whoever combines the signatures.
pub fn cli_release_cosign(
    wallet_path: &WalletFile,
    policy_uri: &str,
    manifest_path: &Path,
    classical_pubkey_hex: Option<&str>,
) -> io::Result<(String, String)> {
    let (policy, authority) = threshold_authority(policy_uri, classical_pubkey_hex)?;
    let manifest = AnyManifest::read(manifest_path)?;
    if let AnyManifest::Rotation(r) = &manifest
        && r.previous != authority
    {
        return Err(refused(
            "this replacement does not replace the release policy given with --policy and --pubkey",
        ));
    }
    let digest = manifest.signing_digest(&authority);
    let (mut member, _) = derive_hybrid_release_keypair(&load_release_seed(wallet_path)?);
    let (member_index, signature) = policy
        .sign_share(&mut member, digest.as_bytes())
        .ok_or_else(|| refused("this wallet is not a member of the release policy"))?;
    let share = MultisigShare {
        tx_id: digest,
        member_index,
        signature,
    };
    Ok((manifest.describe(), share.to_uri()))
}

/// Combines members' `xcrshare1_` replies into the release policy's signature and returns the
/// finished manifest text. Fails unless the finished manifest verifies under the policy's
/// authority.
pub fn cli_release_combine(
    policy_uri: &str,
    shares_csv: &str,
    manifest_path: &Path,
    classical_pubkey_hex: Option<&str>,
) -> io::Result<String> {
    let (policy, authority) = threshold_authority(policy_uri, classical_pubkey_hex)?;
    let mut manifest = AnyManifest::read(manifest_path)?;
    let digest = manifest.signing_digest(&authority);
    let shares = shares_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|uri| {
            let share = MultisigShare::from_uri(uri)
                .ok_or_else(|| invalid_input("invalid xcrshare1_ signature"))?;
            if share.tx_id != digest {
                return Err(refused(
                    "a signature is for a different manifest or a different release policy",
                ));
            }
            Ok((share.member_index, share.signature))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let required = match &manifest {
        AnyManifest::Rotation(_) => xcr_sdk::release_group_change_threshold(policy.members().len())
            .ok_or_else(|| refused("a release key needs between 2 and 8 members"))?,
        _ => policy.threshold(),
    };
    let combined = policy
        .combine_at(&shares, digest.as_bytes(), required)
        .ok_or_else(|| {
            refused(format!(
                "need valid signatures from {required} different members of the release policy"
            ))
        })?;
    let attached = match &mut manifest {
        AnyManifest::Desktop(m) => m.attach_authority_signature(&authority, &combined),
        AnyManifest::Node(m) => m.attach_authority_signature(&authority, &combined),
        AnyManifest::Archives(m) => m.attach_authority_signature(&authority, &combined),
        AnyManifest::Rotation(r) => {
            r.previous == authority && r.attach_authority_signature(&combined)
        }
    };
    if !attached {
        return Err(refused(
            "the manifest does not verify under this release policy and classical key",
        ));
    }
    Ok(match manifest {
        AnyManifest::Desktop(m) => m.to_manifest_text(),
        AnyManifest::Node(m) => m.to_manifest_text(),
        AnyManifest::Archives(m) => m.to_manifest_text(),
        AnyManifest::Rotation(r) => r.to_text(),
    })
}

#[cfg(test)]
mod custodian_key_tests {
    use super::*;

    fn key(n: u8) -> String {
        format!("04{n:064x}")
    }

    fn list(ns: &[u8]) -> String {
        ns.iter().map(|n| key(*n)).collect::<Vec<_>>().join(",")
    }

    #[test]
    fn create_appends_one_key_and_update_and_remove_change_that_seat() {
        let current = list(&[1, 2]);
        let created =
            custodian_member_list(CustodianKeyAction::Create, &current, &key(3), "").unwrap();
        assert_eq!(created, list(&[1, 2, 3]));
        let updated =
            custodian_member_list(CustodianKeyAction::Update, &created, &key(2), &key(4)).unwrap();
        assert_eq!(updated, list(&[1, 4, 3]));
        let removed =
            custodian_member_list(CustodianKeyAction::Remove, &updated, &key(4), "").unwrap();
        assert_eq!(removed, list(&[1, 3]));
    }

    #[test]
    fn a_key_change_refuses_a_duplicate_a_missing_key_and_a_list_outside_2_to_8() {
        let current = list(&[1, 2]);
        assert!(custodian_member_list(CustodianKeyAction::Create, &current, &key(1), "").is_err());
        assert!(
            custodian_member_list(CustodianKeyAction::Update, &current, &key(9), &key(3)).is_err()
        );
        assert!(
            custodian_member_list(CustodianKeyAction::Update, &current, &key(1), &key(2)).is_err()
        );
        assert!(custodian_member_list(CustodianKeyAction::Remove, &current, &key(9), "").is_err());
        assert!(custodian_member_list(CustodianKeyAction::Remove, &current, &key(2), "").is_err());
        assert!(custodian_member_list(CustodianKeyAction::Create, &current, "ab", "").is_err());
        let eight = list(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(custodian_member_list(CustodianKeyAction::Create, &eight, &key(9), "").is_err());
    }
}
