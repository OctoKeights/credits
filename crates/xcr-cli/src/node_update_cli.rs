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

//! CLI helpers for post-quantum `XCR_NODE_RELEASE_V1` signing, P2P Merkle-swarm chunk seeding,
//! and live `GetNodeUpdateStatus` inspection (`node-release-sign`, `node-release-seed`,
//! `node-update-status`).

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use xcr_wallet::WalletFile;

use xcr_net::{
    NodeRpcRequest, NodeRpcResponse, NodeUpdateStatusWire, SeedNodeReleaseChunkWire, rpc_call,
};
use xcr_sdk::{
    BinaryChunkTree, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest,
    PlatformTarget,
};

const SEED_RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Summary returned after signing a `NodeReleaseManifest`.
#[derive(Clone, Debug)]
pub struct SignedNodeReleaseSummary {
    pub classical_pubkey_hex: String,
    /// The signing wallet's quantum-safe key (66 hex), as pinned for a single release signer.
    pub authority_key_hex: String,
    pub manifest: NodeReleaseManifest,
    pub manifest_text: String,
}

/// Parses either a single platform + binary path (`target_spec` empty or `"linux-x86_64"` paired
/// with `default_binary_path`) OR comma-separated `<target>=<path>` pairs in `target_spec`.
pub fn build_release_artifacts(
    target_spec: &str,
    default_binary_path: &Path,
    https_url_hint: &str,
) -> io::Result<Vec<NodeBinaryArtifact>> {
    let trimmed = target_spec.trim();
    let url_opt = (!https_url_hint.trim().is_empty()).then(|| https_url_hint.trim().to_owned());

    if trimmed.contains('=') {
        let mut out = Vec::new();
        for item in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((t_str, path_str)) = item.split_once('=') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expected <platform>=<binary_path> in --target, got '{item}'"),
                ));
            };
            let target = PlatformTarget::parse(t_str).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unknown platform '{}' (expected linux-x86_64, linux-aarch64, windows-x86_64, macos-arm64, or macos-x86_64)",
                        t_str.trim()
                    ),
                )
            })?;
            let bin_bytes = fs::read(path_str.trim())?;
            if bin_bytes.len() < 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("binary '{}' is unexpectedly small (< 4 KiB)", path_str),
                ));
            }
            let per_target_url = url_opt.as_ref().map(|base| {
                if base.ends_with('/') {
                    format!("{base}xcr-node-{}", target.as_str())
                } else {
                    base.clone()
                }
            });
            let art = NodeBinaryArtifact::from_binary(target, &bin_bytes, per_target_url)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid binary"))?;
            out.push(art);
        }
        if out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no platform artifacts provided",
            ));
        }
        return Ok(out);
    }

    let target = if trimmed.is_empty() {
        PlatformTarget::current().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pass --target <linux-x86_64|linux-aarch64|windows-x86_64|macos-arm64|macos-x86_64>",
            )
        })?
    } else {
        PlatformTarget::parse(trimmed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown platform '{trimmed}'"),
            )
        })?
    };

    let bin_bytes = fs::read(default_binary_path)?;
    if bin_bytes.len() < 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "binary '{}' is unexpectedly small (< 4 KiB)",
                default_binary_path.display()
            ),
        ));
    }
    let art = NodeBinaryArtifact::from_binary(target, &bin_bytes, url_opt).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "failed to build Merkle chunk tree for binary",
        )
    })?;
    Ok(vec![art])
}

/// Signs an `XCR_NODE_RELEASE_V1` manifest with both Curve25519 Schnorr and post-quantum
/// `HybridSchnorr25519MlDsa65` derived from `wallet_path`.
#[allow(clippy::too_many_arguments)]
pub fn cli_node_release_sign(
    wallet_path: &WalletFile,
    default_binary_path: &Path,
    target_spec: &str,
    version: &str,
    build_number: u64,
    protocol_version: u16,
    required_by_epoch: Option<u64>,
    rollout_window_epochs: u64,
    https_url_hint: &str,
    notes: &str,
) -> io::Result<SignedNodeReleaseSummary> {
    let seed = crate::release_cli::load_release_seed(wallet_path)?;
    let artifacts = build_release_artifacts(target_spec, default_binary_path, https_url_hint)?;
    let proto_ver = if protocol_version == 0 {
        xcr_sdk::desktop_update::DEFAULT_PROTOCOL_VERSION
    } else {
        protocol_version
    };
    let (manifest, authority) = NodeReleaseManifest::sign(
        &seed,
        version,
        build_number,
        proto_ver,
        xcr_consensus::PRACTICE_NETWORK_RUN,
        required_by_epoch,
        rollout_window_epochs,
        notes,
        artifacts,
    )
    .ok_or_else(|| io::Error::other("failed signing NodeReleaseManifest"))?;

    if !manifest.verify_signatures(&authority) {
        return Err(io::Error::other(
            "internal error: signed NodeReleaseManifest failed immediate signature self-check",
        ));
    }

    let manifest_text = manifest.to_manifest_text();
    Ok(SignedNodeReleaseSummary {
        classical_pubkey_hex: authority.classical_pubkey_hex(),
        authority_key_hex: authority.authority_key_hex(),
        manifest,
        manifest_text,
    })
}

/// Verifies `binary_path` against `manifest_path` and streams all `32 KiB` chunks + Merkle proofs
/// into `node_addr` so the P2P mesh immediately gossips and seeds the release.
pub fn cli_node_release_seed(
    manifest_path: &Path,
    binary_path: &Path,
    target_override: &str,
    node_addr: SocketAddr,
) -> io::Result<(u64, String, u32, String)> {
    let manifest_text = fs::read_to_string(manifest_path)?;
    let manifest = NodeReleaseManifest::from_manifest_text(&manifest_text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid XCR_NODE_RELEASE_V1 manifest at {}",
                manifest_path.display()
            ),
        )
    })?;
    let target = if !target_override.trim().is_empty() {
        PlatformTarget::parse(target_override.trim()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown --target '{}'", target_override.trim()),
            )
        })?
    } else if manifest.artifacts.len() == 1 {
        *manifest.artifacts.keys().next().unwrap()
    } else {
        PlatformTarget::current().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "manifest has multiple platforms; specify --target <platform>",
            )
        })?
    };

    let artifact = manifest.artifacts.get(&target).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "manifest build {} has no artifact for {}",
                manifest.build_number,
                target.as_str()
            ),
        )
    })?;

    let bin_bytes = fs::read(binary_path)?;
    if !artifact.verify_complete_binary(&bin_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "binary '{}' does not match SHA-256 / Merkle root in manifest for {}",
                binary_path.display(),
                target.as_str()
            ),
        ));
    }

    let tree = BinaryChunkTree::build(&bin_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "failed building chunk Merkle tree",
        )
    })?;
    let total_chunks = tree.total_chunks();
    let mut last_msg = String::new();

    for idx in 0..total_chunks {
        let start = (idx as usize) * NODE_RELEASE_CHUNK_BYTES;
        let end = (start + NODE_RELEASE_CHUNK_BYTES).min(bin_bytes.len());
        let proof = tree
            .prove(idx)
            .ok_or_else(|| io::Error::other("missing chunk Merkle proof"))?;
        let wire = SeedNodeReleaseChunkWire {
            manifest_text: if idx == 0 {
                manifest_text.clone()
            } else {
                String::new()
            },
            target: target.as_str().to_owned(),
            chunk_index: idx,
            total_chunks,
            chunk_bytes: bin_bytes[start..end].to_vec(),
            merkle_proof: proof,
        };
        let req =
            xcr_wallet::wrap_admin_rpc(node_addr, NodeRpcRequest::SeedNodeReleaseChunk(wire))?;
        match rpc_call(node_addr, &req, SEED_RPC_TIMEOUT)? {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            } => {
                last_msg = message;
            }
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("node rejected chunk {idx}/{total_chunks}: {message}"),
                ));
            }
            other => {
                return Err(io::Error::other(format!(
                    "unexpected RPC response on chunk {idx}: {other:?}"
                )));
            }
        }
    }

    Ok((
        manifest.build_number,
        target.as_str().to_owned(),
        total_chunks,
        last_msg,
    ))
}

/// The node identity file a node keeps in its data folder: `XCRNKEY1` and a 32-byte seed.
const NODE_IDENTITY_FILE: &str = "node_identity.bin";
const NODE_KEY_MAGIC: &[u8; 8] = b"XCRNKEY1";

/// Signs a build signal for the release at `manifest_path` with the key this node's shares are
/// authored with: the validator key of the node whose data folder is `node_data_dir`. The
/// miner states that it rebuilt the release from `source_tree_root` with `toolchain_digest`
/// and got exactly the manifest's binaries. Once the release keys retire, an updated version installs
/// only when miners holding 85% of the last 30 days' compute have signalled for it
/// (`docs/UPGRADES.md` §11). Returns the signal and the share author it speaks for.
pub fn cli_node_release_signal(
    node_data_dir: &Path,
    manifest_path: &Path,
    source_tree_root_hex: &str,
    toolchain_digest_hex: &str,
    built_binary: Option<&Path>,
) -> io::Result<(xcr_sdk::ReleaseBuildSignal, xcr_types::Address)> {
    let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
    let manifest_text = fs::read_to_string(manifest_path)?;
    let manifest = NodeReleaseManifest::from_manifest_text(&manifest_text).ok_or_else(|| {
        invalid(format!(
            "invalid XCR_NODE_RELEASE_V1 manifest at {}",
            manifest_path.display()
        ))
    })?;
    let hash = |name: &str, hex: &str| {
        xcr_sdk::decode_hex_32(hex.trim())
            .map(xcr_types::Hash32)
            .ok_or_else(|| invalid(format!("{name} must be 64 hex characters")))
    };
    let source_tree_root = hash("--source-tree-root", source_tree_root_hex)?;
    let toolchain_digest = hash("--toolchain-digest", toolchain_digest_hex)?;
    if source_tree_root == xcr_types::Hash32::ZERO || toolchain_digest == xcr_types::Hash32::ZERO {
        return Err(invalid(
            "a signal has to name the source tree and the toolchain that produced the binary"
                .to_owned(),
        ));
    }
    if let Some(path) = built_binary {
        let bytes = fs::read(path)?;
        let target = xcr_sdk::PlatformTarget::current().ok_or_else(|| {
            invalid("this machine has no release target to compare the binary with".to_owned())
        })?;
        let art = manifest.artifacts.get(&target).ok_or_else(|| {
            invalid(format!(
                "the manifest has no binary for {}",
                target.as_str()
            ))
        })?;
        if !art.verify_complete_binary(&bytes) {
            return Err(invalid(format!(
                "{} is not the binary the manifest names for {}",
                path.display(),
                target.as_str()
            )));
        }
    }
    let key_path = node_data_dir.join(NODE_IDENTITY_FILE);
    let raw = fs::read(&key_path)?;
    if raw.len() != 40 || &raw[..8] != NODE_KEY_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a node identity file", key_path.display()),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[8..40]);
    let identity = xcr_crypto::PeerIdentity::from_seed(seed);
    seed.fill(0);
    let mut key = identity.validator_keypair_clone();
    let signal = xcr_sdk::ReleaseBuildSignal::sign(
        &mut key,
        manifest.reproducible_build_hash(),
        source_tree_root,
        toolchain_digest,
    )
    .ok_or_else(|| io::Error::other("the node key is not a hybrid key"))?;
    Ok((signal, identity.address()))
}

/// Hands a replacement release policy or a build signal to the node at `node_addr`, which
/// checks it and passes it on to its peers. Returns the node's answer.
pub fn cli_release_document_seed(document_text: &str, node_addr: SocketAddr) -> io::Result<String> {
    let first = document_text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or_default();
    let format = first.strip_prefix("format=").unwrap_or_default();
    if format != xcr_sdk::RELEASE_SIGNAL_FORMAT && format != xcr_sdk::RELEASE_POLICY_ROTATION_FORMAT
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a build signal or a replacement release policy",
        ));
    }
    let wire = SeedNodeReleaseChunkWire {
        manifest_text: document_text.to_owned(),
        target: String::new(),
        chunk_index: 0,
        total_chunks: 0,
        chunk_bytes: Vec::new(),
        merkle_proof: Vec::new(),
    };
    let req = xcr_wallet::wrap_admin_rpc(node_addr, NodeRpcRequest::SeedNodeReleaseChunk(wire))?;
    match rpc_call(node_addr, &req, SEED_RPC_TIMEOUT)? {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => Ok(message),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => Err(io::Error::new(io::ErrorKind::PermissionDenied, message)),
        other => Err(io::Error::other(format!(
            "unexpected RPC response: {other:?}"
        ))),
    }
}

/// Queries `GetNodeUpdateStatus` on `node_addr`.
pub fn cli_node_update_status(node_addr: SocketAddr) -> io::Result<NodeUpdateStatusWire> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetNodeUpdateStatus,
        SEED_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::NodeUpdateStatus(status) => Ok(status),
        other => Err(io::Error::other(format!(
            "unexpected reply to GetNodeUpdateStatus: {other:?}"
        ))),
    }
}
