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
