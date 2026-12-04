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

//! Calls that ask a node about itself or the chain: status, telemetry, light-client balance
//! proofs, supply, admin requests and the Mainnet genesis unlock.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_types::{Address, Amount, Hash32};
use xcr_zk::{StateInclusionProof, StateLeaf};

use crate::wallet_file::{cli_read_activity_history, load_wallet_seed};

pub(crate) const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Sends one request to a node and waits for its answer: [`xcr_net::rpc_call`], and the one
/// place every request this crate makes goes through. A wallet opened with its duress PIN
/// raises its silent SOS from here ([`crate::silent_sos::observe`]), whichever function sent
/// the request, so no way of moving money can be added that forgets to.
pub(crate) fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let response = xcr_net::rpc_call(node_addr, request, timeout);
    if let Ok(response) = &response {
        crate::silent_sos::observe(node_addr, request, response);
    }
    response
}

/// [`xcr_net::PersistentRpcChannel`], with every call passed through the same place as
/// [`rpc_call`].
pub(crate) struct PersistentRpcChannel {
    inner: xcr_net::PersistentRpcChannel,
    node_addr: SocketAddr,
}

impl PersistentRpcChannel {
    pub(crate) fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: xcr_net::PersistentRpcChannel::connect(node_addr)?,
            node_addr,
        })
    }

    pub(crate) fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        let response = self.inner.call(request, timeout);
        if let Ok(response) = &response {
            crate::silent_sos::observe(self.node_addr, request, response);
        }
        response
    }
}

/// Builds a tax CSV from the wallet's encrypted local history, optionally for one UTC year.
/// Returns the CSV and how many payments it lists. Reads only local files.
pub fn cli_tax_export(wallet_path: &WalletFile, year: Option<i64>) -> io::Result<(String, usize)> {
    let entries = cli_read_activity_history(wallet_path)?;
    let csv = xcr_sdk::tax_csv(&entries, year);
    let rows = csv.lines().count().saturating_sub(1);
    Ok((csv, rows))
}

/// Queries live node status (`epoch`, `circulating_supply`, `state_root`, etc.) over UDP.
pub fn cli_get_status(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)
}

/// Queries extended live node telemetry (`connected_peers`, `active_miners`, etc.) over UDP,
/// falling back to `GetStatus` on older nodes.
pub fn cli_get_telemetry(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    if let Ok(resp @ NodeRpcResponse::NetworkTelemetry { .. }) = rpc_call(
        node_addr,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(2_000),
    ) {
        return Ok(resp);
    }
    cli_get_status(node_addr)
}

/// Queries and cryptographically verifies a `<256-byte` Merkle `StateInclusionProof`
/// so a lightweight wallet never blindly trusts an RPC node's reported balance.
pub fn cli_verify_light_balance(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&master);
    let address = kp.address();

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        inclusion_proof_bytes,
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account not present in node's AuthenticatedStateTree",
        ));
    };

    let branch = StateInclusionProof::from_bytes(&inclusion_proof_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed StateInclusionProof bytes",
        )
    })?;
    let leaf = StateLeaf {
        address,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
    };
    if !branch.verify(&leaf, &authenticated_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: untrusted RPC returned forged balance failing Merkle verification!",
        ));
    }
    Ok((
        address,
        balance,
        nonce,
        inclusion_proof_bytes.len(),
        authenticated_root,
    ))
}

/// Wraps an operator RPC request in `NodeRpcRequest::WithAdminToken` using the node's
/// `<data_dir>/admin.cookie` secret.
pub fn wrap_admin_rpc(node_addr: SocketAddr, inner: NodeRpcRequest) -> io::Result<NodeRpcRequest> {
    let token = xcr_sdk::resolve_admin_token_for_node(node_addr).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing admin.cookie for local node (set --admin-cookie <path> or XCR_ADMIN_COOKIE)",
        )
    })?;
    Ok(NodeRpcRequest::WithAdminToken {
        token,
        inner: Box::new(inner),
    })
}

/// Sends a graceful `ShutdownDaemon` RPC command to `node_addr`.
pub fn cli_shutdown_daemon(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let req = wrap_admin_rpc(node_addr, NodeRpcRequest::ShutdownDaemon)?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Queries a validator via `InspectQuery` and cryptographically verifies any returned `<256B`
/// Merkle `StateInclusionProof`.
pub fn cli_inspect_query(
    node_addr: SocketAddr,
    query: &str,
) -> io::Result<(NodeRpcResponse, bool)> {
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery {
            query: query.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let merkle_ok = match &resp {
        NodeRpcResponse::InspectResult {
            kind: 1,
            address,
            balance,
            nonce,
            daily_limit,
            daily_spent,
            current_day,
            authenticated_root,
            inclusion_proof_bytes,
            ..
        } => StateInclusionProof::from_bytes(inclusion_proof_bytes).is_some_and(|branch| {
            branch.verify(
                &StateLeaf {
                    address: *address,
                    balance: *balance,
                    nonce: *nonce,
                    daily_limit: *daily_limit,
                    daily_spent: *daily_spent,
                    current_day: *current_day,
                },
                authenticated_root,
            )
        }),
        NodeRpcResponse::InspectResult { kind: 2, .. } => true,
        _ => false,
    };
    Ok((resp, merkle_ok))
}

pub fn cli_supply_check(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetSupplyAndContractsSummary,
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Unlocks Mainnet `Epoch 0` on a local loopback `--mainnet` standby peer once the first
/// post-`2027-01-01T00:00:00Z` Bitcoin block hash (`64` hex chars) has been observed.
pub fn cli_unlock_mainnet_genesis(
    btc_block_hash_hex: &str,
    public_headline: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let clean_hex = btc_block_hash_hex.trim().to_ascii_lowercase();
    if clean_hex.len() != 64 || !clean_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Bitcoin block hash must be 64 hexadecimal characters",
        ));
    }
    let headline = if public_headline.trim().is_empty() {
        format!("2027-01-01 00:00 UTC — Credits (XCR) Fair Open Genesis (BTC {clean_hex})")
    } else {
        public_headline.trim().to_owned()
    };
    let req = wrap_admin_rpc(
        node_addr,
        NodeRpcRequest::UnlockMainnetGenesis {
            btc_block_hash_hex: clean_hex,
            public_headline: headline,
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}
