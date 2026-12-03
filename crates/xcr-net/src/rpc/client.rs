// SPDX-License-Identifier: Apache-2.0

//! The RPC client: one-shot calls, a persistent channel, and retrying contract operations
//! until they are sealed.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_types::Hash32;

use crate::{ChannelTag, UdpQuicEndpoint};

use super::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2};

/// Persistent reusable UDP RPC channel avoiding per-request kernel socket `bind`/`close` syscalls
/// and matching transaction receipts by `tx.id` so late retry datagrams never cross streams.
pub struct PersistentRpcChannel {
    ep: UdpQuicEndpoint,
    node_addr: SocketAddr,
    payload_buf: Vec<u8>,
}

impl PersistentRpcChannel {
    pub fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        let local_bind: SocketAddr = match node_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let attempt_timeout = if node_addr.ip().is_loopback() {
            Duration::from_millis(600)
        } else {
            Duration::from_millis(1_800)
        };
        let ep = UdpQuicEndpoint::bind(local_bind, 0xc11e_0002, attempt_timeout)?;
        Ok(Self {
            ep,
            node_addr,
            payload_buf: Vec::with_capacity(512),
        })
    }

    pub fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        self.payload_buf.clear();
        request.encode_into(&mut self.payload_buf);
        let started = Instant::now();
        let mut deadline = started + timeout;
        let mut pending: Option<NodeRpcResponse> = None;
        let mut need_send = true;
        loop {
            if need_send {
                self.ep.send_1rtt_raw(
                    self.node_addr,
                    ChannelTag::ClientRpcRequest,
                    &self.payload_buf,
                )?;
            }
            match self.ep.recv_packet() {
                Ok((src, pkt)) => {
                    if src.port() != self.node_addr.port()
                        || (!self.node_addr.ip().is_unspecified()
                            && src.ip() != self.node_addr.ip())
                    {
                        need_send = false;
                        continue;
                    }
                    let Some(resp_frame) = pkt.frame else {
                        need_send = false;
                        continue;
                    };
                    if resp_frame.channel != ChannelTag::ClientRpcResponse {
                        need_send = false;
                        continue;
                    }
                    let Some(decoded) = NodeRpcResponse::decode(&resp_frame.payload) else {
                        need_send = false;
                        continue;
                    };
                    if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                        let wrapped = NodeRpcRequest::WithCookie {
                            cookie,
                            inner: Box::new(request.clone()),
                        };
                        self.payload_buf.clear();
                        wrapped.encode_into(&mut self.payload_buf);
                        need_send = true;
                        continue;
                    }
                    if let NodeRpcResponse::ContractPending {
                        op_id,
                        retry_after_ms,
                    } = decoded
                    {
                        if op_id != contract_op_id(&request.encode()) {
                            // A late answer to an earlier request on this socket.
                            need_send = false;
                            continue;
                        }
                        // The operation waits for the next seal: ask for its result until it
                        // has run.
                        deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                        if Instant::now() >= deadline {
                            return Ok(decoded);
                        }
                        pending = Some(decoded);
                        std::thread::sleep(contract_retry_delay(retry_after_ms));
                        self.payload_buf.clear();
                        NodeRpcRequest::GetContractReceipt { op_id }
                            .encode_into(&mut self.payload_buf);
                        need_send = true;
                        continue;
                    }
                    // Discard any late duplicate receipt from an earlier transaction on this persistent socket:
                    if let (
                        NodeRpcRequest::SubmitBulletproofFastPay { tx, .. },
                        NodeRpcResponse::FastPayReceipt { tx_id, .. },
                    ) = (request, &decoded)
                        && tx.id != *tx_id
                    {
                        need_send = false;
                        continue;
                    }
                    return Ok(decoded);
                }
                Err(e)
                    if (e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::WouldBlock)
                        && Instant::now() < deadline =>
                {
                    need_send = true;
                    continue;
                }
                Err(e) => return pending.ok_or(e),
            }
        }
    }
}

/// How long a client keeps asking for the receipt of a contract operation that is waiting for
/// a seal, however short the timeout it was called with: two Mainnet epochs and some slack.
pub const CONTRACT_SEAL_PATIENCE: Duration = Duration::from_secs(150);

/// The id of a contract operation: a hash of the encoded request, exactly as it is gossiped and
/// listed in a seal.
pub fn contract_op_id(encoded_rpc: &[u8]) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OP.V1", &[encoded_rpc])
}

pub(crate) fn contract_retry_delay(retry_after_ms: u32) -> Duration {
    Duration::from_millis(u64::from(retry_after_ms).clamp(20, 1_000))
}

/// Sends a 1-RTT UDP RPC request to `node_addr` with automatic idempotent packet-loss retry.
/// Unclaimed stealth outputs a node lists per page.
pub const STEALTH_OUTPUTS_PER_PAGE: usize = 64;

/// Every unclaimed stealth output `node` knows, fetched a page at a time. Nodes used to list
/// only the first 32, so a payment that sorted later could never be found by its recipient
/// (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.4). A node from before paging returns one short
/// page, which ends the loop.
pub fn fetch_all_stealth_outputs(
    node: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<StealthOutputRecordV2>> {
    let mut all = Vec::new();
    let mut req = NodeRpcRequest::GetStealthOutputsV2;
    loop {
        let NodeRpcResponse::StealthOutputsV2 { outputs } = rpc_call(node, &req, timeout)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected stealth output listing reply",
            ));
        };
        let after = (outputs.len() >= STEALTH_OUTPUTS_PER_PAGE)
            .then(|| outputs.last().map(|o| o.0))
            .flatten();
        all.extend(outputs);
        match after {
            Some(after) => req = NodeRpcRequest::GetStealthOutputsAfter { after },
            None => return Ok(all),
        }
    }
}

pub fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let local_bind: SocketAddr = match node_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let attempt_timeout = if node_addr.ip().is_loopback() {
        timeout.min(Duration::from_millis(600))
    } else {
        timeout.min(Duration::from_millis(1_800))
    };
    let mut ep = UdpQuicEndpoint::bind(local_bind, 0xc11e_0001, attempt_timeout)?;
    let mut payload = request.encode();
    let op_id = contract_op_id(&payload);
    let started = Instant::now();
    let mut deadline = started + timeout;
    let mut pending: Option<NodeRpcResponse> = None;
    loop {
        ep.send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, &payload)?;
        match ep.recv_packet() {
            Ok((src, pkt)) => {
                if src.port() != node_addr.port()
                    || (!node_addr.ip().is_unspecified() && src.ip() != node_addr.ip())
                {
                    continue;
                }
                let Some(resp_frame) = pkt.frame else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing RPC response frame",
                    ));
                };
                if resp_frame.channel != ChannelTag::ClientRpcResponse {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected channel tag on RPC reply",
                    ));
                }
                let decoded = NodeRpcResponse::decode(&resp_frame.payload).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "malformed RPC reply payload")
                })?;
                if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                    payload = NodeRpcRequest::WithCookie {
                        cookie,
                        inner: Box::new(request.clone()),
                    }
                    .encode();
                    continue;
                }
                if let NodeRpcResponse::ContractPending {
                    op_id: pending_id,
                    retry_after_ms,
                } = decoded
                {
                    if pending_id != op_id {
                        continue;
                    }
                    // The operation waits for the next seal: ask for its result until it has
                    // run.
                    deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                    if Instant::now() >= deadline {
                        return Ok(decoded);
                    }
                    pending = Some(decoded);
                    std::thread::sleep(contract_retry_delay(retry_after_ms));
                    payload = NodeRpcRequest::GetContractReceipt { op_id }.encode();
                    continue;
                }
                return Ok(decoded);
            }
            Err(e)
                if (e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock)
                    && Instant::now() < deadline =>
            {
                continue;
            }
            Err(e) => return pending.ok_or(e),
        }
    }
}
