// SPDX-License-Identifier: Apache-2.0

//! The unencrypted handshake packets that open a session, and their bytes.

use super::*;

/// Unencrypted outer control packets carried on `ChannelTag::P2pHandshake`.
///
/// The four handshake flights (`xcr_crypto::aead`, handshake version 2) each have a tag of
/// their own. Tags `1` and `2` were the two flights of handshake version 1; they are retired
/// and never parsed, so a peer that still speaks version 1 gets no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pHandshakePacket {
    /// Flight 1: the initiator's network and fresh keys.
    Init(HandshakeInit),
    /// Flight 2: the responder's fresh key and ML-KEM ciphertext.
    Resp(HandshakeResp),
    /// Flight 3: the initiator's hybrid identity proof.
    InitiatorAuth(HandshakeAuth),
    /// Flight 4: the responder's hybrid identity proof.
    ResponderAuth(HandshakeAuth),
    /// Simultaneous outbound NAT pinhole opener sent prior to `Init`.
    HolePunchProbe { sender: Address },
}

impl P2pHandshakePacket {
    /// Tags of the version-1 handshake flights, which are never parsed or sent again.
    pub const RETIRED_TAGS: [u8; 2] = [1, 2];

    pub fn encode(&self) -> Vec<u8> {
        let (tag, raw) = match self {
            Self::HolePunchProbe { sender } => (3, sender.as_bytes().to_vec()),
            Self::Init(init) => (4, init.to_bytes()),
            Self::Resp(resp) => (5, resp.to_bytes()),
            Self::InitiatorAuth(auth) => (6, auth.to_bytes()),
            Self::ResponderAuth(auth) => (7, auth.to_bytes()),
        };
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(tag);
        out.extend_from_slice(&raw);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let body = &bytes[1..];
        match tag {
            3 if body.len() == 32 => Some(Self::HolePunchProbe {
                sender: Address::from_bytes(body.try_into().ok()?),
            }),
            4 => Some(Self::Init(HandshakeInit::from_bytes(body)?)),
            5 => Some(Self::Resp(HandshakeResp::from_bytes(body)?)),
            6 => Some(Self::InitiatorAuth(HandshakeAuth::from_bytes(body)?)),
            7 => Some(Self::ResponderAuth(HandshakeAuth::from_bytes(body)?)),
            _ => None,
        }
    }
}
