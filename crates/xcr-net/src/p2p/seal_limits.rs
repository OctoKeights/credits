// SPDX-License-Identifier: Apache-2.0

//! What one epoch seal may carry: its limits, and the reserves its contract operations spend from.

use super::*;

/// Most contract operations one seal may put in order. Operations a seal has no room for wait
/// for the next one.
pub const MAX_SEAL_OPS: usize = 256;

/// Most Pockets one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_POCKETS: usize = 192;
/// Most stealth outputs one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_STEALTH: usize = 64;
/// Most stealth outputs one [`P2pMessage::RequestStealthFunding`] may ask about.
pub const MAX_REQUESTED_STEALTH_FUNDING: usize = 64;

/// What a seal gives its contract operations to spend.
///
/// Instant payments are not ordered by seals: a payment is final when the committee certifies
/// it, and it reaches each node when it reaches it. So at the moment a seal's operations run,
/// two honest nodes may differ in which payments they have applied. An operation that took
/// money from a Pocket, or claimed a stealth output, would then find different amounts on
/// different nodes. A seal therefore says exactly what its operations start from:
///
/// - `pockets`: each Pocket the operations may take money from, with the number of payments the
///   Pocket has made. A node runs the seal only when the Pocket stands at exactly that number
///   on its own ledger, and the operations may lower the balance of no other Pocket.
/// - `stealth`: each stealth output the operations may claim, with the amount claimed from
///   it. A node runs the seal only when it holds at least that much in the output, and a claim
///   takes exactly that much.
///
/// Both lists are in address order and name an address once, so the same reserves always have
/// the same bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealReserves {
    pub pockets: Vec<(Address, u64)>,
    pub stealth: Vec<(Address, Amount)>,
}

impl SealReserves {
    pub fn is_empty(&self) -> bool {
        self.pockets.is_empty() && self.stealth.is_empty()
    }

    pub fn encoded_len(&self) -> usize {
        4 + self.pockets.len() * 40 + 4 + self.stealth.len() * 40
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.pockets.len() as u32).to_le_bytes());
        for (address, payments_made) in &self.pockets {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&payments_made.to_le_bytes());
        }
        out.extend_from_slice(&(self.stealth.len() as u32).to_le_bytes());
        for (address, amount) in &self.stealth {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&amount.bits().to_le_bytes());
        }
    }

    /// Reads reserves, refusing lists that are too long, out of address order, or that name an
    /// address twice.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        fn list(bytes: &[u8], pos: &mut usize, max: usize) -> Option<Vec<(Address, u64)>> {
            let count = take_u32(bytes, pos)? as usize;
            if count > max || count > bytes.get(*pos..)?.len() / 40 {
                return None;
            }
            let mut out: Vec<(Address, u64)> = Vec::with_capacity(count);
            for _ in 0..count {
                let address = Address::from_bytes(take32(bytes, pos)?);
                let value = take_u64(bytes, pos)?;
                if out.last().is_some_and(|(last, _)| *last >= address) {
                    return None;
                }
                out.push((address, value));
            }
            Some(out)
        }
        let pockets = list(bytes, pos, MAX_SEAL_RESERVED_POCKETS)?;
        let stealth = list(bytes, pos, MAX_SEAL_RESERVED_STEALTH)?
            .into_iter()
            .map(|(address, bits)| (address, Amount::from_bits(bits)))
            .collect();
        Some(Self { pockets, stealth })
    }
}

/// Most contract operation ids one [`P2pMessage::RequestContractOps`] may ask for.
pub const MAX_REQUESTED_CONTRACT_OPS: usize = MAX_SEAL_OPS;

/// Most bytes the shares of one seal may take on the wire, so a seal proposal (shares,
/// operation ids, header and a quantum-safe proposer signature) always fits one transport
/// packet.
pub const MAX_SEAL_SHARES_WIRE_BYTES: usize = 100 * 1024;
const _: () = assert!(
    MAX_SEAL_SHARES_WIRE_BYTES
        + 4
        + MAX_SEAL_OPS * 32
        + 8
        + (MAX_SEAL_RESERVED_POCKETS + MAX_SEAL_RESERVED_STEALTH) * 40
        + 4 * 1024
        + xcr_consensus::MAX_SEAL_SIGNATURE_BYTES
        <= crate::transport::MAX_FRAGMENTED_PACKET_BYTES
);

/// The wire size of a seal's `shares`, as counted against [`MAX_SEAL_SHARES_WIRE_BYTES`].
pub fn seal_shares_wire_bytes(shares: &[(ComputeShare, PublicKey, PublicKey)]) -> usize {
    shares
        .iter()
        .map(|(sh, _, _)| share_encoded_len(sh) + 66)
        .sum()
}
