// SPDX-License-Identifier: Apache-2.0

//! Shared by the wire-format tests of RPC and P2P messages.

/// Corrupted copies of `bytes`: truncations, one extra byte, and single-byte changes. Short
/// messages are probed at every position; long ones at their start, their end and evenly
/// spaced positions between, so a multi-megabyte sample stays quick.
pub(crate) fn mutations(bytes: &[u8]) -> Vec<Vec<u8>> {
    let len = bytes.len();
    let (head, spread, values): (usize, usize, &[u8]) = if len <= 8 * 1024 {
        (400, 200, &[0, 1, 2, 0x7f, 0xff])
    } else if len <= 256 * 1024 {
        (96, 48, &[0, 0xff])
    } else {
        (24, 12, &[0xff])
    };
    let mut positions: Vec<usize> = (0..len.min(head)).collect();
    positions.extend((head..len).step_by((len / spread).max(1)));
    positions.extend(len.saturating_sub(12)..len);
    let mut out = Vec::new();
    for &i in &positions {
        out.push(bytes[..i].to_vec());
        for &value in values
            .iter()
            .chain(&[bytes[i] ^ 0x80, bytes[i].wrapping_add(1)])
        {
            if value != bytes[i] {
                let mut m = bytes.to_vec();
                m[i] = value;
                out.push(m);
            }
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    out.push(longer);
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
