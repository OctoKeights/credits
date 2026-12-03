// SPDX-License-Identifier: Apache-2.0

//! Constant-time comparison and secret wiping.

/// Constant-time byte-slice equality check preventing timing side-channel leaks on tags and points.
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Zeroizes `buf` in place and inserts optimization + `SeqCst` compiler barriers so secret key
/// material cannot be optimized away on drop.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(buf);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
