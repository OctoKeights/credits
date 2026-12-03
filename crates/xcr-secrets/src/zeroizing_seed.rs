// SPDX-License-Identifier: Apache-2.0

//! A 32-byte secret that is wiped from memory when it is dropped.

use core::hint::black_box;

/// Wrapper around a 32-byte master seed that scrubs its bytes from RAM on `Drop`.
#[derive(Clone)]
pub struct ZeroizingSeed([u8; 32]);

impl ZeroizingSeed {
    #[inline]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self(seed)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        black_box(&self.0);
    }
}
