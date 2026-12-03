// SPDX-License-Identifier: Apache-2.0

//! Small parsing helpers shared by the wallet modules.

use std::io;

use xcr_sdk::hex_decode_array;

pub(crate) fn decode_hex32_cli(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s.trim())
}

pub(crate) fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

pub(crate) fn csv_items(csv: &str) -> impl Iterator<Item = &str> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn decode_hex33_cli(s: &str) -> Option<[u8; 33]> {
    hex_decode_array::<33>(s.trim())
}
