// SPDX-License-Identifier: Apache-2.0

//! Multisig accounts: creating a policy, signing a share and combining shares.

use std::io;
use std::path::Path;

use xcr_sdk::{
    MultisigShare, UnsignedColdTransfer, hex_encode_into, multisig_combine_cold_transfer,
    multisig_sign_cold_transfer, policy_from_uri, policy_to_uri,
};

use crate::cold_signing::parse_watch_pubkey_hex;
use crate::helpers::{csv_items, invalid_input};
use crate::wallet_file::load_wallet_seed;

/// Builds a k-of-n multisig account from members' 66-hex hybrid pocket keys (from
/// `export-pubkey`). Returns the `xcrmsig1_` policy, the account's 66-hex watch-only key and
/// its address.
pub fn cli_multisig_create(
    threshold: u8,
    members_csv: &str,
) -> io::Result<(String, String, xcr_types::Address)> {
    let members = csv_items(members_csv)
        .map(|hex| {
            parse_watch_pubkey_hex(hex)
                .ok_or_else(|| invalid_input(format!("invalid 66-hex member key `{hex}`")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let policy = xcr_crypto::MultisigPolicy::new(threshold, members).ok_or_else(|| {
        invalid_input(format!(
            "need 1 <= threshold <= members <= {} distinct hybrid member keys",
            xcr_crypto::MAX_MULTISIG_MEMBERS
        ))
    })?;
    let account = policy.account_public_key();
    let mut hex66 = String::with_capacity(66);
    hex_encode_into(&mut hex66, &[account.scheme as u8]);
    hex_encode_into(&mut hex66, account.merkle_root.as_bytes());
    Ok((policy_to_uri(&policy), hex66, account.to_address()))
}

/// Signs an `xcrunsigned1_` transfer from a multisig account as one member (this wallet).
pub fn cli_multisig_sign(
    wallet_path: &Path,
    policy_uri: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let unsigned = UnsignedColdTransfer::from_uri(unsigned_uri)
        .ok_or_else(|| invalid_input("invalid xcrunsigned1_ URI"))?;
    let seed = load_wallet_seed(wallet_path)?;
    multisig_sign_cold_transfer(&crate::cli_chain(), &policy, &seed, &unsigned)
        .map(|share| share.to_uri())
        .map_err(invalid_input)
}

/// Combines members' `xcrshare1_` signatures into the `xcrsigned2_` reply.
pub fn cli_multisig_combine(
    policy_uri: &str,
    shares_csv: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let unsigned = UnsignedColdTransfer::from_uri(unsigned_uri)
        .ok_or_else(|| invalid_input("invalid xcrunsigned1_ URI"))?;
    let shares = csv_items(shares_csv)
        .map(|uri| {
            MultisigShare::from_uri(uri)
                .ok_or_else(|| invalid_input("invalid xcrshare1_ signature"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    multisig_combine_cold_transfer(&crate::cli_chain(), &policy, &unsigned, &shares)
        .map(|signed| signed.to_uri())
        .map_err(invalid_input)
}
