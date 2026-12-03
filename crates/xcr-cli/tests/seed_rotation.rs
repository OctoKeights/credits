// SPDX-License-Identifier: Apache-2.0

//! Finding and replacing keys made by earlier builds, whose seeds came from the clock
//! (`docs/QUANTUM_READINESS.md` §3.4). Everything here works offline.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;

/// Serialises tests in this binary that read or override `xcr_cli`'s process-global
/// `--password` setting (`set_cli_wallet_password`), preventing parallel test threads from
/// encrypting or unlocking each other's temporary wallets.
static CLI_PASSWORD_TEST_LOCK: Mutex<()> = Mutex::new(());

use xcr_cli::{
    cli_check_seed, cli_move_to_new_wallet_with_seeds, cli_move_wallet, cli_release_keygen,
    load_wallet_seed_with_password, save_wallet_seed,
};
use xcr_sdk::{encrypt_wallet_seed, is_current_seed, new_master_seed};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr-seeds-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A UDP port nothing answers on, so RPCs fail quickly and nothing leaves the machine.
fn no_node() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

#[test]
fn check_seed_tells_old_wallets_from_new_ones() {
    let _guard = CLI_PASSWORD_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = temp_dir("check");
    let old = dir.join("old.wallet");
    let new = dir.join("new.wallet");
    save_wallet_seed(&old, &[42u8; 32]).unwrap();
    save_wallet_seed(&new, &new_master_seed()).unwrap();

    let o = cli_check_seed(&old).unwrap();
    assert!(!o.current);
    assert!(!o.file_leaks_seed, "a plain file has no salt");
    assert!(cli_check_seed(&new).unwrap().current);

    // Earlier builds used the first half of the seed as the keystore's clear-text salt.
    let leaky = dir.join("leaky.wallet");
    let seed = [42u8; 32];
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&seed[..16]);
    std::fs::write(&leaky, encrypt_wallet_seed(&seed, "pw", salt, 1).unwrap()).unwrap();
    xcr_cli::set_cli_wallet_password(Some("pw".into()));
    let l = cli_check_seed(&leaky).unwrap();
    xcr_cli::set_cli_wallet_password(None);
    assert!(!l.current && l.file_leaks_seed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn release_keygen_refuses_an_old_key_and_makes_a_new_one() {
    let _guard = CLI_PASSWORD_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = temp_dir("release");
    let old = dir.join("release-signing.wallet");
    save_wallet_seed(&old, &[9u8; 32]).unwrap();
    let err = cli_release_keygen(&old).unwrap_err().to_string();
    assert!(err.contains("earlier build"), "{err}");

    let fresh = dir.join("release-signing-v2.wallet");
    let pk = cli_release_keygen(&fresh).unwrap();
    assert_eq!(pk.len(), 64);
    assert!(cli_check_seed(&fresh).unwrap().current);
    // Running it again reads the same key back.
    assert_eq!(cli_release_keygen(&fresh).unwrap(), pk);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn moving_nothing_needs_no_network() {
    let a = [1u8; 32];
    let b = new_master_seed();
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    assert_eq!(
        cli_move_to_new_wallet_with_seeds(&a, &b, fee, no_node()).unwrap(),
        Amount::ZERO,
        "a balance that only covers the fee moves nothing"
    );
    assert!(
        cli_move_to_new_wallet_with_seeds(&a, &a, Amount::from_bits(1_000), no_node()).is_err()
    );
}

#[test]
fn move_wallet_saves_the_new_wallet_first_and_reuses_it_on_retry() {
    let _guard = CLI_PASSWORD_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = temp_dir("move");
    let old = dir.join("old.wallet");
    let new = dir.join("new.wallet");
    save_wallet_seed(&old, &[42u8; 32]).unwrap();

    // No node answers, so the move fails, but the new wallet is already saved and encrypted.
    assert!(cli_move_wallet(&old, &new, Some("pw"), no_node()).is_err());
    let first = *load_wallet_seed_with_password(&new, Some("pw"))
        .unwrap()
        .as_bytes();
    assert!(is_current_seed(&first));
    assert!(
        load_wallet_seed_with_password(&new, None).is_err(),
        "never written in the clear"
    );

    // A retry moves the money to the same wallet, whose words were shown the first time.
    assert!(cli_move_wallet(&old, &new, Some("pw"), no_node()).is_err());
    let again = *load_wallet_seed_with_password(&new, Some("pw"))
        .unwrap()
        .as_bytes();
    assert_eq!(again, first);

    // An old wallet is never accepted as the new one.
    let also_old = dir.join("also-old.wallet");
    save_wallet_seed(&also_old, &[43u8; 32]).unwrap();
    let err = cli_move_wallet(&old, &also_old, None, no_node())
        .unwrap_err()
        .to_string();
    assert!(err.contains("earlier build"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
