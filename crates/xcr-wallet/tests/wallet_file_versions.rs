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

//! Wallet files on disk across format versions (`docs/SECURITY.md`, "Wallet file versions"):
//! an older file is migrated only after it opens, with the old file kept as a backup until the
//! next successful open; a file from a newer version is never opened or written over; and the
//! current plain format never changes in place.
//!
//! The fixtures are `crates/xcr-sdk/tests/vectors/wallet_files/` (see `wallet_file_formats.rs`
//! there): one wallet file of every version ever written.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_sdk::key_file::SEALED_WALLET;
use xcr_sdk::owner_only::is_owner_only;
use xcr_sdk::{PAIRED_ARGON2_WALLET_MAGIC, SlotRole, ZeroizingPassphrase, keystore_needs_upgrade};
use xcr_wallet::duress_pin::{
    remove_duress_pin, set_duress_pin, unlock_and_pair, write_wallet_file,
};
use xcr_wallet::{
    WalletFile, cli_decrypt_wallet_file, cli_encrypt_wallet_file, load_master_seed,
    load_wallet_seed_with_password, new_wallet_file_bytes, open_wallet_file, save_wallet_seed,
};

const SEED: [u8; 32] = *b"credits wallet fixture seed 0001";
const PASS: &str = "correct horse battery staple";

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../xcr-sdk/tests/vectors/wallet_files")
        .join(name);
    fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "xcr-wallet-versions-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn with_pass(path: &Path) -> WalletFile {
    WalletFile::with_passphrase(path, ZeroizingPassphrase::new(PASS.to_owned()))
}

/// Proves CLAIM-WAL-01: an older wallet file is moved to the current version only once it has
/// opened, atomically, keeping the old file as an owner-only backup until the next open.
#[test]
fn an_older_wallet_file_is_migrated_with_a_backup_kept_until_the_next_open() {
    for v in 1..SEALED_WALLET.newest {
        let old = fixture(&format!("xcrenc{v:02}.wallet"));
        let dir = temp(&format!("migrate-{v}"));
        let path = dir.join("my.wallet");
        fs::write(&path, &old).unwrap();

        // A wrong passphrase writes nothing.
        let wrong = WalletFile::with_passphrase(&path, ZeroizingPassphrase::new("nope".into()));
        assert!(open_wallet_file(&wrong).is_err());
        assert_eq!(fs::read(&path).unwrap(), old);
        assert_eq!(names(&dir), ["my.wallet"]);

        // The right one opens it, then moves it to the current version with a backup beside it.
        let opened = open_wallet_file(&with_pass(&path)).unwrap();
        assert_eq!(opened.seed.as_bytes(), &SEED);
        let now = fs::read(&path).unwrap();
        assert_eq!(now[..8], PAIRED_ARGON2_WALLET_MAGIC, "XCRENC{v:02}");
        assert!(!keystore_needs_upgrade(&now));
        let backup_name = format!("my.wallet.v{v:02}.bak");
        let backup = dir.join(&backup_name);
        assert_eq!(fs::read(&backup).unwrap(), old, "XCRENC{v:02}");
        assert_eq!(names(&dir), ["my.wallet".to_owned(), backup_name]);
        #[cfg(any(unix, windows))]
        assert!(is_owner_only(&backup) && is_owner_only(&path));

        // The next successful open of the migrated file removes the backup.
        assert_eq!(load_master_seed(&with_pass(&path)).unwrap(), SEED);
        assert_eq!(names(&dir), ["my.wallet"]);
        assert_eq!(fs::read(&path).unwrap(), now);
        let _ = fs::remove_dir_all(&dir);
    }

    // The apps' unlock does the same.
    let dir = temp("migrate-apps");
    let path = dir.join("wallet.dat");
    let old = fixture("xcrenc03.wallet");
    fs::write(&path, &old).unwrap();
    assert_eq!(unlock_and_pair(&path, PASS).unwrap().seed.as_bytes(), &SEED);
    assert_eq!(fs::read(dir.join("wallet.dat.v03.bak")).unwrap(), old);
    assert_eq!(unlock_and_pair(&path, PASS).unwrap().role, SlotRole::Alone);
    assert_eq!(names(&dir), ["wallet.dat"]);

    // A legacy file with a decoy opens but stays as it is until its duress PIN is set again.
    let decoy = fixture("xcrenc04-decoy.wallet");
    fs::write(&path, &decoy).unwrap();
    assert_eq!(
        open_wallet_file(&with_pass(&path)).unwrap().role,
        SlotRole::Guarded
    );
    assert_eq!(fs::read(&path).unwrap(), decoy);
    assert_eq!(names(&dir), ["wallet.dat"]);
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-WAL-01: a wallet file a newer version of Credits wrote is refused with an
/// upgrade message by every function that opens or writes wallet files, and stays untouched.
#[test]
fn a_wallet_file_from_a_newer_version_is_never_opened_or_written_over() {
    let mut sealed = fixture("xcrenc06.wallet");
    sealed[..8].copy_from_slice(SEALED_WALLET.magic(SEALED_WALLET.newest + 1).as_bytes());
    let mut plain = fixture("xcrseed1.wallet");
    plain[..8].copy_from_slice(b"XCRSEED2");
    plain.extend_from_slice(&[7; 9]);

    for newer in [sealed, plain] {
        let dir = temp("newer");
        let path = dir.join("my.wallet");
        fs::write(&path, &newer).unwrap();
        let refused = |r: io::Result<()>| {
            let e = r.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}");
            assert!(e.to_string().contains("newer version"), "{e}");
        };
        refused(open_wallet_file(&with_pass(&path)).map(drop));
        refused(open_wallet_file(&WalletFile::new(&path)).map(drop));
        refused(load_wallet_seed_with_password(&path, Some(PASS)).map(drop));
        refused(cli_encrypt_wallet_file(
            &with_pass(&path),
            "a new passphrase",
        ));
        refused(cli_decrypt_wallet_file(
            &with_pass(&path),
            &dir.join("copy.wallet"),
        ));
        refused(save_wallet_seed(&with_pass(&path), &SEED));
        refused(save_wallet_seed(&WalletFile::new(&path), &SEED));
        refused(write_wallet_file(
            &path,
            &new_wallet_file_bytes(&SEED, None).unwrap(),
        ));
        refused(unlock_and_pair(&path, PASS).map(drop));
        for msg in [
            set_duress_pin(&path, PASS, "2580", None)
                .map(drop)
                .unwrap_err(),
            remove_duress_pin(&path, PASS).unwrap_err(),
        ] {
            assert!(msg.contains("newer version"), "{msg}");
        }
        assert_eq!(fs::read(&path).unwrap(), newer);
        assert_eq!(names(&dir), ["my.wallet"]);
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Proves CLAIM-WAL-01: the plain wallet format never changes in place.
#[test]
fn the_plain_wallet_format_has_not_changed() {
    const FROZEN: &str = "The plain wallet file format (XCRSEED1) no longer serialises the fixed \
        fixture to the same bytes. Plain wallet files are on users' disks: never change a format \
        in place. Give the change the next version (XCRSEED2: raise \
        xcr_secrets::key_file::PLAIN_WALLET.newest), keep reading XCRSEED1, and add a fixture \
        for the new version (docs/SECURITY.md, \"Wallet file versions\").";
    let fixed = fixture("xcrseed1.wallet");
    assert_eq!(
        new_wallet_file_bytes(&SEED, None).unwrap(),
        fixed,
        "{FROZEN}"
    );
    let dir = temp("plain");
    let path = dir.join("plain.wallet");
    save_wallet_seed(&WalletFile::new(&path), &SEED).unwrap();
    assert_eq!(fs::read(&path).unwrap(), fixed, "{FROZEN}");
    #[cfg(any(unix, windows))]
    assert!(is_owner_only(&path));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-WAL-01: making a wallet (`init-wallet`, `recover`, `combine-backup`, ...) never
/// writes over a wallet file that is already there, encrypted or not; the old file stays
/// byte for byte.
#[test]
fn making_a_wallet_never_writes_over_an_existing_one() {
    let dir = temp("no-overwrite");
    for (name, pass) in [("plain.wallet", None), ("sealed.wallet", Some(PASS))] {
        let path = dir.join(name);
        let first = match pass {
            Some(_) => with_pass(&path),
            None => WalletFile::new(&path),
        };
        save_wallet_seed(&first, &SEED).unwrap();
        let before = fs::read(&path).unwrap();
        for wallet in [with_pass(&path), WalletFile::new(&path)] {
            let e = save_wallet_seed(&wallet, &[0x42; 32]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
            assert!(e.to_string().contains("left as it is"), "{e}");
        }
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    let _ = fs::remove_dir_all(&dir);
}
