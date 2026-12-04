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

//! Wallet passphrases on the command line (audit XCR-13, XCR-14): never on argv or in the
//! environment, passed explicitly to every call, every keystore written in the one two-slot
//! format, a decoy kept across a password change, and `decrypt-wallet` writing a new file
//! without touching the encrypted one. Everything here works offline.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use xcr_cli::{
    WalletFile, cli_check_seed, cli_export_backup_words, load_master_seed, save_wallet_seed,
};
use xcr_sdk::{
    PAIRED_WALLET_LEN, SlotRole, ZeroizingPassphrase, is_paired_wallet_bytes, new_master_seed,
    open_paired_wallet, seal_legacy_xcrenc03, set_decoy,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr-pass-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `xcr-cli <args> --wallet <wallet>`, feeding `stdin` (with `--password-stdin` when given).
fn cli(wallet: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xcr-cli"));
    cmd.args(args)
        .arg("--wallet")
        .arg(wallet)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match stdin {
        Some(_) => {
            cmd.arg("--password-stdin").stdin(Stdio::piped());
        }
        None => {
            cmd.stdin(Stdio::null());
        }
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn pass(p: &str) -> ZeroizingPassphrase {
    ZeroizingPassphrase::from(p)
}

#[test]
fn a_password_on_the_command_line_is_refused() {
    let dir = temp_dir("argv");
    let wallet = dir.join("w.wallet");
    save_wallet_seed(&WalletFile::new(&wallet), &new_master_seed()).unwrap();
    let out = cli(&wallet, &["check-seed", "--password", "hunter22"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown option: --password"));
    let _ = fs::remove_dir_all(&dir);
}

/// Recovery words rebuild the whole wallet, so like a passphrase they are never taken from the
/// command line: they come from standard input (after the new wallet's passphrase) or a
/// hidden prompt.
#[test]
fn recovery_words_are_never_taken_from_the_command_line() {
    let dir = temp_dir("words");
    let original = dir.join("original.wallet");
    let seed = new_master_seed();
    save_wallet_seed(&WalletFile::new(&original), &seed).unwrap();
    let (phrase, _) = cli_export_backup_words(&WalletFile::new(&original)).unwrap();

    let refused = dir.join("refused.wallet");
    let out = cli(&refused, &["recover", "--words", &phrase], None);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--words is not accepted"));
    assert!(!refused.exists());

    // No terminal and nothing piped in: refused, nothing written.
    let out = cli(&refused, &["recover"], None);
    assert!(!out.status.success(), "{out:?}");
    assert!(!refused.exists());

    // Piped in: the new wallet's passphrase, then the words.
    let restored = dir.join("restored.wallet");
    let out = cli(
        &restored,
        &["recover"],
        Some(&format!("new pass\n{phrase}\n")),
    );
    assert!(out.status.success(), "{out:?}");
    let opened = load_master_seed(&WalletFile::with_passphrase(&restored, pass("new pass")));
    assert_eq!(opened.unwrap(), seed);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn encrypt_check_and_decrypt_through_stdin() {
    let dir = temp_dir("stdin");
    let wallet = dir.join("w.wallet");
    let seed = new_master_seed();
    save_wallet_seed(&WalletFile::new(&wallet), &seed).unwrap();

    // Encrypting an unencrypted wallet: the one line is its new passphrase.
    let out = cli(&wallet, &["encrypt-wallet"], Some("first pass\n"));
    assert!(out.status.success(), "{out:?}");
    let sealed = fs::read(&wallet).unwrap();
    assert_eq!(sealed.len(), PAIRED_WALLET_LEN);
    assert_eq!(&sealed[..8], b"XCRENC06");
    assert_eq!(
        open_paired_wallet(&sealed, "first pass")
            .unwrap()
            .seed
            .as_bytes(),
        &seed
    );

    // Opening it needs the passphrase. (Without `--password-stdin` it would be asked for on the
    // terminal, which a test cannot type into.)
    let out = cli(&wallet, &["check-seed"], Some("first pass\n"));
    assert!(out.status.success(), "{out:?}");
    assert!(
        !cli(&wallet, &["check-seed"], Some("wrong\n"))
            .status
            .success()
    );

    // Changing it: current passphrase, then the new one.
    let out = cli(
        &wallet,
        &["encrypt-wallet"],
        Some("first pass\nsecond pass\n"),
    );
    assert!(out.status.success(), "{out:?}");
    let resealed = fs::read(&wallet).unwrap();
    assert!(open_paired_wallet(&resealed, "first pass").is_err());
    assert_eq!(
        open_paired_wallet(&resealed, "second pass")
            .unwrap()
            .seed
            .as_bytes(),
        &seed
    );

    // decrypt-wallet needs a new --out file and never touches the encrypted wallet.
    let out = cli(&wallet, &["decrypt-wallet"], Some("second pass\n"));
    assert!(!out.status.success());
    let plain = dir.join("plain.wallet");
    let out = cli(
        &wallet,
        &["decrypt-wallet", "--out", plain.to_str().unwrap()],
        Some("second pass\n"),
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read(&wallet).unwrap(), resealed, "original untouched");
    let copy = fs::read(&plain).unwrap();
    assert_eq!(&copy[..8], b"XCRSEED1");
    assert_eq!(&copy[8..], &seed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&plain).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // An existing file, or the wallet itself, is never overwritten.
    for target in [&plain, &wallet] {
        let before = fs::read(target).unwrap();
        let out = cli(
            &wallet,
            &["decrypt-wallet", "--out", target.to_str().unwrap()],
            Some("second pass\n"),
        );
        assert!(!out.status.success());
        assert_eq!(fs::read(target).unwrap(), before);
    }
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "no temporary files left behind");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_new_wallet_is_written_in_the_two_slot_format() {
    let dir = temp_dir("new");
    let with = dir.join("with.wallet");
    let without = dir.join("without.wallet");
    let seed = new_master_seed();
    save_wallet_seed(&WalletFile::with_passphrase(&with, pass("pw")), &seed).unwrap();
    save_wallet_seed(&WalletFile::new(&without), &seed).unwrap();
    let raw = fs::read(&with).unwrap();
    assert!(is_paired_wallet_bytes(&raw));
    assert_eq!(raw.len(), PAIRED_WALLET_LEN);
    // Unencrypted only when no passphrase was given.
    assert_eq!(&fs::read(&without).unwrap()[..8], b"XCRSEED1");
    // A passphrase is only ever asked for to open an encrypted file.
    assert_eq!(load_master_seed(&WalletFile::new(&without)).unwrap(), seed);
    assert!(load_master_seed(&WalletFile::new(&with)).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_old_keystore_is_rewritten_in_the_current_format_when_opened() {
    let dir = temp_dir("legacy");
    let wallet = dir.join("old.wallet");
    let seed = new_master_seed();
    fs::write(
        &wallet,
        seal_legacy_xcrenc03(&seed, "pw", xcr_crypto::os_random_16(), 1).unwrap(),
    )
    .unwrap();
    let w = WalletFile::with_passphrase(&wallet, pass("pw"));
    assert!(cli_check_seed(&w).unwrap().current);
    let raw = fs::read(&wallet).unwrap();
    assert_eq!(&raw[..8], b"XCRENC06");
    assert_eq!(load_master_seed(&w).unwrap(), seed);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn changing_the_password_keeps_the_duress_decoy() {
    let dir = temp_dir("decoy");
    let wallet = dir.join("w.wallet");
    let (real, decoy) = (new_master_seed(), new_master_seed());
    let file = xcr_sdk::seal_paired_wallet(&real, "real pass").unwrap();
    fs::write(
        &wallet,
        set_decoy(&file, "real pass", &decoy, "2580").unwrap(),
    )
    .unwrap();

    let out = cli(
        &wallet,
        &["encrypt-wallet"],
        Some("real pass\nnew real pass\n"),
    );
    assert!(out.status.success(), "{out:?}");
    let raw = fs::read(&wallet).unwrap();
    let opened = open_paired_wallet(&raw, "new real pass").unwrap();
    assert_eq!(opened.seed.as_bytes(), &real);
    assert_eq!(opened.role, SlotRole::Guarded);
    let d = open_paired_wallet(&raw, "2580").unwrap();
    assert_eq!(d.seed.as_bytes(), &decoy);
    assert_eq!(d.role, SlotRole::Decoy);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn threads_opening_different_wallets_never_share_a_passphrase() {
    let dir = temp_dir("threads");
    let wallets: Vec<(PathBuf, [u8; 32], String)> = (0..4)
        .map(|i| {
            let path = dir.join(format!("w{i}.wallet"));
            let seed = new_master_seed();
            let pw = format!("passphrase number {i}");
            save_wallet_seed(&WalletFile::with_passphrase(&path, pass(&pw)), &seed).unwrap();
            (path, seed, pw)
        })
        .collect();
    std::thread::scope(|s| {
        for (path, seed, pw) in &wallets {
            s.spawn(move || {
                for _ in 0..2 {
                    let w = WalletFile::with_passphrase(path, pass(pw));
                    assert_eq!(&load_master_seed(&w).unwrap(), seed);
                }
            });
        }
    });
    let _ = fs::remove_dir_all(&dir);
}
