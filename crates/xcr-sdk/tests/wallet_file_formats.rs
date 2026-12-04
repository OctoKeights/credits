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

//! Every wallet file format Credits has ever written still opens, and a file from a newer
//! version is refused (`docs/SECURITY.md`, "Wallet file versions").
//!
//! `tests/vectors/wallet_files/` holds one wallet file of each version, as the build that
//! introduced it wrote it. They are kept forever and never regenerated: they are the wallets
//! people already have on disk. All hold the seed `credits wallet fixture seed 0001` under the
//! passphrase `correct horse battery staple`; the `-decoy` files also hold the decoy
//! `credits wallet fixture decoy 001` under the duress PIN `2580`.
//!
//! | file | written from | shape |
//! |---|---|---|
//! | `xcrseed1.wallet` | `7eba071` (2026-11-10) | plain: magic + 32-byte seed |
//! | `xcrenc01.wallet` | `7eba071` (2026-11-10) | one slot, 64 KiB scratchpad KDF |
//! | `xcrenc02.wallet`, `-decoy` | `a7eef5a` (2026-12-01) | two slots, 64 KiB scratchpad KDF |
//! | `xcrenc03.wallet` | `7cd32aa` (2026-12-02) | one slot, 16 MiB scratchpad KDF |
//! | `xcrenc04.wallet`, `-decoy` | `119e73f` (2026-12-03) | two slots, 16 MiB scratchpad KDF |
//! | `xcrenc05.wallet` | `a7a5d5d` (2026-12-04) | one slot, Argon2id, cost in header |
//! | `xcrenc06.wallet`, `-decoy` | `a7a5d5d` (2026-12-04) | two slots, Argon2id: current |

use std::path::{Path, PathBuf};

use xcr_sdk::key_file::{PLAIN_WALLET, SEALED_WALLET};
use xcr_sdk::{
    KeystoreError, PAIRED_ARGON2_WALLET_MAGIC, SlotRole, is_wallet_file_bytes,
    keystore_needs_upgrade, newer_wallet_format, open_and_pair, open_any_wallet,
};

const SEED: [u8; 32] = *b"credits wallet fixture seed 0001";
const DECOY: [u8; 32] = *b"credits wallet fixture decoy 001";
const PASS: &str = "correct horse battery staple";
const PIN: &str = "2580";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/wallet_files")
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(dir().join(name)).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

/// Proves CLAIM-WAL-01: every version ever written has a fixture, and each one opens.
#[test]
fn every_wallet_file_version_ever_written_still_opens() {
    // A new version must come with its fixture.
    for v in 1..=PLAIN_WALLET.newest {
        assert!(
            dir().join(format!("xcrseed{v}.wallet")).exists(),
            "no fixture for XCRSEED{v}"
        );
    }
    for v in 1..=SEALED_WALLET.newest {
        let name = format!("xcrenc{v:02}.wallet");
        assert!(dir().join(&name).exists(), "no fixture for {name}");
    }

    let plain = fixture("xcrseed1.wallet");
    assert_eq!(&plain[..8], b"XCRSEED1");
    assert!(is_wallet_file_bytes(&plain) && !keystore_needs_upgrade(&plain));
    assert_eq!(
        open_any_wallet(&plain, None).unwrap().seed.as_bytes(),
        &SEED
    );

    for v in 1..=SEALED_WALLET.newest {
        let name = format!("xcrenc{v:02}.wallet");
        let raw = fixture(&name);
        assert_eq!(raw[..8], *SEALED_WALLET.magic(v).as_bytes(), "{name}");
        assert!(is_wallet_file_bytes(&raw), "{name}");
        assert_eq!(
            open_any_wallet(&raw, None).err(),
            Some(KeystoreError::PasswordRequired),
            "{name}"
        );
        assert_eq!(
            open_any_wallet(&raw, Some("not the passphrase")).err(),
            Some(KeystoreError::InvalidPassword),
            "{name}"
        );
        let opened = open_any_wallet(&raw, Some(PASS)).unwrap();
        assert_eq!(opened.seed.as_bytes(), &SEED, "{name}");

        // Only the current version is left as it is; any older one is moved to it on unlock.
        let current = v == SEALED_WALLET.newest;
        assert_eq!(keystore_needs_upgrade(&raw), !current, "{name}");
        let (opened, moved) = open_and_pair(&raw, PASS).unwrap();
        assert_eq!(opened.seed.as_bytes(), &SEED, "{name}");
        match moved {
            None => assert!(current, "{name} was not moved to the current version"),
            Some(new) => {
                assert!(!current, "{name}");
                assert_eq!(new[..8], PAIRED_ARGON2_WALLET_MAGIC, "{name}");
                assert!(!keystore_needs_upgrade(&new), "{name}");
                let again = open_any_wallet(&new, Some(PASS)).unwrap();
                assert_eq!(again.seed.as_bytes(), &SEED, "{name}");
                assert_eq!(again.role, SlotRole::Alone, "{name}");
            }
        }
    }

    // Files with a duress decoy: the PIN opens the decoy, the passphrase the wallet.
    for name in [
        "xcrenc02-decoy.wallet",
        "xcrenc04-decoy.wallet",
        "xcrenc06-decoy.wallet",
    ] {
        let raw = fixture(name);
        let real = open_any_wallet(&raw, Some(PASS)).unwrap();
        assert_eq!(
            (real.seed.as_bytes(), real.role),
            (&SEED, SlotRole::Guarded),
            "{name}"
        );
        let decoy = open_any_wallet(&raw, Some(PIN)).unwrap();
        assert_eq!(
            (decoy.seed.as_bytes(), decoy.role),
            (&DECOY, SlotRole::Decoy),
            "{name}"
        );
    }
}

/// Proves CLAIM-WAL-01: a wallet file from a newer version is refused, with an upgrade message.
#[test]
fn a_wallet_file_from_a_newer_version_is_refused() {
    let current = fixture("xcrenc06.wallet");
    let plain = fixture("xcrseed1.wallet");
    let mut newer = Vec::new();
    // The next version, whether it keeps today's length or not, and a far later one.
    for (magic, base) in [
        (SEALED_WALLET.magic(SEALED_WALLET.newest + 1), &current),
        (SEALED_WALLET.magic(99), &current),
        (PLAIN_WALLET.magic(PLAIN_WALLET.newest + 1), &plain),
    ] {
        for len in [base.len(), base.len() + 37] {
            let mut raw = base.clone();
            raw.resize(len, 0x42);
            raw[..8].copy_from_slice(magic.as_bytes());
            newer.push(raw);
        }
    }
    for raw in &newer {
        let magic: [u8; 8] = raw[..8].try_into().unwrap();
        let shown = String::from_utf8_lossy(&magic).into_owned();
        assert_eq!(newer_wallet_format(raw), Some(magic), "{shown}");
        assert!(!is_wallet_file_bytes(raw), "{shown}");
        for pass in [None, Some(PASS)] {
            let err = open_any_wallet(raw, pass).err().unwrap();
            assert_eq!(err, KeystoreError::NewerFormat(magic), "{shown}");
            let msg = err.to_string();
            assert!(
                msg.contains("newer version") && msg.contains(&shown) && msg.contains("upgrade"),
                "{msg}"
            );
        }
        assert_eq!(
            open_and_pair(raw, PASS).err(),
            Some(KeystoreError::NewerFormat(magic)),
            "{shown}"
        );
        assert_eq!(
            xcr_sdk::open_paired_wallet(raw, PASS).err(),
            Some(KeystoreError::NewerFormat(magic)),
            "{shown}"
        );
    }
    // Every version this build reads is not "newer".
    for v in 1..=SEALED_WALLET.newest {
        assert_eq!(
            newer_wallet_format(&fixture(&format!("xcrenc{v:02}.wallet"))),
            None
        );
    }
    assert_eq!(newer_wallet_format(&plain), None);
}
