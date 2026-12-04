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

//! Wallet file commands: create, encrypt, check, move, prove an address, back up and recover.

use std::process;

use xcr_cli::{
    cli_combine_shamir_backup, cli_decrypt_wallet_file, cli_encrypt_wallet_file,
    cli_export_backup_words, cli_export_century_backup, cli_export_pocket_identity,
    cli_init_wallet, cli_recover_from_century_backup, cli_recover_from_words,
    cli_split_shamir_backup,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;

use crate::{CliOpts, fail};

/// `xcr-cli init-wallet`.
pub(crate) fn cmd_init_wallet(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        let seed = xcr_sdk::new_master_seed();
        match cli_init_wallet(&wallet_path, seed, node_addr) {
            Ok((addr, NodeRpcResponse::PocketInfo { balance, nonce, .. })) => {
                println!("Initialized wallet : {}", wallet_path.display());
                println!("Pocket Address     : {addr}");
                println!("Balance            : {}", balance.format_symbolic());
                println!("Nonce              : {nonce}");
                if let Ok((_, card)) = cli_export_backup_words(&wallet_path) {
                    println!("\n24-Word Paper Recovery Sheet (store offline):");
                    print!("{card}");
                }
                if wallet_path.new_file_passphrase().is_some() {
                    println!(
                        "\nEncrypted wallet on disk: two-slot XCRENC06, Argon2id 64 MiB (plaintext seed never written)."
                    );
                } else {
                    println!(
                        "\nThe wallet file is not encrypted. Give it a passphrase with `xcr-cli encrypt-wallet --wallet {}`.",
                        wallet_path.display()
                    );
                }
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("init-wallet failed: {e}")),
        }
    }
}

/// `xcr-cli split-backup`.
pub(crate) fn cmd_split_backup(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        threshold,
        total_shares,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.SHAMIR_ENT.V1", &[&os_ent]).0;
        match cli_split_shamir_backup(&wallet_path, threshold, total_shares, ent) {
            Ok(shares) => {
                for sh in shares {
                    println!("{}\n", sh.format_guardian_card());
                }
            }
            Err(e) => fail(&format!("split-backup failed: {e}")),
        }
    }
}

/// `xcr-cli combine-backup`.
pub(crate) fn cmd_combine_backup(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        shares_list,
        ..
    } = opts.clone();
    {
        let uris: Vec<&str> = shares_list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if uris.is_empty() {
            fail("pass `--shares-list \"xcrshare1_...,xcrshare1_...\"`");
        }
        match cli_combine_shamir_backup(&wallet_path, &uris) {
            Ok((pocket_addr, stealth_uri)) => {
                println!(
                    "Reconstructed wallet from {} Guardian Shares -> {}",
                    uris.len(),
                    wallet_path.display()
                );
                println!("Pocket Address : {pocket_addr}");
                println!("Stealth URI    : {stealth_uri}");
            }
            Err(e) => fail(&format!("combine-backup failed: {e}")),
        }
    }
}

/// `xcr-cli encrypt-wallet [--password-stdin]`: gives the wallet a passphrase, or changes it.
/// A wallet with a duress decoy keeps it.
pub(crate) fn cmd_encrypt_wallet(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        passphrases,
        ..
    } = opts.clone();
    let raw = std::fs::read(wallet_path.path())
        .unwrap_or_else(|e| fail(&format!("encrypt-wallet failed: {e}")));
    let encrypted = xcr_sdk::is_encrypted_wallet_bytes(&raw);
    // An unencrypted wallet's "own" passphrase is the one it is about to get.
    let new_pass = match (encrypted, wallet_path.new_file_passphrase()) {
        (false, Some(given)) => xcr_sdk::ZeroizingPassphrase::from(given),
        _ => passphrases
            .new_passphrase(&wallet_path.display().to_string())
            .unwrap_or_else(|e| fail(&format!("encrypt-wallet failed: {e}"))),
    };
    match cli_encrypt_wallet_file(&wallet_path, new_pass.as_str()) {
        Ok(()) => println!(
            "Encrypted wallet {} (two-slot XCRENC06, Argon2id 64 MiB).",
            wallet_path.display()
        ),
        Err(e) => fail(&format!("encrypt-wallet failed: {e}")),
    }
}

/// `xcr-cli decrypt-wallet --out <new file> [--password-stdin]`: writes an unencrypted copy of
/// the wallet to a new file. The encrypted wallet is left as it is.
pub(crate) fn cmd_decrypt_wallet(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        out_path,
        ..
    } = opts.clone();
    let Some(out) = out_path else {
        fail(
            "pass `--out <new file>`: the unencrypted copy goes to a new file and the encrypted wallet is kept",
        );
    };
    match cli_decrypt_wallet_file(&wallet_path, &out) {
        Ok(()) => println!(
            "Wrote an UNENCRYPTED copy of {} to {} (XCRSEED1). Anyone who can read it can spend; delete it when done.",
            wallet_path.display(),
            out.display()
        ),
        Err(e) => fail(&format!("decrypt-wallet failed: {e}")),
    }
}

/// `xcr-cli check-seed`.
pub(crate) fn cmd_check_seed(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match xcr_cli::cli_check_seed(&wallet_path) {
        Ok(check) => {
            println!("Wallet  : {}", wallet_path.display());
            println!("Address : {}", check.address.short_hex());
            if check.current {
                println!("Seed    : made by this version (OS randomness). Safe to keep.");
            } else {
                println!(
                    "Seed    : made by an EARLIER BUILD whose seeds can be guessed. Don't use it on mainnet."
                );
                if check.file_leaks_seed {
                    println!(
                        "          This file also stores half the seed in clear text. Keep it private until it's empty."
                    );
                }
                println!(
                    "Fix     : xcr-cli move-wallet --wallet {} --new-wallet <new file>",
                    wallet_path.display()
                );
                process::exit(3);
            }
        }
        Err(e) => fail(&format!("check-seed failed: {e}")),
    };
}

/// `xcr-cli move-wallet`.
pub(crate) fn cmd_move_wallet(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        passphrases,
        new_wallet_path,
        ..
    } = opts.clone();
    {
        let Some(ref new_path) = new_wallet_path else {
            fail("pass `--new-wallet <file>` for the new wallet");
        };
        // An existing new file (an interrupted move) is opened with its passphrase. A new one is
        // sealed with a new passphrase when the old wallet has one (asked for, or the second
        // `--password-stdin` line), with the given one under `--password-stdin` otherwise, and
        // left unencrypted when no passphrase is involved at all.
        let new_wallet = if new_path.exists() {
            passphrases.other_wallet(new_path.clone())
        } else if wallet_path.is_file()
            && std::fs::read(wallet_path.path())
                .is_ok_and(|raw| xcr_sdk::is_encrypted_wallet_bytes(&raw))
        {
            // Open the old wallet first, so its passphrase is the first one asked for.
            if let Err(e) = xcr_cli::load_master_seed(&wallet_path) {
                fail(&format!("move-wallet failed: {e}"));
            }
            let pass = passphrases
                .new_passphrase(&new_path.display().to_string())
                .unwrap_or_else(|e| fail(&format!("move-wallet failed: {e}")));
            xcr_cli::WalletFile::with_passphrase(new_path.clone(), pass)
        } else if let Some(given) = wallet_path.new_file_passphrase() {
            // `--password-stdin` with an unencrypted old wallet: its line seals the new one.
            xcr_cli::WalletFile::with_passphrase(new_path.clone(), given.into())
        } else {
            xcr_cli::WalletFile::new(new_path.clone())
        };
        match xcr_cli::cli_move_wallet(&wallet_path, &new_wallet, node_addr) {
            Ok(report) => {
                println!("New wallet : {}", new_path.display());
                println!("Address    : {}", report.new_address.short_hex());
                if let Some(card) = &report.new_words_card {
                    println!(
                        "\nNew 24-word recovery sheet. Write it down now and store it offline:"
                    );
                    print!("{card}");
                    println!();
                }
                if report.moved.is_zero() {
                    println!("Nothing to move: the old wallet has no spendable balance.");
                } else {
                    println!(
                        "Moved {} to the new wallet's private address. Run `claim-stealth --wallet {}` to collect it.",
                        report.moved.format_display(),
                        new_path.display()
                    );
                }
                println!(
                    "Use the new wallet from now on. Money in a Safety Vault or the private pool must be withdrawn and moved separately."
                );
            }
            Err(e) => fail(&format!(
                "move-wallet failed: {e}. Nothing was lost; run the same command again to retry."
            )),
        }
    }
}

/// `xcr-cli prove-address`.
pub(crate) fn cmd_prove_address(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        challenge_arg,
        out_path,
        ..
    } = opts.clone();
    match xcr_cli::cli_prove_address(&wallet_path, &challenge_arg) {
        Ok((address, proof)) => {
            println!(
                "Address  : {} ({})",
                address.short_hex(),
                xcr_sdk::hex_encode(address.as_bytes())
            );
            println!("Challenge: {}", challenge_arg.trim());
            match &out_path {
                Some(p) => match std::fs::write(p, format!("{proof}\n")) {
                    Ok(()) => println!(
                        "Proof saved to {}. Give that file to the exchange.",
                        p.display()
                    ),
                    Err(e) => fail(&format!("couldn't write {}: {e}", p.display())),
                },
                None => println!("Proof (give this to the exchange):\n{proof}"),
            }
            println!("It shows you control this address. It reveals no balance or history.");
        }
        Err(e) => fail(&format!("prove-address failed: {e}")),
    };
}

/// `xcr-cli verify-address-proof`.
pub(crate) fn cmd_verify_address_proof(opts: &CliOpts) {
    let CliOpts {
        challenge_arg,
        address_arg,
        proof_arg,
        ..
    } = opts.clone();
    {
        // `--proof` takes the proof itself or a file that holds it.
        let proof = if !proof_arg
            .trim()
            .starts_with(xcr_sdk::OWNERSHIP_PROOF_PREFIX)
            && std::path::Path::new(proof_arg.trim()).is_file()
        {
            std::fs::read_to_string(proof_arg.trim()).unwrap_or_default()
        } else {
            proof_arg.clone()
        };
        match xcr_sdk::verify_ownership(&xcr_wallet::cli_chain(), &proof, &challenge_arg) {
            Ok(address) => {
                let full = xcr_sdk::hex_encode(address.as_bytes());
                let want = address_arg.trim().to_ascii_lowercase();
                if !want.is_empty() && want != full && want != address.short_hex() {
                    fail(&format!(
                        "the proof is valid, but for {} ({full}), not {}",
                        address.short_hex(),
                        address_arg.trim()
                    ));
                }
                println!(
                    "Valid: the holder of this proof controls {} ({full}).",
                    address.short_hex()
                );
            }
            Err(e) => fail(&format!("not valid: {e}")),
        }
    }
}

/// `xcr-cli backup`.
pub(crate) fn cmd_backup(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_backup_words(&wallet_path) {
        Ok((phrase, card)) => {
            println!("Wallet File: {}", wallet_path.display());
            println!("24-Word Checksummed Paper Recovery Card:\n");
            print!("{card}");
            println!("\nSingle-line phrase:\n{phrase}");
        }
        Err(e) => fail(&format!("backup failed: {e}")),
    };
}

/// `xcr-cli recover`.
pub(crate) fn cmd_recover(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        words_phrase,
        ..
    } = opts.clone();
    {
        if words_phrase.trim().is_empty() {
            fail("pass `--words \"word1 word2 ... word24\"`");
        }
        match cli_recover_from_words(&wallet_path, &words_phrase) {
            Ok((pocket_addr, stealth_uri)) => {
                println!("Recovered wallet : {}", wallet_path.display());
                println!("Pocket Address   : {pocket_addr}");
                println!("Stealth URI      : {stealth_uri}");
            }
            Err(e) => fail(&format!("recover failed: {e}")),
        }
    }
}

/// `xcr-cli century-backup`.
pub(crate) fn cmd_century_backup(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_century_backup(&wallet_path) {
        Ok((uri, plate)) => {
            println!("Wallet File: {}", wallet_path.display());
            println!(
                "Language-Neutral RS(44, 36) Century Plate (heals up to 8 '???' erasures or 4 errors):\n"
            );
            println!("{plate}\n");
            println!("Single-line URI:\n{uri}");
        }
        Err(e) => fail(&format!("century-backup failed: {e}")),
    }
}

/// `xcr-cli century-recover`.
pub(crate) fn cmd_century_recover(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        words_phrase,
        ..
    } = opts.clone();
    if words_phrase.trim().is_empty() {
        fail(
            "pass `--words \"<44 three-digit groups or xcrcentury1_... (use ??? for unreadable groups)>\"`",
        );
    }
    match cli_recover_from_century_backup(&wallet_path, &words_phrase) {
        Ok((pocket_addr, stealth_uri)) => {
            println!("Recovered wallet : {}", wallet_path.display());
            println!("Pocket Address   : {pocket_addr}");
            println!("Stealth URI      : {stealth_uri}");
        }
        Err(e) => fail(&format!("century-recover failed: {e}")),
    }
}

/// `xcr-cli pocket-id`.
pub(crate) fn cmd_pocket_id(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_pocket_identity(&wallet_path) {
        Ok((addr, pk_hex66)) => {
            println!("Pocket Address : {}", xcr_types::Hash32(addr.0));
            println!("Short Pocket   : {}", addr.short_hex());
            println!("PubKey (66-hex): {pk_hex66}");
        }
        Err(e) => fail(&format!("pocket-id failed: {e}")),
    };
}
