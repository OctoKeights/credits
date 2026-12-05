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

//! `xcr-cli` commands for zero-knowledge Proofs of Innocence on shielded-pool payments
//! (`docs/ZK_COMPLIANCE.md` §4). They read their own options, so `main` only hands them the
//! arguments.
//!
//! ```text
//! xcr-cli pool-pay-clean      --to address/shielded:… --amount X --clean-set SET --out PAYMENT
//!                             [--memo TEXT]
//! xcr-cli pool-accept-clean   --payment PAYMENT (--clean-set SET | --clean-root HEX)…
//! xcr-cli pool-carry-forward  --payment PAYMENT --clean-set SET
//! ```
//!
//! `pool-pay-clean` spends only notes in the clean set `SET` (a publisher's file), proves each
//! one clean and writes the payment with its proofs to `PAYMENT` without sending it. The
//! recipient runs `pool-accept-clean`, which checks the proofs against the sets it accepts (every
//! root a set file has published, or roots given in hex), then submits the payment. A set's
//! publisher runs `pool-carry-forward` to add a proven, accepted payment's outputs to `SET`, so
//! the money received and the change can prove clean again; it needs no wallet.
//!
//! Every command also takes `--node IP:PORT` or `--testnet`; the first two take `--wallet PATH`
//! and `--password-stdin`.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use xcr_cli::WalletFile;
use xcr_cli::pq_wallet::{cli_pool_accept_innocent, cli_pool_carry_forward, cli_pool_pay_innocent};
use xcr_sdk::{hex_decode_array, hex_encode, parse_decimal_xcr};
use xcr_stark::pool::digest_bytes;
use xcr_stark::pool_innocence::CleanSet;
use xcr_types::Amount;

use crate::passphrase_input::PassphraseInput;

const COMMANDS: [&str; 3] = ["pool-pay-clean", "pool-accept-clean", "pool-carry-forward"];

/// The pool's fee, as the other pool commands pay it.
const POOL_FEE_BITS: u64 = 500;

/// Runs one of this file's commands and returns the exit code, or `None` for other commands.
pub fn main_command(args: &[String]) -> Option<i32> {
    let cmd = args.first()?.as_str();
    if !COMMANDS.contains(&cmd) {
        return None;
    }
    let opts = match Opts::parse(&args[1..]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            eprintln!("Commands: {}", COMMANDS.join(", "));
            return Some(2);
        }
    };
    let res = match cmd {
        "pool-pay-clean" => pay(&opts),
        "pool-accept-clean" => accept(&opts),
        "pool-carry-forward" => carry_forward(&opts),
        _ => unreachable!("listed above"),
    };
    Some(match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    })
}

#[derive(Debug, Default)]
struct Opts {
    node: Option<SocketAddr>,
    wallet: Option<PathBuf>,
    password_stdin: bool,
    to: String,
    amount: Option<Amount>,
    memo: String,
    clean_sets: Vec<PathBuf>,
    clean_roots: Vec<[u8; 32]>,
    payment: Option<PathBuf>,
    out: Option<PathBuf>,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut o = Self::default();
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            match flag {
                "--testnet" => {
                    o.node = Some(xcr_consensus::TESTNET_SEED_NODES[0].parse().unwrap());
                    i += 1;
                    continue;
                }
                // The network itself is set from the arguments in `main`.
                "--devnet" | "--mainnet" => {
                    i += 1;
                    continue;
                }
                "--password-stdin" => {
                    o.password_stdin = true;
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} needs a value"))?
                .clone();
            match flag {
                "--node" => o.node = Some(v.parse().map_err(|e| format!("--node: {e}"))?),
                "--wallet" => o.wallet = Some(PathBuf::from(v)),
                "--to" => o.to = v,
                "--amount" => {
                    o.amount = Some(parse_decimal_xcr(&v).ok_or("--amount takes XCR, e.g. 4.95")?)
                }
                "--memo" => o.memo = v,
                "--clean-set" => o.clean_sets.push(PathBuf::from(v)),
                "--clean-root" => o
                    .clean_roots
                    .push(hex_decode_array(v.trim()).ok_or("--clean-root takes 64 hex digits")?),
                "--payment" => o.payment = Some(PathBuf::from(v)),
                "--out" => o.out = Some(PathBuf::from(v)),
                other => return Err(format!("unknown option {other}")),
            }
            i += 2;
        }
        Ok(o)
    }

    fn node(&self) -> SocketAddr {
        self.node
            .unwrap_or_else(|| "127.0.0.1:9400".parse().unwrap())
    }

    fn wallet(&self) -> Result<WalletFile, String> {
        let path = self
            .wallet
            .clone()
            .unwrap_or_else(|| PathBuf::from("./credit.wallet"));
        let input = if self.password_stdin {
            PassphraseInput::from_stdin().map_err(|e| e.to_string())?
        } else {
            PassphraseInput::Terminal
        };
        input.wallet(path).map_err(|e| e.to_string())
    }

    fn payment(&self) -> Result<Vec<u8>, String> {
        let p = self
            .payment
            .as_ref()
            .ok_or("--payment PAYMENT is required")?;
        fs::read(p).map_err(|e| format!("couldn't read {}: {e}", p.display()))
    }

    /// The single `--clean-set` a command works on.
    fn clean_set(&self) -> Result<&PathBuf, String> {
        match self.clean_sets.as_slice() {
            [one] => Ok(one),
            _ => Err("--clean-set SET is required, once".into()),
        }
    }
}

fn read_set(path: &PathBuf) -> Result<CleanSet, String> {
    let bytes = fs::read(path).map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
    CleanSet::from_bytes(&bytes).ok_or_else(|| format!("{} is not a clean set", path.display()))
}

fn pay(o: &Opts) -> Result<(), String> {
    if o.to.is_empty() {
        return Err("--to address/shielded:… is required".into());
    }
    let amount = o.amount.ok_or("--amount X is required")?;
    let out = o.out.as_ref().ok_or("--out PAYMENT is required")?;
    let set_path = o.clean_set()?;
    let set =
        fs::read(set_path).map_err(|e| format!("couldn't read {}: {e}", set_path.display()))?;
    let payment = cli_pool_pay_innocent(
        &o.wallet()?,
        &o.to,
        amount,
        &o.memo,
        Amount::from_bits(POOL_FEE_BITS),
        &set,
        o.node(),
    )
    .map_err(|e| e.to_string())?;
    fs::write(out, payment.to_bytes()).map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "Payment of {} with a Proof of Innocence for each of its {} notes written to {}. It is not sent: give it to the recipient, who checks it and submits it.",
        amount.format_symbolic(),
        payment.poi.proofs.len(),
        out.display()
    );
    Ok(())
}

fn accept(o: &Opts) -> Result<(), String> {
    let mut roots = o.clean_roots.clone();
    for path in &o.clean_sets {
        roots.extend(read_set(path)?.roots().iter().map(digest_bytes));
    }
    if roots.is_empty() {
        return Err("name the clean sets you accept: --clean-set SET or --clean-root HEX".into());
    }
    let notes = cli_pool_accept_innocent(&o.wallet()?, &o.payment()?, &roots, o.node())
        .map_err(|e| e.to_string())?;
    let total: u64 = notes.iter().map(|n| n.value).sum();
    println!(
        "Accepted: {} received, every note it spent proven clean.",
        Amount::from_bits(total).format_symbolic()
    );
    Ok(())
}

fn carry_forward(o: &Opts) -> Result<(), String> {
    let (added, root) = cli_pool_carry_forward(o.clean_set()?, &o.payment()?, o.node())
        .map_err(|e| e.to_string())?;
    if added == 0 {
        println!("Already carried forward: nothing added.");
    } else {
        println!(
            "Added the payment's {added} outputs. Publish the new root: {}",
            hex_encode(&digest_bytes(&root))
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn options_parse_and_only_this_files_commands_are_taken() {
        let o = Opts::parse(&args(&[
            "--to",
            "address/shielded:x",
            "--amount",
            "4.95",
            "--clean-set",
            "a.set",
            "--clean-root",
            &"ab".repeat(32),
            "--node",
            "127.0.0.1:9",
        ]))
        .unwrap();
        assert_eq!(o.clean_roots, vec![[0xab; 32]]);
        assert_eq!(o.node().port(), 9);
        assert!(Opts::parse(&args(&["--clean-root", "zz"])).is_err());
        assert!(Opts::parse(&args(&["--frobnicate", "1"])).is_err());
        assert_eq!(main_command(&args(&["balance"])), None);
        assert_eq!(
            main_command(&args(&["pool-pay-clean", "--nope", "1"])),
            Some(2)
        );
        // Nothing to accept against: refused before any wallet or node is touched.
        assert_eq!(main_command(&args(&["pool-accept-clean"])), Some(1));
        assert_eq!(main_command(&args(&["pool-carry-forward"])), Some(1));
    }
}
