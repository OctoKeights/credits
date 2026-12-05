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

//! `xcr-cli` commands for proof of reserves, payment receipts with travel-rule details, and
//! private refunds. They read their own options, so `main` only hands them the arguments.
//!
//! ```text
//! xcr-cli reserves-build  --label NAME --liabilities FILE.csv --wallet W [--wallet W2 …]
//!                         [--pad N] [--out REPORT] [--entries-out ENTRIES.csv]
//! xcr-cli reserves-verify --report FILE|http://…
//!                         [--entry CODE|FILE --customer-id ID --balance X]
//! xcr-cli pay-with-receipt --to LINK|ADDRESS [--amount X] [--memo TEXT]
//!                         [--travel-rule FILE] [--return-address]
//! xcr-cli receipt-accept  --receipt CODE|FILE
//! xcr-cli receipts        [--ivms101]
//! xcr-cli refund          --receipt ID --amount X
//! ```
//!
//! Every command also takes `--node IP:PORT` or `--testnet`, `--wallet PATH` and
//! `--password-stdin` (otherwise an encrypted wallet's passphrase is asked for without echo).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::merchant::{
    PayWithReceipt, ReceiptBook, accept_receipt, accepted_message, build_reserves, check_reserves,
    parse_receipt_id, pay_with_receipt, refund_receipt,
};
use xcr_cli::{WalletFile, load_wallet_seed};

use crate::passphrase_input::PassphraseInput;
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::payment_receipts::{TravelRuleData, TravelRuleParty};
use xcr_types::Amount;

const COMMANDS: [&str; 6] = [
    "reserves-build",
    "reserves-verify",
    "pay-with-receipt",
    "receipt-accept",
    "receipts",
    "refund",
];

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
        "reserves-build" => reserves_build(&opts),
        "reserves-verify" => reserves_verify(&opts),
        "pay-with-receipt" => pay(&opts),
        "receipt-accept" => receipt_accept(&opts),
        "receipts" => receipts(&opts),
        "refund" => refund(&opts),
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

struct Opts {
    node: SocketAddr,
    wallets: Vec<PathBuf>,
    /// `wallets` (or the default wallet), each with how to get its passphrase.
    wallet_files: Vec<WalletFile>,
    password_stdin: bool,
    label: String,
    liabilities: Option<PathBuf>,
    pad: usize,
    out: Option<PathBuf>,
    entries_out: Option<PathBuf>,
    report: String,
    entry: String,
    customer_id: String,
    expected_balance: Option<Amount>,
    to: String,
    amount: Option<Amount>,
    memo: String,
    travel_rule: Option<PathBuf>,
    return_address: bool,
    receipt: String,
    ivms101: bool,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut o = Self {
            node: "127.0.0.1:9400".parse().unwrap(),
            wallets: Vec::new(),
            wallet_files: Vec::new(),
            password_stdin: false,
            label: String::new(),
            liabilities: None,
            pad: 0,
            out: None,
            entries_out: None,
            report: String::new(),
            entry: String::new(),
            customer_id: String::new(),
            expected_balance: None,
            to: String::new(),
            amount: None,
            memo: String::new(),
            travel_rule: None,
            return_address: false,
            receipt: String::new(),
            ivms101: false,
        };
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            match flag {
                "--testnet" => {
                    o.node = xcr_consensus::TESTNET_SEED_NODES[0].parse().unwrap();
                    i += 1;
                    continue;
                }
                // The network itself is set from the arguments in `main`.
                "--devnet" | "--mainnet" => {
                    i += 1;
                    continue;
                }
                "--return-address" => {
                    o.return_address = true;
                    i += 1;
                    continue;
                }
                "--ivms101" => {
                    o.ivms101 = true;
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
                "--node" => o.node = v.parse().map_err(|e| format!("--node: {e}"))?,
                "--wallet" => o.wallets.push(PathBuf::from(v)),
                "--label" => o.label = v,
                "--liabilities" => o.liabilities = Some(PathBuf::from(v)),
                "--pad" => o.pad = v.parse().map_err(|_| "--pad takes a number")?,
                "--out" => o.out = Some(PathBuf::from(v)),
                "--entries-out" => o.entries_out = Some(PathBuf::from(v)),
                "--report" => o.report = v,
                "--entry" => o.entry = v,
                "--customer-id" => o.customer_id = v,
                "--balance" => {
                    o.expected_balance =
                        Some(parse_decimal_xcr(&v).ok_or("--balance takes XCR, e.g. 12.5")?)
                }
                "--to" => o.to = v,
                "--amount" => {
                    o.amount = Some(parse_decimal_xcr(&v).ok_or("--amount takes XCR, e.g. 4.95")?)
                }
                "--memo" => o.memo = v,
                "--travel-rule" => o.travel_rule = Some(PathBuf::from(v)),
                "--receipt" => o.receipt = v,
                other => return Err(format!("unknown option {other}")),
            }
            i += 2;
        }
        // The first wallet takes the first `--password-stdin` line; any others the next lines.
        let input = if o.password_stdin {
            PassphraseInput::from_stdin().map_err(|e| e.to_string())?
        } else {
            PassphraseInput::Terminal
        };
        let mut paths = if o.wallets.is_empty() {
            vec![o.wallet()]
        } else {
            o.wallets.clone()
        }
        .into_iter();
        if let Some(first) = paths.next() {
            o.wallet_files
                .push(input.wallet(first).map_err(|e| e.to_string())?);
        }
        o.wallet_files.extend(paths.map(|p| input.other_wallet(p)));
        Ok(o)
    }

    fn wallet(&self) -> PathBuf {
        self.wallets
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("./credit.wallet"))
    }

    fn seed(&self) -> Result<[u8; 32], String> {
        let w = &self.wallet_files[0];
        load_wallet_seed(w).map_err(|e| format!("couldn't open {}: {e}", w.display()))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A value given inline, or the contents of the file it names.
fn inline_or_file(v: &str) -> Result<String, String> {
    let p = Path::new(v.trim());
    if !v.trim().is_empty() && p.is_file() {
        fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .map_err(|e| format!("couldn't read {}: {e}", p.display()))
    } else {
        Ok(v.trim().to_owned())
    }
}

fn reserves_build(o: &Opts) -> Result<(), String> {
    let path = o
        .liabilities
        .as_ref()
        .ok_or("--liabilities FILE.csv (one `customer id,balance` per line) is required")?;
    if o.label.trim().is_empty() {
        return Err("--label NAME (your exchange or shop's name) is required".into());
    }
    let csv = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut seeds = Vec::new();
    for w in &o.wallet_files {
        seeds.push(load_wallet_seed(w).map_err(|e| format!("{}: {e}", w.display()))?);
    }
    let built = build_reserves(&o.label, &csv, &seeds, o.pad, now(), o.node)?;
    let out = o
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from("reserves-report.txt"));
    fs::write(&out, built.report.to_text()).map_err(|e| format!("{}: {e}", out.display()))?;
    let entries_out = o
        .entries_out
        .clone()
        .unwrap_or_else(|| PathBuf::from("reserves-entries.csv"));
    let mut csv_out = String::from("customer,entry\n");
    for (id, code) in &built.entries {
        csv_out.push_str(&format!("{id},{code}\n"));
    }
    fs::write(&entries_out, csv_out).map_err(|e| format!("{}: {e}", entries_out.display()))?;
    println!("Report     : {} (publish this)", out.display());
    println!(
        "Entries    : {} (send each customer their own line, privately)",
        entries_out.display()
    );
    println!(
        "Proved     : {} held across {} pocket(s) covers what {} customers are owed ({} entries in the report).",
        built.assets_total.format_display(),
        built.report.assets.len(),
        built.entries.len(),
        built.report.leaves.len()
    );
    println!(
        "Kept private: the total owed ({}) and every customer's balance.",
        built.liabilities_total.format_display()
    );
    Ok(())
}

fn reserves_verify(o: &Opts) -> Result<(), String> {
    if o.report.trim().is_empty() {
        return Err("--report FILE or http://… is required".into());
    }
    let entry = inline_or_file(&o.entry)?;
    if !entry.trim().is_empty() && (o.customer_id.trim().is_empty() || o.expected_balance.is_none())
    {
        return Err(
            "--entry also needs --customer-id ID (how the exchange knows you) and --balance X (the least you are owed)"
                .into(),
        );
    }
    let check = check_reserves(
        &o.report,
        &entry,
        &o.customer_id,
        o.expected_balance,
        o.node,
    )?;
    println!(
        "Report : {} (made {})",
        check.label,
        xcr_sdk::format_utc_minute(check.as_of_unix)
    );
    println!("Pockets: {}", check.addresses.join(", "));
    println!(
        "Held   : {} when made, {} now",
        check.asset_total.format_display(),
        check.asset_total_now.format_display()
    );
    println!("Entries: {}", check.entries);
    if let Some(b) = check.your_balance {
        println!("Yours  : {}", b.format_display());
    }
    if check.ok {
        println!("OK: {}", check.message);
        Ok(())
    } else {
        Err(check.message)
    }
}

/// Reads travel-rule details from `section.field = value` lines, for example
/// `originator.primary_name = Citizen`. Sections: `originator`, `beneficiary`; plus
/// `originating_vasp` and `beneficiary_vasp`.
pub fn parse_travel_rule_file(text: &str) -> Result<TravelRuleData, String> {
    let mut t = TravelRuleData::default();
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected `key = value`", n + 1))?;
        let (k, v) = (k.trim(), v.trim().to_owned());
        match k {
            "originating_vasp" => t.originating_vasp = v,
            "beneficiary_vasp" => t.beneficiary_vasp = v,
            _ => {
                let (who, field) = k
                    .split_once('.')
                    .ok_or_else(|| format!("line {}: unknown key {k}", n + 1))?;
                let p: &mut TravelRuleParty = match who {
                    "originator" => &mut t.originator,
                    "beneficiary" => &mut t.beneficiary,
                    _ => return Err(format!("line {}: unknown party {who}", n + 1)),
                };
                match field {
                    "legal_person" => p.legal_person = v == "true" || v == "yes" || v == "1",
                    "primary_name" | "family_name" | "legal_name" => p.primary_name = v,
                    "secondary_name" | "given_names" => p.secondary_name = v,
                    "account" => p.account = v,
                    "street" => p.street = v,
                    "town" => p.town = v,
                    "postcode" => p.postcode = v,
                    "country" => p.country = v,
                    "national_id_type" => p.national_id_type = v,
                    "national_id" => p.national_id = v,
                    "date_of_birth" => p.date_of_birth = v,
                    "place_of_birth" => p.place_of_birth = v,
                    "customer_id" => p.customer_id = v,
                    _ => return Err(format!("line {}: unknown field {field}", n + 1)),
                }
            }
        }
    }
    Ok(t)
}

fn pay(o: &Opts) -> Result<(), String> {
    if o.to.trim().is_empty() {
        return Err("--to LINK|ADDRESS is required".into());
    }
    let seed = o.seed()?;
    let travel_rule = match &o.travel_rule {
        Some(p) => {
            let text = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let mut t = parse_travel_rule_file(&text)?;
            if t.originator.account.is_empty() {
                t.originator.account = xcr_sdk::pocket_keypair(&seed).address().short_hex();
            }
            Some(t)
        }
        None => None,
    };
    let paid = pay_with_receipt(
        &seed,
        &PayWithReceipt {
            to: &o.to,
            amount: o.amount.unwrap_or(Amount::ZERO),
            memo: &o.memo,
            travel_rule,
            return_address: o.return_address,
        },
        now(),
        o.node,
    )?;
    println!("{}", paid.message);
    println!("Payment: {}", paid.tx_id.to_hex());
    if !paid.posted {
        match &o.out {
            Some(p) => {
                fs::write(p, &paid.receipt_code).map_err(|e| format!("{}: {e}", p.display()))?;
                println!("Receipt saved to {}.", p.display());
            }
            None => println!("Receipt:\n{}", paid.receipt_code),
        }
    }
    Ok(())
}

fn book_path(o: &Opts) -> PathBuf {
    xcr_cli::cli_sidecar_path(&o.wallet(), "receipts")
}

fn receipt_accept(o: &Opts) -> Result<(), String> {
    let code = inline_or_file(&o.receipt)?;
    if code.is_empty() {
        return Err("--receipt CODE|FILE is required".into());
    }
    let seed = o.seed()?;
    let row = accept_receipt(&seed, &code, &book_path(o), now(), o.node)?;
    println!("{}", accepted_message(&row));
    println!("Receipt id: {}", row.id.to_hex());
    if !row.travel_rule.is_empty() {
        println!("Travel rule: {}", row.travel_rule);
        println!("IVMS101: {}", row.ivms101_json);
    }
    Ok(())
}

fn receipts(o: &Opts) -> Result<(), String> {
    let seed = o.seed()?;
    let rows = ReceiptBook::load(&book_path(o), &seed).rows();
    if rows.is_empty() {
        println!("No receipts yet.");
    }
    for r in rows {
        println!(
            "{}  {}  {:>14}  {}{}{}",
            r.id.to_hex(),
            xcr_sdk::format_utc_minute(r.received_unix),
            r.amount.format_display(),
            if r.invoice.is_empty() {
                "-"
            } else {
                &r.invoice
            },
            if r.refunded.is_zero() {
                String::new()
            } else {
                format!("  refunded {}", r.refunded.format_display())
            },
            if r.can_refund { "  (refundable)" } else { "" }
        );
        if !r.travel_rule.is_empty() {
            println!("    travel rule: {}", r.travel_rule);
            if o.ivms101 {
                println!("    {}", r.ivms101_json);
            }
        }
    }
    Ok(())
}

fn refund(o: &Opts) -> Result<(), String> {
    let id = parse_receipt_id(&o.receipt)
        .ok_or("--receipt takes a receipt id (64 hex characters, from `xcr-cli receipts`)")?;
    let amount = o.amount.ok_or("--amount is required")?;
    let seed = o.seed()?;
    let msg = refund_receipt(&seed, &book_path(o), &id, amount, now(), o.node)?;
    println!("{msg}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn travel_rule_file_is_read() {
        let t = parse_travel_rule_file(
            "# me\noriginator.family_name = Citizen\noriginator.given_names = Alice\noriginator.account = address:abc\noriginator.town = Hobart\noriginator.country = AU\nbeneficiary.primary_name = Citizen\nbeneficiary.account = EX-1\nbeneficiary_vasp = Example\n",
        )
        .unwrap();
        t.check().unwrap();
        assert_eq!(t.originator.display_name(), "Alice Citizen");
        assert!(parse_travel_rule_file("nobody.name = x").is_err());
    }
}
