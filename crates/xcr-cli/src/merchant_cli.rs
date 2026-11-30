//! `xcr-cli` commands for proof of reserves. They read their own options, so `main` only hands them the arguments.
//!
//! ```text
//! xcr-cli reserves-build  --label NAME --liabilities FILE.csv --wallet W [--wallet W2 …]
//!                         [--pad N] [--out REPORT] [--entries-out ENTRIES.csv]
//! xcr-cli reserves-verify --report FILE|http://… [--entry CODE|FILE]
//! ```
//!
//! Every command also takes `--node IP:PORT` or `--testnet`, `--wallet PATH` and `--password`.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::merchant::{build_reserves, check_reserves};
use xcr_cli::{load_wallet_seed, set_cli_wallet_password};

const COMMANDS: [&str; 2] = ["reserves-build", "reserves-verify"];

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
    label: String,
    liabilities: Option<PathBuf>,
    pad: usize,
    out: Option<PathBuf>,
    entries_out: Option<PathBuf>,
    report: String,
    entry: String,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut o = Self {
            node: "127.0.0.1:9400".parse().unwrap(),
            wallets: Vec::new(),
            label: String::new(),
            liabilities: None,
            pad: 0,
            out: None,
            entries_out: None,
            report: String::new(),
            entry: String::new(),
        };
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            if flag == "--testnet" {
                o.node = xcr_consensus::TESTNET_SEED_NODES[0].parse().unwrap();
                i += 1;
                continue;
            }
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} needs a value"))?
                .clone();
            match flag {
                "--node" => o.node = v.parse().map_err(|e| format!("--node: {e}"))?,
                "--wallet" => o.wallets.push(PathBuf::from(v)),
                "--password" => set_cli_wallet_password(Some(v)),
                "--label" => o.label = v,
                "--liabilities" => o.liabilities = Some(PathBuf::from(v)),
                "--pad" => o.pad = v.parse().map_err(|_| "--pad takes a number")?,
                "--out" => o.out = Some(PathBuf::from(v)),
                "--entries-out" => o.entries_out = Some(PathBuf::from(v)),
                "--report" => o.report = v,
                "--entry" => o.entry = v,
                other => return Err(format!("unknown option {other}")),
            }
            i += 2;
        }
        Ok(o)
    }

    fn wallet(&self) -> PathBuf {
        self.wallets
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("./credit.wallet"))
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
    for w in if o.wallets.is_empty() {
        vec![o.wallet()]
    } else {
        o.wallets.clone()
    } {
        seeds.push(load_wallet_seed(&w).map_err(|e| format!("{}: {e}", w.display()))?);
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
    let check = check_reserves(&o.report, &entry, o.node)?;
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
