//! Wallet-side logic for proof of reserves, shared by Credits Desktop, Credits Mobile,
//! `xcr-cli` and `xcr-gateway`.
//!
//! The apps keep a [`MerchantView`] in their UI snapshot, call [`run`] with a
//! [`MerchantAction`] on their command thread (it talks to a node), store the updated view back
//! and show the returned message.
//!
//! - **Reserves.** [`build_reserves`] makes a report for an exchange; [`check_reserves`] is the
//!   check anyone (and each customer, with their entry) runs.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::checkout::http_request_limited;
use xcr_sdk::reserves::{
    RESERVES_REPORT_PREFIX, ReservesEntry, ReservesReport, check_entry, commit_liabilities,
    parse_liabilities_csv, verify_reserves,
};
use xcr_types::{Address, Amount};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);
/// Largest reserves report the apps fetch over HTTP.
pub const MAX_RESERVES_FETCH_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// App actions
// ---------------------------------------------------------------------------------------------

/// What the wallet knows when it runs an action.
pub struct MerchantCtx<'a> {
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' reserves screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerchantAction {
    /// Check an exchange's proof of reserves (an `http://` address, a file, or the report
    /// itself), and, with `entry`, that this customer's balance is in it.
    CheckReserves {
        report: String,
        entry: String,
    },
    DismissReserves,
}

impl MerchantAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::CheckReserves { .. } => Some("Checking the reserves…"),
            Self::DismissReserves => None,
        }
    }

    /// Housekeeping the app runs by itself: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(self, Self::DismissReserves)
    }
}

/// Result of a reserves check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesCheck {
    pub ok: bool,
    pub label: String,
    pub as_of_unix: u64,
    pub entries: usize,
    pub asset_total: Amount,
    pub asset_total_now: Amount,
    pub addresses: Vec<String>,
    /// This customer's balance as the report counts it, when an entry was checked.
    pub your_balance: Option<Amount>,
    pub message: String,
}

/// What the screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerchantView {
    pub reserves: Option<ReservesCheck>,
}

/// Runs `action`, updating `view`. Returns the message to show.
pub fn run(
    action: MerchantAction,
    ctx: &MerchantCtx<'_>,
    view: &mut MerchantView,
) -> Result<String, String> {
    match action {
        MerchantAction::CheckReserves { report, entry } => {
            let check = check_reserves(&report, &entry, ctx.node)?;
            let msg = check.message.clone();
            let ok = check.ok;
            view.reserves = Some(check);
            if ok { Ok(msg) } else { Err(msg) }
        }
        MerchantAction::DismissReserves => {
            view.reserves = None;
            Ok(String::new())
        }
    }
}

fn net_err(e: &io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Proof of reserves
// ---------------------------------------------------------------------------------------------

fn pocket_balance(address: &Address, node: SocketAddr) -> Result<Amount, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address: *address },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        }) => Ok(balance),
        Ok(NodeRpcResponse::PocketInfo { found: false, .. }) => Ok(Amount::ZERO),
        Ok(other) => Err(format!("unexpected reply {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

/// A report and the entries to hand each customer.
pub struct BuiltReserves {
    pub report: ReservesReport,
    /// `(customer id, entry code)`, in the order the liabilities were listed.
    pub entries: Vec<(String, String)>,
    pub liabilities_total: Amount,
    pub assets_total: Amount,
}

/// Builds a reserves report from a liabilities list (`customer id,balance` lines) and the
/// wallets holding the reserves, reading their balances from `node`.
pub fn build_reserves(
    label: &str,
    liabilities_csv: &str,
    wallets: &[[u8; 32]],
    pad_to: usize,
    now_unix: u64,
    node: SocketAddr,
) -> Result<BuiltReserves, String> {
    let liabilities = parse_liabilities_csv(liabilities_csv).map_err(|e| e.to_string())?;
    let set = commit_liabilities(
        label,
        now_unix,
        &liabilities,
        pad_to,
        xcr_crypto::os_random_32(),
    )
    .map_err(|e| e.to_string())?;
    let mut funded = Vec::with_capacity(wallets.len());
    for seed in wallets {
        let addr = xcr_sdk::pocket_keypair(seed).address();
        funded.push((*seed, pocket_balance(&addr, node)?));
    }
    let report = ReservesReport::build(&set, &funded, xcr_crypto::os_random_32())
        .map_err(|e| e.to_string())?;
    let assets_total = report.asset_total().unwrap_or(Amount::ZERO);
    Ok(BuiltReserves {
        entries: set
            .entries
            .iter()
            .map(|e| (e.customer_id.clone(), e.to_code()))
            .collect(),
        liabilities_total: set.total,
        assets_total,
        report,
    })
}

/// Reads a report from an `http://` address, a file, or the text itself.
pub fn load_reserves_report(source: &str) -> Result<ReservesReport, String> {
    let s = source.trim();
    let text = if s.starts_with(RESERVES_REPORT_PREFIX) {
        s.to_owned()
    } else if s.starts_with("http://") || s.starts_with("https://") {
        match http_request_limited(
            "GET",
            s,
            None,
            Duration::from_secs(30),
            MAX_RESERVES_FETCH_BYTES,
        ) {
            Ok((200, body)) => body,
            Ok((code, _)) => return Err(format!("The exchange's server answered {code}.")),
            Err(e) => return Err(format!("Couldn't fetch the report: {e}")),
        }
    } else if !s.is_empty() && Path::new(s).is_file() {
        fs::read_to_string(s).map_err(|e| format!("Couldn't read {s}: {e}"))?
    } else {
        return Err(String::from(
            "Paste the exchange's reserves address (http://…), a report file, or the report itself (xcrreserves1_…).",
        ));
    };
    ReservesReport::from_text(&text).map_err(|e| e.to_string())
}

/// Checks a report, reading the pockets' balances from `node`, and with `entry` (an
/// `xcrreserve1_` code) that this customer's balance is in it.
pub fn check_reserves(
    report: &str,
    entry: &str,
    node: SocketAddr,
) -> Result<ReservesCheck, String> {
    let report = load_reserves_report(report)?;
    let entry = match entry.trim() {
        "" => None,
        e => Some(ReservesEntry::from_code(e).map_err(|e| e.to_string())?),
    };
    let fail = |message: String| ReservesCheck {
        ok: false,
        label: report.label.clone(),
        as_of_unix: report.as_of_unix,
        entries: report.leaves.len(),
        asset_total: report.asset_total().unwrap_or(Amount::ZERO),
        asset_total_now: Amount::ZERO,
        addresses: report
            .assets
            .iter()
            .map(|a| a.address.short_hex())
            .collect(),
        your_balance: None,
        message,
    };
    let summary = match verify_reserves(&report, &mut |a| pocket_balance(a, node)) {
        Ok(s) => s,
        Err(e) => return Ok(fail(e.to_string())),
    };
    if let Some(e) = &entry
        && let Err(err) = check_entry(&report, e)
    {
        return Ok(fail(err.to_string()));
    }
    let mut message = format!(
        "{} holds at least what it owes its customers: {} in {} pocket{}, covering all {} entries.",
        summary.label,
        summary.asset_total.format_display(),
        summary.addresses.len(),
        if summary.addresses.len() == 1 {
            ""
        } else {
            "s"
        },
        summary.entries
    );
    if let Some(e) = &entry {
        message.push_str(&format!(
            " Your balance of {} is counted.",
            e.balance.format_display()
        ));
    } else {
        message.push_str(" Add your entry to check your own balance is counted.");
    }
    Ok(ReservesCheck {
        ok: true,
        label: summary.label,
        as_of_unix: summary.as_of_unix,
        entries: summary.entries,
        asset_total: summary.asset_total,
        asset_total_now: summary.asset_total_now,
        addresses: summary.addresses.iter().map(|a| a.short_hex()).collect(),
        your_balance: entry.map(|e| e.balance),
        message,
    })
}
