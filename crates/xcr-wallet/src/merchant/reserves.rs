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

//! Proof of reserves: building a report and checking someone else's.

use super::*;

pub(super) fn pocket_balance(address: &Address, node: SocketAddr) -> Result<Amount, String> {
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
    let report = ReservesReport::build(
        &crate::cli_chain(),
        &set,
        &funded,
        xcr_crypto::os_random_32(),
    )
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
///
/// An entry is only ever checked against what the customer says about themselves:
/// `customer_id` is how the exchange knows them (their account email or number) and
/// `expected_balance` the least they are owed. Both are required with an entry, so one entry
/// can't be handed to many customers ([`xcr_sdk::reserves::check_entry`]).
pub fn check_reserves(
    report: &str,
    entry: &str,
    customer_id: &str,
    expected_balance: Option<Amount>,
    node: SocketAddr,
) -> Result<ReservesCheck, String> {
    let report = load_reserves_report(report)?;
    let entry = match entry.trim() {
        "" => None,
        e => {
            let entry = ReservesEntry::from_code(e).map_err(|e| e.to_string())?;
            let id = customer_id.trim();
            let (false, Some(expected)) = (id.is_empty(), expected_balance) else {
                return Err(String::from(
                    "To check your own balance, also give your customer id at the exchange and the balance you expect. The entry alone doesn't show it was made for you.",
                ));
            };
            Some((entry, id.to_owned(), expected))
        }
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
    let summary = match verify_reserves(&crate::cli_chain(), &report, &mut |a| {
        pocket_balance(a, node)
    }) {
        Ok(s) => s,
        Err(e) => return Ok(fail(e.to_string())),
    };
    if let Some((e, id, expected)) = &entry
        && let Err(err) = check_entry(&report, e, id, *expected)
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
    if let Some((e, id, _)) = &entry {
        message.push_str(&format!(
            " Your balance of {} is counted for {id}.",
            e.balance.format_display()
        ));
    } else {
        message.push_str(
            " Add your entry, your customer id and the balance you expect to check your own balance is counted.",
        );
    }
    Ok(ReservesCheck {
        ok: true,
        label: summary.label,
        as_of_unix: summary.as_of_unix,
        entries: summary.entries,
        asset_total: summary.asset_total,
        asset_total_now: summary.asset_total_now,
        addresses: summary.addresses.iter().map(|a| a.short_hex()).collect(),
        your_balance: entry.map(|(e, _, _)| e.balance),
        message,
    })
}

/// Reads a receipt id typed or pasted as hex.
pub fn parse_receipt_id(text: &str) -> Option<Hash32> {
    let raw = hex_decode(text.trim())?;
    Some(Hash32(raw.try_into().ok()?))
}
