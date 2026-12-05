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

//! **Checking a release against the money rules before it installs** (`docs/UPGRADES.md` §12
//! item 1).
//!
//! The running node asks the downloaded binary, in a separate process, for its money-rule
//! report on a fresh random challenge (`<bin> --constitution-report <challenge>`), computes its
//! own report for the same challenge, and refuses the release if they disagree
//! ([`xcr_kernel::constitution::check_successor_report`]). The report is the rules layer's
//! ([`xcr_kernel::constitution::money_report`]) plus the ledger's own pool check, which lives
//! outside the kernel.

use super::*;
use std::io::Read;
use std::process::Stdio;

use xcr_kernel::constitution::{check_successor_report, money_report};
use xcr_storage::{LedgerState, WalRecord};

/// How long a release may take to answer the challenge.
const REPORT_TIMEOUT: Duration = Duration::from_secs(60);
/// The line that ends a whole report.
const REPORT_END: &str = "end";

/// Whether the ledger refuses a pool record that pays `pays_out` bits more than the pool holds
/// (negative: less).
fn pool_guard_refuses(pays_out: i64) -> bool {
    let mut state = LedgerState::new();
    state.pq_pool_balance = Amount::from_bits(1_000_000);
    let record = WalRecord::UpsertPqPool {
        tx_id: Hash32([0x51; 32]),
        nullifiers: Vec::new(),
        notes: Vec::new(),
        roots: Vec::new(),
        frontier: Vec::new(),
        new_pool_balance: Amount::from_bits(1_000_000u64.saturating_add_signed(pays_out)),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    state.check_pq_pool_record(&record).is_err()
}

/// This build's money-rule report for `challenge`: the rules layer's report, the ledger's pool
/// check, then `end`. `xcr-node --constitution-report <challenge>` prints it.
pub fn node_money_report(challenge: &Hash32) -> Vec<String> {
    let mut out = money_report(challenge);
    let verdict = |refused: bool| if refused { "refused" } else { "accepted" };
    out.push(format!(
        "guard pool creates_one_bit {}",
        verdict(pool_guard_refuses(1))
    ));
    out.push(format!(
        "guard pool keeps_within_the_pool {}",
        verdict(pool_guard_refuses(-1))
    ));
    out.push(REPORT_END.to_owned());
    out
}

/// Answers `--constitution-report <hex>`: the report, one line each, or an error.
pub fn print_money_report(challenge_hex: &str) -> Result<(), String> {
    let challenge = xcr_types::decode_hex_array::<32>(challenge_hex.trim())
        .ok_or_else(|| "the challenge must be 32 bytes of hex".to_owned())?;
    for line in node_money_report(&Hash32(challenge)) {
        println!("{line}");
    }
    Ok(())
}

/// Runs `program` with `args`, waiting at most `timeout`, and returns what it printed if it
/// exited with success.
pub(super) fn run_bounded(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(program, fs::Permissions::from_mode(0o755));
    }
    let mut command = Command::new(program);
    super::trial::isolate(&mut command);
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to start {}: {e}", program.display()))?;
    // Read while it runs, so a large report cannot fill the pipe and stall it.
    let mut stdout = child.stdout.take().ok_or("no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} took longer than {timeout:?}",
                    program.display()
                ));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("failed waiting for {}: {e}", program.display()));
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    if !status.success() {
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        return Err(format!(
            "{} failed ({status}): {}",
            program.display(),
            err.trim()
        ));
    }
    Ok(out)
}

#[cfg(test)]
thread_local! {
    /// The challenge a test's stand-in release was given its report for, in place of a random one.
    pub(super) static TEST_CHALLENGE: std::cell::Cell<Option<Hash32>> =
        const { std::cell::Cell::new(None) };
}

/// A new random challenge, so a release can only answer by running the rules it carries.
fn fresh_challenge() -> Hash32 {
    #[cfg(test)]
    if let Some(challenge) = TEST_CHALLENGE.with(std::cell::Cell::get) {
        return challenge;
    }
    Hash32(xcr_crypto::os_random_32())
}

/// Checks the release at `staged_bin` against the money rules (see the module docs), on
/// `network`, for a release this node first saw at `first_seen_epoch`.
pub fn run_constitution_check(
    staged_bin: &Path,
    network: NetworkProfile,
    first_seen_epoch: u64,
) -> Result<Option<u64>, String> {
    let challenge = fresh_challenge();
    let hex = xcr_types::hex_encode(challenge.as_bytes());
    let printed = run_bounded(staged_bin, &["--constitution-report", &hex], REPORT_TIMEOUT)?;
    let theirs: Vec<String> = printed.lines().map(str::to_owned).collect();
    if theirs.last().map(String::as_str) != Some(REPORT_END) {
        return Err("the release gave no whole money-rule report".to_owned());
    }
    let own = node_money_report(&challenge);
    check_successor_report(&own, &theirs, network, first_seen_epoch)
        .map_err(|violation| format!("money rules broken: {violation}"))?;
    Ok(xcr_kernel::constitution::first_new_rule_epoch(
        &own, &theirs, network,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ledgers_pool_guard_is_in_the_report() {
        let r = node_money_report(&Hash32([4; 32]));
        assert!(r.contains(&"guard pool creates_one_bit refused".to_owned()));
        assert!(r.contains(&"guard pool keeps_within_the_pool accepted".to_owned()));
        assert_eq!(r.last().map(String::as_str), Some(REPORT_END));
    }
}
