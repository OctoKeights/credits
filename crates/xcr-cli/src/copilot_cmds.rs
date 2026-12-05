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

//! `xcr-cli shield-*` and `copilot-*`: the new-recipient shield and the co-pilot.

use std::path::PathBuf;

use xcr_cli::cancellable::{CancellableBook, time_left_label, window_label};
use xcr_cli::co_pilot::{
    ShieldedOutcome, add_ward, clear_co_pilot, cli_co_pilot_path_for, keep_shield, load_book,
    request_undo, set_co_pilot, set_shield, shield_route_with_window, sync, trust_recipient,
    undo_code_for, undo_with_code, untrust_recipient, watched_sends,
};
use xcr_cli::community::parse_id;
use xcr_cli::copilot_chain::{
    copilot_cancel, copilot_status, my_copilot_key_code, register_copilot, unregister_copilot,
    watched_sender,
};
use xcr_cli::load_wallet_seed;
use xcr_sdk::co_pilot::{
    ChangeOutcome, DEFAULT_SHIELD_WINDOW_SECS, ShieldPolicy, network_window_limits,
};
use xcr_types::Amount;

use super::{CliOpts, fail};

fn open(opts: &CliOpts) -> ([u8; 32], PathBuf) {
    let seed = load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")));
    let path = cli_co_pilot_path_for(&opts.wallet_path, &seed);
    (seed, path)
}

/// The recipient given with `--to`, or an error naming the command that needs it.
fn given_recipient<'a>(opts: &'a CliOpts, cmd: &str) -> &'a str {
    let to = opts.recipient.trim();
    if to.is_empty() || to == "merchant-default" {
        fail(&format!("{cmd} needs --to"));
    }
    to
}

fn window_given() -> bool {
    std::env::args().any(|a| a == "--window")
}

fn print_outcome(what: &str, outcome: ChangeOutcome, now_unix: u64) {
    match outcome {
        ChangeOutcome::Unchanged => println!("{what}: nothing to change."),
        ChangeOutcome::Immediate => println!("{what}: in force now."),
        ChangeOutcome::Delayed { effective_unix } => println!(
            "{what}: takes effect in {} (anything stricter in it is in force now). A looser setting always waits one cancel window, so nobody can talk you into switching protection off and paying at once. Changed your mind? xcr-cli shield-keep",
            time_left_label(effective_unix.saturating_sub(now_unix))
        ),
    }
}

fn print_policy(label: &str, p: &ShieldPolicy) {
    if p.enabled {
        println!(
            "{label}: on. Payments of {} or more to a new recipient, and any payment to a look-alike of someone you know, leave as a cancellable send you can undo for {}.",
            p.threshold.format_display(),
            window_label(p.window_secs)
        );
    } else {
        println!("{label}: off.");
    }
}

/// Prints what the shield did with a payment. Called by every command the shield can reroute.
pub(crate) fn print_shielded(opts: &CliOpts, seed: &[u8; 32], s: &ShieldedOutcome) {
    let book = xcr_cli::cli_sidecar_path(&opts.wallet_path, "cancellable");
    CancellableBook::remember_made(&book, seed, &s.send);
    println!("Shield         : {}", s.describe());
    println!("Sent           : {}", s.send.amount.format_display());
    println!("To             : {}", s.send.recipient.short_hex());
    println!("Cancel window  : {}", window_label(s.window_secs));
    println!("Send ID        : {}", s.send.send_id);
    println!("Node           : {}", s.message);
    println!(
        "To cancel      : xcr-cli cancel-send --send-id {}",
        s.send.send_id
    );
    println!(
        "Undo code      : xcr-cli copilot-undo-code --send-id {} --out <FILE> writes a code that lets someone you trust undo this one send, and nothing else",
        s.send.send_id
    );
}

/// Sends `amount` to `recipient` as a cancellable send if the shield wants that, and says so.
/// Returns false when the payment may leave the usual way.
pub(crate) fn rerouted_by_shield(opts: &CliOpts, recipient: &str, amount: Amount) -> bool {
    rerouted_by_shield_with_window(opts, recipient, amount, 0)
}

/// [`rerouted_by_shield`] for a command that already asked for a cancel window.
pub(crate) fn rerouted_by_shield_with_window(
    opts: &CliOpts,
    recipient: &str,
    amount: Amount,
    at_least_secs: u64,
) -> bool {
    let Ok(seed) = load_wallet_seed(&opts.wallet_path) else {
        // The command itself reports a wallet that can't be opened.
        return false;
    };
    match shield_route_with_window(&seed, recipient, amount, at_least_secs, opts.node_addr) {
        Ok(Some(shielded)) => {
            print_shielded(opts, &seed, &shielded);
            true
        }
        Ok(None) => false,
        Err(e) => fail(&e.to_string()),
    }
}

/// `xcr-cli shield-set --amount <XCR> [--window 4h]`: turn the shield on, or change it.
pub(crate) fn cmd_shield_set(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let current = load_book(&path, &seed)
        .unwrap_or_else(|e| fail(&e.to_string()))
        .active;
    let wanted = ShieldPolicy {
        enabled: true,
        threshold: opts.amount_override.unwrap_or(current.threshold),
        window_secs: if window_given() {
            opts.timelock_secs
        } else if current.enabled {
            current.window_secs
        } else {
            DEFAULT_SHIELD_WINDOW_SECS
        },
    };
    let (outcome, book) =
        set_shield(&path, &seed, wanted).unwrap_or_else(|e| fail(&format!("shield-set: {e}")));
    print_outcome("New-recipient shield", outcome, opts.now_unix);
    print_policy("In force", &book.active);
    let (min, max) = network_window_limits(xcr_cli::cli_network());
    println!(
        "This network accepts cancel windows from {} to {}.",
        window_label(min),
        window_label(max)
    );
}

/// `xcr-cli shield-off`: ask for the shield to be turned off. Waits one cancel window.
pub(crate) fn cmd_shield_off(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let current = load_book(&path, &seed)
        .unwrap_or_else(|e| fail(&e.to_string()))
        .active;
    let wanted = ShieldPolicy {
        enabled: false,
        ..current
    };
    let (outcome, book) =
        set_shield(&path, &seed, wanted).unwrap_or_else(|e| fail(&format!("shield-off: {e}")));
    print_outcome("Turning the shield off", outcome, opts.now_unix);
    print_policy("In force", &book.active);
}

/// `xcr-cli shield-keep`: withdraw a looser setting (or a co-pilot change) that is still waiting.
pub(crate) fn cmd_shield_keep(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let had = keep_shield(&path, &seed).unwrap_or_else(|e| fail(&format!("shield-keep: {e}")));
    let book = load_book(&path, &seed).unwrap_or_else(|e| fail(&e.to_string()));
    println!(
        "{}",
        if had {
            "Withdrawn: the shield stays as it is."
        } else {
            "No change was waiting."
        }
    );
    print_policy("In force", &book.active);
}

/// `xcr-cli shield-status`: the shield, the co-pilot, and who counts as known.
pub(crate) fn cmd_shield_status(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let book = load_book(&path, &seed).unwrap_or_else(|e| fail(&e.to_string()));
    let now = opts.now_unix;
    print_policy("New-recipient shield", &book.active);
    if let Some(p) = &book.pending {
        print_policy(
            &format!(
                "Waiting, in force in {}",
                time_left_label(p.effective_unix.saturating_sub(now))
            ),
            &p.policy,
        );
    }
    match &book.co_pilot {
        Some(c) => println!(
            "Co-pilot: {} (told about every shielded send; can ask you to undo one).",
            c.name
        ),
        None => println!("Co-pilot: none. Name one with xcr-cli copilot-set."),
    }
    if let Some(p) = &book.pending_co_pilot {
        println!(
            "Co-pilot change waiting, in force in {}: {}.",
            time_left_label(p.effective_unix.saturating_sub(now)),
            p.next
                .as_ref()
                .map_or("no co-pilot".to_owned(), |c| c.name.clone())
        );
    }
    let window = book.active.window_secs;
    for k in &book.trusted {
        println!(
            "Trusted: {} ({}){}",
            k.name.as_deref().unwrap_or(""),
            k.address,
            if k.seasoned(window, now) {
                String::new()
            } else {
                format!(
                    ", counts in {}",
                    time_left_label(k.since_unix.saturating_add(window).saturating_sub(now))
                )
            }
        );
    }
    println!(
        "Recipients this wallet has paid: {} ({} for at least one window).",
        book.paid.len(),
        book.paid.iter().filter(|k| k.seasoned(window, now)).count()
    );
    for s in book.open_undo_requests(now) {
        println!(
            "Your co-pilot asks you to undo {} to {}. To undo it: xcr-cli cancel-send --send-id {}",
            s.amount.format_display(),
            s.recipient.short_hex(),
            s.send_id
        );
    }
    let (min, max) = network_window_limits(xcr_cli::cli_network());
    println!(
        "This network accepts cancel windows from {} to {}.",
        window_label(min),
        window_label(max)
    );
}

/// `xcr-cli shield-trust --to <address|@handle> --name <NAME>`: counts one window from now.
pub(crate) fn cmd_shield_trust(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let to = given_recipient(opts, "shield-trust");
    trust_recipient(&path, &seed, &opts.group_name, to)
        .unwrap_or_else(|e| fail(&format!("shield-trust: {e}")));
    let window = load_book(&path, &seed)
        .unwrap_or_else(|e| fail(&e.to_string()))
        .active
        .window_secs;
    println!(
        "Trusted: {to}. With the shield on this counts in {}: until then a large payment to them is still sent as a cancellable send.",
        window_label(window)
    );
}

/// `xcr-cli shield-untrust --to <address|@handle>`: immediate.
pub(crate) fn cmd_shield_untrust(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let to = given_recipient(opts, "shield-untrust");
    match untrust_recipient(&path, &seed, to) {
        Ok(true) => println!("No longer trusted: {to}."),
        Ok(false) => println!("{to} wasn't on the trusted list."),
        Err(e) => fail(&format!("shield-untrust: {e}")),
    }
}

/// `xcr-cli copilot-set --to <address/private:…|@handle> --name <NAME>`: name the co-pilot.
pub(crate) fn cmd_copilot_set(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let to = given_recipient(opts, "copilot-set");
    let outcome = set_co_pilot(&path, &seed, &opts.group_name, to, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("copilot-set: {e}")));
    print_outcome("Co-pilot", outcome, opts.now_unix);
    println!(
        "Your co-pilot is told about every send the shield makes cancellable and can ask you to undo it. They never get a key: they can't spend or redirect anything."
    );
}

/// `xcr-cli copilot-clear`: remove the co-pilot. Waits one cancel window while the shield is on.
pub(crate) fn cmd_copilot_clear(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let outcome =
        clear_co_pilot(&path, &seed).unwrap_or_else(|e| fail(&format!("copilot-clear: {e}")));
    print_outcome("Removing the co-pilot", outcome, opts.now_unix);
}

/// `xcr-cli copilot-watch --to <@handle|address:…> [--address <address/private:…>] --name <NAME>`:
/// on the co-pilot's wallet, start watching over someone.
pub(crate) fn cmd_copilot_watch(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let to = given_recipient(opts, "copilot-watch");
    let address = add_ward(
        &path,
        &seed,
        &opts.group_name,
        to,
        &opts.address_arg,
        opts.node_addr,
    )
    .unwrap_or_else(|e| fail(&format!("copilot-watch: {e}")));
    println!(
        "Watching over {} ({}). Check what they send with xcr-cli copilot-check.",
        opts.group_name.trim(),
        address.short_hex()
    );
}

/// `xcr-cli copilot-check`: collect notes and requests, then show them. On a co-pilot's wallet:
/// the shielded sends of the people watched over. On an owner's wallet: what the co-pilot asked
/// to undo.
pub(crate) fn cmd_copilot_check(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let report = sync(&path, &seed, Some(&opts.wallet_path), opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("copilot-check: {e}")));
    let watched = watched_sends(&path, &seed, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("copilot-check: {e}")));
    for w in &watched {
        println!("{}  {}", w.note.send_id, w.describe());
    }
    let book = load_book(&path, &seed).unwrap_or_else(|e| fail(&e.to_string()));
    let requests = book.open_undo_requests(opts.now_unix);
    for s in &requests {
        println!(
            "{}  Your co-pilot asks you to undo {} to {} ({} left). To undo it: xcr-cli cancel-send --send-id {}",
            s.send_id,
            s.amount.format_display(),
            s.recipient.short_hex(),
            time_left_label(s.cancel_until_unix.saturating_sub(opts.now_unix)),
            s.send_id
        );
    }
    if watched.is_empty() && requests.is_empty() {
        println!("Nothing to show.");
    }
    if report.notes_resent > 0 {
        println!(
            "Told your co-pilot about {} earlier send(s).",
            report.notes_resent
        );
    }
}

/// `xcr-cli copilot-ask-undo --send-id <64 hex>`: on the co-pilot's wallet, ask the owner to
/// undo a send.
pub(crate) fn cmd_copilot_ask_undo(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let send_id =
        parse_id(&opts.contract_id_hex, "--send-id").unwrap_or_else(|e| fail(&e.to_string()));
    match request_undo(&path, &seed, &send_id, opts.node_addr) {
        Ok(message) => println!("{message}"),
        Err(why) => fail(&format!("copilot-ask-undo: {why}")),
    }
}

/// `xcr-cli copilot-undo-code --send-id <64 hex> [--out <FILE>]`: on the owner's wallet, the
/// signed cancel of one send, to give to someone trusted.
pub(crate) fn cmd_copilot_undo_code(opts: &CliOpts) {
    let (seed, _) = open(opts);
    let send_id =
        parse_id(&opts.contract_id_hex, "--send-id").unwrap_or_else(|e| fail(&e.to_string()));
    let code = undo_code_for(&seed, &send_id);
    match &opts.out_path {
        Some(out) => {
            std::fs::write(out, &code)
                .unwrap_or_else(|e| fail(&format!("could not write {}: {e}", out.display())));
            println!("Undo code written to {}.", out.display());
        }
        None => println!("{code}"),
    }
    println!(
        "Whoever holds this code can undo that one send while its window is open: the money comes back to you. It can't pay, spend or redirect anything."
    );
}

/// `xcr-cli copilot-undo --code <xcrundo1_…|FILE>`: undo the one send an undo code is for.
/// Needs no wallet.
pub(crate) fn cmd_copilot_undo(opts: &CliOpts) {
    let given = opts.code_arg.trim();
    if given.is_empty() {
        fail("copilot-undo needs --code");
    }
    let code = if given.starts_with("xcrundo1_") {
        given.to_owned()
    } else {
        std::fs::read_to_string(given)
            .unwrap_or_else(|e| fail(&format!("could not read the undo code from {given}: {e}")))
    };
    match undo_with_code(&code, opts.node_addr) {
        Ok(message) => println!("Undone         : {message}"),
        Err(why) => fail(&format!("copilot-undo refused: {why}")),
    }
}

/// What the two kinds of co-pilot can do, said once wherever the on-chain commands print.
const ON_CHAIN_NOTE: &str = "Asking and cancelling are different. copilot-set names someone who is told about your shielded sends and can ask you to undo one (copilot-ask-undo): you still decide. copilot-register gives their key to the network, so their wallet can cancel such a send by itself (copilot-cancel) while its window is open. Either way the money only ever comes back to you: a co-pilot can't spend or redirect anything.";

/// `xcr-cli copilot-key`: on the co-pilot's wallet, the code to give to the person watched
/// over, who registers it with `copilot-register`.
pub(crate) fn cmd_copilot_key(opts: &CliOpts) {
    let (seed, _) = open(opts);
    println!("{}", my_copilot_key_code(&seed));
    println!(
        "Give this code to the person you watch over. They run: xcr-cli copilot-register --code <this code>. It is a public key: it lets nobody spend or sign anything."
    );
}

/// `xcr-cli copilot-register --code <xcrcopilot1_…>`: on the owner's wallet, register the
/// co-pilot's key on the network.
pub(crate) fn cmd_copilot_register(opts: &CliOpts) {
    let (seed, _) = open(opts);
    let code = opts.code_arg.trim();
    if code.is_empty() {
        fail(
            "copilot-register needs --code <xcrcopilot1_…> (your co-pilot gets it with xcr-cli copilot-key)",
        );
    }
    match register_copilot(&seed, code, opts.node_addr) {
        Ok(message) => println!("Co-pilot       : {message}"),
        Err(why) => fail(&format!("copilot-register refused: {why}")),
    }
    println!(
        "Sends you make from now on carry the co-pilot in force when they are made. Sends you already made are not affected. Replacing or removing a co-pilot waits one full cancel window."
    );
    println!("{ON_CHAIN_NOTE}");
}

/// `xcr-cli copilot-unregister`: on the owner's wallet, ask the network to remove the
/// registered co-pilot. Waits the network's longest cancel window.
pub(crate) fn cmd_copilot_unregister(opts: &CliOpts) {
    let (seed, _) = open(opts);
    match unregister_copilot(&seed, opts.node_addr) {
        Ok(message) => println!("Co-pilot       : {message}"),
        Err(why) => fail(&format!("copilot-unregister refused: {why}")),
    }
    println!(
        "Until the removal takes effect your co-pilot can still cancel the sends you make, and they keep that say over every send made before then. Changed your mind? Run copilot-register with the same code again."
    );
}

/// `xcr-cli copilot-status [--to <address|@handle>]`: the co-pilot the network holds for this
/// wallet, or for the owner given with `--to`.
pub(crate) fn cmd_copilot_status(opts: &CliOpts) {
    let to = opts.recipient.trim();
    let owner = if to.is_empty() || to == "merchant-default" {
        let (seed, _) = open(opts);
        xcr_sdk::pocket_keypair(&seed).address()
    } else {
        xcr_cli::cli_resolve_pocket_address(to, opts.node_addr)
            .unwrap_or_else(|e| fail(&format!("copilot-status: {e}")))
    };
    match copilot_status(&owner, opts.node_addr) {
        Ok(status) => {
            println!("{}", status.describe());
            println!(
                "Replacing or removing a registered co-pilot waits {}.",
                window_label(status.change_delay_secs)
            );
        }
        Err(why) => fail(&format!("copilot-status: {why}")),
    }
}

/// `xcr-cli copilot-cancel --send-id <64 hex> [--to <owner address|@handle>]`: on the
/// co-pilot's wallet, cancel a send on the network. `--to` names the owner who made the send;
/// without it the owner is taken from the note this wallet received about the send.
pub(crate) fn cmd_copilot_cancel(opts: &CliOpts) {
    let (seed, path) = open(opts);
    let send_id =
        parse_id(&opts.contract_id_hex, "--send-id").unwrap_or_else(|e| fail(&e.to_string()));
    let to = opts.recipient.trim();
    let sender = if to.is_empty() || to == "merchant-default" {
        watched_sender(&path, &seed, &send_id).unwrap_or_else(|| {
            fail(
                "copilot-cancel: no confirmed note about that send has reached this wallet. Name the person who made it with --to <their address or @handle>",
            )
        })
    } else {
        xcr_cli::cli_resolve_pocket_address(to, opts.node_addr)
            .unwrap_or_else(|e| fail(&format!("copilot-cancel: {e}")))
    };
    match copilot_cancel(&seed, &send_id, &sender, opts.node_addr) {
        Ok(message) => println!("Cancelled      : {message}"),
        Err(why) => fail(&format!(
            "copilot-cancel refused: {why}. This works only if your key was their registered co-pilot when the send was made (copilot-register) and its window is still open. Otherwise ask them to undo it: xcr-cli copilot-ask-undo --send-id {send_id}"
        )),
    }
}
