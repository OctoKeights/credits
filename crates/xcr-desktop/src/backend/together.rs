//! The Together tab's commands: group pledges, polls, burn receipts and held payments.
//!
//! A child of `backend`, so it uses the backend's own helpers (the unlocked seed, toasts, the
//! wallet's history) without widening what the rest of the app can see. The wallet-side logic
//! is shared with Credits Mobile in `xcr_cli::community`.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::cli_held_payment_claim_with_seed;
use xcr_cli::community::{
    CommunityBook, PollChoice, burn_with_seed, check_burn, community_book_path, group_pledge_close,
    group_pledge_create_with_seed, group_pledge_join_with_seed, held_payment_create_with_seed,
    held_payment_recipient, parse_id, poll_create_with_seed, poll_delegate_with_seed,
    poll_vote_with_seed, polls_allowed, receipt_result, refresh_community,
};
use xcr_consensus::NetworkProfile;
use xcr_sdk::{parse_decimal_xcr, random_salt16};
use xcr_types::{Amount, Hash32};

use super::{
    ActiveNetworkMode, CommandCtx, mutate_state, read_state, record_in_book, seed_rpc_endpoint,
    set_toast,
};

/// Longest a held payment may wait, and a group pledge or poll may stay open, in days.
pub const MAX_DAYS: u32 = 90;

pub enum TogetherCommand {
    /// Re-reads pledges, polls, and this wallet's held payments and burn receipts.
    Refresh,
    CreatePledge {
        beneficiary: String,
        title: String,
        goal_str: String,
        days: u32,
    },
    JoinPledge {
        id_hex: String,
        amount_str: String,
    },
    /// Pays out (goal met) or refunds everyone (deadline passed).
    ClosePledge {
        id: Hash32,
    },
    CreatePoll {
        title: String,
        topic: String,
        value: u64,
        days: u32,
    },
    VotePoll {
        id: Hash32,
        choice: PollChoice,
    },
    DelegatePolls {
        delegate: String,
    },
    /// `token` is `(asset id, ticker)`; without one, `amount_str` is XCR.
    Burn {
        token: Option<(Hash32, String)>,
        amount_str: String,
        memo: String,
    },
    CheckBurn {
        text: String,
    },
    CreateHeld {
        recipient: String,
        amount_str: String,
        days: u32,
    },
    /// Takes back an expired held payment this wallet made.
    TakeBack {
        claim_id: Hash32,
    },
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn network_profile(mode: ActiveNetworkMode) -> NetworkProfile {
    match mode {
        ActiveNetworkMode::PracticeTestnet => NetworkProfile::TestnetBeta,
        ActiveNetworkMode::MainnetLiveOrStandby => NetworkProfile::Mainnet,
    }
}

fn net_code(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

/// The wallet's whole-XCR amount from the form, in bits.
fn xcr_amount(s: &str) -> Result<Amount, String> {
    parse_decimal_xcr(s.trim())
        .filter(|a| !a.is_zero())
        .ok_or_else(|| String::from("Enter an amount above zero."))
}

/// A token amount in whole units.
fn units(s: &str) -> Result<u64, String> {
    s.trim()
        .replace(',', "")
        .parse::<u64>()
        .ok()
        .filter(|u| *u > 0)
        .ok_or_else(|| String::from("Enter a whole number of units above zero."))
}

fn days_from_now(days: u32) -> Result<u64, String> {
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(format!("Pick between 1 and {MAX_DAYS} days."));
    }
    Ok(now().saturating_add(u64::from(days) * 86_400))
}

pub(super) fn handle(cmd: TogetherCommand, ctx: &CommandCtx<'_>) {
    let state = ctx.state;
    let Some(seed) = ctx
        .unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
        return;
    };
    let snap = read_state(state);
    let mode = snap.active_mode;
    let ep = seed_rpc_endpoint(mode);
    let book = community_book_path(ctx.app_dir, &snap.pocket_address, net_code(mode));
    let spendable = snap.available_wallet_balance();
    drop(snap);

    let refresh = || {
        let snap = read_state(state);
        let fresh = refresh_community(
            &snap.together,
            &seed,
            &book,
            network_profile(mode),
            snap.epoch,
            ep,
        );
        mutate_state(state, |st| st.together = fresh);
    };
    let fail = |msg: String| mutate_state(state, |st| set_toast(st, msg, false));
    let enough = |need: Amount| {
        let ok = need <= spendable;
        if !ok {
            fail(format!(
                "Not enough spendable XCR: this needs {} and {} is available.",
                need.format_display(),
                spendable.format_display()
            ));
        }
        ok
    };
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);

    match cmd {
        TogetherCommand::Refresh => refresh(),

        TogetherCommand::CreatePledge {
            beneficiary,
            title,
            goal_str,
            days,
        } => {
            let (goal, deadline) = match (xcr_amount(&goal_str), days_from_now(days)) {
                (Ok(g), Ok(d)) => (g, d),
                (Err(e), _) | (_, Err(e)) => return fail(e),
            };
            let salt = random_salt16("XCR.DESKTOP.GROUP_PLEDGE.V1");
            match group_pledge_create_with_seed(
                &seed,
                &beneficiary,
                &title,
                goal,
                deadline,
                salt,
                ep,
            )
            .map(|(id, r)| (id, receipt_result(Ok(r))))
            {
                Ok((id, Ok(_))) => {
                    CommunityBook::remember_pledge(&book, &seed, &id);
                    mutate_state(state, |st| {
                        st.together.latest_pledge = Some(id);
                        set_toast(st, "✔ Group pledge open. Share its ID with backers.", true);
                    });
                    refresh();
                }
                Ok((_, Err(why))) => fail(why),
                Err(e) => fail(e.to_string()),
            }
        }

        TogetherCommand::JoinPledge { id_hex, amount_str } => {
            let (id, amount) = match (
                parse_id(&id_hex, "A group pledge ID"),
                xcr_amount(&amount_str),
            ) {
                (Ok(i), Ok(a)) => (i, a),
                (Err(e), _) => return fail(e.to_string()),
                (_, Err(e)) => return fail(e),
            };
            if !enough(amount.saturating_add(fee)) {
                return;
            }
            let salt = random_salt16("XCR.DESKTOP.GROUP_PLEDGE_JOIN.V1");
            match receipt_result(group_pledge_join_with_seed(&seed, &id, amount, salt, ep)) {
                Ok((_, msg)) => {
                    CommunityBook::remember_pledge(&book, &seed, &id);
                    record_in_book(
                        ctx.app_dir,
                        state,
                        &seed,
                        xcr_sdk::KIND_SENT,
                        amount,
                        &id.to_hex(),
                        "Group pledge",
                    );
                    mutate_state(state, |st| set_toast(st, format!("✔ Pledged: {msg}"), true));
                    refresh();
                }
                Err(why) => fail(why),
            }
        }

        TogetherCommand::ClosePledge { id } => match receipt_result(group_pledge_close(&id, ep)) {
            Ok((_, msg)) => {
                mutate_state(state, |st| set_toast(st, format!("✔ {msg}"), true));
                refresh();
            }
            Err(why) => fail(why),
        },

        TogetherCommand::CreatePoll {
            title,
            topic,
            value,
            days,
        } => {
            let snap = read_state(state);
            if !polls_allowed(network_profile(mode), snap.epoch) {
                return fail(String::from("Polls aren't part of this network's rules."));
            }
            let deadline = match days_from_now(days) {
                Ok(d) => d,
                Err(e) => return fail(e),
            };
            if !enough(fee) {
                return;
            }
            let salt = random_salt16("XCR.DESKTOP.POLL.V1");
            match poll_create_with_seed(&seed, &title, &topic, value, deadline, salt, ep)
                .map(|(_, r)| receipt_result(Ok(r)))
            {
                Ok(Ok(_)) => {
                    mutate_state(state, |st| set_toast(st, "✔ Poll open.", true));
                    refresh();
                }
                Ok(Err(why)) => fail(why),
                Err(e) => fail(e.to_string()),
            }
        }

        TogetherCommand::VotePoll { id, choice } => {
            match receipt_result(poll_vote_with_seed(&seed, &id, choice, ep)) {
                Ok(_) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("✔ You voted {}.", choice.label()), true);
                    });
                    refresh();
                }
                Err(why) => fail(why),
            }
        }

        TogetherCommand::DelegatePolls { delegate } => {
            let salt = random_salt16("XCR.DESKTOP.POLL_DELEGATE.V1");
            match receipt_result(poll_delegate_with_seed(&seed, &delegate, salt, ep)) {
                Ok(_) => {
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("✔ {delegate} now votes in polls for you."),
                            true,
                        );
                    });
                    refresh();
                }
                Err(why) => fail(why),
            }
        }

        TogetherCommand::Burn {
            token,
            amount_str,
            memo,
        } => {
            let amount = match &token {
                None => xcr_amount(&amount_str).map(|a| a.bits()),
                Some(_) => units(&amount_str),
            };
            let amount = match amount {
                Ok(a) => a,
                Err(e) => return fail(e),
            };
            let need = match token {
                None => Amount::from_bits(amount).saturating_add(fee),
                Some(_) => fee,
            };
            if !enough(need) {
                return;
            }
            let salt = random_salt16("XCR.DESKTOP.BURN.V1");
            let asset = token.as_ref().map(|(id, _)| *id);
            match burn_with_seed(&seed, asset, amount, &memo, salt, ep)
                .map(|(r, resp)| (r, receipt_result(Ok(resp))))
            {
                Ok((receipt, Ok(_))) => {
                    CommunityBook::remember_burn(&book, &seed, &receipt);
                    if token.is_none() {
                        record_in_book(
                            ctx.app_dir,
                            state,
                            &seed,
                            xcr_sdk::KIND_SENT,
                            Amount::from_bits(amount),
                            &receipt.burn_id().to_hex(),
                            "Burned for good",
                        );
                    }
                    let what = match &token {
                        None => Amount::from_bits(amount).format_display(),
                        Some((_, t)) => format!("{amount} {t}"),
                    };
                    let uri = receipt.to_uri();
                    mutate_state(state, |st| {
                        st.together.latest_burn = Some(uri);
                        set_toast(
                            st,
                            format!("🔥 Burned {what}. Your receipt is ready."),
                            true,
                        );
                    });
                    refresh();
                }
                Ok((_, Err(why))) => fail(why),
                Err(e) => fail(e.to_string()),
            }
        }

        TogetherCommand::CheckBurn { text } => {
            let res = check_burn(&text, ep).map_err(|e| e.to_string());
            mutate_state(state, |st| st.together.burn_check = Some(res));
        }

        TogetherCommand::CreateHeld {
            recipient,
            amount_str,
            days,
        } => {
            let (amount, expiry) = match (xcr_amount(&amount_str), days_from_now(days)) {
                (Ok(a), Ok(x)) => (a, x),
                (Err(e), _) | (_, Err(e)) => return fail(e),
            };
            if !enough(amount.saturating_add(fee)) {
                return;
            }
            let to = match held_payment_recipient(&recipient, ep) {
                Ok(a) => a,
                Err(e) => return fail(e.to_string()),
            };
            let salt = random_salt16("XCR.DESKTOP.HELD_PAYMENT.V1");
            match held_payment_create_with_seed(&seed, to, amount, expiry, salt, ep)
                .map(|(rec, r)| (rec, receipt_result(Ok(r))))
            {
                Ok((rec, Ok(_))) => {
                    CommunityBook::remember_held(&book, &seed, &rec);
                    record_in_book(
                        ctx.app_dir,
                        state,
                        &seed,
                        "voucher_out",
                        amount,
                        &rec.claim_id.to_hex(),
                        "Held payment",
                    );
                    mutate_state(state, |st| {
                        st.together.latest_held = Some(rec.claim_id);
                        set_toast(
                            st,
                            "✔ Payment held. Send them the claim ID so they can collect it.",
                            true,
                        );
                    });
                    refresh();
                }
                Ok((_, Err(why))) => fail(why),
                Err(e) => fail(e.to_string()),
            }
        }

        TogetherCommand::TakeBack { claim_id } => {
            match receipt_result(cli_held_payment_claim_with_seed(
                &seed,
                &claim_id.to_hex(),
                ep,
            )) {
                Ok((amount, _)) => {
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("✔ Took back {}.", amount.format_display()),
                            true,
                        );
                    });
                    refresh();
                }
                Err(why) => fail(why),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_values_are_checked_before_anything_is_signed() {
        assert!(xcr_amount("0").is_err());
        assert!(xcr_amount("abc").is_err());
        assert_eq!(xcr_amount(" 2.5 ").unwrap(), Amount::from_bits(2_500_000));
        assert_eq!(units("1,000").unwrap(), 1_000);
        assert!(units("0").is_err());
        assert!(days_from_now(0).is_err());
        assert!(days_from_now(MAX_DAYS + 1).is_err());
        assert!(days_from_now(7).unwrap() > now());
    }

    #[test]
    fn the_desktop_networks_map_to_their_rules() {
        assert!(!polls_allowed(
            network_profile(ActiveNetworkMode::MainnetLiveOrStandby),
            0
        ));
        assert!(polls_allowed(
            network_profile(ActiveNetworkMode::PracticeTestnet),
            0
        ));
    }
}
