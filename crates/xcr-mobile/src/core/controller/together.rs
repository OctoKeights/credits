//! The Together screen's commands: held payments, group pledges, burn receipts and polls.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers
//! (the unlocked seed, toasts, the wallet's history). The wallet-side logic is shared with
//! Credits Desktop in `xcr_cli::community`.

use xcr_cli::cli_drop_claim_with_seed;
use xcr_cli::cli_held_payment_claim_with_seed;
use xcr_cli::community::{
    CommunityBook, PollChoice, burn_with_seed, check_burn, community_book_path, group_pledge_close,
    group_pledge_create_with_seed, group_pledge_join_with_seed, held_payment_create_with_seed,
    held_payment_recipient, poll_create_with_seed, poll_delegate_with_seed, poll_vote_with_seed,
    polls_allowed, receipt_result, refresh_community,
};
use xcr_consensus::NetworkProfile;
use xcr_sdk::random_salt16;
use xcr_types::{Amount, Hash32};

use super::{Worker, fee, mutate, network_error, now_secs, read};
use crate::core::net::Network;

/// Longest a held payment may wait, and a group pledge or poll may stay open, in days.
pub const MAX_DAYS: u32 = 90;

/// What the Together screen asks for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum TogetherCommand {
    Refresh,
    /// Claims a held payment (64-hex claim ID) or a drop (`xcrdrop1_` link) sent to this wallet.
    Claim(String),
    CreateHeld {
        recipient: String,
        amount: Amount,
        days: u32,
    },
    TakeBack(Hash32),
    CreatePledge {
        beneficiary: String,
        title: String,
        goal: Amount,
        days: u32,
    },
    JoinPledge {
        id: Hash32,
        amount: Amount,
    },
    ClosePledge(Hash32),
    /// `token` is `(asset id, ticker)`; `amount` is bits of XCR without one, units with one.
    Burn {
        token: Option<(Hash32, String)>,
        amount: u64,
        memo: String,
    },
    CheckBurn(String),
    CreatePoll {
        title: String,
        topic: String,
        value: u64,
        days: u32,
    },
    Vote {
        id: Hash32,
        choice: PollChoice,
    },
    Delegate(String),
}

impl TogetherCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::CheckBurn(_) => None,
            Self::Claim(_) => Some("Claiming…"),
            Self::CreateHeld { .. } => Some("Holding the payment…"),
            Self::TakeBack(_) => Some("Taking it back…"),
            Self::CreatePledge { .. } => Some("Opening the pledge…"),
            Self::JoinPledge { .. } => Some("Pledging…"),
            Self::ClosePledge(_) => Some("Closing the pledge…"),
            Self::Burn { .. } => Some("Burning…"),
            Self::CreatePoll { .. } => Some("Opening the poll…"),
            Self::Vote { .. } => Some("Voting…"),
            Self::Delegate(_) => Some("Saving…"),
        }
    }
}

pub fn network_profile(n: Network) -> NetworkProfile {
    match n {
        Network::Testnet => NetworkProfile::TestnetBeta,
        Network::Mainnet => NetworkProfile::Mainnet,
    }
}

fn net_code(n: Network) -> &'static str {
    match n {
        Network::Testnet => "practice",
        Network::Mainnet => "mainnet",
    }
}

fn deadline(days: u32) -> Result<u64, String> {
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(format!("Pick between 1 and {MAX_DAYS} days."));
    }
    Ok(now_secs().saturating_add(u64::from(days) * 86_400))
}

impl Worker {
    fn together_book(&self) -> std::path::PathBuf {
        let st = read(&self.state);
        community_book_path(&self.paths.data(), &st.address, net_code(st.network))
    }

    fn refresh_together(&self, seed: &[u8; 32]) {
        let st = read(&self.state);
        let fresh = refresh_community(
            &st.together,
            seed,
            &self.together_book(),
            network_profile(st.network),
            st.epoch,
            self.endpoint(),
        );
        mutate(&self.state, |s| s.together = fresh);
    }

    fn record_out(&self, seed: &[u8; 32], kind: &str, amount: Amount, reference: &str, memo: &str) {
        self.books.current(&self.paths.data(), &self.state, |b| {
            b.record(seed, kind, amount, reference, memo);
        });
    }

    /// Runs `res`, refreshing and toasting `ok_msg` on success, the node's reason otherwise.
    fn finish(&self, seed: &[u8; 32], res: Result<String, String>) {
        match res {
            Ok(m) => {
                self.ok(m);
                self.refresh_together(seed);
            }
            Err(e) => self.fail(e),
        }
    }

    pub(super) fn handle_together(&self, cmd: TogetherCommand) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let book = self.together_book();
        let io = |e: std::io::Error| network_error(&e);
        match cmd {
            TogetherCommand::Refresh => self.refresh_together(&seed),

            TogetherCommand::Claim(text) => {
                let t = text.trim();
                let res = if t.starts_with("xcrdrop1_") {
                    cli_drop_claim_with_seed(&seed, t, ep)
                } else {
                    cli_held_payment_claim_with_seed(&seed, t, ep)
                };
                let shown = |a: Amount| read(&self.state).show(a);
                self.finish(
                    &seed,
                    receipt_result(res).map(|(a, _)| format!("Claimed {}", shown(a))),
                );
            }

            TogetherCommand::CreateHeld {
                recipient,
                amount,
                days,
            } => {
                let expiry = match deadline(days) {
                    Ok(x) => x,
                    Err(e) => return self.fail(e),
                };
                if !self.spendable_check(amount.saturating_add(fee())) {
                    return;
                }
                let to = match held_payment_recipient(&recipient, ep) {
                    Ok(a) => a,
                    Err(e) => return self.fail(io(e)),
                };
                let salt = random_salt16("XCR.MOBILE.HELD_PAYMENT.V1");
                match held_payment_create_with_seed(&seed, to, amount, expiry, salt, ep) {
                    Ok((rec, resp)) => match receipt_result(Ok(resp)) {
                        Ok(_) => {
                            CommunityBook::remember_held(&book, &seed, &rec);
                            self.record_out(
                                &seed,
                                "voucher_out",
                                amount,
                                &rec.claim_id.to_hex(),
                                "Held payment",
                            );
                            mutate(&self.state, |s| s.together.latest_held = Some(rec.claim_id));
                            self.finish(
                                &seed,
                                Ok(String::from("Payment held. Send them the claim ID.")),
                            );
                        }
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(io(e)),
                }
            }

            TogetherCommand::TakeBack(id) => {
                let res = cli_held_payment_claim_with_seed(&seed, &id.to_hex(), ep);
                let shown = |a: Amount| read(&self.state).show(a);
                self.finish(
                    &seed,
                    receipt_result(res).map(|(a, _)| format!("Took back {}", shown(a))),
                );
            }

            TogetherCommand::CreatePledge {
                beneficiary,
                title,
                goal,
                days,
            } => {
                let end = match deadline(days) {
                    Ok(x) => x,
                    Err(e) => return self.fail(e),
                };
                let salt = random_salt16("XCR.MOBILE.GROUP_PLEDGE.V1");
                match group_pledge_create_with_seed(
                    &seed,
                    &beneficiary,
                    &title,
                    goal,
                    end,
                    salt,
                    ep,
                ) {
                    Ok((id, resp)) => match receipt_result(Ok(resp)) {
                        Ok(_) => {
                            CommunityBook::remember_pledge(&book, &seed, &id);
                            mutate(&self.state, |s| s.together.latest_pledge = Some(id));
                            self.finish(
                                &seed,
                                Ok(String::from("Pledge open. Share its ID with backers.")),
                            );
                        }
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(io(e)),
                }
            }

            TogetherCommand::JoinPledge { id, amount } => {
                if !self.spendable_check(amount.saturating_add(fee())) {
                    return;
                }
                let salt = random_salt16("XCR.MOBILE.GROUP_PLEDGE_JOIN.V1");
                match receipt_result(group_pledge_join_with_seed(&seed, &id, amount, salt, ep)) {
                    Ok(_) => {
                        CommunityBook::remember_pledge(&book, &seed, &id);
                        self.record_out(
                            &seed,
                            xcr_sdk::KIND_SENT,
                            amount,
                            &id.to_hex(),
                            "Group pledge",
                        );
                        let shown = read(&self.state).show(amount);
                        self.finish(&seed, Ok(format!("Pledged {shown}")));
                    }
                    Err(e) => self.fail(e),
                }
            }

            TogetherCommand::ClosePledge(id) => {
                let res = receipt_result(group_pledge_close(&id, ep)).map(|(_, m)| m);
                self.finish(&seed, res);
            }

            TogetherCommand::Burn {
                token,
                amount,
                memo,
            } => {
                let need = match token {
                    None => Amount::from_bits(amount).saturating_add(fee()),
                    Some(_) => fee(),
                };
                if amount == 0 || !self.spendable_check(need) {
                    return;
                }
                let salt = random_salt16("XCR.MOBILE.BURN.V1");
                let asset = token.as_ref().map(|(id, _)| *id);
                match burn_with_seed(&seed, asset, amount, &memo, salt, ep) {
                    Ok((receipt, resp)) => match receipt_result(Ok(resp)) {
                        Ok(_) => {
                            CommunityBook::remember_burn(&book, &seed, &receipt);
                            if token.is_none() {
                                self.record_out(
                                    &seed,
                                    xcr_sdk::KIND_SENT,
                                    Amount::from_bits(amount),
                                    &receipt.burn_id().to_hex(),
                                    "Burned for good",
                                );
                            }
                            let uri = receipt.to_uri();
                            mutate(&self.state, |s| s.together.latest_burn = Some(uri));
                            self.finish(&seed, Ok(String::from("Burned. Your receipt is ready.")));
                        }
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(io(e)),
                }
            }

            TogetherCommand::CheckBurn(text) => {
                let res = check_burn(&text, ep).map_err(io);
                mutate(&self.state, |s| s.together.burn_check = Some(res));
            }

            TogetherCommand::CreatePoll {
                title,
                topic,
                value,
                days,
            } => {
                let st = read(&self.state);
                if !polls_allowed(network_profile(st.network), st.epoch) {
                    return self.fail("Polls aren't part of this network's rules.");
                }
                let end = match deadline(days) {
                    Ok(x) => x,
                    Err(e) => return self.fail(e),
                };
                if !self.spendable_check(fee()) {
                    return;
                }
                let salt = random_salt16("XCR.MOBILE.POLL.V1");
                let res = poll_create_with_seed(&seed, &title, &topic, value, end, salt, ep)
                    .map_err(io)
                    .and_then(|(_, r)| receipt_result(Ok(r)))
                    .map(|_| String::from("Poll open."));
                self.finish(&seed, res);
            }

            TogetherCommand::Vote { id, choice } => {
                let res = receipt_result(poll_vote_with_seed(&seed, &id, choice, ep))
                    .map(|_| format!("You voted {}", choice.label()));
                self.finish(&seed, res);
            }

            TogetherCommand::Delegate(who) => {
                let salt = random_salt16("XCR.MOBILE.POLL_DELEGATE.V1");
                let res = receipt_result(poll_delegate_with_seed(&seed, &who, salt, ep))
                    .map(|_| format!("{who} now votes in polls for you"));
                self.finish(&seed, res);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_networks_map_to_their_rules() {
        assert!(!polls_allowed(network_profile(Network::Mainnet), 0));
        assert!(polls_allowed(network_profile(Network::Testnet), 0));
        assert!(deadline(0).is_err());
        assert!(deadline(MAX_DAYS + 1).is_err());
        assert!(deadline(1).unwrap() > now_secs());
    }
}
