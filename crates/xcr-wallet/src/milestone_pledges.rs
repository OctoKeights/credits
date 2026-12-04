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

//! Milestone pledges for wallets: a group pledge paid out in tranches that its backers can
//! veto (`xcr_sdk::milestone_pledges`).
//!
//! - **Create** one with [`cli_create_milestone_pledge`], giving the tranches as text
//!   ([`parse_tranches`]): `2500@funded`, `3500@+30d`, `4000@+90d`.
//! - **Join** it like any group pledge (`cli_join_group_pledge`).
//! - **Show** it with [`milestone_pledge_status`]: the schedule, what has been released, how
//!   much weight has vetoed, and what a veto would send back.
//! - **Veto** the tranches not yet released, or withdraw a veto, with
//!   [`cli_veto_milestone_pledge`].
//!
//! Nothing here pays out or refunds: the network does both by itself at each seal.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::milestone_pledges::{
    MAX_TRANCHES, MIN_TRANCHES, Tranche, UNLOCKS_WHEN_FUNDED, sign_group_pledge_veto,
    sign_milestone_pledge_create, validate_schedule,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn parse_pledge_id(hex: &str) -> io::Result<Hash32> {
    decode_hex32_cli(hex)
        .map(Hash32::from_bytes)
        .ok_or_else(|| invalid("group-pledge-id must be 64 hex chars"))
}

/// A length of time such as `90s`, `45m`, `12h` or `30d`, in seconds.
fn parse_span_secs(text: &str) -> Option<u64> {
    let (digits, unit) = text.split_at(text.len().checked_sub(1)?);
    let per = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    digits.parse::<u64>().ok()?.checked_mul(per)
}

/// Reads one tranche written as `<basis points>@<when>`. `<when>` is `funded` for the first
/// tranche, `+<n><s|m|h|d>` for a time counted from the pledge's deadline (`+30d`), or a
/// Unix time in seconds.
pub fn parse_tranche(spec: &str, deadline_unix: u64) -> io::Result<Tranche> {
    let bad = || {
        invalid(format!(
            "`{spec}` is not a tranche: write <basis points>@funded for the first, and <basis points>@+30d (after the deadline; s, m, h or d) or <basis points>@<unix time> for the others"
        ))
    };
    let (share, when) = spec.trim().split_once('@').ok_or_else(bad)?;
    let share_bps: u16 = share.trim().parse().map_err(|_| bad())?;
    let when = when.trim();
    let unlock_unix = if when.eq_ignore_ascii_case("funded") {
        UNLOCKS_WHEN_FUNDED
    } else if let Some(span) = when.strip_prefix('+') {
        let secs = parse_span_secs(span).ok_or_else(bad)?;
        deadline_unix.checked_add(secs).ok_or_else(bad)?
    } else {
        when.parse().map_err(|_| bad())?
    };
    Ok(Tranche {
        share_bps,
        unlock_unix,
    })
}

/// Reads a whole schedule, one [`parse_tranche`] text a tranche, and checks it against the
/// rules every node applies, so a mistake is explained here and not by a refusal later.
pub fn parse_tranches(specs: &[String], deadline_unix: u64) -> io::Result<Vec<Tranche>> {
    if !(MIN_TRANCHES..=MAX_TRANCHES).contains(&specs.len()) {
        return Err(invalid(format!(
            "A milestone pledge needs {MIN_TRANCHES} to {MAX_TRANCHES} tranches: repeat --tranche, for example --tranche 2500@funded --tranche 3500@+30d --tranche 4000@+90d"
        )));
    }
    let tranches = specs
        .iter()
        .map(|spec| parse_tranche(spec, deadline_unix))
        .collect::<io::Result<Vec<_>>>()?;
    validate_schedule(&tranches, deadline_unix)
        .map_err(|e| invalid(format!("That schedule is not allowed: {e}.")))?;
    Ok(tranches)
}

/// Opens a milestone pledge for `beneficiary` (an address or @handle that is already
/// registered). Nothing is paid to open one; backers pay when they join. Returns the pledge's
/// id with the node's answer.
#[allow(clippy::too_many_arguments)]
pub fn milestone_pledge_create_with_seed(
    seed: &[u8; 32],
    beneficiary: &str,
    title: &str,
    goal: Amount,
    deadline_unix: u64,
    tranches: &[Tranche],
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, NodeRpcResponse)> {
    let title = title.trim();
    validate_schedule(tranches, deadline_unix)
        .map_err(|e| invalid(format!("That schedule is not allowed: {e}.")))?;
    let beneficiary = cli_resolve_pocket_address(beneficiary, node_addr)?;
    let (creator, creator_pubkey, group_pledge_id, sig65) = sign_milestone_pledge_create(
        &crate::cli_chain(),
        seed,
        &beneficiary,
        title,
        goal,
        deadline_unix,
        tranches,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        salt,
    )
    .map_err(invalid)?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateMilestonePledge {
            group_pledge_id,
            creator,
            creator_pubkey,
            beneficiary,
            title: title.to_owned(),
            goal_amount: goal,
            deadline_unix,
            tranches: tranches
                .iter()
                .map(|t| (t.share_bps, t.unlock_unix))
                .collect(),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((group_pledge_id, resp))
}

/// [`milestone_pledge_create_with_seed`] with the seed of the wallet at `wallet_path`.
#[allow(clippy::too_many_arguments)]
pub fn cli_create_milestone_pledge(
    wallet_path: &WalletFile,
    beneficiary: &str,
    title: &str,
    goal: Amount,
    deadline_unix: u64,
    tranches: &[Tranche],
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    milestone_pledge_create_with_seed(
        &seed,
        beneficiary,
        title,
        goal,
        deadline_unix,
        tranches,
        salt,
        node_addr,
    )
}

/// Casts this backer's veto on the unreleased tranches of a funded pledge, or withdraws it
/// (`withdraw`). Costs the smallest network fee. A veto sends money to no stranger: if it
/// passes, what is unreleased goes back to the backers who pledged it.
pub fn milestone_pledge_veto_with_seed(
    seed: &[u8; 32],
    group_pledge_id: &Hash32,
    withdraw: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (backer, backer_pubkey, veto_id, sig65) = sign_group_pledge_veto(
        &crate::cli_chain(),
        seed,
        group_pledge_id,
        withdraw,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::VetoGroupPledge {
            veto_id,
            group_pledge_id: *group_pledge_id,
            backer,
            backer_pubkey,
            withdraw,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// [`milestone_pledge_veto_with_seed`] with the seed of the wallet at `wallet_path` and the
/// pledge's id as 64 hex characters.
pub fn cli_veto_milestone_pledge(
    wallet_path: &WalletFile,
    group_pledge_hex: &str,
    withdraw: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let id = parse_pledge_id(group_pledge_hex)?;
    milestone_pledge_veto_with_seed(&seed, &id, withdraw, salt, node_addr)
}

/// Where a milestone pledge stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MilestoneOutcome {
    /// Still collecting towards its goal.
    Open,
    /// Funded: tranches are released as they fall due, and backers may veto.
    Funded,
    /// The deadline passed short of the goal and every backer got their money back.
    Refunded,
    /// The backers vetoed: what was not yet released went back to them.
    Vetoed,
    /// Every tranche was released to the beneficiary.
    Completed,
}

impl MilestoneOutcome {
    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Funded,
            2 => Self::Refunded,
            3 => Self::Vetoed,
            4 => Self::Completed,
            _ => Self::Open,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Funded => "Funded: releasing in tranches",
            Self::Refunded => "Goal missed: everyone refunded",
            Self::Vetoed => "Vetoed by its backers: the unreleased part refunded",
            Self::Completed => "Completed: everything released",
        }
    }
}

/// One tranche as a wallet shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrancheView {
    pub share_bps: u16,
    /// When it unlocks; 0 for the first tranche, which unlocks at funding.
    pub unlock_unix: u64,
    /// What it pays, worked out on what is pledged so far.
    pub amount: Amount,
    pub released: bool,
}

/// A milestone pledge as a wallet shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MilestonePledgeView {
    pub id: Hash32,
    pub title: String,
    pub creator: Address,
    pub beneficiary: Address,
    pub goal: Amount,
    pub deadline_unix: u64,
    pub outcome: MilestoneOutcome,
    pub tranches: Vec<TrancheView>,
    pub pledged: Amount,
    /// Paid to the beneficiary so far.
    pub released: Amount,
    /// Still held by the network for this pledge.
    pub held: Amount,
    pub backers: u16,
    /// How many backers' vetoes stand, and what those backers pledged between them.
    pub vetoes: u16,
    pub veto_weight: Amount,
    /// What a veto passing now would send back to the backers in total.
    pub veto_refund: Amount,
    /// For the backer asked about: what they pledged, whether their veto stands, what a veto
    /// passing now would send back to them, and a refund still held for them.
    pub my_pledge: Amount,
    pub my_veto: bool,
    pub my_veto_refund: Amount,
    pub my_owed: Amount,
}

impl MilestonePledgeView {
    /// The pledged weight a veto must exceed to pass: half of everything pledged. A veto
    /// passes when `veto_weight` is strictly more than this.
    pub fn veto_needs_more_than(&self) -> Amount {
        Amount::from_bits(self.pledged.bits() / 2)
    }
}

/// Reads a milestone pledge from the node. With `backer`, the view also answers for that
/// backer. `None` if the node holds no such pledge: it never existed, it is a plain pledge,
/// or it finished more than a month ago.
pub fn milestone_pledge_status(
    group_pledge_id: &Hash32,
    backer: Option<Address>,
    node_addr: SocketAddr,
) -> io::Result<Option<MilestonePledgeView>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetMilestonePledge {
            group_pledge_id: *group_pledge_id,
            backer,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::MilestonePledgeStatus { found: false, .. } => Ok(None),
        NodeRpcResponse::MilestonePledgeStatus {
            title,
            creator,
            beneficiary,
            goal_amount,
            deadline_unix,
            status,
            tranches,
            released_tranches,
            total_pledged,
            released_amount,
            held_amount,
            backer_count,
            veto_count,
            veto_weight,
            veto_refund,
            backer_pledged,
            backer_vetoed,
            backer_refund,
            backer_owed,
            ..
        } => Ok(Some(MilestonePledgeView {
            id: *group_pledge_id,
            title,
            creator,
            beneficiary,
            goal: goal_amount,
            deadline_unix,
            outcome: MilestoneOutcome::from_code(status),
            tranches: tranches
                .into_iter()
                .enumerate()
                .map(|(index, (share_bps, unlock_unix, amount))| TrancheView {
                    share_bps,
                    unlock_unix,
                    amount,
                    released: index < usize::from(released_tranches),
                })
                .collect(),
            pledged: total_pledged,
            released: released_amount,
            held: held_amount,
            backers: backer_count,
            vetoes: veto_count,
            veto_weight,
            veto_refund,
            my_pledge: backer_pledged,
            my_veto: backer_vetoed,
            my_veto_refund: backer_refund,
            my_owed: backer_owed,
        })),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// One milestone pledge an address takes part in, as [`list_milestone_pledges`] gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MilestonePledgeEntry {
    pub id: Hash32,
    pub title: String,
    pub outcome: MilestoneOutcome,
    pub is_creator: bool,
    pub is_beneficiary: bool,
    pub is_backer: bool,
}

/// The milestone pledges the node holds that `address` created, receives or backs, open and
/// funded ones first. The flag is true if the node left some out (it sends at most 64).
pub fn list_milestone_pledges(
    address: &Address,
    node_addr: SocketAddr,
) -> io::Result<(Vec<MilestonePledgeEntry>, bool)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::ListMilestonePledges { address: *address },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::MilestonePledgeList { pledges, truncated } => Ok((
            pledges
                .into_iter()
                .map(|(id, title, status, relation)| MilestonePledgeEntry {
                    id,
                    title,
                    outcome: MilestoneOutcome::from_code(status),
                    is_creator: relation & 1 != 0,
                    is_beneficiary: relation & 2 != 0,
                    is_backer: relation & 4 != 0,
                })
                .collect(),
            truncated,
        )),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// [`list_milestone_pledges`] for the wallet at `wallet_path`.
pub fn cli_list_milestone_pledges(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<(Vec<MilestonePledgeEntry>, bool)> {
    let seed = load_wallet_seed(wallet_path)?;
    list_milestone_pledges(&xcr_sdk::pocket_keypair(&seed).address(), node_addr)
}

/// [`milestone_pledge_status`] with the pledge's id as 64 hex characters, answering for the
/// wallet at `wallet_path` if there is one.
pub fn cli_milestone_pledge_status(
    wallet_path: Option<&WalletFile>,
    group_pledge_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<Option<MilestonePledgeView>> {
    let id = parse_pledge_id(group_pledge_hex)?;
    let backer = wallet_path.and_then(|path| {
        load_wallet_seed(path)
            .ok()
            .map(|seed| xcr_sdk::pocket_keypair(&seed).address())
    });
    milestone_pledge_status(&id, backer, node_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEADLINE: u64 = 1_900_000_000;

    fn specs(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn tranches_are_read_from_plain_text() {
        let t = parse_tranches(
            &specs(&["2500@funded", "3500@+30d", " 4000 @ +90d "]),
            DEADLINE,
        )
        .unwrap();
        assert_eq!(
            t,
            vec![
                Tranche {
                    share_bps: 2_500,
                    unlock_unix: 0
                },
                Tranche {
                    share_bps: 3_500,
                    unlock_unix: DEADLINE + 30 * 86_400
                },
                Tranche {
                    share_bps: 4_000,
                    unlock_unix: DEADLINE + 90 * 86_400
                },
            ]
        );
        // Seconds, minutes, hours and an absolute time.
        let t = parse_tranches(
            &specs(&[
                "1000@FUNDED",
                "2000@+90s",
                "3000@+45m",
                &format!("4000@{}", DEADLINE + 7 * 3_600),
            ]),
            DEADLINE,
        )
        .unwrap();
        assert_eq!(t[1].unlock_unix, DEADLINE + 90);
        assert_eq!(t[2].unlock_unix, DEADLINE + 45 * 60);
        assert_eq!(t[3].unlock_unix, DEADLINE + 7 * 3_600);
    }

    #[test]
    fn a_bad_schedule_is_explained_before_anything_is_sent() {
        let err = |list: &[&str]| {
            parse_tranches(&specs(list), DEADLINE)
                .unwrap_err()
                .to_string()
        };
        assert!(err(&["10000@funded"]).contains("2 to 4 tranches"));
        assert!(err(&["2500@funded", "3500@+30d", "3000@+90d"]).contains("exactly 10000"));
        assert!(err(&["5000@+1d", "5000@+2d"]).contains("when the pledge is funded"));
        assert!(err(&["5000@funded", "5000@+0s"]).contains("after the deadline"));
        assert!(err(&["2500@funded", "3500@+2d", "4000@+1d"]).contains("after the one before"));
        assert!(err(&["5000@funded", "5000@+731d"]).contains("two years"));
        for bad in [
            "5000",
            "x@funded",
            "5000@+30",
            "5000@+30w",
            "5000@soon",
            "70000@+1d",
        ] {
            assert!(
                err(&["5000@funded", bad]).contains("is not a tranche"),
                "{bad}"
            );
        }
    }
}
