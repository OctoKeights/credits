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

//! Wallet-side logic for Family Pockets, shared by Credits Desktop and Credits Mobile
//! (`xcr_sdk::family_pockets` explains the design).
//!
//! One wallet can be a parent (it set up pockets for children) and a child (it has a pocket
//! from a parent) at once. The apps keep a [`FamilyView`] in their UI snapshot and call [`run`]
//! with a [`FamilyAction`] on their command thread. Anything that signs has already been
//! through the app's review screen.
//!
//! The family file (`family-<account>-<network>.txt` in the app's data folder) holds no secret:
//! public grants, names, the child key's randomness (useless without the seed) and the ids of
//! requests already paid. Lines:
//! - `child\t<name>\t<child address hex>\t<public grant hex>` (parent side)
//! - `paid\t<request id hex>` (parent side)
//! - `mykey\t<name>\t<entropy hex>` (child side)
//! - `mypocket\t<public grant hex>` (child side)

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_net::{FamilyPocketWire, LimitedKeyAdjustWire, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::family_pockets::{
    ChildKey, FamilyAsk, FamilyJoinCode, MAX_FAMILY_NAME_BYTES, clip_name, issue_family_grant,
    key_fingerprint, sign_family_spend, sign_limited_key_adjust,
};
use xcr_sdk::{
    LimitedKeyGrant, hex_decode, hex_encode, sign_limited_key_revoke, url_decode, url_encode,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::payments::{KeyStatus, LIMITED_KEY_MAX_SECS, PaymentsCtx};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Shortest a Family Pocket may last: a day.
pub const FAMILY_MIN_SECS: u64 = 86_400;

/// One action from the apps' Family screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FamilyAction {
    /// Reload the family file and ask the network how every pocket stands.
    Refresh,
    // --- child side ---
    /// Make (or show again) this device's join code for a parent.
    MakeJoinCode { name: String },
    /// Import the Family Pocket a parent set up for this device's key (`xcrlimitkey1_…`).
    ImportPocket { code: String },
    /// Pay from the Family Pocket (fees come out of the cap).
    Pay { to: String, amount: Amount },
    /// Make a signed request for a parent to pay something larger.
    MakeAsk {
        to: String,
        amount: Amount,
        note: String,
    },
    /// Forget the request text once it has been shared.
    DismissAsk,
    // --- parent side ---
    /// Read a child's join code to show who it is before setting up.
    OpenJoinCode { code: String },
    /// Set up a Family Pocket for the child in `code`: up to `cap` in total until
    /// `valid_for_secs` from now.
    SetUp {
        code: String,
        name: String,
        cap: Amount,
        valid_for_secs: u64,
    },
    /// Forget the pocket text once it has been given to the child.
    DismissNewPocket,
    /// Change a child's cap and end date; the child keeps the same key.
    Change {
        session_id: Hash32,
        cap: Amount,
        expiry_unix: u64,
    },
    /// End a child's pocket at once.
    End { session_id: Hash32 },
    /// Read a child's request to pay something larger.
    OpenAsk { code: String },
    /// Approve the open request: pay it from this wallet.
    ApproveAsk { code: String },
    /// Close the open request (or join code) without doing anything.
    CloseOpened,
}

impl FamilyAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Pay { .. } | Self::ApproveAsk { .. } => Some("Paying…"),
            Self::SetUp { .. } => Some("Setting up…"),
            Self::Change { .. } => Some("Changing the pocket…"),
            Self::End { .. } => Some("Ending the pocket…"),
            Self::ImportPocket { .. } => Some("Checking the pocket…"),
            Self::MakeAsk { .. } => Some("Signing the request…"),
            _ => None,
        }
    }

    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::Refresh | Self::DismissAsk | Self::DismissNewPocket | Self::CloseOpened
        )
    }
}

/// One payment from a Family Pocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilySpend {
    pub to: Address,
    pub amount: Amount,
    pub fee: Amount,
    pub unix: u64,
}

/// A Family Pocket, from either side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PocketView {
    pub session_id: Hash32,
    /// The child's name (parent side) or "From <parent>" (child side).
    pub name: String,
    /// The child's own address (parent side) or the parent's (child side).
    pub other: Address,
    pub cap: Amount,
    pub expiry_unix: u64,
    /// How many times the parent changed it (0: never).
    pub version: u32,
    /// Spent so far, fees included, as the network last said (`None` until it answers).
    pub spent: Option<Amount>,
    pub revoked: bool,
    /// Latest payments, newest first.
    pub recent: Vec<FamilySpend>,
    /// The public pocket text, to give to the child again if needed.
    pub code: String,
}

impl PocketView {
    pub fn status(&self, now_unix: u64) -> KeyStatus {
        if self.revoked {
            KeyStatus::Revoked
        } else if now_unix > self.expiry_unix {
            KeyStatus::Expired
        } else if self.spent.is_some_and(|s| s >= self.cap) {
            KeyStatus::UsedUp
        } else {
            KeyStatus::Active
        }
    }

    /// What can still be spent, fees included.
    pub fn left(&self) -> Amount {
        self.cap
            .checked_sub(self.spent.unwrap_or(Amount::ZERO))
            .unwrap_or(Amount::ZERO)
    }
}

/// This device's join code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinCodeView {
    pub name: String,
    pub code: String,
    pub fingerprint: String,
}

/// A join code a parent opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedJoin {
    pub code: String,
    pub name: String,
    pub child_address: Address,
    pub fingerprint: String,
}

/// A child's request a parent opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedAsk {
    pub code: String,
    pub child_name: String,
    pub to: String,
    pub amount: Amount,
    pub note: String,
    pub already_paid: bool,
}

/// What the Family screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyView {
    /// Pockets this wallet set up for children.
    pub children: Vec<PocketView>,
    /// A pocket just set up, to give to the child: `(name, code)`.
    pub new_pocket: Option<(String, String)>,
    /// This device's join code, once made.
    pub join_code: Option<JoinCodeView>,
    /// The pocket a parent set up for this device.
    pub my_pocket: Option<PocketView>,
    /// A request this device signed, to share with a parent.
    pub ask_code: String,
    pub opened_join: Option<OpenedJoin>,
    pub opened_ask: Option<OpenedAsk>,
}

/// The family file for `owner` on `network`.
pub fn family_file(dir: &Path, owner: &Address, network: &str) -> PathBuf {
    dir.join(format!("family-{}-{network}.txt", owner.short_hex()))
}

#[derive(Default)]
struct FamilyBook {
    children: Vec<(String, Address, LimitedKeyGrant)>,
    paid: Vec<Hash32>,
    my_key: Option<(String, ChildKey)>,
    my_pocket: Option<LimitedKeyGrant>,
}

fn read_book(path: &Path) -> FamilyBook {
    let mut book = FamilyBook::default();
    let Ok(text) = fs::read_to_string(path) else {
        return book;
    };
    let grant = |h: &str| {
        LimitedKeyGrant::from_bytes(&crate::cli_chain(), &hex_decode(h.trim())?)
            .map(|g| g.public_grant())
    };
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["child", name, addr, g] => {
                if let (Some(a), Some(g)) = (xcr_sdk::hex_decode_array::<32>(addr), grant(g)) {
                    book.children
                        .retain(|(_, _, c)| c.session_id != g.session_id);
                    book.children
                        .push((url_decode(name), Address::from_bytes(a), g));
                }
            }
            ["paid", id] => {
                if let Some(id) = xcr_sdk::hex_decode_array::<32>(id) {
                    book.paid.push(Hash32::from_bytes(id));
                }
            }
            ["mykey", name, entropy] => {
                if let Some(entropy) = xcr_sdk::hex_decode_array::<32>(entropy) {
                    book.my_key = Some((url_decode(name), ChildKey { entropy }));
                }
            }
            ["mypocket", g] => {
                if let Some(g) = grant(g) {
                    book.my_pocket = Some(g);
                }
            }
            _ => {}
        }
    }
    book
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    let write = || -> std::io::Result<()> {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(f, "{line}")?;
        f.sync_all()
    };
    write().map_err(|e| format!("Couldn't save to this device: {e}"))
}

fn need_seed(ctx: &PaymentsCtx<'_>) -> Result<[u8; 32], String> {
    ctx.seed
        .ok_or_else(|| String::from("Unlock your wallet first."))
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// `Ok(message)` for an accepted receipt, `Err(why)` otherwise.
fn receipt(res: std::io::Result<NodeRpcResponse>) -> Result<String, String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => Ok(message),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(NodeRpcResponse::Error(m)) => Err(m),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(format!("Couldn't reach the network ({e}). Try again.")),
    }
}

/// Runs `action`, updating `view`. Returns the message to show. Talks to the node, so call it
/// off the UI thread.
pub fn run(
    action: FamilyAction,
    ctx: &PaymentsCtx<'_>,
    view: &mut FamilyView,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let me = xcr_sdk::pocket_keypair(&seed).address();
    let path = family_file(ctx.dir, &me, ctx.network);
    let res = match action {
        FamilyAction::Refresh => Ok(String::new()),
        FamilyAction::MakeJoinCode { name } => make_join_code(&path, &name),
        FamilyAction::ImportPocket { code } => import_pocket(&path, &seed, &code),
        FamilyAction::Pay { to, amount } => pay(ctx, &path, &seed, &to, amount),
        FamilyAction::MakeAsk { to, amount, note } => make_ask(&path, &seed, &to, amount, &note)
            .map(|code| {
                view.ask_code = code;
                String::from("Request ready. Share it with your parent to approve.")
            }),
        FamilyAction::DismissAsk => {
            view.ask_code.clear();
            Ok(String::new())
        }
        FamilyAction::OpenJoinCode { code } => {
            let j = FamilyJoinCode::parse(&code).ok_or_else(|| {
                String::from("That isn't a Family Pocket join code (xcrfamilyjoin1_…).")
            })?;
            view.opened_join = Some(OpenedJoin {
                code: code.trim().to_owned(),
                name: j.name,
                child_address: j.child_address,
                fingerprint: key_fingerprint(&j.child_key),
            });
            Ok(String::new())
        }
        FamilyAction::SetUp {
            code,
            name,
            cap,
            valid_for_secs,
        } => set_up(ctx, &path, &seed, &code, &name, cap, valid_for_secs).map(|(n, c)| {
            view.opened_join = None;
            view.new_pocket = Some((n.clone(), c));
            format!("{n}'s Family Pocket is ready. Give them the pocket text to add in their app.")
        }),
        FamilyAction::DismissNewPocket => {
            view.new_pocket = None;
            Ok(String::new())
        }
        FamilyAction::Change {
            session_id,
            cap,
            expiry_unix,
        } => change(ctx, &path, &seed, &session_id, cap, expiry_unix),
        FamilyAction::End { session_id } => end(ctx, &path, &seed, &session_id),
        FamilyAction::OpenAsk { code } => {
            view.opened_ask = Some(open_ask(&path, &code)?);
            Ok(String::new())
        }
        FamilyAction::ApproveAsk { code } => {
            approve_ask(ctx, &path, &seed, &code).inspect(|_| view.opened_ask = None)
        }
        FamilyAction::CloseOpened => {
            view.opened_ask = None;
            view.opened_join = None;
            Ok(String::new())
        }
    };
    refresh(ctx, &path, &seed, &me, view);
    res
}

fn query_pocket(ctx: &PaymentsCtx<'_>, session_id: &Hash32) -> Option<FamilyPocketWire> {
    match rpc_call(
        ctx.node,
        &NodeRpcRequest::GetFamilyPocket {
            session_id: *session_id,
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::FamilyPocketRecord(f)) => Some(f),
        _ => None,
    }
}

fn pocket_view(
    ctx: &PaymentsCtx<'_>,
    name: String,
    other: Address,
    grant: &LimitedKeyGrant,
    ask_network: bool,
) -> PocketView {
    let mut v = PocketView {
        session_id: grant.session_id,
        name,
        other,
        cap: grant.max_spend,
        expiry_unix: grant.expiry_unix,
        version: 0,
        spent: None,
        revoked: false,
        recent: Vec::new(),
        code: grant.public_grant().to_uri(),
    };
    if ask_network && let Some(f) = query_pocket(ctx, &grant.session_id) {
        if let Some((cap, expiry, version)) = f.limits {
            v.cap = cap;
            v.expiry_unix = expiry;
            v.version = version;
        }
        v.spent = Some(f.spent);
        v.revoked = f.revoked;
        v.recent = f
            .recent
            .into_iter()
            .map(|(_, to, amount, fee, unix)| FamilySpend {
                to,
                amount,
                fee,
                unix,
            })
            .collect();
    }
    v
}

fn refresh(
    ctx: &PaymentsCtx<'_>,
    path: &Path,
    seed: &[u8; 32],
    me: &Address,
    view: &mut FamilyView,
) {
    let book = read_book(path);
    view.children = book
        .children
        .iter()
        .filter(|(_, _, g)| g.owner == *me)
        .map(|(name, addr, g)| pocket_view(ctx, name.clone(), *addr, g, true))
        .collect();
    view.children
        .sort_by_key(|c| std::cmp::Reverse(c.expiry_unix));
    view.join_code = book.my_key.as_ref().map(|(name, key)| {
        let pk = key.public_key(seed);
        JoinCodeView {
            name: name.clone(),
            code: FamilyJoinCode {
                name: name.clone(),
                child_key: pk,
                child_address: *me,
            }
            .to_code(),
            fingerprint: key_fingerprint(&pk),
        }
    });
    view.my_pocket = book.my_pocket.as_ref().and_then(|g| {
        let (_, key) = book.my_key.as_ref()?;
        (key.public_key(seed) == g.session_pubkey).then(|| {
            pocket_view(
                ctx,
                format!("From {}", g.owner.short_hex()),
                g.owner,
                g,
                true,
            )
        })
    });
}

fn make_join_code(path: &Path, name: &str) -> Result<String, String> {
    let book = read_book(path);
    let name = clip_name(name, MAX_FAMILY_NAME_BYTES);
    if name.is_empty() {
        return Err("Enter your name, so your parent knows it's you.".into());
    }
    if book.my_pocket.is_some() {
        return Err("This wallet already has a Family Pocket.".into());
    }
    // Renaming keeps the same key, so a code already shown stays valid.
    let key = match book.my_key {
        Some((old, _)) if old == name => None,
        Some((_, k)) => Some(k),
        None => Some(ChildKey::create()),
    };
    if let Some(k) = key {
        append_line(
            path,
            &format!("mykey\t{}\t{}", url_encode(&name), hex_encode(&k.entropy)),
        )?;
    }
    Ok(String::from(
        "Show this join code to your parent and check the four groups match on both phones.",
    ))
}

fn import_pocket(path: &Path, seed: &[u8; 32], code: &str) -> Result<String, String> {
    let grant = LimitedKeyGrant::from_uri(&crate::cli_chain(), code).ok_or_else(|| {
        String::from("That isn't a Family Pocket from a parent (xcrlimitkey1_…).")
    })?;
    let book = read_book(path);
    let (_, key) = book
        .my_key
        .ok_or_else(|| String::from("Make a join code on this device first."))?;
    if key.public_key(seed) != grant.session_pubkey {
        return Err("This pocket was set up for another device's join code.".into());
    }
    append_line(
        path,
        &format!("mypocket\t{}", hex_encode(&grant.public_grant().to_bytes())),
    )?;
    Ok(format!(
        "Family Pocket added: up to {} until {}.",
        grant.max_spend.format_display(),
        xcr_sdk::format_utc_minute(grant.expiry_unix)
    ))
}

fn my_pocket(path: &Path, seed: &[u8; 32]) -> Result<(ChildKey, LimitedKeyGrant), String> {
    let book = read_book(path);
    match (book.my_key, book.my_pocket) {
        (Some((_, key)), Some(g)) if key.public_key(seed) == g.session_pubkey => Ok((key, g)),
        _ => Err("This wallet has no Family Pocket yet.".into()),
    }
}

fn pay(
    ctx: &PaymentsCtx<'_>,
    path: &Path,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
) -> Result<String, String> {
    let (key, grant) = my_pocket(path, seed)?;
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let now = pocket_view(ctx, String::new(), grant.owner, &grant, true);
    match now.status(ctx.now_unix) {
        KeyStatus::Revoked => return Err("Your parent ended this Family Pocket.".into()),
        KeyStatus::Expired => return Err("This Family Pocket has ended.".into()),
        _ => {}
    }
    if now.spent.is_some() && amount.saturating_add(fee()) > now.left() {
        return Err(format!(
            "That's more than your pocket has left ({}, including the {} fee). Ask your parent instead.",
            now.left().format_display(),
            fee().format_display()
        ));
    }
    let recipient = crate::cli_resolve_pocket_address(to, ctx.node).map_err(|_| {
        String::from("Pay an @handle or an address: address that's on the network.")
    })?;
    let salt = xcr_sdk::random_salt16("XCR.FAMILY.SPEND_SALT.V1");
    let (spend_id, sig) = sign_family_spend(
        &crate::cli_chain(),
        seed,
        &key,
        &grant,
        recipient,
        amount,
        salt,
    )
    .map_err(String::from)?;
    receipt(rpc_call(
        ctx.node,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: grant.to_bytes(),
            session_id: grant.session_id,
            spend_id,
            recipient,
            amount,
            fee: fee(),
            spend_salt: salt,
            actor_pubkey: grant.session_pubkey,
            actor_sig65: sig,
            sponsor: None,
        },
        RPC_TIMEOUT,
    ))
    .map(|_| format!("Paid {} from your Family Pocket.", amount.format_display()))
}

fn make_ask(
    path: &Path,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
    note: &str,
) -> Result<String, String> {
    let (key, grant) = my_pocket(path, seed)?;
    let parsed = xcr_sdk::parse_recipient(to).map_err(|e| e.to_string())?;
    let salt = xcr_sdk::random_salt16("XCR.FAMILY.ASK_SALT.V1");
    FamilyAsk::sign(
        seed,
        &key,
        grant.session_id,
        parsed.recipient.as_str(),
        amount,
        note,
        salt,
    )
    .map(|a| a.to_code())
    .map_err(String::from)
}

fn set_up(
    ctx: &PaymentsCtx<'_>,
    path: &Path,
    seed: &[u8; 32],
    code: &str,
    name: &str,
    cap: Amount,
    valid_for_secs: u64,
) -> Result<(String, String), String> {
    let join = FamilyJoinCode::parse(code)
        .ok_or_else(|| String::from("That isn't a Family Pocket join code (xcrfamilyjoin1_…)."))?;
    if cap.is_zero() {
        return Err("Enter the most they may spend.".into());
    }
    if !(FAMILY_MIN_SECS..=LIMITED_KEY_MAX_SECS).contains(&valid_for_secs) {
        return Err("A Family Pocket lasts between a day and a year.".into());
    }
    let me = xcr_sdk::pocket_keypair(seed).address();
    if join.child_address == me {
        return Err("That's this wallet's own join code.".into());
    }
    let name = match clip_name(name, MAX_FAMILY_NAME_BYTES) {
        n if n.is_empty() => join.name.clone(),
        n => n,
    };
    // A Family Pocket lets the child's key spend up to the cap, to anyone.
    crate::co_pilot::gate(seed, &crate::co_pilot::ShieldTo::nobody(), cap)
        .map_err(|e| e.to_string())?;
    let entropy = xcr_crypto::os_random_32();
    let grant = issue_family_grant(
        &crate::cli_chain(),
        seed,
        &join.child_key,
        cap,
        ctx.now_unix.saturating_add(valid_for_secs),
        entropy,
    )
    .map_err(String::from)?;
    append_line(
        path,
        &format!(
            "child\t{}\t{}\t{}",
            url_encode(&name),
            Hash32(join.child_address.0).to_hex(),
            hex_encode(&grant.to_bytes())
        ),
    )?;
    Ok((name, grant.to_uri()))
}

fn child_grant(path: &Path, session_id: &Hash32) -> Result<(String, LimitedKeyGrant), String> {
    read_book(path)
        .children
        .into_iter()
        .find(|(_, _, g)| g.session_id == *session_id)
        .map(|(n, _, g)| (n, g))
        .ok_or_else(|| String::from("That Family Pocket isn't on this device."))
}

fn change(
    ctx: &PaymentsCtx<'_>,
    path: &Path,
    seed: &[u8; 32],
    session_id: &Hash32,
    cap: Amount,
    expiry_unix: u64,
) -> Result<String, String> {
    let (name, grant) = child_grant(path, session_id)?;
    if cap.is_zero() {
        return Err("A cap of zero? End the pocket instead.".into());
    }
    if expiry_unix > ctx.now_unix.saturating_add(LIMITED_KEY_MAX_SECS) {
        return Err("A Family Pocket can't run more than a year ahead.".into());
    }
    let version = query_pocket(ctx, session_id)
        .ok_or_else(|| String::from("Couldn't reach the network. Try again."))?
        .limits
        .map_or(0, |(_, _, v)| v)
        .saturating_add(1);
    crate::co_pilot::gate(seed, &crate::co_pilot::ShieldTo::nobody(), cap)
        .map_err(|e| e.to_string())?;
    let adj = sign_limited_key_adjust(&crate::cli_chain(), seed, &grant, version, cap, expiry_unix);
    receipt(rpc_call(
        ctx.node,
        &NodeRpcRequest::AdjustLimitedKey(LimitedKeyAdjustWire {
            tx_id: adj.tx_id,
            grant_bytes: grant.to_bytes(),
            version,
            max_spend: cap,
            expiry_unix,
            owner_pubkey: adj.owner_pubkey,
            sig: adj.sig,
        }),
        RPC_TIMEOUT,
    ))
    .map(|_| {
        format!(
            "{name}'s Family Pocket now allows up to {} until {}.",
            cap.format_display(),
            xcr_sdk::format_utc_minute(expiry_unix)
        )
    })
}

fn end(
    ctx: &PaymentsCtx<'_>,
    path: &Path,
    seed: &[u8; 32],
    session_id: &Hash32,
) -> Result<String, String> {
    let (name, grant) = child_grant(path, session_id)?;
    let (_, actor_pubkey, actor_sig65) =
        sign_limited_key_revoke(&crate::cli_chain(), seed, session_id);
    receipt(rpc_call(
        ctx.node,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: true,
            grant_bytes: grant.to_bytes(),
            session_id: *session_id,
            spend_id: Hash32::ZERO,
            recipient: Address::default(),
            amount: Amount::ZERO,
            fee: Amount::ZERO,
            spend_salt: [0; 16],
            actor_pubkey,
            actor_sig65,
            sponsor: None,
        },
        RPC_TIMEOUT,
    ))
    .map(|_| format!("{name}'s Family Pocket has ended. Nothing more can be spent from it."))
}

fn read_ask(path: &Path, code: &str) -> Result<(FamilyAsk, String, bool), String> {
    let ask = FamilyAsk::parse(code).ok_or_else(|| {
        String::from("That isn't a request from a Family Pocket (xcrfamilyask1_…).")
    })?;
    let book = read_book(path);
    let (name, _, grant) = book
        .children
        .iter()
        .find(|(_, _, g)| g.session_id == ask.session_id)
        .ok_or_else(|| {
            String::from("That request is from a Family Pocket this wallet didn't set up.")
        })?;
    if !ask.verify(&grant.session_pubkey) {
        return Err("That request wasn't signed by your child's key. Don't pay it.".into());
    }
    let paid = book.paid.contains(&ask.id());
    Ok((ask, name.clone(), paid))
}

fn open_ask(path: &Path, code: &str) -> Result<OpenedAsk, String> {
    let (ask, child_name, already_paid) = read_ask(path, code)?;
    Ok(OpenedAsk {
        code: code.trim().to_owned(),
        child_name,
        to: ask.recipient,
        amount: ask.amount,
        note: ask.note,
        already_paid,
    })
}

fn approve_ask(
    ctx: &PaymentsCtx<'_>,
    path: &Path,
    seed: &[u8; 32],
    code: &str,
) -> Result<String, String> {
    let (ask, name, paid) = read_ask(path, code)?;
    if paid {
        return Err("You've already paid this request.".into());
    }
    // A request lives only as long as the pocket it came from: once the parent has ended the
    // pocket, or its end date has passed, nothing it signed can be approved. The network is
    // asked, because the end date and the ending are recorded there.
    let pocket = query_pocket(ctx, &ask.session_id).ok_or_else(|| {
        String::from("Couldn't reach the network to check this Family Pocket. Try again.")
    })?;
    let (_, grant) = child_grant(path, &ask.session_id)?;
    let expiry_unix = pocket.limits.map_or(grant.expiry_unix, |(_, e, _)| e);
    if pocket.revoked {
        return Err(format!(
            "You ended {name}'s Family Pocket, so its requests can't be approved any more."
        ));
    }
    if ctx.now_unix > expiry_unix {
        return Err(format!(
            "{name}'s Family Pocket has ended, so its requests can't be approved any more. Set up a new pocket first."
        ));
    }
    let parsed = xcr_sdk::parse_recipient(&ask.recipient).map_err(|e| e.to_string())?;
    // Remembered before paying, so a retry after a lost reply can't pay twice.
    append_line(path, &format!("paid\t{}", ask.id().to_hex()))?;
    let memo = format!("Family: {name}");
    // Paid the way this wallet pays anyone: with the new-recipient shield on, a large first
    // payment to the shop leaves as a cancellable send.
    match crate::co_pilot::send_with_shield(
        seed,
        &parsed.recipient,
        ask.amount,
        fee(),
        &memo,
        ctx.now_unix,
        ctx.node,
    ) {
        Ok(crate::co_pilot::GuardedSend::Shielded(shielded)) => {
            Ok(format!("For {name}: {}", shielded.describe()))
        }
        Ok(crate::co_pilot::GuardedSend::Sent(_)) => Ok(format!(
            "Paid {} to {} for {name}.",
            ask.amount.format_display(),
            ask.recipient
        )),
        Err(e) => {
            // Nothing was spent: forget the mark so the request can be approved again.
            forget_paid(path, &ask.id());
            Err(e.to_string())
        }
    }
}

fn forget_paid(path: &Path, id: &Hash32) {
    if let Ok(text) = fs::read_to_string(path) {
        let line = format!("paid\t{}", id.to_hex());
        let kept: String = text
            .lines()
            .filter(|l| *l != line)
            .map(|l| format!("{l}\n"))
            .collect();
        let _ = fs::write(path, kept);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_family_file_round_trips_and_skips_bad_lines() {
        let dir = std::env::temp_dir().join(format!("xcr-family-book-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let parent = [0x11; 32];
        let child = [0x12; 32];
        let me = xcr_sdk::pocket_keypair(&parent).address();
        let path = family_file(&dir, &me, "practice");
        let key = ChildKey::create();
        let grant = issue_family_grant(
            &crate::cli_chain(),
            &parent,
            &key.public_key(&child),
            Amount::from_bits(5),
            2_000_000_000,
            [1; 32],
        )
        .unwrap();
        append_line(&path, "garbage line").unwrap();
        append_line(
            &path,
            &format!(
                "child\t{}\t{}\t{}",
                url_encode("Maya & Co"),
                Hash32([7; 32]).to_hex(),
                hex_encode(&grant.to_bytes())
            ),
        )
        .unwrap();
        append_line(&path, &format!("paid\t{}", Hash32([9; 32]).to_hex())).unwrap();
        let book = read_book(&path);
        assert_eq!(book.children.len(), 1);
        assert_eq!(book.children[0].0, "Maya & Co");
        assert_eq!(book.children[0].2.session_id, grant.session_id);
        assert_eq!(book.paid, vec![Hash32([9; 32])]);
        forget_paid(&path, &Hash32([9; 32]));
        assert!(read_book(&path).paid.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_follows_cap_end_and_revocation() {
        let mut v = PocketView {
            session_id: Hash32::ZERO,
            name: String::new(),
            other: Address::default(),
            cap: Amount::from_bits(100),
            expiry_unix: 1_000,
            version: 0,
            spent: Some(Amount::from_bits(40)),
            revoked: false,
            recent: Vec::new(),
            code: String::new(),
        };
        assert_eq!(v.status(500), KeyStatus::Active);
        assert_eq!(v.left(), Amount::from_bits(60));
        assert_eq!(v.status(1_001), KeyStatus::Expired);
        v.spent = Some(Amount::from_bits(100));
        assert_eq!(v.status(500), KeyStatus::UsedUp);
        v.revoked = true;
        assert_eq!(v.status(500), KeyStatus::Revoked);
    }
}
