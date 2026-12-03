// SPDX-License-Identifier: Apache-2.0

//! Wallet-side logic for limited keys, covered fees, pre-signed transfers, pay buttons and
//! local-currency invoices, shared by Credits Desktop and Credits Mobile.
//!
//! The apps keep a [`PaymentsView`] in their UI snapshot. To act, an app clones the view, calls
//! [`run`] with a [`PaymentsAction`] on its command thread (never the UI thread: most actions
//! talk to a node), stores the updated view back and shows the returned message. Anything that
//! moves money has already been through the app's review sheet before it reaches [`run`].

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_net::{MAX_LIMITED_KEY_QUERY, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::checkout::{
    FeeCoverRequest, LocalCurrencyInvoice, PayButton, fee_cover_url, json_bool_field,
    json_string_field,
};
use xcr_sdk::presigned_and_restricted_keys::SignedPresignedTransfer;
use xcr_sdk::{
    LimitedKeyGrant, PresignedTransfer, hex_decode, hex_encode, sign_limited_key_revoke,
    url_decode, url_encode,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::cli_resolve_pocket_address;

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// How long a limited key may stay valid: one hour up to a year.
pub const LIMITED_KEY_MIN_SECS: u64 = 3_600;
pub const LIMITED_KEY_MAX_SECS: u64 = 366 * 86_400;

/// What the wallet knows when it runs an action.
pub struct PaymentsCtx<'a> {
    /// The unlocked wallet seed, or `None` while locked (actions that sign then refuse).
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder, where the list of issued limited keys is kept.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`, so practice keys never mix with real ones.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' payments screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentsAction {
    /// Give an app its own key: it may spend up to `max_spend` in total, only to `recipient`
    /// (or anyone when empty), until `valid_for_secs` from now.
    IssueLimitedKey {
        label: String,
        max_spend: Amount,
        recipient: String,
        valid_for_secs: u64,
    },
    /// Forget the just-issued key text once it has been copied.
    DismissNewLimitedKey,
    /// Stop a limited key from spending anything more.
    RevokeLimitedKey { session_id: Hash32 },
    /// Reload the list of issued keys and ask the network how much each has spent.
    RefreshLimitedKeys,
    /// Pay a shop's link that offers to cover the network fee (`cover=` in the link): sign the
    /// payment with a one-off key and post it to the shop, which adds the fee and submits.
    PayWithCoveredFee { link: String, amount: Amount },
    /// Make a covered-fee request (`xcrfeecover1_…`) to hand to whoever will cover the fee.
    MakeFeeCoverRequest { to: String, amount: Amount },
    /// Forget the covered-fee request once it has been shared.
    DismissFeeCoverRequest,
    /// Cover the fee of someone else's request, paying it from this wallet.
    CoverFee { code: String },
    /// Prepare a pre-signed transfer (`xcrpresigned1_…`) from `from` on a fresh payment lane, to
    /// be signed on the device that holds `from`'s key (which may be offline).
    PreparePresigned {
        from: String,
        to: String,
        amount: Amount,
    },
    /// Sign a prepared transfer with this wallet. Needs no network.
    SignPresigned { unsigned: String },
    /// Send a signed pre-signed transfer now. Anyone can do this; no key is needed.
    BroadcastPresigned { signed: String },
    /// Stop a pre-signed transfer from this wallet from ever being sent, by using its lane slot
    /// for a payment of the smallest amount to yourself (costs the network fee).
    CancelPresigned { code: String },
    /// Forget the prepared and signed transfer texts.
    DismissPresigned,
    /// Open a pay button: its web address (`http://…/api/pay-button?…`), its JSON, or a bare
    /// `xcr:` payment link. Paying one goes through the app's normal send review.
    OpenPayButton { source: String },
    /// Close the open pay button.
    DismissPayButton,
    /// Look up what a local-currency invoice costs in XCR at the network's reference price.
    QuoteLocalCurrency { invoice: String },
    /// Pay a local-currency invoice; the network converts at its reference price and refuses if
    /// that comes to more than `max_xcr`.
    PayLocalCurrency { invoice: String, max_xcr: Amount },
    /// Forget the quote.
    DismissLocalQuote,
}

impl PaymentsAction {
    /// What the app shows while the action runs, for actions that take a moment.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::IssueLimitedKey { .. } => Some("Making the key…"),
            Self::RevokeLimitedKey { .. } => Some("Revoking…"),
            Self::PayWithCoveredFee { .. } => Some("Paying…"),
            Self::MakeFeeCoverRequest { .. } => Some("Signing the payment…"),
            Self::CoverFee { .. } => Some("Covering the fee…"),
            Self::PreparePresigned { .. } => Some("Preparing…"),
            Self::SignPresigned { .. } => Some("Signing…"),
            Self::BroadcastPresigned { .. } => Some("Sending…"),
            Self::CancelPresigned { .. } => Some("Cancelling…"),
            Self::DismissNewLimitedKey
            | Self::RefreshLimitedKeys
            | Self::DismissFeeCoverRequest
            | Self::DismissPresigned
            | Self::DismissPayButton
            | Self::DismissLocalQuote => None,
            Self::QuoteLocalCurrency { .. } => Some("Checking the price…"),
            Self::PayLocalCurrency { .. } => Some("Paying…"),
            Self::OpenPayButton { .. } => Some("Opening the pay button…"),
        }
    }

    /// Housekeeping the app runs by itself: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::RefreshLimitedKeys
                | Self::DismissNewLimitedKey
                | Self::DismissFeeCoverRequest
                | Self::DismissPresigned
                | Self::DismissPayButton
                | Self::DismissLocalQuote
        )
    }
}

/// A limited key this wallet issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedKey {
    pub session_id: Hash32,
    pub label: String,
    pub max_spend: Amount,
    pub allowed_recipient: Option<Address>,
    pub expiry_unix: u64,
    /// Spent so far, as the network last reported (`None` until it answers).
    pub spent: Option<Amount>,
    pub revoked: bool,
}

/// Where an issued key stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    UsedUp,
    Expired,
    Revoked,
}

impl KeyStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::UsedUp => "Used up",
            Self::Expired => "Expired",
            Self::Revoked => "Revoked",
        }
    }
}

impl IssuedKey {
    pub fn status(&self, now_unix: u64) -> KeyStatus {
        if self.revoked {
            KeyStatus::Revoked
        } else if now_unix > self.expiry_unix {
            KeyStatus::Expired
        } else if self.spent.is_some_and(|s| s >= self.max_spend) {
            KeyStatus::UsedUp
        } else {
            KeyStatus::Active
        }
    }

    /// What the key may still spend, as far as the wallet knows.
    pub fn remaining(&self) -> Amount {
        self.max_spend
            .checked_sub(self.spent.unwrap_or(Amount::ZERO))
            .unwrap_or(Amount::ZERO)
    }
}

/// A key just issued. Its text holds the key's secret, so the apps show it once for copying and
/// never write it to disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLimitedKey {
    pub session_id: Hash32,
    pub label: String,
    pub uri: String,
}

/// What the payments screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentsView {
    pub limited_keys: Vec<IssuedKey>,
    pub new_limited_key: Option<NewLimitedKey>,
    /// A covered-fee request this wallet made, to share (`xcrfeecover1_…`).
    pub fee_cover_request: String,
    /// A prepared transfer waiting to be signed (`xcrpresigned1_…`).
    pub presigned_unsigned: String,
    /// A signed transfer waiting to be sent (`xcrpresigned1_…:<key>:<signature>`).
    pub presigned_signed: String,
    /// The pay button the wallet opened, with where it came from.
    pub pay_button: Option<OpenedPayButton>,
    /// What the open local-currency invoice costs in XCR right now.
    pub local_quote: Option<LocalQuote>,
}

/// Runs `action`, updating `view`. Returns the message to show: `Ok` for success, `Err` for
/// why it failed. Talks to the node, so call it off the UI thread.
pub fn run(
    action: PaymentsAction,
    ctx: &PaymentsCtx<'_>,
    view: &mut PaymentsView,
) -> Result<String, String> {
    match action {
        PaymentsAction::IssueLimitedKey {
            label,
            max_spend,
            recipient,
            valid_for_secs,
        } => issue_limited_key(ctx, view, &label, max_spend, &recipient, valid_for_secs),
        PaymentsAction::DismissNewLimitedKey => {
            view.new_limited_key = None;
            Ok(String::new())
        }
        PaymentsAction::RevokeLimitedKey { session_id } => {
            revoke_limited_key(ctx, view, session_id)
        }
        PaymentsAction::RefreshLimitedKeys => {
            let seed = need_seed(ctx)?;
            view.limited_keys = load_issued_keys(ctx, &seed, true);
            Ok(String::new())
        }
        PaymentsAction::PayWithCoveredFee { link, amount } => {
            pay_with_covered_fee(ctx, &link, amount)
        }
        PaymentsAction::MakeFeeCoverRequest { to, amount } => {
            let seed = need_seed(ctx)?;
            let req = build_fee_cover_request(ctx, &seed, &to, amount, "")?;
            view.fee_cover_request = req.to_code();
            Ok(String::from(
                "Request ready. Share it with whoever covers the fee: it works for an hour.",
            ))
        }
        PaymentsAction::DismissFeeCoverRequest => {
            view.fee_cover_request.clear();
            Ok(String::new())
        }
        PaymentsAction::CoverFee { code } => {
            let seed = need_seed(ctx)?;
            let req = FeeCoverRequest::from_code(&code).ok_or_else(|| {
                String::from("That isn't a covered-fee request (xcrfeecover1_…).")
            })?;
            cover_fee_with_seed(&seed, &req, ctx.now_unix, ctx.node)
        }
        PaymentsAction::PreparePresigned { from, to, amount } => {
            let t = prepare_presigned(ctx, &from, &to, amount)?;
            view.presigned_unsigned = t.to_uri();
            view.presigned_signed.clear();
            Ok(format!(
                "Prepared on lane {}. Sign it on the device that holds the key.",
                t.lane_id
            ))
        }
        PaymentsAction::SignPresigned { unsigned } => {
            let seed = need_seed(ctx)?;
            let t = read_presigned_unsigned(&unsigned)?;
            // Signing is what authorises the payment; anyone can send it afterwards.
            crate::co_pilot::gate(
                &seed,
                &crate::co_pilot::ShieldTo::address(t.recipient),
                t.amount,
            )
            .map_err(|e| e.to_string())?;
            let (pk, sig) = t.sign_offline(&seed).map_err(|_| {
                String::from(
                    "This transfer is from another wallet. Sign it on the wallet it's from.",
                )
            })?;
            view.presigned_signed = t.signed_code(&pk, &sig);
            view.presigned_unsigned.clear();
            Ok(String::from(
                "Signed. Carry it to any online device and send it when you're ready.",
            ))
        }
        PaymentsAction::BroadcastPresigned { signed } => {
            let msg = broadcast_presigned(ctx, &signed)?;
            view.presigned_signed.clear();
            Ok(msg)
        }
        PaymentsAction::CancelPresigned { code } => {
            let msg = cancel_presigned(ctx, &code)?;
            view.presigned_unsigned.clear();
            view.presigned_signed.clear();
            Ok(msg)
        }
        PaymentsAction::OpenPayButton { source } => {
            let opened = open_pay_button(&source)?;
            view.pay_button = Some(opened);
            Ok(String::new())
        }
        PaymentsAction::QuoteLocalCurrency { invoice } => {
            view.local_quote = Some(quote_local_currency(ctx, &invoice)?);
            Ok(String::new())
        }
        PaymentsAction::PayLocalCurrency { invoice, max_xcr } => {
            let msg = pay_local_currency(ctx, &invoice, max_xcr)?;
            view.local_quote = None;
            Ok(msg)
        }
        PaymentsAction::DismissLocalQuote => {
            view.local_quote = None;
            Ok(String::new())
        }
        PaymentsAction::DismissPayButton => {
            view.pay_button = None;
            Ok(String::new())
        }
        PaymentsAction::DismissPresigned => {
            view.presigned_unsigned.clear();
            view.presigned_signed.clear();
            Ok(String::new())
        }
    }
}

fn need_seed(ctx: &PaymentsCtx<'_>) -> Result<[u8; 32], String> {
    ctx.seed
        .ok_or_else(|| String::from("Unlock your wallet first."))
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

/// `Ok(message)` for an accepted receipt, `Err(why)` otherwise.
fn receipt(res: io::Result<NodeRpcResponse>) -> Result<(Hash32, Amount, String), String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            message,
            ..
        }) => Ok((contract_id, amount, message)),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(NodeRpcResponse::Error(m)) => Err(m),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

// ---------------------------------------------------------------------------------------------
// Limited keys
// ---------------------------------------------------------------------------------------------

/// The file listing the limited keys a wallet issued on one network. It holds only public
/// grants and labels: a key's secret never touches the disk.
pub fn issued_keys_path(dir: &Path, owner: &Address, network: &str) -> PathBuf {
    dir.join(format!("limited-keys-{}-{network}.txt", owner.short_hex()))
}

/// Reads the issued-key list (`<label>\t<public grant hex>` per line). Unreadable lines are
/// skipped, so one bad line never hides the rest.
pub fn read_issued_keys(path: &Path) -> Vec<(String, LimitedKeyGrant)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| {
            let (label, hex) = l.split_once('\t')?;
            let grant = LimitedKeyGrant::from_bytes(&hex_decode(hex.trim())?)?;
            Some((url_decode(label), grant.public_grant()))
        })
        .collect()
}

fn append_issued_key(path: &Path, label: &str, grant: &LimitedKeyGrant) -> io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(
        f,
        "{}\t{}",
        url_encode(label),
        hex_encode(&grant.public_grant().to_bytes())
    )
}

fn load_issued_keys(ctx: &PaymentsCtx<'_>, seed: &[u8; 32], ask_network: bool) -> Vec<IssuedKey> {
    let owner = xcr_sdk::pocket_keypair(seed).address();
    let mut keys: Vec<IssuedKey> =
        read_issued_keys(&issued_keys_path(ctx.dir, &owner, ctx.network))
            .into_iter()
            .filter(|(_, g)| g.owner == owner)
            .map(|(label, g)| IssuedKey {
                session_id: g.session_id,
                label,
                max_spend: g.max_spend,
                allowed_recipient: g.allowed_recipient,
                expiry_unix: g.expiry_unix,
                spent: None,
                revoked: false,
            })
            .collect();
    // Newest (latest expiry) first.
    keys.sort_by_key(|k| std::cmp::Reverse(k.expiry_unix));
    if ask_network && !keys.is_empty() {
        for chunk in keys.chunks_mut(MAX_LIMITED_KEY_QUERY) {
            let ids = chunk.iter().map(|k| k.session_id).collect();
            if let Ok(NodeRpcResponse::LimitedKeyStates { states }) = rpc_call(
                ctx.node,
                &NodeRpcRequest::GetLimitedKeyStates { session_ids: ids },
                RPC_TIMEOUT,
            ) {
                for (k, (id, spent, revoked)) in chunk.iter_mut().zip(states) {
                    if k.session_id == id {
                        k.spent = Some(spent);
                        k.revoked = revoked;
                    }
                }
            }
        }
    }
    keys
}

fn issue_limited_key(
    ctx: &PaymentsCtx<'_>,
    view: &mut PaymentsView,
    label: &str,
    max_spend: Amount,
    recipient: &str,
    valid_for_secs: u64,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    if max_spend.is_zero() {
        return Err("Enter how much the key may spend.".into());
    }
    if !(LIMITED_KEY_MIN_SECS..=LIMITED_KEY_MAX_SECS).contains(&valid_for_secs) {
        return Err("A limited key lasts between an hour and a year.".into());
    }
    let label = label.trim();
    let label = if label.is_empty() {
        "Limited key"
    } else {
        label
    };
    let allowed = if recipient.trim().is_empty() {
        None
    } else {
        Some(cli_resolve_pocket_address(recipient, ctx.node).map_err(|_| {
            format!(
                "Couldn't find `{}` on the network. A limited key pays a public address (xcr1_…) or an @handle.",
                recipient.trim()
            )
        })?)
    };
    // A limited key lets its holder spend up to the cap: the shield judges it as a payment
    // of the cap to the one recipient it allows, or to nobody in particular.
    let shield_to = allowed.map_or_else(
        crate::co_pilot::ShieldTo::nobody,
        crate::co_pilot::ShieldTo::address,
    );
    crate::co_pilot::gate(&seed, &shield_to, max_spend).map_err(|e| e.to_string())?;
    let entropy = xcr_crypto::os_random_32();
    let grant = LimitedKeyGrant::issue(
        &seed,
        max_spend,
        allowed,
        ctx.now_unix.saturating_add(valid_for_secs),
        entropy,
    )
    .map_err(str::to_owned)?;
    let owner = grant.owner;
    append_issued_key(
        &issued_keys_path(ctx.dir, &owner, ctx.network),
        label,
        &grant,
    )
    .map_err(|e| format!("Couldn't save the key list: {e}"))?;
    view.new_limited_key = Some(NewLimitedKey {
        session_id: grant.session_id,
        label: label.to_owned(),
        uri: grant.to_uri(),
    });
    view.limited_keys = load_issued_keys(ctx, &seed, false);
    Ok(format!(
        "Limited key \"{label}\" is ready. Copy it to the app now: it isn't shown again."
    ))
}

fn revoke_limited_key(
    ctx: &PaymentsCtx<'_>,
    view: &mut PaymentsView,
    session_id: Hash32,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    let Some((label, grant)) = read_issued_keys(&issued_keys_path(ctx.dir, &owner, ctx.network))
        .into_iter()
        .find(|(_, g)| g.session_id == session_id)
    else {
        return Err("This wallet didn't issue that key.".into());
    };
    let (_, actor_pubkey, actor_sig65) = sign_limited_key_revoke(&seed, &session_id);
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: true,
            grant_bytes: grant.to_bytes(),
            session_id,
            spend_id: Hash32::ZERO,
            recipient: Address::default(),
            amount: Amount::ZERO,
            fee: Amount::ZERO,
            spend_salt: [0u8; 16],
            actor_pubkey,
            actor_sig65,
            sponsor: None,
        },
        RPC_TIMEOUT,
    );
    receipt(res)?;
    if view
        .new_limited_key
        .as_ref()
        .is_some_and(|k| k.session_id == session_id)
    {
        view.new_limited_key = None;
    }
    view.limited_keys = load_issued_keys(ctx, &seed, true);
    Ok(format!(
        "\"{label}\" is revoked. It can't spend anything more."
    ))
}

// ---------------------------------------------------------------------------------------------
// Covered fees
// ---------------------------------------------------------------------------------------------

/// How long the wallet waits for a shop to answer a covered-fee request.
const COVER_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

fn build_fee_cover_request(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
    invoice: &str,
) -> Result<FeeCoverRequest, String> {
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let recipient = cli_resolve_pocket_address(to, ctx.node).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A covered-fee payment goes to a public address (xcr1_…) or an @handle.",
            to.trim()
        )
    })?;
    crate::co_pilot::gate(
        seed,
        &crate::co_pilot::ShieldTo::both(to, recipient),
        amount,
    )
    .map_err(|e| e.to_string())?;
    FeeCoverRequest::build(
        seed,
        recipient,
        amount,
        invoice,
        ctx.now_unix,
        xcr_crypto::os_random_32(),
    )
    .map_err(str::to_owned)
}

/// The recipient part of an `xcr:` link (`xcr:<recipient>?…`), or the text itself.
fn link_recipient(link: &str) -> String {
    let t = link.trim();
    let t = t.strip_prefix("xcr:").unwrap_or(t);
    url_decode(t.split('?').next().unwrap_or(t))
}

/// What a shop's covered-fee link asks for, read without the network (for the review screen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveredLink {
    pub recipient: String,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
    /// Who covers the fee: the host the wallet sends the signed payment to.
    pub cover_host: String,
}

/// Reads a covered-fee payment link. `Err` says what's wrong, in words for the screen.
pub fn read_covered_link(link: &str) -> Result<CoveredLink, String> {
    let url = fee_cover_url(link)
        .ok_or_else(|| String::from("This link doesn't offer to cover the fee."))?;
    let parsed = xcr_sdk::parse_recipient(link).map_err(|e| e.to_string())?;
    if !matches!(
        parsed.recipient,
        xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_)
    ) {
        return Err("A covered-fee payment goes to a public address or an @handle.".into());
    }
    let after_scheme = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
    let cover_host = after_scheme
        .split('/')
        .next()
        .unwrap_or(after_scheme)
        .to_owned();
    Ok(CoveredLink {
        recipient: parsed.recipient.as_str().to_owned(),
        amount: parsed.amount,
        memo: parsed.memo,
        cover_host,
    })
}

/// Reads someone's covered-fee request and checks it, for the review screen.
pub fn read_fee_cover_code(code: &str, now_unix: u64) -> Result<FeeCoverRequest, String> {
    let req = FeeCoverRequest::from_code(code)
        .ok_or_else(|| String::from("That isn't a covered-fee request (xcrfeecover1_…)."))?;
    req.check(now_unix)
        .map_err(|e| format!("Can't cover this request: {e}."))?;
    Ok(req)
}

fn pay_with_covered_fee(
    ctx: &PaymentsCtx<'_>,
    link: &str,
    amount: Amount,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let url = fee_cover_url(link)
        .ok_or_else(|| String::from("This link doesn't offer to cover the fee."))?;
    let invoice = xcr_sdk::checkout::link_param(link, "inv")
        .or_else(|| xcr_sdk::checkout::link_param(link, "invoice"))
        .unwrap_or_default();
    let invoice: String = invoice.chars().take(32).collect();
    let req = build_fee_cover_request(ctx, &seed, &link_recipient(link), amount, &invoice)?;
    let (status, body) =
        xcr_sdk::checkout::http_request("POST", &url, Some(&req.to_code()), COVER_HTTP_TIMEOUT)
            .map_err(|e| format!("Couldn't reach the shop: {e}"))?;
    let msg = json_string_field(&body, "message")
        .or_else(|| json_string_field(&body, "error"))
        .unwrap_or_else(|| format!("the shop answered {status}"));
    if status == 200 && json_bool_field(&body, "accepted") == Some(true) {
        Ok(format!(
            "Paid {} with the fee covered by the shop.",
            amount.format_display()
        ))
    } else {
        // Nothing was spent: without the shop's signature the payment can't settle.
        Err(format!("The shop didn't take the payment: {msg}"))
    }
}

/// Covers the fee of `req` from `coverer_seed`'s wallet and submits it. Used by the apps (a
/// friend covering someone's fee) and by the gateway (a shop covering its customers').
pub fn cover_fee_with_seed(
    coverer_seed: &[u8; 32],
    req: &FeeCoverRequest,
    now_unix: u64,
    node: SocketAddr,
) -> Result<String, String> {
    req.check(now_unix)
        .map_err(|e| format!("Can't cover this request: {e}."))?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let spend_id = req.spend_id();
    let sponsor = xcr_sdk::sign_covered_fee(coverer_seed, &spend_id, fee);
    let res = rpc_call(
        node,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: req.grant.to_bytes(),
            session_id: req.grant.session_id,
            spend_id,
            recipient: req.recipient,
            amount: req.amount,
            fee,
            spend_salt: req.spend_salt,
            actor_pubkey: req.grant.session_pubkey,
            actor_sig65: req.spend_sig.clone(),
            sponsor: Some(sponsor),
        },
        RPC_TIMEOUT,
    );
    receipt(res)?;
    Ok(format!(
        "Covered the fee: {} went from {} to {}.",
        req.amount.format_display(),
        req.payer().short_hex(),
        req.recipient.short_hex()
    ))
}

// ---------------------------------------------------------------------------------------------
// Pre-signed transfers on payment lanes
// ---------------------------------------------------------------------------------------------

/// Lanes run from 1 to this; each pre-signed transfer gets a fresh one so it stays valid while
/// the wallet keeps paying on others.
const MAX_LANE_ID: u32 = 10_000;

/// Reads a prepared (unsigned) transfer, for the signing screen.
pub fn read_presigned_unsigned(code: &str) -> Result<PresignedTransfer, String> {
    let t = code.trim();
    if t.contains(':') {
        return Err("This transfer is already signed. Send it instead.".into());
    }
    PresignedTransfer::from_uri(t)
        .ok_or_else(|| String::from("That isn't a prepared transfer (xcrpresigned1_…)."))
}

/// Reads a signed transfer and checks its signature, for the send screen.
pub fn read_presigned_signed(code: &str) -> Result<SignedPresignedTransfer, String> {
    let t = code.trim();
    if PresignedTransfer::from_uri(t).is_some() {
        return Err(
            "This transfer isn't signed yet. Sign it on the wallet it's from first.".into(),
        );
    }
    SignedPresignedTransfer::parse(t).ok_or_else(|| {
        String::from("That isn't a signed transfer, or its signature doesn't match.")
    })
}

fn prepare_presigned(
    ctx: &PaymentsCtx<'_>,
    from: &str,
    to: &str,
    amount: Amount,
) -> Result<PresignedTransfer, String> {
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let sender = cli_resolve_pocket_address(from, ctx.node)
        .map_err(|_| format!("Couldn't find `{}` on the network.", from.trim()))?;
    let recipient = cli_resolve_pocket_address(to, ctx.node).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A pre-signed transfer goes to a public address (xcr1_…) or an @handle.",
            to.trim()
        )
    })?;
    // A fresh lane, so the transfer stays valid however the wallet pays in the meantime.
    let r = xcr_crypto::os_random_32();
    let lane_id = 1 + u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % MAX_LANE_ID;
    let lane_seq = match rpc_call(
        ctx.node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => next_lane_seq,
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    };
    Ok(PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    })
}

/// The transfer inside a prepared or signed code.
pub fn read_presigned_any(code: &str) -> Result<PresignedTransfer, String> {
    read_presigned_unsigned(code).or_else(|_| read_presigned_signed(code).map(|s| s.transfer))
}

fn cancel_presigned(ctx: &PaymentsCtx<'_>, code: &str) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let t = read_presigned_any(code)?;
    let (me, pk, tx_id, sig65) = xcr_sdk::sign_parallel_lane_pay(
        &seed,
        &t.sender,
        t.lane_id,
        t.lane_seq,
        Amount::from_bits(1),
        t.fee,
    )
    .map_err(str::to_owned)?;
    if me != t.sender {
        return Err("Only the wallet a transfer is from can cancel it.".into());
    }
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender: me,
            sender_pubkey: pk,
            recipient: me,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: Amount::from_bits(1),
            fee: t.fee,
            sig65,
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok(_) => Ok(format!(
            "Cancelled: the {} transfer to {} can no longer be sent.",
            t.amount.format_display(),
            t.recipient.short_hex()
        )),
        Err(e) if e.contains("lane sequence") => Err(
            "Too late to cancel: that transfer (or another on its lane) was already sent.".into(),
        ),
        Err(e) => Err(e),
    }
}

fn broadcast_presigned(ctx: &PaymentsCtx<'_>, code: &str) -> Result<String, String> {
    let s = read_presigned_signed(code)?;
    let t = &s.transfer;
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: t.signing_digest(),
            sender: t.sender,
            sender_pubkey: s.pubkey,
            recipient: t.recipient,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: t.amount,
            fee: t.fee,
            sig65: s.sig.clone(),
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok(_) => Ok(format!(
            "Sent {} to {}.",
            t.amount.format_display(),
            t.recipient.short_hex()
        )),
        Err(e) if e.contains("already settled") => Err("This transfer was already sent.".into()),
        Err(e) if e.contains("lane sequence") => Err(
            "The network refused it: it was already sent, or its lane was used by another transfer."
                .into(),
        ),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------------
// Pay buttons
// ---------------------------------------------------------------------------------------------

/// A pay button the wallet opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedPayButton {
    pub button: PayButton,
    /// The website it came from, shown on the review screen; empty for pasted JSON or a link.
    pub from_host: String,
}

/// What paying one of a pay button's choices would do, read without the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayButtonChoice {
    pub label: String,
    pub href: String,
    pub recipient: xcr_sdk::Recipient,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
    /// The shop covers the fee (the link has `cover=`).
    pub covered_by: Option<String>,
}

/// Reads a pay button's choice. `Err` says what's wrong, in words for the screen.
pub fn read_pay_button_choice(
    action: &xcr_sdk::checkout::PayButtonAction,
) -> Result<PayButtonChoice, String> {
    let p = xcr_sdk::parse_recipient(&action.href).map_err(|e| e.to_string())?;
    let covered_by = read_covered_link(&action.href).ok().map(|c| c.cover_host);
    Ok(PayButtonChoice {
        label: action.label.clone(),
        href: action.href.clone(),
        recipient: p.recipient,
        amount: p.amount,
        memo: p.memo,
        covered_by,
    })
}

/// How long the wallet waits for a website's pay button.
const PAY_BUTTON_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn open_pay_button(source: &str) -> Result<OpenedPayButton, String> {
    let s = source.trim();
    let not_one = || String::from("That isn't a pay button.");
    if s.starts_with('{') {
        return PayButton::parse_json(s)
            .map(|button| OpenedPayButton {
                button,
                from_host: String::new(),
            })
            .ok_or_else(not_one);
    }
    if s.starts_with("xcr:") {
        return PayButton::from_link(s)
            .map(|button| OpenedPayButton {
                button,
                from_host: String::new(),
            })
            .ok_or_else(not_one);
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let host = s
            .split_once("://")
            .map_or(s, |(_, r)| r)
            .split('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let (status, body) =
            xcr_sdk::checkout::http_request("GET", s, None, PAY_BUTTON_HTTP_TIMEOUT)
                .map_err(|e| format!("Couldn't open the pay button: {e}"))?;
        if status != 200 {
            return Err(format!("The website answered {status}."));
        }
        return PayButton::parse_json(&body)
            .map(|button| OpenedPayButton {
                button,
                from_host: host,
            })
            .ok_or_else(not_one);
    }
    Err("Paste a pay button's web address, its code, or an xcr: payment link.".into())
}

// ---------------------------------------------------------------------------------------------
// Local-currency invoices
// ---------------------------------------------------------------------------------------------

/// How far the price may move against the payer between the quote and the payment.
pub const LOCAL_CURRENCY_SLIPPAGE_PERCENT: u64 = 2;
/// A reference price older than this gets a warning on the review screen.
pub const STALE_PRICE_SECS: u64 = 3_600;

/// What a local-currency invoice costs in XCR at the network's reference price right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalQuote {
    pub invoice: LocalCurrencyInvoice,
    /// The invoice link it was quoted for.
    pub link: String,
    /// The reference price: millionths of the currency per XCR (`2_500_000` = 2.50 per XCR).
    pub price_micros: u64,
    /// How many reporters the price is the trimmed median of.
    pub reporters: u32,
    /// When the newest report arrived.
    pub updated_unix: u64,
    /// XCR due at that price.
    pub xcr_due: Amount,
    /// The most the payment may take if the price moves before it settles.
    pub max_xcr: Amount,
}

impl LocalQuote {
    /// `2.50 USD per XCR`.
    pub fn price_text(&self) -> String {
        format!(
            "{}.{:02} {} per XCR",
            self.price_micros / 1_000_000,
            (self.price_micros % 1_000_000) / 10_000,
            self.invoice.currency
        )
    }

    pub fn is_stale(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.updated_unix) > STALE_PRICE_SECS
    }
}

/// Reads a local-currency invoice link, for the screens.
pub fn read_local_invoice(link: &str) -> Result<LocalCurrencyInvoice, String> {
    let inv = LocalCurrencyInvoice::parse(link).ok_or_else(|| {
        String::from("That isn't an invoice in a local currency (xcr:…?price=…&currency=…).")
    })?;
    if !xcr_sdk::is_valid_feed_id(&inv.feed_id()) {
        return Err(format!(
            "{} isn't a currency this wallet can price.",
            inv.currency
        ));
    }
    Ok(inv)
}

fn quote_local_currency(ctx: &PaymentsCtx<'_>, link: &str) -> Result<LocalQuote, String> {
    let invoice = read_local_invoice(link)?;
    let feeds = match rpc_call(ctx.node, &NodeRpcRequest::GetPoolsAndPrices, RPC_TIMEOUT) {
        Ok(NodeRpcResponse::PoolsAndPricesSnapshot { feeds, .. }) => feeds,
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    };
    let feed_id = invoice.feed_id();
    let Some((_, price_micros, reporters, updated_unix)) =
        feeds.into_iter().find(|(f, ..)| *f == feed_id)
    else {
        return Err(format!(
            "Nobody reports a {} price on this network yet, so this invoice can't be paid in XCR here. Ask for an invoice in XCR instead.",
            invoice.currency
        ));
    };
    let xcr_due = xcr_sdk::fiat_cents_to_xcr(invoice.fiat_cents, price_micros)
        .ok_or_else(|| String::from("Couldn't convert this price to XCR."))?;
    let max_xcr = Amount::from_bits(
        xcr_due
            .bits()
            .saturating_mul(100 + LOCAL_CURRENCY_SLIPPAGE_PERCENT)
            .div_ceil(100),
    );
    Ok(LocalQuote {
        invoice,
        link: link.trim().to_owned(),
        price_micros,
        reporters,
        updated_unix,
        xcr_due,
        max_xcr,
    })
}

fn pay_local_currency(
    ctx: &PaymentsCtx<'_>,
    link: &str,
    max_xcr: Amount,
) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let inv = read_local_invoice(link)?;
    let recipient = cli_resolve_pocket_address(&inv.recipient, ctx.node).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A local-currency invoice is paid to a public address or an @handle.",
            inv.recipient
        )
    })?;
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(&inv.recipient, recipient),
        max_xcr,
    )
    .map_err(|e| e.to_string())?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let salt = xcr_sdk::random_salt16("XCR.WALLET.LOCAL_CURRENCY.V1");
    let feed_id = inv.feed_id();
    let (payer, payer_pubkey, tx_id, sig65) = xcr_sdk::sign_local_currency_payment(
        &seed,
        &recipient,
        &feed_id,
        inv.fiat_cents,
        max_xcr,
        fee,
        salt,
    )
    .map_err(str::to_owned)?;
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::LocalCurrencyPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            feed_id,
            fiat_cents: inv.fiat_cents,
            max_xcr_spend: max_xcr,
            fee,
            salt,
            sig65,
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok((_, paid, _)) => Ok(format!(
            "Paid {} ({}) to {}.",
            inv.price_text(),
            paid.format_display(),
            recipient.short_hex()
        )),
        Err(e) if e.contains("exceeds max_xcr_spend") => Err(
            "The price moved since you reviewed it, so nothing was paid. Check the new price and try again."
                .into(),
        ),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr_payments_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn issued_key_list_keeps_labels_and_never_the_secret() {
        let dir = tmp_dir("book");
        let seed = [0x31; 32];
        let grant = LimitedKeyGrant::issue(
            &seed,
            Amount::from_credits(5).unwrap(),
            None,
            2_000_000_000,
            [9; 32],
        )
        .unwrap();
        let path = issued_keys_path(&dir, &grant.owner, "practice");
        append_issued_key(&path, "Game: Tab\tand more", &grant).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let secret_hex = hex_encode(&grant.session_secret.unwrap());
        assert!(
            !text.contains(&secret_hex),
            "the key's secret reached the disk"
        );
        // A broken line doesn't hide the good one.
        fs::write(&path, format!("junk\tzz\n{text}")).unwrap();
        let keys = read_issued_keys(&path);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, "Game: Tab\tand more");
        assert_eq!(keys[0].1, grant.public_grant());
    }

    #[test]
    fn key_status_follows_revocation_expiry_and_spend() {
        let mut k = IssuedKey {
            session_id: Hash32::ZERO,
            label: String::new(),
            max_spend: Amount::from_credits(5).unwrap(),
            allowed_recipient: None,
            expiry_unix: 1_000,
            spent: Some(Amount::from_credits(2).unwrap()),
            revoked: false,
        };
        assert_eq!(k.status(999), KeyStatus::Active);
        assert_eq!(k.remaining(), Amount::from_credits(3).unwrap());
        assert_eq!(k.status(1_001), KeyStatus::Expired);
        k.spent = Some(Amount::from_credits(5).unwrap());
        assert_eq!(k.status(999), KeyStatus::UsedUp);
        k.revoked = true;
        assert_eq!(k.status(999), KeyStatus::Revoked);
    }

    #[test]
    fn issuing_checks_inputs_before_signing() {
        let dir = tmp_dir("inputs");
        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let ctx = PaymentsCtx {
            seed: Some([0x32; 32]),
            node,
            dir: &dir,
            network: "practice",
            now_unix: 1_800_000_000,
        };
        let mut view = PaymentsView::default();
        let zero = run(
            PaymentsAction::IssueLimitedKey {
                label: "x".into(),
                max_spend: Amount::ZERO,
                recipient: String::new(),
                valid_for_secs: 86_400,
            },
            &ctx,
            &mut view,
        );
        assert!(zero.is_err());
        let too_long = run(
            PaymentsAction::IssueLimitedKey {
                label: "x".into(),
                max_spend: Amount::from_credits(1).unwrap(),
                recipient: String::new(),
                valid_for_secs: LIMITED_KEY_MAX_SECS + 1,
            },
            &ctx,
            &mut view,
        );
        assert!(too_long.is_err());
        // Any recipient: no network needed, the key is issued and listed.
        let ok = run(
            PaymentsAction::IssueLimitedKey {
                label: "Shop bot".into(),
                max_spend: Amount::from_credits(1).unwrap(),
                recipient: String::new(),
                valid_for_secs: 86_400,
            },
            &ctx,
            &mut view,
        );
        assert!(ok.is_ok(), "{ok:?}");
        let new = view.new_limited_key.clone().unwrap();
        assert!(new.uri.starts_with(LimitedKeyGrant::PREFIX));
        assert_eq!(view.limited_keys.len(), 1);
        assert_eq!(view.limited_keys[0].label, "Shop bot");
        assert_eq!(view.limited_keys[0].expiry_unix, 1_800_086_400);
        run(PaymentsAction::DismissNewLimitedKey, &ctx, &mut view).unwrap();
        assert!(view.new_limited_key.is_none());

        let locked = PaymentsCtx { seed: None, ..ctx };
        assert!(run(PaymentsAction::RefreshLimitedKeys, &locked, &mut view).is_err());
    }
}
