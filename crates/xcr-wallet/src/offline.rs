// SPDX-License-Identifier: Apache-2.0

//! Wallet-side logic for **paying with no internet** and **sending with poor internet**, shared
//! by Credits Desktop and Credits Mobile (`docs/OFFLINE.md`).
//!
//! - **Offline allowances.** While online, set money aside ([`OfflineAction::SetAside`]). With
//!   no network at all, sign a payment against it ([`OfflineAction::MakePayment`]) and show it to
//!   the other phone as a sequence of QR codes. The receiver checks everything it can offline
//!   ([`OfflineAction::ReadIncoming`]), accepts it, and hands it in the next time either phone is
//!   online ([`OfflineAction::Refresh`]).
//! - **Relayed payments.** A wallet with little or no connection signs a complete payment
//!   ([`OfflineAction::SignForRelay`]) and hands the code (`xcrrelay1_…`) to anyone who can
//!   reach the network: a nearby Credits app ([`OfflineAction::PassOn`]), or a Credits gateway by
//!   text message or any other store-and-forward channel (`POST /api/relay`). It is signed in
//!   full, so nobody passing it on can change it. The outbox shows where each one stands.
//!
//! The apps keep an [`OfflineView`] in their UI snapshot. To act, an app clones the view, calls
//! [`run`] on its command thread, stores the view back and shows the returned message. Anything
//! that moves money has been through the app's review sheet first.
//!
//! What this wallet did offline is kept in an encrypted file ([`offline_book_path`]), written
//! atomically. A payment is only shown after its slice of the allowance is saved, so a crash or
//! a full disk can never make the wallet sign the same money twice.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_crypto::PublicKey;
use xcr_net::{MAX_OFFLINE_ALLOWANCE_QUERY, NodeRpcRequest, NodeRpcResponse, OfflineAllowanceWire};
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::offline_allowance::{
    MAX_OFFLINE_PAY_WINDOW_SECS, MIN_OFFLINE_PAY_WINDOW_SECS, OFFLINE_CLOCK_SLACK_SECS,
    OFFLINE_PAYMENT_PREFIX, OfflineAllowanceTerms, OfflinePayment, OfflineRefusal,
    check_offline_payment, sign_allowance_open, sign_offline_payment,
};
use xcr_sdk::text_parts::{
    QR_PART_CHARS, SMS_PART_CHARS, b64url_decode, b64url_encode, split_into_parts,
};
use xcr_sdk::{
    PaymentRequestUri, hex_decode_array, hex_encode, parallel_lane_pay_digest,
    sign_parallel_lane_pay, verify_bundle_or_lane_sig,
};
use xcr_types::{Address, Amount, EpochId, Hash32};

/// Prefix of a relayed payment's code.
pub const RELAY_PREFIX: &str = "xcrrelay1_";

/// Highest payment lane a relayed payment may use.
const MAX_LANE_ID: u32 = 10_000;

/// How long the wallet waits for the network while it might be offline.
const QUICK_TIMEOUT: Duration = Duration::from_secs(3);
const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Allowance lengths the apps offer, in days.
pub const ALLOWANCE_DAY_CHOICES: [u64; 4] = [1, 3, 7, 30];

/// The receiver's default offline limit per payment, when they haven't chosen one.
pub const DEFAULT_ACCEPT_LIMIT_CREDITS: u64 = 25;

/// What a receiver shows the payer, said the same way in both apps.
pub const OFFLINE_RECEIVE_HINT: &str = "Show the payer your offline code: your full public \
     address. Offline payments can't go to a private address or an @handle, because those need \
     the network to look up.";

/// What the wallet knows when it runs an action.
pub struct OfflineCtx<'a> {
    /// The unlocked wallet seed, or `None` while locked (everything then refuses).
    pub seed: Option<[u8; 32]>,
    pub node: SocketAddr,
    /// The app's data folder, where the encrypted offline record is kept.
    pub dir: &'a Path,
    /// `"practice"` or `"mainnet"`.
    pub network: &'a str,
    pub now_unix: u64,
}

/// One action from the apps' offline screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineAction {
    /// Set money aside for offline payments, usable for `days` (online).
    SetAside {
        amount: Amount,
        days: u64,
    },
    /// Sign an offline payment to `to` (a full address, or a payment link from the receiver's
    /// screen). Needs no network.
    MakePayment {
        to: String,
        amount: Amount,
    },
    /// Stop showing the payment just made.
    DismissOutgoing,
    /// Check an offline payment someone showed this phone (`xcroffline1_…`). Needs no network.
    ReadIncoming {
        text: String,
    },
    /// Keep the payment just checked, and hand it in if the network is reachable.
    AcceptIncoming,
    DismissIncoming,
    /// The most this phone accepts in one offline payment (`None`: the default).
    SetLimit {
        limit: Option<Amount>,
    },
    /// Sign a complete payment for someone else to pass on to the network. Needs no network.
    SignForRelay {
        to: String,
        amount: Amount,
    },
    DismissRelayCode,
    /// Note how a relayed payment was handed over (`"a nearby phone"`, `"text message"`).
    MarkHandedOver {
        tx_id: Hash32,
        via: String,
    },
    /// Send a relayed payment yourself, now that the network is reachable.
    SendNow {
        tx_id: Hash32,
    },
    /// Show a relayed payment's code again.
    ShowRelayCode {
        tx_id: Hash32,
    },
    /// Stop a relayed payment that hasn't settled from ever settling (online; costs a fee).
    CancelRelayed {
        tx_id: Hash32,
    },
    /// Pass someone else's signed code (`xcrrelay1_…` or `xcroffline1_…`) on to the network.
    PassOn {
        code: String,
    },
    /// Hand in received payments, check what settled, close allowances that are due and check
    /// relayed payments. Quietly does nothing while the network can't be reached.
    Refresh,
}

impl OfflineAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::SetAside { .. } => Some("Setting money aside…"),
            Self::MakePayment { .. } => Some("Signing…"),
            Self::AcceptIncoming => Some("Saving the payment…"),
            Self::SignForRelay { .. } => Some("Signing…"),
            Self::SendNow { .. } | Self::PassOn { .. } => Some("Sending…"),
            Self::CancelRelayed { .. } => Some("Cancelling…"),
            _ => None,
        }
    }

    /// Housekeeping the apps run by themselves: a failure is not worth a message.
    pub fn is_background(&self) -> bool {
        matches!(
            self,
            Self::Refresh | Self::DismissOutgoing | Self::DismissIncoming | Self::DismissRelayCode
        )
    }
}

/// A long code to show: as one piece of text, as QR codes to cycle through, and (for relayed
/// payments) as text messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShowCode {
    pub id: Hash32,
    pub to: Address,
    pub amount: Amount,
    pub text: String,
    pub qr_parts: Vec<String>,
    pub sms_parts: Vec<String>,
}

impl ShowCode {
    fn new(id: Hash32, to: Address, amount: Amount, text: String) -> Self {
        let qr_parts = split_into_parts(&text, QR_PART_CHARS).unwrap_or_default();
        let sms_parts = split_into_parts(&text, SMS_PART_CHARS).unwrap_or_default();
        Self {
            id,
            to,
            amount,
            text,
            qr_parts,
            sms_parts,
        }
    }
}

/// What the network last said about one of this wallet's allowances.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowanceOnChain {
    pub paid_out: Amount,
    pub handed_in: usize,
    pub double_spent: bool,
    pub closed: bool,
}

/// One of this wallet's allowances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowanceView {
    pub id: Hash32,
    pub amount: Amount,
    /// What this wallet has paid from it offline.
    pub spent: Amount,
    pub payments: usize,
    pub pay_until_unix: u64,
    /// When what's left comes back (anyone may close it from then).
    pub returns_from_unix: u64,
    pub on_chain: Option<AllowanceOnChain>,
    /// `false` for an allowance found on the network that this wallet has no record of (after
    /// restoring from backup words): it can't pay from it safely, only wait for it to close.
    pub known_here: bool,
}

impl AllowanceView {
    pub fn left(&self) -> Amount {
        self.amount.checked_sub(self.spent).unwrap_or(Amount::ZERO)
    }

    /// Can sign offline payments now.
    pub fn can_pay(&self, now_unix: u64) -> bool {
        self.known_here
            && !self.left().is_zero()
            && now_unix + OFFLINE_CLOCK_SLACK_SECS < self.pay_until_unix
            && !self.on_chain.as_ref().is_some_and(|c| c.closed)
    }
}

/// Where a payment this phone received offline stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceivedStatus {
    /// Not handed in yet: it will be the next time this phone is online.
    Waiting,
    /// Paid in full.
    Paid,
    /// The payer signed conflicting payments; it is paid when the allowance closes.
    Held { settles_from_unix: u64 },
    /// Settled when the allowance closed, with what it got.
    SettledAtClose { paid: Amount },
    /// The network refused it, with its reason.
    Refused(String),
}

impl ReceivedStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Waiting => "Not handed in yet".to_owned(),
            Self::Paid => "Paid".to_owned(),
            Self::Held { settles_from_unix } => format!(
                "Held: the payer spent this money twice. Settles from {}",
                xcr_sdk::history::format_utc_minute(*settles_from_unix)
            ),
            Self::SettledAtClose { paid } => format!("Settled: {} paid", paid.format_symbolic()),
            Self::Refused(m) => format!("Refused: {m}"),
        }
    }
}

/// A payment this phone received offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedView {
    pub payment_id: Hash32,
    pub from: Address,
    pub amount: Amount,
    pub made_unix: u64,
    pub status: ReceivedStatus,
}

/// Where a relayed payment stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayStatus {
    /// Signed and waiting for someone to pass it on (or already passed on, not settled yet).
    Waiting,
    Settled,
    Refused(String),
    Cancelled,
}

impl RelayStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Waiting => "Waiting to settle".to_owned(),
            Self::Settled => "Settled".to_owned(),
            Self::Refused(m) => format!("Refused: {m}"),
            Self::Cancelled => "Cancelled".to_owned(),
        }
    }
}

/// A payment this wallet signed for someone else to pass on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayView {
    pub tx_id: Hash32,
    pub to: Address,
    pub amount: Amount,
    pub made_unix: u64,
    /// How it was handed over, if the user said (`""` if not yet).
    pub via: String,
    pub status: RelayStatus,
}

/// An offline payment shown to this phone, with the outcome of its offline checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingReview {
    pub text: String,
    pub from: Address,
    pub amount: Amount,
    pub allowance_amount: Amount,
    pub pay_until_unix: u64,
    pub claims_until_unix: u64,
    /// `Ok` when every offline check passed, otherwise why it should be turned down.
    pub verdict: Result<(), String>,
}

/// What the offline screens show. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OfflineView {
    pub allowances: Vec<AllowanceView>,
    pub received: Vec<ReceivedView>,
    pub outbox: Vec<RelayView>,
    /// The most this phone accepts per offline payment.
    pub accept_limit: Amount,
    /// The network's cap on one allowance.
    pub network_cap: Amount,
    pub outgoing: Option<ShowCode>,
    pub incoming: Option<IncomingReview>,
    pub relay_code: Option<ShowCode>,
    /// The record of offline payments exists but can't be read (wrong wallet, damaged): the
    /// wallet refuses to pay offline rather than risk signing the same money twice.
    pub book_unreadable: bool,
    /// Whether the last refresh reached the network.
    pub online: bool,
}

impl OfflineView {
    /// Total this wallet can still pay offline right now.
    pub fn can_spend_offline(&self, now_unix: u64) -> Amount {
        self.allowances
            .iter()
            .filter(|a| a.can_pay(now_unix))
            .fold(Amount::ZERO, |s, a| s.saturating_add(a.left()))
    }
}

// ---------------------------------------------------------------------------------------------
// The encrypted record
// ---------------------------------------------------------------------------------------------

const K_HEADER: &str = "offline_book_v1";
const K_ALLOWANCE: &str = "offline_allowance";
const K_SENT: &str = "offline_sent";
const K_RECEIVED: &str = "offline_received";
const K_OUTBOX: &str = "relay_outbox";
const K_LIMIT: &str = "offline_limit";
const K_FOUND: &str = "offline_found";
/// The rest of the previous entry's reference: the history file keeps at most 4,096 bytes per
/// field, and signed payments are longer.
const K_MORE: &str = "offline_more";
const CHUNK: usize = 4_000;

/// Records an entry whose reference may be longer than one field holds.
fn record_long(
    log: &mut EncryptedActivityLog,
    kind: &str,
    amount: Amount,
    reference: &str,
    memo: String,
) {
    let mut chunks = reference
        .as_bytes()
        .chunks(CHUNK)
        .map(|c| String::from_utf8_lossy(c).into_owned());
    log.record_now(kind, amount, chunks.next().unwrap_or_default(), memo);
    for c in chunks {
        log.record_now(K_MORE, Amount::ZERO, c, "");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SentRecord {
    allowance_id: Hash32,
    counter: u32,
    slice_start: Amount,
    amount: Amount,
    recipient: Address,
    made_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReceivedRecord {
    payment: OfflinePayment,
    status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OutboxRecord {
    code: String,
    tx_id: Hash32,
    to: Address,
    amount: Amount,
    lane_id: u32,
    made_unix: u64,
    via: String,
    status: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct OfflineBook {
    allowances: Vec<OfflineAllowanceTerms>,
    sent: Vec<SentRecord>,
    received: Vec<ReceivedRecord>,
    outbox: Vec<OutboxRecord>,
    limit: Option<Amount>,
    /// Allowances the network says this wallet owns that it has no record of.
    found: Vec<(Hash32, Amount, u64, u64)>,
}

/// The encrypted record of one wallet's offline payments on one network.
pub fn offline_book_path(dir: &Path, wallet: &Address, network: &str) -> PathBuf {
    dir.join(format!("offline-{}-{network}.dat", wallet.short_hex()))
}

enum BookLoad {
    Fresh,
    Loaded(OfflineBook),
    Unreadable,
}

impl OfflineBook {
    fn load(path: &Path, seed: &[u8; 32]) -> BookLoad {
        match fs::metadata(path) {
            Err(_) => return BookLoad::Fresh,
            Ok(m) if m.len() == 0 => return BookLoad::Fresh,
            Ok(_) => {}
        }
        let log = EncryptedActivityLog::load(path, seed);
        let mut entries: Vec<xcr_sdk::history::ActivityEntry> = Vec::new();
        for e in log.entries() {
            match entries.last_mut() {
                Some(prev) if e.kind == K_MORE => prev.reference.push_str(&e.reference),
                _ => entries.push(e.clone()),
            }
        }
        if entries.first().is_none_or(|e| e.kind != K_HEADER) {
            return BookLoad::Unreadable;
        }
        let mut b = Self::default();
        for e in &entries[1..] {
            match e.kind.as_str() {
                K_ALLOWANCE => {
                    let Some(t) = b64url_decode(&e.reference)
                        .and_then(|bytes| OfflineAllowanceTerms::decode_at(&bytes, &mut 0))
                    else {
                        return BookLoad::Unreadable;
                    };
                    b.allowances.push(t);
                }
                K_SENT => {
                    let Some(s) = parse_sent(&e.reference, e.amount) else {
                        return BookLoad::Unreadable;
                    };
                    b.sent.push(s);
                }
                K_RECEIVED => {
                    if let Some(payment) = OfflinePayment::from_text(&e.reference) {
                        b.received.push(ReceivedRecord {
                            payment,
                            status: e.memo.clone(),
                        });
                    }
                }
                K_OUTBOX => {
                    if let Some(o) = parse_outbox(&e.reference, &e.memo, e.amount) {
                        b.outbox.push(o);
                    }
                }
                K_LIMIT => b.limit = Some(e.amount),
                K_FOUND => {
                    let mut it = e.reference.split(':');
                    if let (Some(id), Some(p), Some(r)) = (it.next(), it.next(), it.next())
                        && let (Some(id), Ok(p), Ok(r)) =
                            (hex_decode_array::<32>(id), p.parse(), r.parse())
                    {
                        b.found.push((Hash32::from_bytes(id), e.amount, p, r));
                    }
                }
                _ => {}
            }
        }
        BookLoad::Loaded(b)
    }

    /// Writes the whole record to a temporary file and renames it over the old one.
    fn save(&self, path: &Path, seed: &[u8; 32], now_unix: u64) -> io::Result<()> {
        let mut log = EncryptedActivityLog::default();
        log.record_now(K_HEADER, Amount::ZERO, "", "");
        for t in &self.allowances {
            let mut bytes = Vec::new();
            t.encode_into(&mut bytes);
            log.record_now(K_ALLOWANCE, t.amount, b64url_encode(&bytes), "");
        }
        for s in &self.sent {
            log.record_now(
                K_SENT,
                s.amount,
                format!(
                    "{}:{}:{}:{}:{}",
                    s.allowance_id.to_hex(),
                    s.counter,
                    s.slice_start.bits(),
                    hex_encode(s.recipient.as_bytes()),
                    s.made_unix
                ),
                "",
            );
        }
        for r in &self.received {
            record_long(
                &mut log,
                K_RECEIVED,
                r.payment.amount,
                &r.payment.to_text(),
                r.status.clone(),
            );
        }
        for o in &self.outbox {
            record_long(
                &mut log,
                K_OUTBOX,
                o.amount,
                &o.code,
                format!(
                    "{}|{}|{}|{}|{}",
                    hex_encode(o.to.as_bytes()),
                    o.lane_id,
                    o.made_unix,
                    o.via.replace('|', "/"),
                    o.status.replace('|', "/")
                ),
            );
        }
        if let Some(l) = self.limit {
            log.record_now(K_LIMIT, l, "", "");
        }
        for (id, amount, pay_until, returns) in &self.found {
            log.record_now(
                K_FOUND,
                *amount,
                format!("{}:{pay_until}:{returns}", id.to_hex()),
                "",
            );
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("dat.tmp");
        log.save(&tmp, seed, now_unix ^ (self.sent.len() as u64) << 40)?;
        fs::rename(&tmp, path)
    }

    fn sent_from(&self, id: &Hash32) -> impl Iterator<Item = &SentRecord> {
        self.sent.iter().filter(move |s| s.allowance_id == *id)
    }

    /// The next counter and slice start for an allowance.
    fn position(&self, id: &Hash32) -> (u32, Amount) {
        let mut counter = 0u32;
        let mut end = Amount::ZERO;
        for s in self.sent_from(id) {
            counter = counter.max(s.counter);
            end = end.max(s.slice_start.saturating_add(s.amount));
        }
        (counter + 1, end)
    }
}

fn parse_sent(reference: &str, amount: Amount) -> Option<SentRecord> {
    let mut it = reference.split(':');
    let allowance_id = Hash32::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let counter = it.next()?.parse().ok()?;
    let slice_start = Amount::from_bits(it.next()?.parse().ok()?);
    let recipient = Address::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let made_unix = it.next()?.parse().ok()?;
    Some(SentRecord {
        allowance_id,
        counter,
        slice_start,
        amount,
        recipient,
        made_unix,
    })
}

fn parse_outbox(code: &str, memo: &str, amount: Amount) -> Option<OutboxRecord> {
    let mut it = memo.splitn(5, '|');
    let to = Address::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let lane_id = it.next()?.parse().ok()?;
    let made_unix = it.next()?.parse().ok()?;
    let via = it.next()?.to_owned();
    let status = it.next()?.to_owned();
    let tx_id = read_relay_code(code).ok()?.tx_id;
    Some(OutboxRecord {
        code: code.to_owned(),
        tx_id,
        to,
        amount,
        lane_id,
        made_unix,
        via,
        status,
    })
}

// ---------------------------------------------------------------------------------------------
// Running actions
// ---------------------------------------------------------------------------------------------

/// The network's rules for `network` (`"mainnet"` or anything else for the practice network).
pub fn network_rules(network: &str) -> ProtocolRules {
    let profile = if network == "mainnet" {
        NetworkProfile::Mainnet
    } else {
        NetworkProfile::TestnetBeta
    };
    *RuleSchedule::for_network(profile).rules_at(EpochId(u64::MAX))
}

struct Session<'a> {
    ctx: &'a OfflineCtx<'a>,
    seed: [u8; 32],
    me: Address,
    my_pubkey: PublicKey,
    path: PathBuf,
    book: OfflineBook,
    rules: ProtocolRules,
}

impl Session<'_> {
    fn save(&self) -> Result<(), String> {
        self.book
            .save(&self.path, &self.seed, self.ctx.now_unix)
            .map_err(|e| {
                format!("Couldn't save your record of offline payments ({e}). Nothing was signed.")
            })
    }

    fn cap(&self) -> Amount {
        Amount::from_bits(self.rules.max_offline_allowance_bits)
    }

    fn accept_limit(&self) -> Amount {
        self.book.limit.unwrap_or_else(|| {
            Amount::from_credits(DEFAULT_ACCEPT_LIMIT_CREDITS).unwrap_or(Amount::ZERO)
        })
    }
}

/// Runs `action`, updating `view`. Returns the message to show: `Ok` for success, `Err` for why
/// it failed. May talk to a node, so call it off the UI thread.
pub fn run(
    action: OfflineAction,
    ctx: &OfflineCtx<'_>,
    view: &mut OfflineView,
) -> Result<String, String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let kp = xcr_sdk::pocket_keypair(&seed);
    let me = kp.address();
    let path = offline_book_path(ctx.dir, &me, ctx.network);
    let (book, unreadable) = match OfflineBook::load(&path, &seed) {
        BookLoad::Fresh => (OfflineBook::default(), false),
        BookLoad::Loaded(b) => (b, false),
        BookLoad::Unreadable => (OfflineBook::default(), true),
    };
    let mut s = Session {
        ctx,
        seed,
        me,
        my_pubkey: kp.public_key(),
        path,
        book,
        rules: network_rules(ctx.network),
    };
    view.book_unreadable = unreadable;
    let writes = !matches!(
        action,
        OfflineAction::DismissOutgoing
            | OfflineAction::DismissIncoming
            | OfflineAction::DismissRelayCode
            | OfflineAction::ReadIncoming { .. }
            | OfflineAction::PassOn { .. }
    );
    if unreadable && writes {
        refresh_view(&s, view);
        return Err(
            "Your record of offline payments can't be read, so this wallet won't pay or receive \
             offline: it could sign the same money twice. Your money is safe; what you set aside \
             comes back when each allowance closes."
                .into(),
        );
    }
    let out = match action {
        OfflineAction::SetAside { amount, days } => set_aside(&mut s, amount, days),
        OfflineAction::MakePayment { to, amount } => make_payment(&mut s, view, &to, amount),
        OfflineAction::DismissOutgoing => {
            view.outgoing = None;
            Ok(String::new())
        }
        OfflineAction::ReadIncoming { text } => {
            view.incoming = Some(read_incoming(&s, &text)?);
            Ok(String::new())
        }
        OfflineAction::AcceptIncoming => accept_incoming(&mut s, view),
        OfflineAction::DismissIncoming => {
            view.incoming = None;
            Ok(String::new())
        }
        OfflineAction::SetLimit { limit } => {
            s.book.limit = limit;
            s.save()?;
            Ok(format!(
                "This phone now accepts up to {} per offline payment.",
                s.accept_limit().format_symbolic()
            ))
        }
        OfflineAction::SignForRelay { to, amount } => sign_for_relay(&mut s, view, &to, amount),
        OfflineAction::DismissRelayCode => {
            view.relay_code = None;
            Ok(String::new())
        }
        OfflineAction::MarkHandedOver { tx_id, via } => {
            let o = outbox_item(&mut s.book, &tx_id)?;
            o.via = via;
            s.save()?;
            Ok(String::from(
                "Noted. It settles once it reaches the network; this list shows when.",
            ))
        }
        OfflineAction::ShowRelayCode { tx_id } => {
            let o = outbox_item(&mut s.book, &tx_id)?;
            view.relay_code = Some(ShowCode::new(o.tx_id, o.to, o.amount, o.code.clone()));
            Ok(String::new())
        }
        OfflineAction::SendNow { tx_id } => send_now(&mut s, &tx_id),
        OfflineAction::CancelRelayed { tx_id } => cancel_relayed(&mut s, &tx_id),
        OfflineAction::PassOn { code } => pass_on(ctx.node, &code),
        OfflineAction::Refresh => {
            view.online = refresh_network(&mut s);
            Ok(String::new())
        }
    };
    refresh_view(&s, view);
    out
}

fn outbox_item<'b>(
    book: &'b mut OfflineBook,
    tx_id: &Hash32,
) -> Result<&'b mut OutboxRecord, String> {
    book.outbox
        .iter_mut()
        .find(|o| o.tx_id == *tx_id)
        .ok_or_else(|| String::from("That payment isn't in your list any more."))
}

fn refresh_view(s: &Session<'_>, view: &mut OfflineView) {
    let prev: Vec<(Hash32, Option<AllowanceOnChain>)> = view
        .allowances
        .iter()
        .map(|a| (a.id, a.on_chain.clone()))
        .collect();
    let on_chain = |id: &Hash32| {
        prev.iter()
            .find(|(p, _)| p == id)
            .and_then(|(_, c)| c.clone())
    };
    let mut allowances: Vec<AllowanceView> = s
        .book
        .allowances
        .iter()
        .map(|t| {
            let id = t.id();
            let (n, spent) = s
                .book
                .sent_from(&id)
                .fold((0usize, Amount::ZERO), |(n, a), x| {
                    (n + 1, a.saturating_add(x.amount))
                });
            AllowanceView {
                id,
                amount: t.amount,
                spent,
                payments: n,
                pay_until_unix: t.pay_until_unix,
                returns_from_unix: t.closes_from_unix(),
                on_chain: on_chain(&id),
                known_here: true,
            }
        })
        .collect();
    for (id, amount, pay_until, returns) in &s.book.found {
        allowances.push(AllowanceView {
            id: *id,
            amount: *amount,
            spent: Amount::ZERO,
            payments: 0,
            pay_until_unix: *pay_until,
            returns_from_unix: *returns,
            on_chain: on_chain(id),
            known_here: false,
        });
    }
    view.allowances = allowances;
    view.received = s
        .book
        .received
        .iter()
        .rev()
        .map(|r| ReceivedView {
            payment_id: r.payment.payment_id(),
            from: r.payment.terms.owner,
            amount: r.payment.amount,
            made_unix: r.payment.made_unix,
            status: decode_received_status(&r.status, &r.payment),
        })
        .collect();
    view.outbox = s
        .book
        .outbox
        .iter()
        .rev()
        .map(|o| RelayView {
            tx_id: o.tx_id,
            to: o.to,
            amount: o.amount,
            made_unix: o.made_unix,
            via: o.via.clone(),
            status: decode_relay_status(&o.status),
        })
        .collect();
    view.accept_limit = s.accept_limit();
    view.network_cap = s.cap();
}

fn decode_received_status(s: &str, p: &OfflinePayment) -> ReceivedStatus {
    if s == "paid" {
        ReceivedStatus::Paid
    } else if s == "held" {
        ReceivedStatus::Held {
            settles_from_unix: p.terms.closes_from_unix(),
        }
    } else if let Some(bits) = s.strip_prefix("settled:").and_then(|b| b.parse().ok()) {
        ReceivedStatus::SettledAtClose {
            paid: Amount::from_bits(bits),
        }
    } else if let Some(m) = s.strip_prefix("refused:") {
        ReceivedStatus::Refused(m.to_owned())
    } else {
        ReceivedStatus::Waiting
    }
}

fn decode_relay_status(s: &str) -> RelayStatus {
    match s {
        "settled" => RelayStatus::Settled,
        "cancelled" => RelayStatus::Cancelled,
        _ => match s.strip_prefix("refused:") {
            Some(m) => RelayStatus::Refused(m.to_owned()),
            None => RelayStatus::Waiting,
        },
    }
}

fn net_err(e: &io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected | AddrNotAvailable | NetworkUnreachable | HostUnreachable => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

fn is_unreachable(e: &io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        TimedOut
            | WouldBlock
            | ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | NotConnected
            | AddrNotAvailable
            | NetworkUnreachable
            | HostUnreachable
    )
}

/// Reads who to pay offline: a full address (64 hex characters, with or without `xcr1_`) or a
/// payment link carrying one. An `@handle`, a short id or a private address needs the network
/// to look up, so it's refused here.
pub fn parse_offline_recipient(to: &str) -> Result<(Address, Option<Amount>), String> {
    let t = to.trim();
    let full = |s: &str| {
        let s = s.trim();
        let hex = s.strip_prefix("xcr1_").unwrap_or(s);
        hex_decode_array::<32>(hex).map(Address::from_bytes)
    };
    if let Some(a) = full(t) {
        return Ok((a, None));
    }
    if let Some(req) = PaymentRequestUri::parse(t)
        && let Some(a) = full(&req.recipient)
    {
        return Ok((a, req.amount));
    }
    Err(String::from(
        "Offline payments need the payee's full address. Scan the code on their Receive \
         offline screen, or ask for their full xcr1_ address.",
    ))
}

/// The payment link a receiver shows so a payer can pay it offline.
pub fn offline_receive_link(me: &Address, amount: Option<Amount>) -> String {
    let mut req = PaymentRequestUri::new(format!("xcr1_{}", hex_encode(me.as_bytes())));
    if let Some(a) = amount {
        req = req.with_amount(a);
    }
    req.to_uri()
}

fn set_aside(s: &mut Session<'_>, amount: Amount, days: u64) -> Result<String, String> {
    let cap = s.cap();
    if cap.is_zero() {
        return Err("This network doesn't allow offline payments.".into());
    }
    if amount.is_zero() || amount > cap {
        return Err(format!(
            "Set aside more than 0 and at most {} at a time.",
            cap.format_symbolic()
        ));
    }
    let secs = days.saturating_mul(86_400);
    if !(MIN_OFFLINE_PAY_WINDOW_SECS..=MAX_OFFLINE_PAY_WINDOW_SECS).contains(&secs) {
        return Err("Choose between 1 and 30 days.".into());
    }
    // Money set aside can be paid offline to anyone, with no window to undo it.
    crate::co_pilot::gate(&s.seed, &crate::co_pilot::ShieldTo::nobody(), amount)
        .map_err(|e| e.to_string())?;
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let salt = xcr_sdk::random_salt16("XCR.OFFLINE.SALT.V1");
    let (terms, sig) = sign_allowance_open(&s.seed, amount, s.ctx.now_unix + secs, fee, salt);
    let res = rpc_call(
        s.ctx.node,
        &NodeRpcRequest::OpenOfflineAllowance {
            allowance_id: terms.id(),
            owner: terms.owner,
            owner_pubkey: terms.owner_pubkey,
            amount,
            pay_until_unix: terms.pay_until_unix,
            fee,
            salt,
            sig65: sig,
        },
        RPC_TIMEOUT,
    );
    match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {}
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => return Err(message),
        Ok(NodeRpcResponse::Error(m)) => return Err(m),
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    }
    s.book.allowances.push(terms);
    // The money is locked on-chain now; if the record can't be saved, the allowance is still
    // found again from the network (and closes as usual), it just can't pay offline.
    s.save()?;
    Ok(format!(
        "Set aside {} for offline payments until {}. Whatever you don't spend comes back from {}.",
        amount.format_symbolic(),
        xcr_sdk::history::format_utc_minute(terms.pay_until_unix),
        xcr_sdk::history::format_utc_minute(terms.closes_from_unix()),
    ))
}

fn make_payment(
    s: &mut Session<'_>,
    view: &mut OfflineView,
    to: &str,
    amount: Amount,
) -> Result<String, String> {
    let (recipient, _) = parse_offline_recipient(to)?;
    if recipient == s.me {
        return Err("That's your own address.".into());
    }
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let now = s.ctx.now_unix;
    // Spend the allowance that ends soonest first, so less is left waiting to come back.
    let mut usable: Vec<OfflineAllowanceTerms> = s
        .book
        .allowances
        .iter()
        .filter(|t| {
            let (_, start) = s.book.position(&t.id());
            now + OFFLINE_CLOCK_SLACK_SECS < t.pay_until_unix
                && t.amount
                    .checked_sub(start)
                    .is_some_and(|left| left >= amount)
        })
        .copied()
        .collect();
    usable.sort_by_key(|t| t.pay_until_unix);
    let Some(terms) = usable.first().copied() else {
        let most = s
            .book
            .allowances
            .iter()
            .filter(|t| now + OFFLINE_CLOCK_SLACK_SECS < t.pay_until_unix)
            .map(|t| {
                t.amount
                    .checked_sub(s.book.position(&t.id()).1)
                    .unwrap_or(Amount::ZERO)
            })
            .max()
            .unwrap_or(Amount::ZERO);
        return Err(format!(
            "Not enough set aside to pay this offline: one payment can be at most {}. Set more \
             aside while you're online.",
            most.format_symbolic()
        ));
    };
    let id = terms.id();
    let (counter, slice_start) = s.book.position(&id);
    let p = sign_offline_payment(
        &s.seed,
        &terms,
        counter,
        slice_start,
        amount,
        &recipient,
        now,
    )
    .map_err(|e| format!("Couldn't sign: {e}."))?;
    // Save the new position before the payment leaves this phone.
    s.book.sent.push(SentRecord {
        allowance_id: id,
        counter,
        slice_start,
        amount,
        recipient,
        made_unix: now,
    });
    if let Err(e) = s.save() {
        s.book.sent.pop();
        return Err(e);
    }
    view.outgoing = Some(ShowCode::new(
        p.payment_id(),
        recipient,
        amount,
        p.to_text(),
    ));
    Ok(String::from(
        "Show these codes to the payee's phone until it says it has the payment.",
    ))
}

fn read_incoming(s: &Session<'_>, text: &str) -> Result<IncomingReview, String> {
    let p = OfflinePayment::from_text(text).ok_or_else(|| {
        String::from("That isn't an offline payment, or part of it is missing. Scan it again.")
    })?;
    let held: Vec<OfflinePayment> = s.book.received.iter().map(|r| r.payment.clone()).collect();
    let verdict = check_offline_payment(
        &p,
        &s.me,
        s.ctx.now_unix,
        s.cap(),
        Some(s.accept_limit()),
        &held,
    )
    .map_err(|e: OfflineRefusal| e.message());
    Ok(IncomingReview {
        text: p.to_text(),
        from: p.terms.owner,
        amount: p.amount,
        allowance_amount: p.terms.amount,
        pay_until_unix: p.terms.pay_until_unix,
        claims_until_unix: p.terms.claims_until_unix(),
        verdict,
    })
}

fn accept_incoming(s: &mut Session<'_>, view: &mut OfflineView) -> Result<String, String> {
    let review = view
        .incoming
        .take()
        .ok_or_else(|| String::from("Scan the payment first."))?;
    // Check again: the record may have changed since it was read.
    let fresh = read_incoming(s, &review.text)?;
    fresh.verdict?;
    let p = OfflinePayment::from_text(&review.text)
        .ok_or_else(|| String::from("That payment can't be read any more."))?;
    s.book.received.push(ReceivedRecord {
        payment: p.clone(),
        status: String::new(),
    });
    s.save()?;
    let mut msg = format!(
        "Received {} offline from {}. ",
        p.amount.format_symbolic(),
        p.terms.owner.short_hex()
    );
    let index = s.book.received.len() - 1;
    match hand_in(s, index, QUICK_TIMEOUT) {
        Some(true) => {
            let status = s.book.received[index].status.clone();
            msg.push_str(&decode_received_status(&status, &p).label());
        }
        _ => msg.push_str("It settles the next time either phone is online."),
    }
    s.save()?;
    Ok(msg)
}

/// Hands in one received payment. `None` if the network can't be reached, otherwise whether it
/// was handed in (accepted or refused for good).
fn hand_in(s: &mut Session<'_>, index: usize, timeout: Duration) -> Option<bool> {
    let p = s.book.received.get(index)?.payment.clone();
    let res = rpc_call(
        s.ctx.node,
        &NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes: p.encode(),
            recipient_pubkey: Some(s.my_pubkey),
        },
        timeout,
    );
    let status = match res {
        Err(e) if is_unreachable(&e) => return None,
        Err(e) => format!("refused:{}", e),
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            amount,
            ..
        }) => {
            if message.contains("held") {
                "held".to_owned()
            } else if message.contains("settled when the allowance closed") {
                format!("settled:{}", amount.bits())
            } else {
                "paid".to_owned()
            }
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            // The allowance may simply not have reached this node yet: try again later.
            if message.contains("not found") && s.ctx.now_unix <= p.terms.claims_until_unix() {
                return Some(false);
            }
            format!(
                "refused:{}",
                message.trim_start_matches("rejected: ").replace(':', " -")
            )
        }
        Ok(NodeRpcResponse::Error(m)) => format!("refused:{m}"),
        Ok(_) => return Some(false),
    };
    if let Some(r) = s.book.received.get_mut(index) {
        r.status = status;
    }
    Some(true)
}

/// Talks to the network for everything waiting. Returns whether it was reachable.
fn refresh_network(s: &mut Session<'_>) -> bool {
    let before = s.book.clone();
    let online = refresh_inner(s);
    if s.book != before {
        let _ = s.save();
    }
    online
}

fn refresh_inner(s: &mut Session<'_>) -> bool {
    // 1. Hand in what this phone received.
    for i in 0..s.book.received.len() {
        let st = s.book.received[i].status.clone();
        if (st.is_empty() || st == "held") && hand_in(s, i, QUICK_TIMEOUT).is_none() {
            return false;
        }
    }
    // 2. Allowances this phone was paid from: did held payments settle?
    let mut ids: Vec<Hash32> = Vec::new();
    for r in &s.book.received {
        let id = r.payment.allowance_id();
        if r.status == "held" && !ids.contains(&id) {
            ids.push(id);
        }
    }
    for chunk in ids.chunks(MAX_OFFLINE_ALLOWANCE_QUERY) {
        let Some(states) = query_states(s.ctx.node, chunk) else {
            return false;
        };
        for st in states.iter().filter(|st| st.found) {
            for r in s.book.received.iter_mut() {
                let pid = r.payment.payment_id();
                if let Some(c) = st.claims.iter().find(|c| c.payment_id == pid)
                    && c.status == 2
                {
                    r.status = format!("settled:{}", c.paid.bits());
                }
            }
        }
    }
    // 3. This wallet's own allowances: find any it has no record of, and close those due.
    let own: Vec<Hash32> = s
        .book
        .allowances
        .iter()
        .map(OfflineAllowanceTerms::id)
        .collect();
    let listed = match rpc_call(
        s.ctx.node,
        &NodeRpcRequest::ListOfflineAllowances { owner: s.me },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::OfflineAllowanceStates { states }) => states,
        Ok(_) => Vec::new(),
        Err(e) if is_unreachable(&e) => return false,
        Err(_) => Vec::new(),
    };
    for st in listed
        .iter()
        .filter(|st| st.found && !own.contains(&st.allowance_id))
    {
        if !s.book.found.iter().any(|f| f.0 == st.allowance_id) {
            let returns = st
                .claims_until_unix
                .saturating_add(xcr_sdk::offline_allowance::OFFLINE_CLOSE_DELAY_SECS);
            s.book
                .found
                .push((st.allowance_id, st.amount, st.pay_until_unix, returns));
        }
    }
    let mut all_ids = own.clone();
    all_ids.extend(s.book.found.iter().map(|f| f.0));
    for chunk in all_ids.chunks(MAX_OFFLINE_ALLOWANCE_QUERY) {
        let Some(states) = query_states(s.ctx.node, chunk) else {
            return false;
        };
        for st in states {
            let returns = st
                .claims_until_unix
                .saturating_add(xcr_sdk::offline_allowance::OFFLINE_CLOSE_DELAY_SECS);
            if st.found && !st.closed && s.ctx.now_unix >= returns {
                let _ = rpc_call(
                    s.ctx.node,
                    &NodeRpcRequest::CloseOfflineAllowance {
                        allowance_id: st.allowance_id,
                    },
                    QUICK_TIMEOUT,
                );
            }
        }
    }
    // 4. Relayed payments: settled, or can they never settle?
    for i in 0..s.book.outbox.len() {
        if !s.book.outbox[i].status.is_empty() && s.book.outbox[i].status != "waiting" {
            continue;
        }
        let tx = s.book.outbox[i].tx_id;
        match is_settled(s.ctx.node, &tx) {
            None => return false,
            Some(true) => s.book.outbox[i].status = "settled".into(),
            Some(false) => {
                let lane = s.book.outbox[i].lane_id;
                if lane_used(s.ctx.node, &s.me, lane) == Some(true) {
                    s.book.outbox[i].status =
                        "refused:its payment lane was used by another payment, so it can never settle. Sign it again".into();
                }
            }
        }
    }
    true
}

/// Where these allowances stand on the network, `None` if it can't be reached.
pub fn query_states(node: SocketAddr, ids: &[Hash32]) -> Option<Vec<OfflineAllowanceWire>> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetOfflineAllowances {
            allowance_ids: ids.to_vec(),
        },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::OfflineAllowanceStates { states }) => Some(states),
        _ => None,
    }
}

/// Fetches [`query_states`] for this wallet's allowances into the view (after a refresh).
pub fn load_on_chain(node: SocketAddr, view: &mut OfflineView) {
    let ids: Vec<Hash32> = view.allowances.iter().map(|a| a.id).collect();
    for chunk in ids.chunks(MAX_OFFLINE_ALLOWANCE_QUERY) {
        let Some(states) = query_states(node, chunk) else {
            return;
        };
        for st in states.into_iter().filter(|st| st.found) {
            if let Some(a) = view.allowances.iter_mut().find(|a| a.id == st.allowance_id) {
                a.on_chain = Some(AllowanceOnChain {
                    paid_out: st.paid_out,
                    handed_in: st.claims.len(),
                    double_spent: st.double_spent,
                    closed: st.closed,
                });
            }
        }
    }
}

/// Whether a transaction id is settled: `None` if the network can't be reached.
pub fn is_settled(node: SocketAddr, tx_id: &Hash32) -> Option<bool> {
    match rpc_call(
        node,
        &NodeRpcRequest::InspectQuery {
            query: tx_id.to_hex(),
        },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::InspectResult {
            kind, target_hex, ..
        }) => Some(kind == 2 && target_hex == tx_id.to_hex()),
        Ok(_) => Some(false),
        Err(_) => None,
    }
}

fn lane_used(node: SocketAddr, owner: &Address, lane_id: u32) -> Option<bool> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(*owner),
            lane_id,
        },
        QUICK_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => Some(next_lane_seq > 0),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Relayed payments
// ---------------------------------------------------------------------------------------------

/// A signed request read from a relay code, checked before anyone passes it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRequest {
    pub request: NodeRpcRequest,
    pub tx_id: Hash32,
    pub from: Address,
    pub to: Address,
    pub amount: Amount,
    /// One line for the person passing it on.
    pub summary: String,
}

/// The code (`xcrrelay1_…`) for a signed request.
pub fn relay_code(req: &NodeRpcRequest) -> String {
    format!("{RELAY_PREFIX}{}", b64url_encode(&req.encode()))
}

/// Reads a code someone wants passed on: a relayed payment (`xcrrelay1_…`) or a payment made
/// offline (`xcroffline1_…`). Only complete, correctly signed payments are accepted, so a relay
/// never forwards anything it can't stand behind, and can't change what it forwards.
pub fn read_relay_code(code: &str) -> Result<RelayRequest, String> {
    let t = code.trim();
    if t.starts_with(OFFLINE_PAYMENT_PREFIX) {
        let p = OfflinePayment::from_text(t)
            .ok_or_else(|| String::from("That offline payment is incomplete or damaged."))?;
        return relay_offline_payment(&p, None);
    }
    let body = t.strip_prefix(RELAY_PREFIX).ok_or_else(|| {
        String::from("That isn't a payment to pass on (xcrrelay1_… or xcroffline1_…).")
    })?;
    let bytes =
        b64url_decode(body).ok_or_else(|| String::from("That code is incomplete or damaged."))?;
    let req = NodeRpcRequest::decode(&bytes)
        .ok_or_else(|| String::from("That code is incomplete or damaged."))?;
    match &req {
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            sig65,
        } => {
            let expected =
                parallel_lane_pay_digest(sender, recipient, *lane_id, *lane_seq, *amount, *fee);
            if expected != *tx_id || !verify_bundle_or_lane_sig(sender_pubkey, sender, tx_id, sig65)
            {
                return Err("That payment's signature doesn't check out.".into());
            }
            Ok(RelayRequest {
                tx_id: *tx_id,
                from: *sender,
                to: *recipient,
                amount: *amount,
                summary: format!(
                    "{} from {} to {} (network fee {})",
                    amount.format_symbolic(),
                    sender.short_hex(),
                    recipient.short_hex(),
                    fee.format_symbolic()
                ),
                request: req.clone(),
            })
        }
        NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes,
            recipient_pubkey,
        } => {
            let p = OfflinePayment::decode(payment_bytes)
                .ok_or_else(|| String::from("That offline payment is incomplete or damaged."))?;
            relay_offline_payment(&p, *recipient_pubkey)
        }
        _ => Err("That code isn't a payment this app passes on.".into()),
    }
}

fn relay_offline_payment(
    p: &OfflinePayment,
    recipient_pubkey: Option<PublicKey>,
) -> Result<RelayRequest, String> {
    if !p.verify_signature() || !p.is_within_allowance() {
        return Err("That offline payment's signature doesn't check out.".into());
    }
    if recipient_pubkey.is_some_and(|pk| pk.to_address() != p.recipient) {
        return Err("That code names the wrong recipient key.".into());
    }
    Ok(RelayRequest {
        request: NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes: p.encode(),
            recipient_pubkey,
        },
        tx_id: p.payment_id(),
        from: p.terms.owner,
        to: p.recipient,
        amount: p.amount,
        summary: format!(
            "Offline payment of {} from {} to {}",
            p.amount.format_symbolic(),
            p.terms.owner.short_hex(),
            p.recipient.short_hex()
        ),
    })
}

/// What happened when a relay passed a code on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayOutcome {
    Accepted {
        tx_id: Hash32,
        message: String,
    },
    Refused {
        tx_id: Hash32,
        message: String,
    },
    /// The network couldn't be reached: keep it and try again later.
    Unreachable {
        tx_id: Hash32,
    },
}

/// Submits a checked relay request.
pub fn submit_relay(node: SocketAddr, r: &RelayRequest, timeout: Duration) -> RelayOutcome {
    match rpc_call(node, &r.request, timeout) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => RelayOutcome::Accepted {
            tx_id: r.tx_id,
            message,
        },
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => RelayOutcome::Refused {
            tx_id: r.tx_id,
            message,
        },
        Ok(NodeRpcResponse::Error(message)) => RelayOutcome::Refused {
            tx_id: r.tx_id,
            message,
        },
        Ok(other) => RelayOutcome::Refused {
            tx_id: r.tx_id,
            message: format!("unexpected reply: {other:?}"),
        },
        Err(_) => RelayOutcome::Unreachable { tx_id: r.tx_id },
    }
}

fn pass_on(node: SocketAddr, code: &str) -> Result<String, String> {
    let r = read_relay_code(code)?;
    match submit_relay(node, &r, RPC_TIMEOUT) {
        RelayOutcome::Accepted { message, .. } => {
            Ok(format!("Passed on: {}. {message}", r.summary))
        }
        RelayOutcome::Refused { message, .. } => Err(format!("The network refused it: {message}")),
        RelayOutcome::Unreachable { .. } => Err(
            "Couldn't reach the network from this phone either. Keep the code and try again later."
                .into(),
        ),
    }
}

fn sign_for_relay(
    s: &mut Session<'_>,
    view: &mut OfflineView,
    to: &str,
    amount: Amount,
) -> Result<String, String> {
    let (recipient, _) = parse_offline_recipient(to)?;
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    crate::co_pilot::gate(
        &s.seed,
        &crate::co_pilot::ShieldTo::both(to, recipient),
        amount,
    )
    .map_err(|e| e.to_string())?;
    // A fresh payment lane, so this payment settles whatever else the wallet pays meanwhile and
    // in whatever order relayed payments arrive.
    let used: Vec<u32> = s.book.outbox.iter().map(|o| o.lane_id).collect();
    let r = xcr_crypto::os_random_32();
    let mut lane_id = 1 + u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % MAX_LANE_ID;
    while used.contains(&lane_id) {
        lane_id = lane_id % MAX_LANE_ID + 1;
    }
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_parallel_lane_pay(&s.seed, &recipient, lane_id, 0, amount, fee)
            .map_err(|e| format!("Couldn't sign: {e}."))?;
    let req = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq: 0,
        amount,
        fee,
        sig65,
    };
    let code = relay_code(&req);
    s.book.outbox.push(OutboxRecord {
        code: code.clone(),
        tx_id,
        to: recipient,
        amount,
        lane_id,
        made_unix: s.ctx.now_unix,
        via: String::new(),
        status: "waiting".into(),
    });
    s.save()?;
    view.relay_code = Some(ShowCode::new(tx_id, recipient, amount, code));
    Ok(String::from(
        "Signed. Hand the code to anyone who can reach the network: a nearby Credits app can \
         scan it, or text it to a Credits gateway. Nobody can change it on the way.",
    ))
}

fn send_now(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let node = s.ctx.node;
    let o = outbox_item(&mut s.book, tx_id)?;
    let r = read_relay_code(&o.code)?;
    let msg = match submit_relay(node, &r, RPC_TIMEOUT) {
        RelayOutcome::Accepted { .. } => {
            o.status = "settled".into();
            Ok(String::from("Sent and settled."))
        }
        RelayOutcome::Refused { message, .. } => {
            if message.contains("already settled") {
                o.status = "settled".into();
                Ok(String::from(
                    "Someone already passed it on: it has settled.",
                ))
            } else {
                o.status = format!("refused:{}", message.trim_start_matches("rejected: "));
                Err(format!("The network refused it: {message}"))
            }
        }
        RelayOutcome::Unreachable { .. } => {
            Err("Couldn't reach the network. Check your connection and try again.".into())
        }
    };
    s.save()?;
    msg
}

fn cancel_relayed(s: &mut Session<'_>, tx_id: &Hash32) -> Result<String, String> {
    let node = s.ctx.node;
    let me = s.me;
    let seed = s.seed;
    let fee = Amount::from_bits(s.rules.min_base_fee_bits);
    let o = outbox_item(&mut s.book, tx_id)?;
    if is_settled(node, tx_id) == Some(true) {
        o.status = "settled".into();
        let _ = s.save();
        return Err("Too late: it has already settled.".into());
    }
    // Use up its lane slot with the smallest payment to yourself.
    let (sender, sender_pubkey, cancel_id, sig65) =
        sign_parallel_lane_pay(&seed, &me, o.lane_id, 0, Amount::from_bits(1), fee)
            .map_err(|e| format!("Couldn't sign: {e}."))?;
    let res = rpc_call(
        node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: cancel_id,
            sender,
            sender_pubkey,
            recipient: me,
            lane_id: o.lane_id,
            lane_seq: 0,
            amount: Amount::from_bits(1),
            fee,
            sig65,
        },
        RPC_TIMEOUT,
    );
    let out = match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            o.status = "cancelled".into();
            Ok(String::from(
                "Cancelled: that payment can never settle now. You paid only the network fee.",
            ))
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            if is_settled(node, tx_id) == Some(true) {
                o.status = "settled".into();
                Err("Too late: it settled first.".into())
            } else {
                Err(format!("Couldn't cancel: {message}"))
            }
        }
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    };
    s.save()?;
    out
}

/// A relay code for a payment this phone received offline, carrying this wallet's key so the
/// network can open an account for it: for handing it to a nearby phone that's online.
pub fn received_relay_code(ctx: &OfflineCtx<'_>, payment_id: &Hash32) -> Result<String, String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let kp = xcr_sdk::pocket_keypair(&seed);
    let path = offline_book_path(ctx.dir, &kp.address(), ctx.network);
    let BookLoad::Loaded(book) = OfflineBook::load(&path, &seed) else {
        return Err("No offline payments received yet.".into());
    };
    let r = book
        .received
        .iter()
        .find(|r| r.payment.payment_id() == *payment_id)
        .ok_or_else(|| String::from("That payment isn't in your list any more."))?;
    Ok(relay_code(&NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes: r.payment.encode(),
        recipient_pubkey: Some(kp.public_key()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(dir: &'a Path, seed: [u8; 32], now: u64) -> OfflineCtx<'a> {
        OfflineCtx {
            seed: Some(seed),
            // Nothing listens here: every network call fails as if offline.
            node: "127.0.0.1:9".parse().unwrap(),
            dir,
            network: "practice",
            now_unix: now,
        }
    }

    fn temp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("xcr_offline_wallet_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    /// Puts an allowance straight into the payer's record, as if the network had accepted it.
    fn give_allowance(
        dir: &Path,
        seed: [u8; 32],
        amount: Amount,
        pay_until: u64,
    ) -> OfflineAllowanceTerms {
        let (terms, _) =
            sign_allowance_open(&seed, amount, pay_until, Amount::from_bits(10), [3; 16]);
        let me = xcr_sdk::pocket_keypair(&seed).address();
        let path = offline_book_path(dir, &me, "practice");
        let mut book = match OfflineBook::load(&path, &seed) {
            BookLoad::Loaded(b) => b,
            _ => OfflineBook::default(),
        };
        book.allowances.push(terms);
        book.save(&path, &seed, 1).unwrap();
        terms
    }

    #[test]
    fn recipients_offline_need_a_full_address() {
        let a = Address::from_bytes([0xab; 32]);
        let link = offline_receive_link(&a, Some(xcr(3)));
        assert_eq!(parse_offline_recipient(&link).unwrap(), (a, Some(xcr(3))));
        assert_eq!(
            parse_offline_recipient(&hex_encode(a.as_bytes()))
                .unwrap()
                .0,
            a
        );
        assert!(parse_offline_recipient("@maya").is_err());
        assert!(parse_offline_recipient(&a.short_hex()).is_err());
    }

    #[test]
    fn pay_offline_and_receive_offline_with_no_network() {
        let (payer_dir, shop_dir) = (temp("payer"), temp("shop"));
        let (payer, shop) = ([0x11; 32], [0x22; 32]);
        let now = 1_900_000_000;
        let terms = give_allowance(&payer_dir, payer, xcr(20), now + 86_400);
        let shop_addr = xcr_sdk::pocket_keypair(&shop).address();
        let link = offline_receive_link(&shop_addr, None);

        let mut pv = OfflineView::default();
        let pc = ctx(&payer_dir, payer, now);
        run(
            OfflineAction::MakePayment {
                to: link.clone(),
                amount: xcr(5),
            },
            &pc,
            &mut pv,
        )
        .unwrap();
        let first = pv.outgoing.clone().unwrap();
        assert!(
            first.qr_parts.len() > 1,
            "a hybrid-signed payment spans several QR codes"
        );
        assert_eq!(pv.allowances[0].left(), xcr(15));
        // The next payment takes the next slice.
        run(
            OfflineAction::MakePayment {
                to: link.clone(),
                amount: xcr(16),
            },
            &pc,
            &mut pv,
        )
        .unwrap_err();
        run(
            OfflineAction::MakePayment {
                to: link,
                amount: xcr(4),
            },
            &pc,
            &mut pv,
        )
        .unwrap();
        let second = OfflinePayment::from_text(&pv.outgoing.clone().unwrap().text).unwrap();
        assert_eq!((second.counter, second.slice_start), (2, xcr(5)));
        assert_eq!(second.allowance_id(), terms.id());

        // The shop's phone joins the QR parts and checks them, still with no network.
        let mut collector = xcr_sdk::text_parts::PartCollector::new();
        let mut joined = None;
        for p in first.qr_parts.iter().rev() {
            if let xcr_sdk::text_parts::PartProgress::Complete(t) = collector.add(p) {
                joined = Some(t);
            }
        }
        let mut sv = OfflineView::default();
        let sc = ctx(&shop_dir, shop, now + 30);
        run(
            OfflineAction::ReadIncoming {
                text: joined.unwrap(),
            },
            &sc,
            &mut sv,
        )
        .unwrap();
        let review = sv.incoming.clone().unwrap();
        assert_eq!((review.amount, review.verdict.clone()), (xcr(5), Ok(())));
        let msg = run(OfflineAction::AcceptIncoming, &sc, &mut sv).unwrap();
        assert!(msg.contains("next time either phone is online"), "{msg}");
        assert_eq!(sv.received.len(), 1);
        assert_eq!(sv.received[0].status, ReceivedStatus::Waiting);
        // Showing the same payment again is caught.
        run(
            OfflineAction::ReadIncoming {
                text: first.text.clone(),
            },
            &sc,
            &mut sv,
        )
        .unwrap();
        assert_eq!(
            sv.incoming.clone().unwrap().verdict,
            Err(OfflineRefusal::AlreadyReceived.message())
        );
        // So is the payer signing the same slice to this shop again, after restoring a backup.
        let replay =
            sign_offline_payment(&payer, &terms, 3, Amount::ZERO, xcr(2), &shop_addr, now).unwrap();
        run(
            OfflineAction::ReadIncoming {
                text: replay.to_text(),
            },
            &sc,
            &mut sv,
        )
        .unwrap();
        assert_eq!(
            sv.incoming.clone().unwrap().verdict,
            Err(OfflineRefusal::ConflictsWithEarlier.message())
        );
        // Above this phone's limit.
        run(
            OfflineAction::SetLimit {
                limit: Some(xcr(3)),
            },
            &sc,
            &mut sv,
        )
        .unwrap();
        run(
            OfflineAction::ReadIncoming {
                text: OfflinePayment::from_text(&pv.outgoing.unwrap().text)
                    .unwrap()
                    .to_text(),
            },
            &sc,
            &mut sv,
        )
        .unwrap();
        assert!(sv.incoming.unwrap().verdict.is_err());
        // Refresh with no network changes nothing and says so.
        let mut sv2 = OfflineView::default();
        run(OfflineAction::Refresh, &sc, &mut sv2).unwrap();
        assert!(!sv2.online);
        assert_eq!(sv2.received[0].status, ReceivedStatus::Waiting);
    }

    #[test]
    fn a_damaged_record_stops_offline_payments() {
        let dir = temp("damaged");
        let payer = [0x11; 32];
        give_allowance(&dir, payer, xcr(10), 1_900_100_000);
        let me = xcr_sdk::pocket_keypair(&payer).address();
        fs::write(offline_book_path(&dir, &me, "practice"), b"garbage").unwrap();
        let mut v = OfflineView::default();
        let c = ctx(&dir, payer, 1_900_000_000);
        let err = run(
            OfflineAction::MakePayment {
                to: hex_encode(&[0x22; 32]),
                amount: xcr(1),
            },
            &c,
            &mut v,
        )
        .unwrap_err();
        assert!(err.contains("can't be read"), "{err}");
        assert!(v.book_unreadable);
    }

    #[test]
    fn relay_codes_carry_a_complete_signed_payment() {
        let dir = temp("relay");
        let sender = [0x11; 32];
        let to = Address::from_bytes([0x44; 32]);
        let mut v = OfflineView::default();
        let c = ctx(&dir, sender, 1_900_000_000);
        run(
            OfflineAction::SignForRelay {
                to: hex_encode(to.as_bytes()),
                amount: xcr(2),
            },
            &c,
            &mut v,
        )
        .unwrap();
        let code = v.relay_code.clone().unwrap();
        assert!(code.text.starts_with(RELAY_PREFIX));
        assert!(code.sms_parts.iter().all(|p| p.len() <= 160));
        let r = read_relay_code(&code.text).unwrap();
        assert_eq!((r.to, r.amount, r.tx_id), (to, xcr(2), code.id));
        assert_eq!(v.outbox.len(), 1);
        assert_eq!(v.outbox[0].status, RelayStatus::Waiting);

        // Changing anything in transit makes it unusable.
        let mut bytes = b64url_decode(code.text.strip_prefix(RELAY_PREFIX).unwrap()).unwrap();
        let last = bytes.len() - 100;
        bytes[last] ^= 1;
        assert!(read_relay_code(&format!("{RELAY_PREFIX}{}", b64url_encode(&bytes))).is_err());
        let NodeRpcRequest::ParallelLanePay { mut amount, .. } = r.request.clone() else {
            panic!()
        };
        amount = amount.saturating_add(xcr(1));
        let mut changed = r.request.clone();
        if let NodeRpcRequest::ParallelLanePay { amount: a, .. } = &mut changed {
            *a = amount;
        }
        assert!(read_relay_code(&relay_code(&changed)).is_err());
        // Other requests are not passed on.
        assert!(read_relay_code(&relay_code(&NodeRpcRequest::ShutdownDaemon)).is_err());

        // The outbox survives a restart, and a second payment takes another lane.
        let mut v2 = OfflineView::default();
        run(
            OfflineAction::SignForRelay {
                to: hex_encode(to.as_bytes()),
                amount: xcr(1),
            },
            &c,
            &mut v2,
        )
        .unwrap();
        assert_eq!(v2.outbox.len(), 2);
        run(
            OfflineAction::MarkHandedOver {
                tx_id: code.id,
                via: "text message".into(),
            },
            &c,
            &mut v2,
        )
        .unwrap();
        assert!(v2.outbox.iter().any(|o| o.via == "text message"));
    }
}
