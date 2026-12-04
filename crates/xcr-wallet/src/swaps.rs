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

//! Cross-chain atomic swaps and P2P fiat escrow: the wallet-side logic every app shares.
//!
//! The desktop and mobile apps only draw these; everything that touches keys, files or the
//! network lives here, so both behave the same.
//!
//! **Cross-chain swaps.** A maker picks a secret, posts an offer locked to its hash, and each
//! side locks funds in an HTLC on its own chain. Revealing the secret to claim one side lets
//! the other side claim theirs. Secrets are written to disk (`sync_all`) *before* anything is
//! broadcast, so a crash mid-swap never strands funds, and the poller claims any incoming HTLC
//! whose hash matches a secret we hold.
//!
//! **P2P fiat.** A seller locks `trade + bond` in a 2-of-3 CredScript vault (buyer, seller,
//! community mediator). The buyer pays off-chain and co-signs the payout; the seller confirms
//! the money arrived and adds the second signature, which releases the XCR, returns the bond
//! and records a reputation endorsement for the buyer. In a dispute the mediator signs with
//! the honest party.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::node_rpc::rpc_call;
use xcr_crypto::{Keypair, PublicKey, Signature, SignatureScheme, domain_hash};
use xcr_net::{HtlcWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    AtomicSwapOffer, CredScript, CredWitnessItem, compute_claim_commitment, decode_hex_32,
    encode_witness_stack, generate_htlc_secret, hex_decode_array, hex_encode, random_salt16,
    script_vault_spend_digest, sign_endorsement_issue, sign_script_vault_lock,
    verify_htlc_preimage,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::{cli_htlc_lock_with_seed, cli_post_swap_offer_with_seed};

/// One RPC call against whichever node the app prefers. Reads take this so each app keeps its
/// own failover (the desktop prefers its local node, mobile rotates through public seeds).
pub type Rpc<'a> = dyn FnMut(&NodeRpcRequest) -> io::Result<NodeRpcResponse> + 'a;

/// Offers whose counter asset starts with this are P2P fiat offers, not cross-chain ones.
pub const FIAT_OFFER_PREFIX: &str = "FIAT:";
/// Endorsement schema recorded for a buyer after each completed fiat trade.
pub const P2P_REPUTATION_SCHEMA: &str = "P2P-TRADE-OK-V1";

/// Chains you can swap XCR with: `(code, plain name)`.
pub const EXTERNAL_RAILS: &[(&str, &str)] = &[
    ("BTC", "Bitcoin"),
    ("LN-BTC", "Bitcoin Lightning"),
    ("USDT-ERC20", "Tether USDT (Ethereum)"),
    ("USDC-BASE", "USD Coin (Base)"),
    ("ETH", "Ethereum"),
    ("LTC", "Litecoin"),
];

/// Ways to pay cash in a fiat trade: `(code, plain name)`.
pub const FIAT_RAILS: &[(&str, &str)] = &[
    ("AUD:PayID", "AUD · PayID / Osko"),
    ("USD:Zelle", "USD · Zelle"),
    ("EUR:SEPA", "EUR · SEPA Instant"),
    ("GBP:FasterPay", "GBP · Faster Payments"),
    ("USD:Revolut", "USD · Revolut"),
    ("MULTI:Wise", "Any currency · Wise"),
];

/// The shortest time an HTLC or swap offer may lock funds for.
pub const MIN_TIMELOCK_SECS: u64 = 900;
/// How long a posted offer stays on the board.
pub const OFFER_LIFETIME_SECS: u64 = 86_400;
/// Seller bond limits, as a percent of the trade.
pub const BOND_PCT_RANGE: (u64, u64) = (10, 50);

const SECRETS_FILE: &str = "atomic_swap_secrets.txt";
const ESCROWS_FILE: &str = "p2p_fiat_escrows.txt";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

// ---------------------------------------------------------------------------------------------
// Cross-chain swaps
// ---------------------------------------------------------------------------------------------

/// A swap secret we generated, saved before it was ever used.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSwapSecret {
    pub hashlock: Hash32,
    pub preimage: [u8; 32],
    pub created_unix: u64,
    pub label: String,
}

impl std::fmt::Debug for StoredSwapSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSwapSecret")
            .field("hashlock", &self.hashlock)
            .field("preimage", &"<redacted>")
            .field("created_unix", &self.created_unix)
            .field("label", &self.label)
            .finish()
    }
}

impl Drop for StoredSwapSecret {
    fn drop(&mut self) {
        self.preimage.fill(0);
        std::hint::black_box(&self.preimage);
    }
}

/// An HTLC on the Credits chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtlcView {
    pub escrow_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub hashlock: Hash32,
    pub expiry_unix: u64,
    /// `0 = open`, `1 = claimed (secret revealed)`, `2 = refunded`.
    pub status: u8,
    pub revealed_preimage: Option<[u8; 32]>,
}

impl HtlcView {
    pub const OPEN: u8 = 0;
    pub const CLAIMED: u8 = 1;
    pub const REFUNDED: u8 = 2;

    pub fn is_open(&self) -> bool {
        self.status == Self::OPEN
    }

    /// Open, ours, and past its expiry, so we can take the money back.
    pub fn refundable_by(&self, me: &Address, now_unix: u64) -> bool {
        self.is_open() && self.sender == *me && now_unix >= self.expiry_unix
    }
}

#[derive(Clone, Debug, Default)]
pub struct AtomicSwapSnapshot {
    pub offers: Vec<AtomicSwapOffer>,
    pub htlcs: Vec<HtlcView>,
    pub local_secrets: Vec<StoredSwapSecret>,
    pub btc_address_probe_status: String,
}

/// Appends `secret` to the secrets journal and flushes it to disk.
pub fn persist_swap_secret(app_dir: &Path, secret: &StoredSwapSecret) {
    let safe_label = secret.label.replace(['\n', '\r', '|'], " ");
    let line = format!(
        "{}|{}|{}|{}\n",
        secret.hashlock.to_hex(),
        hex_encode(&secret.preimage),
        secret.created_unix,
        safe_label
    );
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(app_dir.join(SECRETS_FILE)) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let _ = f.write_all(line.as_bytes());
        let _ = f.sync_all();
    }
}

/// Every saved secret whose preimage still matches its hash.
pub fn load_swap_secrets(app_dir: &Path) -> Vec<StoredSwapSecret> {
    let Ok(raw) = fs::read_to_string(app_dir.join(SECRETS_FILE)) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|ln| {
            let parts: Vec<&str> = ln.splitn(4, '|').collect();
            if parts.len() != 4 {
                return None;
            }
            let hl = Hash32(decode_hex_32(parts[0])?);
            let pre = decode_hex_32(parts[1])?;
            let ts = parts[2].parse::<u64>().ok()?;
            verify_htlc_preimage(&pre, &hl).then(|| StoredSwapSecret {
                hashlock: hl,
                preimage: pre,
                created_unix: ts,
                label: parts[3].to_owned(),
            })
        })
        .collect()
}

/// Makes a new swap secret and saves it before returning.
pub fn create_and_persist_swap_secret(
    app_dir: &Path,
    master_seed: &[u8; 32],
    label: &str,
) -> StoredSwapSecret {
    let ent = domain_hash(
        "XCR.SWAPS.SECRET.V1",
        &[
            master_seed,
            &xcr_crypto::os_random_32(),
            &std::process::id().to_le_bytes(),
            label.as_bytes(),
        ],
    )
    .0;
    let (preimage, hashlock) = generate_htlc_secret(&ent);
    let rec = StoredSwapSecret {
        hashlock,
        preimage,
        created_unix: now_secs(),
        label: label.to_owned(),
    };
    persist_swap_secret(app_dir, &rec);
    rec
}

/// Verifies raw offers and splits them into `(cross_chain, fiat)`.
pub fn partition_raw_swap_offers(
    offers: Vec<Vec<u8>>,
) -> (Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>) {
    offers
        .iter()
        .filter_map(|raw| AtomicSwapOffer::from_bytes(&crate::cli_chain(), raw))
        .partition(|off| !off.counter_asset.starts_with(FIAT_OFFER_PREFIX))
}

pub fn map_wire_htlcs(escrows: Vec<HtlcWireRecord>) -> Vec<HtlcView> {
    escrows
        .into_iter()
        .map(
            |(
                escrow_id,
                sender,
                recipient,
                amount,
                hashlock,
                expiry_unix,
                status,
                revealed_preimage,
            )| HtlcView {
                escrow_id,
                sender,
                recipient,
                amount,
                hashlock,
                expiry_unix,
                status,
                revealed_preimage,
            },
        )
        .collect()
}

/// Makes and saves a secret, then posts an offer to swap `xcr` for `counter_amount` of
/// `counter_asset`. Returns the secret even when the post fails, since it's already on disk.
#[allow(clippy::too_many_arguments)]
pub fn post_cross_chain_offer(
    app_dir: &Path,
    seed: &[u8; 32],
    xcr: Amount,
    counter_asset: &str,
    counter_amount: &str,
    timelock_secs: u64,
    node: SocketAddr,
) -> (StoredSwapSecret, io::Result<NodeRpcResponse>) {
    let secret =
        create_and_persist_swap_secret(app_dir, seed, &format!("{counter_asset}:{counter_amount}"));
    let res = cli_post_swap_offer_with_seed(
        seed,
        xcr,
        counter_asset,
        counter_amount,
        &secret.hashlock.to_hex(),
        timelock_secs.max(MIN_TIMELOCK_SECS),
        now_secs().saturating_add(OFFER_LIFETIME_SECS),
        node,
    )
    .map(|(_, resp)| resp);
    (secret, res)
}

/// Locks `xcr` in an HTLC to `recipient` that they can claim with the secret behind
/// `hashlock`, or that we can refund after `timelock_secs`.
pub fn lock_htlc(
    seed: &[u8; 32],
    recipient: &str,
    xcr: Amount,
    hashlock: Hash32,
    timelock_secs: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let expiry = now_secs().saturating_add(timelock_secs.max(MIN_TIMELOCK_SECS));
    cli_htlc_lock_with_seed(
        seed,
        recipient.trim(),
        xcr,
        &hashlock.to_hex(),
        expiry,
        random_salt16("XCR.SWAPS.HTLC_LOCK.V1"),
        node,
    )
}

/// Claims an HTLC with a secret.
pub fn claim_htlc(
    escrow_id: Hash32,
    preimage: [u8; 32],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node,
        &NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        },
        Duration::from_secs(3),
    )
}

/// Takes back an expired HTLC we locked.
pub fn refund_htlc(escrow_id: Hash32, node: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node,
        &NodeRpcRequest::RefundHtlc { escrow_id },
        Duration::from_secs(3),
    )
}

/// Open HTLCs paying `me` that one of our saved secrets unlocks, with that secret.
pub fn claimable_htlcs<'a>(
    htlcs: &'a [HtlcView],
    me: &Address,
    secrets: &[StoredSwapSecret],
) -> Vec<(&'a HtlcView, [u8; 32])> {
    htlcs
        .iter()
        .filter(|h| h.is_open() && h.recipient == *me)
        .filter_map(|h| {
            secrets
                .iter()
                .find(|s| s.hashlock == h.hashlock)
                .map(|s| (h, s.preimage))
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// P2P fiat escrow
// ---------------------------------------------------------------------------------------------

/// The default dispute mediator's key. Each trade records the mediator it was made with.
pub fn default_community_mediator_pubkey() -> PublicKey {
    let med_seed = domain_hash(
        "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1",
        &[b"xcr-mainnet-2027-bisq-mediator-council"],
    )
    .0;
    Keypair::from_seed(SignatureScheme::PocketSchnorr25519, med_seed).public_key()
}

/// A 2-of-3 fiat escrow this wallet is part of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalFiatEscrow {
    pub vault_id: Hash32,
    pub script_uri: String,
    pub seller_address: Address,
    pub buyer_address: Address,
    pub buyer_pubkey: PublicKey,
    pub seller_pubkey: PublicKey,
    pub mediator_pubkey: PublicKey,
    pub trade_xcr: Amount,
    pub seller_bond_xcr: Amount,
    pub fiat_label: String,
    pub buyer_cosig_hex: String,
    pub settled: bool,
}

/// Where a fiat trade stands, from one side's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiatStep {
    /// Buyer: send the cash, then confirm.
    BuyerPays,
    /// Buyer: confirmed; waiting for the seller to release.
    BuyerWaits,
    /// Seller: waiting for the buyer to pay and confirm.
    SellerWaits,
    /// Seller: the buyer says they've paid; check, then release.
    SellerReleases,
    Done,
}

impl LocalFiatEscrow {
    pub fn total_locked(&self) -> Amount {
        self.trade_xcr.saturating_add(self.seller_bond_xcr)
    }

    /// The happy-path payout both sides sign: the trade to the buyer, the bond back to the
    /// seller.
    pub fn canonical_happy_payouts(&self) -> Vec<(Address, Amount)> {
        if self.seller_bond_xcr.is_zero() {
            vec![(self.buyer_address, self.trade_xcr)]
        } else {
            vec![
                (self.buyer_address, self.trade_xcr),
                (self.seller_address, self.seller_bond_xcr),
            ]
        }
    }

    pub fn step_for(&self, me: &Address) -> FiatStep {
        if self.settled {
            FiatStep::Done
        } else if *me == self.buyer_address {
            if self.buyer_cosig_hex.is_empty() {
                FiatStep::BuyerPays
            } else {
                FiatStep::BuyerWaits
            }
        } else if self.buyer_cosig_hex.is_empty() {
            FiatStep::SellerWaits
        } else {
            FiatStep::SellerReleases
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct P2pFiatSnapshot {
    pub fiat_offers: Vec<AtomicSwapOffer>,
    pub escrows: Vec<LocalFiatEscrow>,
    pub my_completed_trades: u32,
    pub network_trade_endorsements: Vec<(Address, u32)>,
}

impl P2pFiatSnapshot {
    pub fn reputation_for(&self, addr: &Address) -> u32 {
        self.network_trade_endorsements
            .iter()
            .find(|(a, _)| a == addr)
            .map_or(0, |(_, c)| *c)
    }

    /// The largest trade, in whole XCR, a wallet with this many completed trades may make.
    pub fn max_trade_limit_xcr(&self) -> u64 {
        trade_limit_xcr(self.my_completed_trades)
    }
}

/// New traders start small and earn higher limits: 250 XCR, then 2,500, then 50,000.
pub fn trade_limit_xcr(completed_trades: u32) -> u64 {
    match completed_trades {
        0..=1 => 250,
        2..=4 => 2_500,
        _ => 50_000,
    }
}

/// The seller's bond for a trade, with `pct` clamped to [`BOND_PCT_RANGE`].
pub fn seller_bond(trade: Amount, pct: u64) -> Amount {
    let pct = pct.clamp(BOND_PCT_RANGE.0, BOND_PCT_RANGE.1);
    Amount::from_bits(((u128::from(trade.bits()) * u128::from(pct)) / 100) as u64)
}

/// What locking a trade takes from the seller's balance: trade, bond and fee.
pub fn fiat_lock_total(trade: Amount, bond: Amount) -> Amount {
    trade.saturating_add(bond).saturating_add(fee())
}

pub fn encode_pubkey_hex66(pk: &PublicKey) -> String {
    format!("{:02x}{}", pk.scheme as u8, pk.merkle_root.to_hex())
}

pub fn decode_pubkey_hex66(s: &str) -> Option<PublicKey> {
    let raw = hex_decode_array::<33>(s.trim())?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    let root: [u8; 32] = raw[1..33].try_into().ok()?;
    Some(PublicKey {
        scheme,
        merkle_root: Hash32(root),
    })
}

/// A co-signature: 65 bytes for Schnorr keys, up to 5,359 for hybrid keys.
pub fn decode_sig65_hex(s: &str) -> Option<Vec<u8>> {
    xcr_sdk::hex_decode(s.trim())
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
}

/// This wallet's public key as the 66-character hex a seller asks a buyer for.
pub fn my_trade_pubkey_hex(seed: &[u8; 32]) -> String {
    encode_pubkey_hex66(&xcr_sdk::pocket_keypair(seed).public_key())
}

/// The `xcrfiat1_…` ticket the seller sends the buyer: everything needed to check the vault
/// and co-sign its release.
pub fn encode_fiat_escrow_ticket(esc: &LocalFiatEscrow) -> String {
    format!(
        "xcrfiat1_{}|{}|{}|{}|{}|{}|{}|{}",
        esc.vault_id.to_hex(),
        esc.script_uri,
        encode_pubkey_hex66(&esc.buyer_pubkey),
        encode_pubkey_hex66(&esc.seller_pubkey),
        encode_pubkey_hex66(&esc.mediator_pubkey),
        esc.trade_xcr.bits(),
        esc.seller_bond_xcr.bits(),
        esc.fiat_label.replace('|', " ")
    )
}

/// Parses a ticket, rejecting it unless its script is exactly the 2-of-3 escrow of the keys
/// it names.
pub fn decode_fiat_escrow_ticket(ticket: &str) -> Option<LocalFiatEscrow> {
    let body = ticket.trim().strip_prefix("xcrfiat1_")?;
    let parts: Vec<&str> = body.splitn(8, '|').collect();
    if parts.len() != 8 {
        return None;
    }
    let vault_id = Hash32(decode_hex_32(parts[0])?);
    let script = CredScript::from_uri(parts[1])?;
    let buyer_pubkey = decode_pubkey_hex66(parts[2])?;
    let seller_pubkey = decode_pubkey_hex66(parts[3])?;
    let mediator_pubkey = decode_pubkey_hex66(parts[4])?;
    let trade_bits = parts[5].parse::<u64>().ok()?;
    let bond_bits = parts[6].parse::<u64>().ok()?;
    let expected = CredScript::two_of_three_escrow(buyer_pubkey, seller_pubkey, mediator_pubkey);
    if script.script_hash() != expected.script_hash() {
        return None;
    }
    Some(LocalFiatEscrow {
        vault_id,
        script_uri: parts[1].to_owned(),
        seller_address: seller_pubkey.to_address(),
        buyer_address: buyer_pubkey.to_address(),
        buyer_pubkey,
        seller_pubkey,
        mediator_pubkey,
        trade_xcr: Amount::from_bits(trade_bits),
        seller_bond_xcr: Amount::from_bits(bond_bits),
        fiat_label: parts[7].to_owned(),
        buyer_cosig_hex: String::new(),
        settled: false,
    })
}

pub fn save_fiat_escrows(app_dir: &Path, escrows: &[LocalFiatEscrow]) {
    let out: String = escrows
        .iter()
        .map(|e| {
            format!(
                "{}\t{}\t{}\n",
                encode_fiat_escrow_ticket(e),
                e.buyer_cosig_hex,
                u8::from(e.settled)
            )
        })
        .collect();
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(app_dir.join(ESCROWS_FILE))
    {
        let _ = f.write_all(out.as_bytes());
        let _ = f.sync_all();
    }
}

pub fn load_fiat_escrows(app_dir: &Path) -> Vec<LocalFiatEscrow> {
    let Ok(raw) = fs::read_to_string(app_dir.join(ESCROWS_FILE)) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|ln| {
            let cols: Vec<&str> = ln.splitn(3, '\t').collect();
            if cols.len() != 3 {
                return None;
            }
            let mut esc = decode_fiat_escrow_ticket(cols[0])?;
            esc.buyer_cosig_hex = cols[1].to_owned();
            esc.settled = cols[2] == "1";
            Some(esc)
        })
        .collect()
}

/// Posts a fiat offer: sell `xcr` for `fiat_amount` over `rail` (a [`FIAT_RAILS`] code).
pub fn post_fiat_offer(
    seed: &[u8; 32],
    xcr: Amount,
    rail: &str,
    fiat_amount: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let now = now_secs();
    let tag = domain_hash(
        "XCR.SWAPS.FIAT_OFFER_TAG.V1",
        &[seed, &now.to_le_bytes(), rail.as_bytes()],
    );
    cli_post_swap_offer_with_seed(
        seed,
        xcr,
        rail,
        fiat_amount,
        &tag.to_hex(),
        OFFER_LIFETIME_SECS,
        now.saturating_add(OFFER_LIFETIME_SECS),
        node,
    )
    .map(|(_, resp)| resp)
}

/// Seller: locks `trade_xcr + seller_bond_xcr` in a 2-of-3 escrow with the buyer and the
/// community mediator (only allowed on Testnet/Devnet; Mainnet requires an explicit Hybrid
/// mediator public key via [`lock_fiat_escrow_with_mediator`]).
pub fn lock_fiat_escrow(
    seller_seed: &[u8; 32],
    buyer_pubkey: PublicKey,
    trade_xcr: Amount,
    seller_bond_xcr: Amount,
    fiat_label: &str,
    node: SocketAddr,
) -> io::Result<(LocalFiatEscrow, NodeRpcResponse)> {
    lock_fiat_escrow_with_mediator(
        seller_seed,
        buyer_pubkey,
        None,
        trade_xcr,
        seller_bond_xcr,
        fiat_label,
        node,
    )
}

/// Seller: locks `trade_xcr + seller_bond_xcr` in a 2-of-3 escrow with `buyer_pubkey` and
/// `custom_mediator_pubkey` (falling back to [`default_community_mediator_pubkey`] only on
/// non-Mainnet networks).
pub fn lock_fiat_escrow_with_mediator(
    seller_seed: &[u8; 32],
    buyer_pubkey: PublicKey,
    custom_mediator_pubkey: Option<PublicKey>,
    trade_xcr: Amount,
    seller_bond_xcr: Amount,
    fiat_label: &str,
    node: SocketAddr,
) -> io::Result<(LocalFiatEscrow, NodeRpcResponse)> {
    let seller_pubkey = xcr_sdk::pocket_keypair(seller_seed).public_key();
    let demo_med = default_community_mediator_pubkey();
    let mediator_pubkey = custom_mediator_pubkey.unwrap_or(demo_med);
    if crate::cli_network() == xcr_consensus::NetworkProfile::Mainnet
        && (mediator_pubkey == demo_med || !mediator_pubkey.scheme.is_quantum_safe_account())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Mainnet P2P fiat escrow requires an explicit Hybrid post-quantum mediator public key (the Testnet demo mediator is disabled on Mainnet)",
        ));
    }
    let script = CredScript::two_of_three_escrow(buyer_pubkey, seller_pubkey, mediator_pubkey);
    let total = trade_xcr
        .checked_add(seller_bond_xcr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "escrow amount overflow"))?;
    let salt = random_salt16("XCR.SWAPS.FIAT_ESCROW_LOCK.V1");
    let (depositor, depositor_pubkey, vault_id, sig65) = sign_script_vault_lock(
        &crate::cli_chain(),
        seller_seed,
        &script.script_hash(),
        total,
        fee(),
        salt,
    );
    let resp = rpc_call(
        node,
        &NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash: script.script_hash(),
            amount: total,
            fee: fee(),
            salt,
            sig65,
        },
        Duration::from_secs(3),
    )?;
    let escrow = LocalFiatEscrow {
        vault_id,
        script_uri: script.to_uri(),
        seller_address: depositor,
        buyer_address: buyer_pubkey.to_address(),
        buyer_pubkey,
        seller_pubkey,
        mediator_pubkey,
        trade_xcr,
        seller_bond_xcr,
        fiat_label: fiat_label.to_owned(),
        buyer_cosig_hex: String::new(),
        settled: false,
    };
    Ok((escrow, resp))
}

/// Buyer: after paying the cash, signs the happy-path payout and returns the signature to
/// send to the seller.
pub fn buyer_sign_fiat_sent(
    buyer_seed: &[u8; 32],
    escrow: &LocalFiatEscrow,
) -> Result<String, &'static str> {
    let mut kp = xcr_sdk::pocket_keypair(buyer_seed);
    if kp.public_key() != escrow.buyer_pubkey {
        return Err("This wallet isn't the buyer in this trade.");
    }
    let digest = script_vault_spend_digest(
        &crate::cli_chain(),
        &escrow.vault_id,
        &escrow.canonical_happy_payouts(),
    );
    Ok(hex_encode(&xcr_sdk::sign_self_contained(
        &mut kp,
        digest.as_bytes(),
    )))
}

/// Seller: checks the buyer's signature, adds ours, releases the vault and records a
/// reputation endorsement for the buyer.
pub fn seller_release_fiat_escrow(
    seller_seed: &[u8; 32],
    escrow: &LocalFiatEscrow,
    buyer_cosig_hex: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    let buyer_sig = decode_sig65_hex(buyer_cosig_hex)
        .ok_or_else(|| invalid("That isn't a valid buyer signature."))?;
    let payouts = escrow.canonical_happy_payouts();
    let digest = script_vault_spend_digest(&crate::cli_chain(), &escrow.vault_id, &payouts);
    let b_sig = Signature::from_bytes(&buyer_sig)
        .ok_or_else(|| invalid("That isn't a valid buyer signature."))?;
    if !escrow.buyer_pubkey.verify(digest.as_bytes(), &b_sig) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The buyer's signature doesn't match this trade.",
        ));
    }
    let mut seller_kp = xcr_sdk::pocket_keypair(seller_seed);
    if seller_kp.public_key() != escrow.seller_pubkey {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "This wallet isn't the seller in this trade.",
        ));
    }
    let seller_sig = xcr_sdk::sign_self_contained(&mut seller_kp, digest.as_bytes());
    let script = CredScript::from_uri(&escrow.script_uri)
        .ok_or_else(|| io::Error::other("invalid script_uri"))?;
    let witness = vec![CredWitnessItem::ThresholdSigs(vec![
        (0, buyer_sig),
        (1, seller_sig),
    ])];
    let spend = rpc_call(
        node,
        &NodeRpcRequest::SpendScriptVault {
            vault_id: escrow.vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&witness),
            payouts,
        },
        Duration::from_secs(3),
    )?;

    if let NodeRpcResponse::ContractReceipt { accepted: true, .. } = &spend {
        let salt = random_salt16("XCR.SWAPS.P2P_REP_ENDORSE.V1");
        let claim = compute_claim_commitment(&escrow.vault_id.to_hex(), &salt);
        let exp = now_secs() + 86_400 * 365 * 5;
        if let Ok((endorser, endorser_pubkey, endorsement_id, sig65)) = sign_endorsement_issue(
            &crate::cli_chain(),
            seller_seed,
            &escrow.buyer_address,
            P2P_REPUTATION_SCHEMA,
            claim,
            exp,
            fee(),
            salt,
        ) {
            let _ = rpc_call(
                node,
                &NodeRpcRequest::IssueOrRevokeEndorsement {
                    is_revoke: false,
                    tx_id: endorsement_id,
                    endorsement_id,
                    endorser,
                    endorser_pubkey,
                    subject: escrow.buyer_address,
                    schema: String::from(P2P_REPUTATION_SCHEMA),
                    claim_commitment: claim,
                    expiry_unix: exp,
                    fee: fee(),
                    salt,
                    sig65,
                },
                Duration::from_secs(2),
            );
        }
    }
    Ok(spend)
}

/// Completed-trade counts: `(mine, everyone's)`.
pub fn extract_p2p_reputation_from_response(
    owner: Address,
    resp: NodeRpcResponse,
) -> Option<(u32, Vec<(Address, u32)>)> {
    let NodeRpcResponse::LaneAndDeedSnapshot { endorsements, .. } = resp else {
        return None;
    };
    let mut counts: BTreeMap<Address, u32> = BTreeMap::new();
    for (_id, _endorser, subject, schema, _commit, _exp, revoked) in endorsements {
        if !revoked && schema == P2P_REPUTATION_SCHEMA {
            *counts.entry(subject).or_insert(0) += 1;
        }
    }
    let mine = counts.get(&owner).copied().unwrap_or(0);
    Some((mine, counts.into_iter().collect()))
}

// ---------------------------------------------------------------------------------------------
// The board: one poll for both
// ---------------------------------------------------------------------------------------------

/// One poll of everything the swap and fiat screens show. Each part is `None` when its call
/// failed, so a flaky link keeps the last good data instead of blanking it.
#[derive(Default)]
pub struct SwapBoard {
    pub offers: Option<(Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>)>,
    pub htlcs: Option<Vec<HtlcView>>,
    pub reputation: Option<(u32, Vec<(Address, u32)>)>,
}

impl SwapBoard {
    pub fn fetch(owner: Address, rpc: &mut Rpc<'_>) -> Self {
        let offers = match rpc(&NodeRpcRequest::GetSwapOffers) {
            Ok(NodeRpcResponse::SwapOfferList { offers }) => {
                Some(partition_raw_swap_offers(offers))
            }
            _ => None,
        };
        let htlcs = match rpc(&NodeRpcRequest::GetHtlcs) {
            Ok(NodeRpcResponse::HtlcList { escrows }) => Some(map_wire_htlcs(escrows)),
            _ => None,
        };
        let reputation = rpc(&NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: None,
            lane_id: 1,
        })
        .ok()
        .and_then(|r| extract_p2p_reputation_from_response(owner, r));
        Self {
            offers,
            htlcs,
            reputation,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.offers.is_none() && self.htlcs.is_none() && self.reputation.is_none()
    }

    /// Writes what came back into the two snapshots.
    pub fn apply(self, swaps: &mut AtomicSwapSnapshot, fiat: &mut P2pFiatSnapshot) {
        if let Some((crypto, cash)) = self.offers {
            swaps.offers = crypto;
            fiat.fiat_offers = cash;
        }
        if let Some(h) = self.htlcs {
            swaps.htlcs = h;
        }
        if let Some((mine, all)) = self.reputation {
            fiat.my_completed_trades = mine;
            fiat.network_trade_endorsements = all;
        }
    }
}

#[cfg(test)]
mod tests {
    use xcr_sdk::CredEvalContext;

    use super::*;

    fn escrow(buyer: &Keypair, seller: &Keypair) -> LocalFiatEscrow {
        let med = default_community_mediator_pubkey();
        let script = CredScript::two_of_three_escrow(buyer.public_key(), seller.public_key(), med);
        LocalFiatEscrow {
            vault_id: Hash32([0x77; 32]),
            script_uri: script.to_uri(),
            seller_address: seller.address(),
            buyer_address: buyer.address(),
            buyer_pubkey: buyer.public_key(),
            seller_pubkey: seller.public_key(),
            mediator_pubkey: med,
            trade_xcr: Amount::from_credits(100).unwrap(),
            seller_bond_xcr: Amount::from_credits(15).unwrap(),
            fiat_label: String::from("AUD:PayID #1"),
            buyer_cosig_hex: String::new(),
            settled: false,
        }
    }

    #[test]
    fn two_of_three_escrow_enforces_exact_payouts_and_mediation() {
        let mut buyer_kp = xcr_sdk::pocket_keypair(&[0x11; 32]);
        let mut seller_kp = xcr_sdk::pocket_keypair(&[0x22; 32]);
        let med_seed = domain_hash(
            "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1",
            &[b"xcr-mainnet-2027-bisq-mediator-council"],
        )
        .0;
        let mut med_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, med_seed);
        let esc = escrow(&buyer_kp, &seller_kp);
        let script = CredScript::from_uri(&esc.script_uri).unwrap();

        let decoded = decode_fiat_escrow_ticket(&encode_fiat_escrow_ticket(&esc)).unwrap();
        assert_eq!(decoded.vault_id, esc.vault_id);
        assert_eq!(decoded.total_locked(), Amount::from_credits(115).unwrap());

        // The seller alone can't pay themselves.
        let rug = vec![(esc.seller_address, esc.total_locked())];
        let rug_digest = script_vault_spend_digest(&crate::cli_chain(), &esc.vault_id, &rug);
        let s_rug = xcr_sdk::sign_self_contained(&mut seller_kp, rug_digest.as_bytes());
        assert!(!script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(1, s_rug)])],
            &CredEvalContext {
                spend_digest: rug_digest,
                now_unix: 1_800_000_000,
                primary_recipient: esc.seller_address,
            }
        ));

        // Buyer + seller release the trade and return the bond.
        let b_sig = decode_sig65_hex(&buyer_sign_fiat_sent(&[0x11; 32], &esc).unwrap()).unwrap();
        let happy_digest = script_vault_spend_digest(
            &crate::cli_chain(),
            &esc.vault_id,
            &esc.canonical_happy_payouts(),
        );
        let s_sig = xcr_sdk::sign_self_contained(&mut seller_kp, happy_digest.as_bytes());
        assert!(script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(0, b_sig), (1, s_sig)])],
            &CredEvalContext {
                spend_digest: happy_digest,
                now_unix: 1_800_000_000,
                primary_recipient: esc.buyer_address,
            }
        ));

        // Buyer + mediator award everything, bond included, to the buyer.
        let disp = vec![(esc.buyer_address, esc.total_locked())];
        let disp_digest = script_vault_spend_digest(&crate::cli_chain(), &esc.vault_id, &disp);
        let b = xcr_sdk::sign_self_contained(&mut buyer_kp, disp_digest.as_bytes());
        let m = xcr_sdk::sign_self_contained(&mut med_kp, disp_digest.as_bytes());
        assert!(script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(0, b), (2, m)])],
            &CredEvalContext {
                spend_digest: disp_digest,
                now_unix: 1_800_000_000,
                primary_recipient: esc.buyer_address,
            }
        ));
    }

    #[test]
    fn a_ticket_with_a_swapped_script_is_rejected() {
        let buyer = xcr_sdk::pocket_keypair(&[0x11; 32]);
        let seller = xcr_sdk::pocket_keypair(&[0x22; 32]);
        let mut esc = escrow(&buyer, &seller);
        // A script where the seller is also the "mediator" would let them release alone.
        esc.script_uri = CredScript::two_of_three_escrow(
            buyer.public_key(),
            seller.public_key(),
            seller.public_key(),
        )
        .to_uri();
        assert!(decode_fiat_escrow_ticket(&encode_fiat_escrow_ticket(&esc)).is_none());
    }

    #[test]
    fn only_the_buyer_can_co_sign() {
        let buyer = xcr_sdk::pocket_keypair(&[0x11; 32]);
        let seller = xcr_sdk::pocket_keypair(&[0x22; 32]);
        let esc = escrow(&buyer, &seller);
        assert!(buyer_sign_fiat_sent(&[0x22; 32], &esc).is_err());
    }

    #[test]
    fn steps_follow_the_trade() {
        let buyer = xcr_sdk::pocket_keypair(&[0x11; 32]);
        let seller = xcr_sdk::pocket_keypair(&[0x22; 32]);
        let mut esc = escrow(&buyer, &seller);
        assert_eq!(esc.step_for(&buyer.address()), FiatStep::BuyerPays);
        assert_eq!(esc.step_for(&seller.address()), FiatStep::SellerWaits);
        esc.buyer_cosig_hex = buyer_sign_fiat_sent(&[0x11; 32], &esc).unwrap();
        assert_eq!(esc.step_for(&buyer.address()), FiatStep::BuyerWaits);
        assert_eq!(esc.step_for(&seller.address()), FiatStep::SellerReleases);
        esc.settled = true;
        assert_eq!(esc.step_for(&seller.address()), FiatStep::Done);
    }

    #[test]
    fn bond_and_limits() {
        let t = Amount::from_credits(100).unwrap();
        assert_eq!(seller_bond(t, 15), Amount::from_credits(15).unwrap());
        assert_eq!(seller_bond(t, 1), Amount::from_credits(10).unwrap());
        assert_eq!(seller_bond(t, 90), Amount::from_credits(50).unwrap());
        assert_eq!(trade_limit_xcr(0), 250);
        assert_eq!(trade_limit_xcr(3), 2_500);
        assert_eq!(trade_limit_xcr(9), 50_000);
    }

    #[test]
    fn secrets_and_escrows_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("xcr-swaps-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let s = create_and_persist_swap_secret(&dir, &[9; 32], "BTC:0.01");
        assert!(verify_htlc_preimage(&s.preimage, &s.hashlock));
        assert_eq!(load_swap_secrets(&dir), vec![s.clone()]);

        let me = Address([1; 32]);
        let h = HtlcView {
            escrow_id: Hash32([2; 32]),
            sender: Address([3; 32]),
            recipient: me,
            amount: Amount::from_credits(5).unwrap(),
            hashlock: s.hashlock,
            expiry_unix: 10,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        };
        let found = claimable_htlcs(std::slice::from_ref(&h), &me, std::slice::from_ref(&s));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, s.preimage);
        assert!(claimable_htlcs(&[h], &Address([4; 32]), &[s]).is_empty());

        let buyer = xcr_sdk::pocket_keypair(&[0x11; 32]);
        let seller = xcr_sdk::pocket_keypair(&[0x22; 32]);
        let mut esc = escrow(&buyer, &seller);
        esc.buyer_cosig_hex = String::from("abcd");
        esc.settled = true;
        save_fiat_escrows(&dir, std::slice::from_ref(&esc));
        assert_eq!(load_fiat_escrows(&dir), vec![esc]);
        let _ = fs::remove_dir_all(&dir);
    }
}
