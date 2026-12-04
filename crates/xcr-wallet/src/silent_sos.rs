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

//! Silent guardian SOS, wallet side (`xcr_sdk::silent_sos` has the formats and the rules).
//!
//! **Owner, in calm times, with the real wallet open**: [`decoy_seed_for_setup`] turns the
//! wallet password and the duress PIN into the decoy's seed; [`enrol_guardian`] adds a guardian
//! to the kit and returns the pack to hand them; [`send_drill`] checks they can hear.
//!
//! **Owner, under the duress PIN**: nothing is called. Every request this crate sends to a node
//! goes through one function (`node_rpc::rpc_call`), which shows it to [`observe`]. A program
//! tells this module which wallet it has opened ([`arm`]; `load_wallet_seed` does it for the
//! command line). If that wallet's seed opens the kit beside it, which only the decoy's does,
//! then any accepted request in [`SOS_COVERED_REQUESTS`] sends one small private payment to
//! each guardian, by the same function every private payment uses, with the SOS as its note.
//! Nothing is printed, returned, logged or written.
//!
//! What can't be covered: anything signed and handed over without a request to a node (a
//! check, a pre-signed or cold-signed transfer, an offline payment, a payment-channel voucher,
//! a multisig signature). The request that sets such a thing up, where there is one (opening an
//! offline allowance or a channel), is covered; broadcasting one from this wallet is too.
//!
//! The payments are made by the **courier** account ([`xcr_sdk::silent_sos::sos_courier_seed`]),
//! which [`fund_courier`] fills from the real wallet, so the decoy's balance doesn't move. Only
//! if the courier has run dry are they paid from the decoy's own pocket: an alarm that shows
//! in the balance is better than none.
//!
//! **Guardian**: [`add_ward`] takes in a pack; [`watch`] reads the notes of the payments this
//! wallet has received, and cancels the withdrawal a genuine SOS names.
//!
//! # Files
//!
//! - `<wallet>.sos`: the owner's kit, always [`xcr_sdk::SOS_KIT_FILE_LEN`] bytes, sealed with
//!   the decoy's seed. A wallet with no guardians gets a file of random bytes of the same size
//!   the first time it is opened ([`arm`], [`ensure_cover`]), so the file is there
//!   either way and reads as random bytes either way. It is written at enrolment and never when
//!   an SOS is sent.
//! - `<wallet>.sosguard`: the guardian's book, sealed with the guardian's seed.

use std::cell::Cell;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    StealthMetaAddress, StealthOutput, open_legacy_stealth_memo_v1, open_stealth_memo, os_random_32,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, VaultCancelWire};
use xcr_sdk::silent_sos::{
    AlertState, GuardianBook, GuardianPack, SosAlert, SosGuardian, SosKit, SosMessage, SosReason,
    SosVerdict, Ward, sos_courier_seed,
};
use xcr_sdk::{
    EncryptedActivityLog, SOS_KIT_FILE_LEN, is_paired_wallet_bytes, open_paired_wallet,
    sos_cover_bytes,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::stealth::cli_scan_and_claim_stealth_v2_with_seed;
use crate::transfers::send_bulletproof_payment_with_memo_inner;
use crate::vault_and_legacy_cli::fetch_vault_state;
use crate::wallet_file::{cli_keys_seed, cli_sidecar_path};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// What the payment that carries an SOS moves: one chip (0.01 XCR), an everyday sum. The
/// guardian keeps it. (Anything not above the 10-bit claim fee could never be claimed.)
pub const SOS_CARRIER_AMOUNT: Amount = Amount::from_bits(xcr_types::BITS_PER_CHIP);

/// What [`fund_courier`] puts in the courier unless told otherwise: 0.30 XCR, enough for
/// about 29 SOS payments.
pub const SOS_COURIER_FLOAT: Amount = Amount::from_bits(30 * xcr_types::BITS_PER_CHIP);

/// A guardian cancels at once when this little of the cooling time is left, whatever delay
/// they asked for.
pub const SOS_LAST_CHANCE_SECS: u64 = 3_600;

/// The one answer to every setup request that can't go ahead, whatever the reason: no decoy,
/// wrong PIN, or a wallet that is itself the decoy. They must not be told apart.
pub const SOS_SETUP_REFUSED: &str =
    "That password and duress PIN don't open a wallet and its decoy on this device.";

/// The fee of the payment that carries an SOS: the ordinary private-payment fee.
pub fn sos_carrier_fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where a wallet's SOS kit is kept on this run's network: beside the wallet file.
pub fn sos_kit_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "sos")
}

/// Where a guardian's book is kept on this run's network: beside the wallet file.
pub fn sos_guard_book_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "sosguard")
}

fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    xcr_durable_fs::write_synced(&tmp, bytes)?;
    xcr_durable_fs::rename_durably(&tmp, path)
}

// ---------------------------------------------------------------------------------------------
// Owner: the kit
// ---------------------------------------------------------------------------------------------

/// Makes sure a kit-sized file is at `kit_path`: random bytes if there is none (or something of
/// the wrong size). Never touches a file that is already there, so it never changes a date.
pub fn ensure_cover(kit_path: &Path) {
    let present = fs::metadata(kit_path).is_ok_and(|m| m.len() == SOS_KIT_FILE_LEN as u64);
    if !present {
        let _ = write_atomically(kit_path, &sos_cover_bytes());
    }
}

/// The kit at `kit_path`, if `seed` opens it. `None` for anything else.
fn open_kit(kit_path: &Path, seed: &[u8; 32]) -> Option<SosKit> {
    SosKit::open(&fs::read(kit_path).ok()?, seed)
}

fn save_kit(kit_path: &Path, decoy_seed: &[u8; 32], kit: &SosKit) -> Result<(), String> {
    write_atomically(kit_path, &kit.seal(decoy_seed, os_random_32()))
        .map_err(|e| format!("Couldn't save: {e}"))
}

/// The decoy's seed on this run's network, for setting up SOS from the real wallet. `password`
/// must open the real wallet and `pin` its decoy, in the same file. Every failure reads
/// [`SOS_SETUP_REFUSED`], so a wallet opened with the duress PIN answers exactly as a wallet
/// with no decoy does.
pub fn decoy_seed_for_setup(
    wallet_path: &Path,
    password: Option<&str>,
    pin: &str,
) -> Result<[u8; 32], String> {
    let refused = || SOS_SETUP_REFUSED.to_owned();
    let raw = fs::read(wallet_path).map_err(|_| refused())?;
    let password = password.filter(|p| !p.is_empty()).ok_or_else(refused)?;
    if !is_paired_wallet_bytes(&raw) || pin.is_empty() {
        return Err(refused());
    }
    let mine = open_paired_wallet(&raw, password).map_err(|_| refused())?;
    let decoy = open_paired_wallet(&raw, pin).map_err(|_| refused())?;
    if mine.role != xcr_sdk::SlotRole::Guarded || !decoy.role.is_decoy() {
        return Err(refused());
    }
    Ok(cli_keys_seed(decoy.seed.as_bytes()))
}

/// What enrolling a guardian gives back.
#[derive(Clone, Debug)]
pub struct Enrolment {
    pub guardian: SosGuardian,
    /// The vault the guardian can now cancel withdrawals of: the decoy's.
    pub vault_owner: Address,
    /// The pack to give the guardian, sealed to their private address.
    pub pack_code: String,
}

/// Enrols a guardian: signs `tickets` cancellations for the decoy vault's withdrawal numbers
/// `first_ticket` onward, remembers the guardian in the kit, and returns their pack.
#[allow(clippy::too_many_arguments)]
pub fn enrol_guardian(
    kit_path: &Path,
    decoy_seed: &[u8; 32],
    guardian_meta: &StealthMetaAddress,
    label: &str,
    owner_label: &str,
    first_ticket: u64,
    tickets: u16,
    now_unix: u64,
) -> Result<Enrolment, String> {
    let mut kit = open_kit(kit_path, decoy_seed).unwrap_or_default();
    let mut owner = xcr_sdk::pocket_keypair(decoy_seed);
    let vault_owner = owner.address();
    let key = os_random_32();
    let guardian = SosGuardian {
        label: label.trim().to_owned(),
        meta: guardian_meta.clone(),
        key,
        first_ticket,
        tickets,
        enrolled_unix: now_unix,
    };
    // Checked before any signing, so a refusal costs nothing.
    kit.enrol(guardian.clone()).map_err(|e| e.to_string())?;
    let pack = GuardianPack::create(
        &crate::cli_chain(),
        &mut owner,
        owner_label,
        key,
        first_ticket,
        tickets,
        xcr_crypto::os_random_16,
        now_unix,
    )
    .map_err(|e| e.to_string())?;
    let pack_code = pack
        .seal(guardian_meta, os_random_32())
        .map_err(|e| e.to_string())?;
    save_kit(kit_path, decoy_seed, &kit)?;
    Ok(Enrolment {
        guardian,
        vault_owner,
        pack_code,
    })
}

/// The kit as the owner set it up: guardians and the payment size that raises the alarm.
/// Empty when there is none.
pub fn kit(kit_path: &Path, decoy_seed: &[u8; 32]) -> SosKit {
    open_kit(kit_path, decoy_seed).unwrap_or_default()
}

/// Forgets a guardian. With the last one gone the file goes back to random bytes.
pub fn remove_guardian(
    kit_path: &Path,
    decoy_seed: &[u8; 32],
    label: &str,
) -> Result<SosGuardian, String> {
    let mut kit = open_kit(kit_path, decoy_seed).ok_or(xcr_sdk::SosError::NotFound.to_string())?;
    let gone = kit.remove(label).map_err(|e| e.to_string())?;
    if kit.guardians.is_empty() {
        write_atomically(kit_path, &sos_cover_bytes())
            .map_err(|e| format!("Couldn't save: {e}"))?;
    } else {
        save_kit(kit_path, decoy_seed, &kit)?;
    }
    Ok(gone)
}

/// Sets how large a payment under the duress PIN must be to raise the alarm (zero: any).
pub fn set_transfer_threshold(
    kit_path: &Path,
    decoy_seed: &[u8; 32],
    min_transfer: Amount,
) -> Result<(), String> {
    let mut kit = open_kit(kit_path, decoy_seed)
        .filter(|k| !k.guardians.is_empty())
        .ok_or("Enrol a guardian first.")?;
    kit.min_transfer = min_transfer;
    save_kit(kit_path, decoy_seed, &kit)
}

// ---------------------------------------------------------------------------------------------
// Owner: raising the alarm
// ---------------------------------------------------------------------------------------------

/// Per guardian, by name: whether their SOS payment was taken by the network.
pub type SosDeliveries = Vec<(String, Result<(), String>)>;

/// Sends one SOS to every guardian in `kit`, each as a private payment of
/// [`SOS_CARRIER_AMOUNT`] from `payer_seed`'s pocket with the message as its note. The message
/// is authenticated by the guardian's shared secret, so it doesn't matter who pays. Returns, per
/// guardian, whether the network took the payment. Records nothing.
fn raise(
    kit: &SosKit,
    payer_seed: &[u8; 32],
    vault_owner: &Address,
    reason: SosReason,
    withdrawal_id: u64,
    now_unix: u64,
    node: SocketAddr,
) -> SosDeliveries {
    // These payments are the alarm, not something to raise it about.
    let _quiet = quiet();
    raise_unwatched(
        kit,
        payer_seed,
        vault_owner,
        reason,
        withdrawal_id,
        now_unix,
        node,
    )
}

fn raise_unwatched(
    kit: &SosKit,
    payer_seed: &[u8; 32],
    vault_owner: &Address,
    reason: SosReason,
    withdrawal_id: u64,
    now_unix: u64,
    node: SocketAddr,
) -> SosDeliveries {
    kit.guardians
        .iter()
        .map(|g| {
            let nonce: [u8; 8] = os_random_32()[..8].try_into().expect("8 bytes");
            let memo = SosMessage::new(reason, vault_owner, withdrawal_id, now_unix, nonce)
                .to_memo(&g.key);
            let to = g.meta.to_uri();
            // More than once: the pocket's nonce may just have moved under a payment made beside
            // this (when the decoy itself pays, the co-pilot's notes leave the same pocket).
            let mut outcome = Err(String::from("not sent"));
            for attempt in 0..SOS_SEND_ATTEMPTS {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_millis(150));
                }
                outcome = match send_past_the_shield(
                    payer_seed,
                    to.as_bytes(),
                    SOS_CARRIER_AMOUNT,
                    sos_carrier_fee(),
                    &memo,
                    node,
                ) {
                    Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) => Ok(()),
                    Ok(NodeRpcResponse::FastPayReceipt { message, .. }) => Err(message),
                    Ok(other) => Err(format!("unexpected reply: {other:?}")),
                    Err(e) => Err(e.to_string()),
                };
                if outcome.is_ok() {
                    break;
                }
            }
            (g.label.clone(), outcome)
        })
        .collect()
}

/// A private payment that is this feature's own traffic, not one the owner chose: the SOS
/// carrier, and the courier's float going in and coming back. It does not go through the
/// new-recipient shield ([`crate::co_pilot::gate`]), which would refuse a payment to a private
/// address whenever it acts, and it is not remembered in the shield's book, so a decoy's book
/// never comes to hold its guardians. Such a payment is not watched for an SOS either.
fn send_past_the_shield(
    seed: &[u8; 32],
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_bulletproof_payment_with_memo_inner(
        seed,
        None,
        recipient_tag,
        amount,
        fee,
        memo,
        node,
        false,
    )
}

/// While the returned value lives, what this thread sends is not watched for an SOS. For
/// payments the owner did not choose: the SOS carrier and the co-pilot protocol's notes, which
/// follow a payment that has already raised the alarm if one was due.
pub(crate) fn quiet() -> Quiet {
    Quiet {
        was: SENDING_SOS.with(|s| s.replace(true)),
    }
}

/// See [`quiet`].
pub(crate) struct Quiet {
    was: bool,
}

impl Drop for Quiet {
    fn drop(&mut self) {
        SENDING_SOS.with(|s| s.set(self.was));
    }
}

fn pocket_balance(address: &Address, node: SocketAddr) -> Result<Amount, String> {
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
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(format!("Couldn't reach the network ({e}). Try again.")),
    }
}

/// What one SOS to `guardians` guardians costs whoever pays for it.
pub fn sos_cost(guardians: usize) -> Amount {
    let each = SOS_CARRIER_AMOUNT.saturating_add(sos_carrier_fee());
    Amount::from_bits(each.bits().saturating_mul(guardians as u64))
}

/// The courier's address and what it holds.
pub fn courier_balance(
    decoy_seed: &[u8; 32],
    node: SocketAddr,
) -> Result<(Address, Amount), String> {
    let address = xcr_sdk::pocket_keypair(&sos_courier_seed(decoy_seed)).address();
    Ok((address, pocket_balance(&address, node)?))
}

/// Puts `amount` in the decoy's courier account from `payer_seed`'s pocket (the real wallet's):
/// a private payment to the courier, which the courier then claims. Returns the courier's new
/// balance. The network's records connect the payer to the courier, never the decoy to either.
pub fn fund_courier(
    payer_seed: &[u8; 32],
    decoy_seed: &[u8; 32],
    amount: Amount,
    node: SocketAddr,
) -> Result<Amount, String> {
    let courier = sos_courier_seed(decoy_seed);
    let to = xcr_sdk::stealth_keypair(&courier).meta_address().to_uri();
    match send_past_the_shield(
        payer_seed,
        to.as_bytes(),
        amount,
        sos_carrier_fee(),
        "",
        node,
    ) {
        Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) => {}
        Ok(NodeRpcResponse::FastPayReceipt { message, .. }) => {
            return Err(format!("The network refused the payment: {message}"));
        }
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(format!("Couldn't reach the network ({e}). Try again.")),
    }
    cli_scan_and_claim_stealth_v2_with_seed(&courier, node, true, None).map_err(|e| {
        format!("Paid, but the courier couldn't collect it yet ({e}). Run this again.")
    })?;
    Ok(courier_balance(decoy_seed, node)?.1)
}

/// Empties the decoy's courier account into the wallet whose seed is `to_seed` (the real
/// wallet's): the courier pays everything it holds, less the fee, privately to that wallet,
/// which claims it. Returns what arrives after both fees. Until it is filled again an SOS would be paid from
/// the decoy's own balance.
pub fn sweep_courier(
    decoy_seed: &[u8; 32],
    to_seed: &[u8; 32],
    node: SocketAddr,
) -> Result<Amount, String> {
    let courier = sos_courier_seed(decoy_seed);
    let (_, held) = courier_balance(decoy_seed, node)?;
    // The payment's fee, then the claim's fee, and something must be left to arrive.
    let fees = sos_carrier_fee().bits() * 2;
    if held.bits() <= fees {
        return Err(String::from("The courier holds nothing worth moving."));
    }
    let amount = Amount::from_bits(held.bits() - sos_carrier_fee().bits());
    let to = xcr_sdk::stealth_keypair(to_seed).meta_address().to_uri();
    match send_past_the_shield(&courier, to.as_bytes(), amount, sos_carrier_fee(), "", node) {
        Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) => {}
        Ok(NodeRpcResponse::FastPayReceipt { message, .. }) => {
            return Err(format!("The network refused the payment: {message}"));
        }
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(format!("Couldn't reach the network ({e}). Try again.")),
    }
    cli_scan_and_claim_stealth_v2_with_seed(to_seed, node, true, None)
        .map_err(|e| format!("Sent; your wallet will collect it on its next scan ({e})."))?;
    Ok(Amount::from_bits(held.bits() - fees))
}

/// The number the decoy vault will give its next withdrawal, which is where a new guardian's
/// cancellations must start. The network says it in its answer about the vault; nothing is
/// queued, paid or changed to learn it.
pub fn next_withdrawal_number(decoy_seed: &[u8; 32], node: SocketAddr) -> Result<u64, String> {
    let owner = xcr_sdk::pocket_keypair(decoy_seed).address();
    fetch_vault_state(node, &owner)
        .map(|vault| vault.next_withdrawal_id)
        .map_err(|e| format!("Couldn't reach the network ({e}). Try again."))
}

/// Who pays for an SOS from the decoy whose seed is `decoy_seed`: the courier if it holds
/// enough, the decoy itself if not.
fn payer_for(decoy_seed: &[u8; 32], guardians: usize, node: SocketAddr) -> [u8; 32] {
    match courier_balance(decoy_seed, node) {
        Ok((_, held)) if held >= sos_cost(guardians) => sos_courier_seed(decoy_seed),
        _ => *decoy_seed,
    }
}

/// The number the network gave the withdrawal just queued for `owner`: the newest queued one
/// to `destination` for `amount`. `0` if it can't be told.
fn queued_withdrawal_id(
    owner: &Address,
    destination: &Address,
    amount: Amount,
    node: SocketAddr,
) -> u64 {
    fetch_vault_state(node, owner)
        .ok()
        .and_then(|v| {
            v.pending
                .iter()
                .filter(|(_, to, amt, _)| to == destination && *amt == amount)
                .map(|(id, ..)| *id)
                .max()
        })
        .unwrap_or(0)
}

static BACKGROUND: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());

fn in_background(work: impl FnOnce() + Send + 'static) {
    let handle = std::thread::spawn(work);
    if let Ok(mut all) = BACKGROUND.lock() {
        all.push(handle);
    }
}

/// Waits for anything this module is still sending. A program that is about to exit calls
/// this last, so that what it showed the person was not held up; a program that stays open
/// needn't call it. Does nothing, at once, when nothing is being sent.
pub fn finish_background() {
    let handles = BACKGROUND
        .lock()
        .map(|mut all| std::mem::take(&mut *all))
        .unwrap_or_default();
    for h in handles {
        let _ = h.join();
    }
}

/// Every request by which a wallet gives up money, or control of money, and what it is. A
/// wallet opened with its duress PIN raises its SOS when the network accepts one of these.
/// [`SOS_UNCOVERED_REQUESTS`] lists the rest, with the reason; a test fails if this crate sends
/// a request that is in neither list.
pub const SOS_COVERED_REQUESTS: &[(&str, &str)] = &[
    ("VaultQueueWithdrawal", "queues a Safety Vault withdrawal"),
    (
        "SubmitBulletproofFastPay",
        "private payment: pay, pay-multi, split-bill, subscriptions, payouts, cash links, receipts, refunds, cold and pre-signed broadcasts, vouchers, wallet moves",
    ),
    ("FreeDailyTransfer", "the day's fee-free payment (pay-free)"),
    ("ParallelLanePay", "lane payment"),
    (
        "ParallelLanePayV2",
        "lane payment that waits for its time (a pre-signed broadcast)",
    ),
    (
        "ExecuteBundle",
        "all-or-nothing bundle: group tab settlement, bundles",
    ),
    ("CreateCancellableSend", "cancellable send"),
    ("CreateHeldPayment", "held payment"),
    ("CreateDrop", "drop"),
    ("LocalCurrencyPayment", "payment priced in a local currency"),
    ("ConvertingPayment", "payment that converts on the way"),
    ("BestPriceSwap", "swap"),
    ("PlaceOrder", "order on the book (escrows what is sold)"),
    (
        "PoolLiquidity",
        "adding to or removing from a liquidity pool",
    ),
    ("SendToken", "token send"),
    ("TokenFeeTransfer", "token send with the fee in the token"),
    ("BurnWithReceipt", "burn"),
    ("LockHtlc", "hashlocked escrow (swaps)"),
    ("OpenPayChannel", "payment channel deposit"),
    (
        "OpenOfflineAllowance",
        "offline allowance (money another key can then spend offline)",
    ),
    ("LockScriptVault", "script vault lock"),
    ("SpendScriptVault", "script vault spend"),
    (
        "PqPoolTransact",
        "shielded pool deposit, transfer or withdrawal",
    ),
    ("CreateGroupPledge", "group pledge"),
    ("JoinGroupPledge", "group pledge contribution"),
    ("CreateMilestonePledge", "group pledge released in tranches"),
    (
        "ExecuteLimitedKey",
        "spend by a limited (session or family) key",
    ),
    ("AdjustLimitedKey", "changing what a limited key may spend"),
    (
        "BindOrUseRestrictedKey",
        "binding or using a restricted key",
    ),
    ("BindTradeKey", "binding a trade-only key with its limits"),
    ("IssueOrTransferDeed", "deed transfer"),
    ("RegisterOrTransferHandle", "handle transfer"),
    ("ReleaseHandle", "giving up a handle"),
    ("SetLegacySplitPolicy", "naming who inherits"),
    (
        "RotateAccountKey",
        "handing the account to another key (refused until key rotation is switched on)",
    ),
];

/// Requests this crate sends that raise no SOS, and why. Requests that only read (`Get…`,
/// `List…`, `Lookup…`, `Resolve…`, `Check…`, `Inspect…`) are left out of this list too.
pub const SOS_UNCOVERED_REQUESTS: &[(&str, &str)] = &[
    (
        "VaultDeposit",
        "moves money into the wallet's own vault, where it is safer",
    ),
    ("VaultEmergencyCancel", "returns money to the vault"),
    (
        "AnnounceStealthOutputV2",
        "the notice of a payment already counted",
    ),
    ("ClaimStealthUtxo", "receives"),
    ("ClaimHtlc", "receives"),
    ("RefundHtlc", "returns the wallet's own money"),
    ("ClaimOfflinePayment", "receives"),
    ("CloseOfflineAllowance", "returns the wallet's own money"),
    ("ClaimDrop", "receives"),
    ("ReclaimDrop", "returns the wallet's own money"),
    ("ClaimOrReclaimHeldPayment", "receives or takes back"),
    (
        "CashOrCancelCheck",
        "receives or takes back; a check is written offline, see the module notes",
    ),
    (
        "CashOrCancelMeteredCheck",
        "the payee collecting, or the drawer taking back; a metered cheque is written offline, see the module notes",
    ),
    ("ClosePayChannel", "the payee collecting"),
    ("ClosePayChannelSubBit", "the payee collecting"),
    ("ReclaimPayChannel", "returns the wallet's own money"),
    ("CancelCancellableSend", "takes back"),
    (
        "LaneAdvance",
        "cancels the wallet's own pre-signed payments; moves money to no one",
    ),
    (
        "CopilotCancelSend",
        "returns another wallet's cancellable send to that wallet",
    ),
    (
        "RegisterCopilot",
        "names who may cancel the wallet's cancellable sends; removing one waits a full cancel window",
    ),
    ("CancelOrder", "takes back"),
    ("FinalizeGroupPledge", "pays out a pledge already made"),
    (
        "VetoGroupPledge",
        "a backer's veto or its withdrawal; a veto that passes returns the unreleased money to the backers who pledged it, to no stranger",
    ),
    (
        "PostSwapOffer",
        "an advertisement; the lock that follows is covered",
    ),
    ("IssueToken", "creates a token, moves none"),
    ("IssueOrRevokeEndorsement", "moves nothing of value"),
    ("PollAction", "a vote"),
    ("SubmitPriceReport", "a price report"),
    ("SetDepositFilter", "a setting about receiving"),
    ("PublishStealthAddress", "publishes an address"),
    ("RegisterPocket", "registers the wallet"),
    (
        "RegisterEscapeKey",
        "registers the wallet's own escape key, made from its own seed; moves nothing",
    ),
    (
        "RegisterGuardianKey",
        "replaces the wallet's own guardian key, a day later; SOS cancellations don't use it",
    ),
    ("HeartbeatPing", "a sign of life"),
    (
        "CancelLegacyClaim",
        "keeps the wallet's own money where it is",
    ),
    ("ShutdownDaemon", "node administration"),
    ("UnlockMainnetGenesis", "node administration"),
    ("UnlockGenesisWithHeaders", "node administration"),
    ("WithAdminToken", "node administration"),
];

/// A payment under the duress PIN tells the guardians at most this often. A batch (pay-multi,
/// payouts) is one alarm, not one per payment. Withdrawals from the vault always tell: each
/// has its own number to cancel.
/// How often one SOS payment is tried before it is given up.
const SOS_SEND_ATTEMPTS: usize = 4;

const TRANSFER_ALARM_GAP: Duration = Duration::from_secs(60);

/// The variant name of a request, as its `Debug` form starts.
fn request_name(request: &NodeRpcRequest) -> String {
    struct Head(String);
    impl std::fmt::Write for Head {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            for c in s.chars() {
                if !c.is_ascii_alphanumeric() {
                    return Err(std::fmt::Error);
                }
                self.0.push(c);
            }
            Ok(())
        }
    }
    let mut head = Head(String::new());
    // Stops at the first character after the name, so a 5 KB signature is never formatted.
    let _ = std::fmt::write(&mut head, format_args!("{request:?}"));
    head.0
}

/// What a wallet opened with its duress PIN was just made to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coerced {
    /// A Safety Vault withdrawal of `amount` to `destination` was queued.
    Withdrawal {
        destination: Address,
        amount: Amount,
    },
    /// Money or control left the wallet another way. `amount` where the request says it.
    Transfer { amount: Option<Amount> },
}

/// Whether the network took the request. Anything that isn't a plain refusal counts as taken:
/// a needless alarm is better than a missed one.
fn accepted(response: &NodeRpcResponse) -> bool {
    !matches!(
        response,
        NodeRpcResponse::Error(_)
            | NodeRpcResponse::FastPayReceipt {
                accepted: false,
                ..
            }
            | NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    )
}

/// What `request`, sent by the wallet that owns `owner`, gives up; `None` if nothing.
fn coerced(request: &NodeRpcRequest, owner: &Address) -> Option<Coerced> {
    match request {
        NodeRpcRequest::VaultQueueWithdrawal(w) => (w.owner == *owner).then_some({
            Coerced::Withdrawal {
                destination: w.destination,
                amount: w.amount,
            }
        }),
        NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => match &tx.kind {
            // Another account's payment sent by this program (the courier's own SOS payments
            // among them) is not this wallet's.
            xcr_types::TransactionKind::FastTransfer { from, amount, .. } => (from == owner)
                .then_some(Coerced::Transfer {
                    amount: Some(*amount),
                }),
            _ => Some(Coerced::Transfer { amount: None }),
        },
        NodeRpcRequest::FreeDailyTransfer { sender, amount, .. } => {
            (sender == owner).then_some(Coerced::Transfer {
                amount: Some(*amount),
            })
        }
        other => {
            let name = request_name(other);
            SOS_COVERED_REQUESTS
                .iter()
                .any(|(covered, _)| *covered == name)
                .then_some(Coerced::Transfer { amount: None })
        }
    }
}

/// The wallet this program has open, when it is a decoy with guardians.
#[derive(Clone)]
struct Armed {
    kit: SosKit,
    seed: [u8; 32],
    owner: Address,
}

static ARMED: Mutex<Option<Armed>> = Mutex::new(None);
static IS_ARMED: AtomicBool = AtomicBool::new(false);
static LAST_TRANSFER_ALARM: Mutex<Option<Instant>> = Mutex::new(None);

thread_local! {
    /// Set on a thread while it sends payments the owner did not choose ([`quiet`]), so that
    /// those are not themselves watched.
    static SENDING_SOS: Cell<bool> = const { Cell::new(false) };
}

/// Tells this module which wallet the program has just opened: `seed` is its seed and
/// `kit_path` its kit file ([`sos_kit_path`]). Every wallet calls this, real or decoy; the
/// command-line wallet does from `load_wallet_seed`, an app does when it unlocks. If the kit
/// opens with `seed` (the wallet is a decoy with guardians) the program is armed: from then on
/// any request in [`SOS_COVERED_REQUESTS`] that the network accepts raises the SOS. For any
/// other wallet it makes sure the kit-sized file exists and disarms. It says nothing either way.
pub fn arm(kit_path: &Path, seed: &[u8; 32]) {
    ensure_cover(kit_path);
    let armed = armed_for(kit_path, seed);
    IS_ARMED.store(armed.is_some(), Ordering::SeqCst);
    if let Ok(mut slot) = ARMED.lock() {
        *slot = armed;
    }
}

fn armed_for(kit_path: &Path, seed: &[u8; 32]) -> Option<Armed> {
    open_kit(kit_path, seed)
        .filter(|k| !k.guardians.is_empty())
        .map(|kit| Armed {
            kit,
            seed: *seed,
            owner: xcr_sdk::pocket_keypair(seed).address(),
        })
}

/// Forgets the wallet [`arm`] was told about. An app calls this when the wallet locks.
pub fn disarm() {
    IS_ARMED.store(false, Ordering::SeqCst);
    if let Ok(mut slot) = ARMED.lock() {
        *slot = None;
    }
}

/// Sees every request this crate sends and the node's answer to it
/// (`crate::node_rpc::rpc_call`). When the program is armed and the network has accepted
/// something in [`SOS_COVERED_REQUESTS`], the guardians are sent an SOS in the background.
pub(crate) fn observe(node: SocketAddr, request: &NodeRpcRequest, response: &NodeRpcResponse) {
    if !IS_ARMED.load(Ordering::Relaxed) {
        return;
    }
    let Some(armed) = ARMED.lock().ok().and_then(|slot| slot.clone()) else {
        return;
    };
    match alarm_for(&armed, request, response) {
        None => {}
        Some(Coerced::Withdrawal {
            destination,
            amount,
        }) => in_background(move || {
            let id = queued_withdrawal_id(&armed.owner, &destination, amount, node);
            raise_as_decoy(&armed, SosReason::VaultWithdrawal, id, node);
        }),
        Some(Coerced::Transfer { .. }) => {
            let Ok(mut last) = LAST_TRANSFER_ALARM.lock() else {
                return;
            };
            if last.is_some_and(|t| t.elapsed() < TRANSFER_ALARM_GAP) {
                return;
            }
            *last = Some(Instant::now());
            in_background(move || raise_as_decoy(&armed, SosReason::Transfer, 0, node));
        }
    }
}

/// What the guardians of the armed wallet are to be told about `request`, which got `response`.
/// Nothing for a request the network refused, for one that gives nothing up, for a payment
/// under the owner's threshold, and for anything sent while this thread is [`quiet`]: the SOS
/// payments themselves and the co-pilot protocol's notes.
fn alarm_for(
    armed: &Armed,
    request: &NodeRpcRequest,
    response: &NodeRpcResponse,
) -> Option<Coerced> {
    if SENDING_SOS.with(Cell::get) || !accepted(response) {
        return None;
    }
    match coerced(request, &armed.owner)? {
        Coerced::Transfer { amount } if amount.is_some_and(|a| a < armed.kit.min_transfer) => None,
        what => Some(what),
    }
}

fn raise_as_decoy(armed: &Armed, reason: SosReason, withdrawal_id: u64, node: SocketAddr) {
    let payer = payer_for(&armed.seed, armed.kit.guardians.len(), node);
    let _ = raise(
        &armed.kit,
        &payer,
        &armed.owner,
        reason,
        withdrawal_id,
        now_unix(),
        node,
    );
}

/// Sends every guardian a drill, paid by the courier as a real SOS would be: their wallets
/// report it and cancel nothing. Returns, per guardian, whether it went out.
pub fn send_drill(
    kit_path: &Path,
    decoy_seed: &[u8; 32],
    now_unix: u64,
    node: SocketAddr,
) -> Result<SosDeliveries, String> {
    let kit = open_kit(kit_path, decoy_seed)
        .filter(|k| !k.guardians.is_empty())
        .ok_or("Enrol a guardian first.")?;
    let (_, held) = courier_balance(decoy_seed, node)?;
    if held < sos_cost(kit.guardians.len()) {
        return Err(String::from(
            "The courier that pays for SOS messages is empty. Fill it first.",
        ));
    }
    let owner = xcr_sdk::pocket_keypair(decoy_seed).address();
    Ok(raise(
        &kit,
        &sos_courier_seed(decoy_seed),
        &owner,
        SosReason::Drill,
        0,
        now_unix,
        node,
    ))
}

// ---------------------------------------------------------------------------------------------
// Guardian
// ---------------------------------------------------------------------------------------------

fn load_book(book_path: &Path, seed: &[u8; 32]) -> Result<GuardianBook, String> {
    match fs::read(book_path) {
        Ok(raw) => GuardianBook::open(&raw, seed).ok_or_else(|| {
            String::from("The guardian book beside this wallet isn't this wallet's.")
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(GuardianBook::default()),
        Err(e) => Err(format!("Couldn't read the guardian book: {e}")),
    }
}

fn save_book(book_path: &Path, seed: &[u8; 32], book: &GuardianBook) -> Result<(), String> {
    write_atomically(book_path, &book.seal(seed, os_random_32()))
        .map_err(|e| format!("Couldn't save the guardian book: {e}"))
}

/// Takes in a pack an owner sent: from now on this wallet guards their vault. `label` is what
/// to call them (the pack's own name when `None`).
pub fn add_ward(
    book_path: &Path,
    seed: &[u8; 32],
    pack_code: &str,
    label: Option<&str>,
    now_unix: u64,
) -> Result<Ward, String> {
    let pack = GuardianPack::open(
        &crate::cli_chain(),
        pack_code,
        &xcr_sdk::stealth_keypair(seed),
    )
    .map_err(|e| e.to_string())?;
    let mut book = load_book(book_path, seed)?;
    let ward = book
        .add_ward(pack, label, now_unix)
        .map_err(|e| e.to_string())?
        .clone();
    save_book(book_path, seed, &book)?;
    Ok(ward)
}

/// Stops guarding the owner called `label`.
pub fn remove_ward(book_path: &Path, seed: &[u8; 32], label: &str) -> Result<Ward, String> {
    let mut book = load_book(book_path, seed)?;
    let ward = book.remove_ward(label).map_err(|e| e.to_string())?;
    save_book(book_path, seed, &book)?;
    Ok(ward)
}

/// Everything this wallet guards and every SOS it has accepted.
pub fn guardian_book(book_path: &Path, seed: &[u8; 32]) -> Result<GuardianBook, String> {
    load_book(book_path, seed)
}

/// What one [`watch`] found and did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchReport {
    /// Payment notes read: unclaimed payments to this wallet and its history.
    pub notes_read: usize,
    /// Notes shaped like an SOS that no guarded owner made, seen for the first time. Ignored,
    /// and remembered in the book so that a later run doesn't count them again.
    pub forged: usize,
    /// Genuine but dated too long ago (counted once, like forged ones) or in the future
    /// (counted until its time comes). Ignored.
    pub out_of_date: usize,
    /// Accepted on this run: `(the owner's name, the alert)`, as it stood when the run ended.
    pub new_alerts: Vec<(String, SosAlert)>,
    /// Alerts from earlier runs whose state changed on this one (a delayed cancellation done).
    pub updated: Vec<(String, SosAlert)>,
    /// Alerts still waiting: `(name, alert, why)`.
    pub waiting: Vec<(String, SosAlert, String)>,
}

/// Every note of a payment to this wallet that the node still lists as unclaimed.
fn unclaimed_notes(seed: &[u8; 32], node: SocketAddr) -> io::Result<Vec<String>> {
    let kp = xcr_sdk::stealth_keypair(seed);
    let outputs = xcr_net::fetch_all_stealth_outputs(node, Duration::from_millis(2_500))?;
    let candidates: Vec<StealthOutput> = outputs
        .iter()
        .map(|(addr, _, eph, tag, _, kem)| StealthOutput {
            ephemeral_pub: *eph,
            kem_ciphertext: kem.clone(),
            view_tag: *tag,
            one_time_address: *addr,
        })
        .collect();
    Ok(kp
        .scan_and_open_many_with_memo_key(&candidates)
        .into_iter()
        .zip(&outputs)
        .filter_map(|(opened, (.., sealed, _))| {
            let (_kdf, memo_key) = opened?;
            open_sos_memo(&memo_key, sealed)
        })
        .collect())
}

/// Opens a note's memo with the output's `memo_key` only: a ChaCha20-Poly1305 memo, or one
/// sealed by a wallet from before that switch under the same key. Never under `kdf`: the
/// recipient publishes it when claiming, so a memo keyed by it proves nothing about who wrote
/// it and is readable by anyone once claimed.
fn open_sos_memo(memo_key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    open_stealth_memo(memo_key, sealed).or_else(|| open_legacy_stealth_memo_v1(memo_key, sealed))
}

/// Submits `ward`'s signed cancellation of `withdrawal_id`. `Ok(true)` if the network took it.
fn submit_cancel(ward: &Ward, withdrawal_id: u64, node: SocketAddr) -> Result<bool, String> {
    let Some(ticket) = ward.ticket_for(withdrawal_id) else {
        return Ok(false);
    };
    let owner = ward.owner();
    match rpc_call(
        node,
        &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id: ticket.tx_id(&crate::cli_chain(), &owner),
            owner,
            withdrawal_id,
            actor_pubkey: ward.owner_pubkey,
            is_guardian_wots: false,
            salt: ticket.salt,
            sig: ticket.signature.clone(),
        }),
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::ContractReceipt { accepted, .. }) => Ok(accepted),
        Ok(other) => Err(format!("unexpected reply: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Acts on one waiting alert. Returns its new state, or why it is still waiting.
fn act(
    ward: &Ward,
    alert: &SosAlert,
    delay_secs: u64,
    now_unix: u64,
    node: SocketAddr,
) -> Result<AlertState, String> {
    let vault = fetch_vault_state(node, &ward.owner())
        .map_err(|e| format!("couldn't reach the network ({e})"))?;
    // The withdrawal the message names; or, when it couldn't name one, every queued one.
    let named = alert.message.withdrawal_id;
    let targets: Vec<(u64, Amount, u64)> = vault
        .pending
        .iter()
        .filter(|(id, ..)| named == 0 || *id == named)
        .map(|(id, _, amount, unlock_at_ms)| (*id, *amount, *unlock_at_ms))
        .collect();
    if targets.is_empty() {
        return Ok(AlertState::NotQueued);
    }
    let covered: Vec<_> = targets
        .iter()
        .filter(|(id, ..)| ward.ticket_for(*id).is_some())
        .collect();
    if covered.is_empty() {
        return Ok(AlertState::NoTicket);
    }
    let due = now_unix >= alert.message.time_unix.saturating_add(delay_secs);
    let last_chance = covered.iter().any(|(_, _, unlock_at_ms)| {
        unlock_at_ms.saturating_sub(vault.now_ms) <= SOS_LAST_CHANCE_SECS * 1_000
    });
    if !due && !last_chance {
        let left = alert
            .message
            .time_unix
            .saturating_add(delay_secs)
            .saturating_sub(now_unix);
        return Err(format!("cancelling in {left}s, as you asked"));
    }
    let mut restored = Amount::ZERO;
    for (id, amount, _) in covered {
        match submit_cancel(ward, *id, node) {
            Ok(true) => restored = restored.saturating_add(*amount),
            Ok(false) => return Err(format!("the network refused to cancel #{id}")),
            Err(e) => return Err(format!("couldn't cancel #{id} ({e})")),
        }
    }
    // Believe the vault, not the receipt.
    let after = fetch_vault_state(node, &ward.owner())
        .map_err(|e| format!("couldn't reach the network ({e})"))?;
    let still = after
        .pending
        .iter()
        .any(|(id, ..)| (named == 0 || *id == named) && ward.ticket_for(*id).is_some());
    if still {
        return Err(String::from("sent; waiting for the network to apply it"));
    }
    Ok(AlertState::Cancelled { restored })
}

/// One pass of a guardian's watch at `now_unix`: reads the notes of payments this wallet has
/// received (unclaimed ones from `node`, claimed ones from the history at `history_path`),
/// accepts each new, genuine, fresh SOS from an owner it guards, and cancels the withdrawals
/// they name with that owner's signed cancellations.
///
/// `delay_secs` holds a cancellation back that long after the SOS was sent, so that someone
/// standing over the owner doesn't see the withdrawal vanish at once; it is cancelled sooner if
/// less than [`SOS_LAST_CHANCE_SECS`] of cooling time is left. Call this on a timer.
pub fn watch(
    book_path: &Path,
    seed: &[u8; 32],
    history_path: Option<&Path>,
    delay_secs: u64,
    now_unix: u64,
    node: SocketAddr,
) -> Result<WatchReport, String> {
    let mut book = load_book(book_path, seed)?;
    let mut report = WatchReport::default();
    if book.wards.is_empty() {
        return Ok(report);
    }
    let before = book.clone();

    let mut notes = unclaimed_notes(seed, node)
        .map_err(|e| format!("Couldn't reach the network ({e}). Try again."))?;
    if let Some(path) = history_path {
        notes.extend(
            EncryptedActivityLog::load(path, seed)
                .entries()
                .iter()
                .filter(|e| e.kind == "received" && !e.memo.is_empty())
                .map(|e| e.memo.clone()),
        );
    }
    report.notes_read = notes.len();
    let mut new_nonces = Vec::new();
    for note in &notes {
        match book.receive(note, now_unix) {
            SosVerdict::NotSos | SosVerdict::Replayed | SosVerdict::JudgedBefore => {}
            SosVerdict::Forged => report.forged += 1,
            SosVerdict::Stale | SosVerdict::FromTheFuture => report.out_of_date += 1,
            SosVerdict::Accepted { index } => {
                let a = &book.alerts[index];
                new_nonces.push((a.owner, a.message.nonce));
            }
        }
    }

    for i in 0..book.alerts.len() {
        if book.alerts[i].state != AlertState::Waiting {
            continue;
        }
        let alert = book.alerts[i].clone();
        let Some(ward) = book.ward(&alert.owner).cloned() else {
            continue;
        };
        match act(&ward, &alert, delay_secs, now_unix, node) {
            Ok(state) => book.alerts[i].state = state,
            Err(why) => report
                .waiting
                .push((ward.label.clone(), alert.clone(), why)),
        }
    }

    let name = |owner: &Address| {
        book.ward(owner)
            .map(|w| w.label.clone())
            .unwrap_or_else(|| owner.short_hex())
    };
    for a in &book.alerts {
        let is_new = new_nonces.contains(&(a.owner, a.message.nonce));
        if is_new {
            report.new_alerts.push((name(&a.owner), a.clone()));
        } else if !before.alerts.contains(a) {
            report.updated.push((name(&a.owner), a.clone()));
        }
    }
    if book != before {
        save_book(book_path, seed, &book)?;
    }
    Ok(report)
}

/// A line for the guardian about one alert.
pub fn describe_alert(name: &str, alert: &SosAlert) -> String {
    let what = alert.message.reason.describe();
    let id = alert.message.withdrawal_id;
    let outcome = match &alert.state {
        AlertState::Waiting => String::from("not cancelled yet"),
        AlertState::Cancelled { restored } => format!(
            "cancelled; {} is back in their vault",
            restored.format_display()
        ),
        AlertState::NotQueued => {
            String::from("nothing is queued to cancel (already cancelled, or paid out)")
        }
        AlertState::NoTicket => String::from(
            "the withdrawal is queued but you hold no cancellation for its number: reach them another way",
        ),
        AlertState::Noted => match alert.message.reason {
            SosReason::Drill => String::from("only a test, nothing to do"),
            _ => String::from("nothing can be cancelled: reach them another way"),
        },
    };
    let which = if id == 0 {
        String::new()
    } else {
        format!(" #{id}")
    };
    format!(
        "SOS from {name}: {what}{which}, sent at unix {}: {outcome}",
        alert.message.time_unix
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr-sos-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn paired_wallet(dir: &Path, password: &str, pin: Option<&str>) -> (PathBuf, [u8; 32]) {
        let path = dir.join("credit.wallet");
        let main = xcr_sdk::new_master_seed();
        fs::write(&path, xcr_sdk::seal_paired_wallet(&main, password).unwrap()).unwrap();
        let decoy = match pin {
            Some(pin) => crate::duress_pin::set_duress_pin(&path, password, pin, None).unwrap(),
            None => [0u8; 32],
        };
        (path, decoy)
    }

    #[test]
    fn setup_needs_the_real_password_and_the_duress_pin_and_refuses_everything_else_alike() {
        let dir = temp("setup");
        let (path, decoy) = paired_wallet(&dir, "hunter22", Some("2580"));
        assert_eq!(
            decoy_seed_for_setup(&path, Some("hunter22"), "2580"),
            Ok(cli_keys_seed(&decoy))
        );
        let refused = Err(SOS_SETUP_REFUSED.to_owned());
        // Opened with the duress PIN: the decoy can't set anything up, whatever it offers.
        assert_eq!(decoy_seed_for_setup(&path, Some("2580"), "2580"), refused);
        assert_eq!(
            decoy_seed_for_setup(&path, Some("2580"), "hunter22"),
            refused
        );
        assert_eq!(
            decoy_seed_for_setup(&path, Some("hunter22"), "0000"),
            refused
        );
        assert_eq!(
            decoy_seed_for_setup(&path, Some("hunter22"), "hunter22"),
            refused
        );
        assert_eq!(decoy_seed_for_setup(&path, None, "2580"), refused);
        assert_eq!(decoy_seed_for_setup(&path, Some("wrong"), "2580"), refused);
        // A wallet with no decoy says the same.
        let lone = temp("setup-lone");
        let (lone_path, _) = paired_wallet(&lone, "hunter22", None);
        assert_eq!(
            decoy_seed_for_setup(&lone_path, Some("hunter22"), "2580"),
            refused
        );
        assert_eq!(
            decoy_seed_for_setup(&lone.join("none"), Some("hunter22"), "2580"),
            refused
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&lone);
    }

    #[test]
    fn kit_file_is_the_same_size_enrolled_or_not_and_is_left_alone_once_there() {
        let dir = temp("kit");
        let kit_path = dir.join("credit.sos");
        let decoy = [7u8; 32];
        let real = [8u8; 32];

        // No guardians: random bytes, and nobody's seed opens them.
        ensure_cover(&kit_path);
        let cover = fs::read(&kit_path).unwrap();
        assert_eq!(cover.len(), SOS_KIT_FILE_LEN);
        assert!(open_kit(&kit_path, &decoy).is_none());
        ensure_cover(&kit_path);
        assert_eq!(fs::read(&kit_path).unwrap(), cover, "not rewritten");

        let ana = xcr_sdk::stealth_keypair(&[1u8; 32]);
        let enrolled = enrol_guardian(
            &kit_path,
            &decoy,
            &ana.meta_address(),
            "Ana",
            "Sam",
            1,
            2,
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(
            enrolled.vault_owner,
            xcr_sdk::pocket_keypair(&decoy).address()
        );
        let sealed = fs::read(&kit_path).unwrap();
        assert_eq!(sealed.len(), SOS_KIT_FILE_LEN);
        // Only the decoy's seed opens it; the real wallet's doesn't.
        assert_eq!(kit(&kit_path, &decoy).guardians.len(), 1);
        assert!(kit(&kit_path, &real).guardians.is_empty());
        ensure_cover(&kit_path);
        assert_eq!(fs::read(&kit_path).unwrap(), sealed, "not rewritten");

        // The pack opens for Ana alone and carries the decoy's own cancellations.
        let pack = GuardianPack::open(&crate::cli_chain(), &enrolled.pack_code, &ana).unwrap();
        assert_eq!(pack.owner(), enrolled.vault_owner);
        assert_eq!(pack.owner_label, "Sam");
        assert_eq!(pack.tickets.len(), 2);
        assert!(
            GuardianPack::open(
                &crate::cli_chain(),
                &enrolled.pack_code,
                &xcr_sdk::stealth_keypair(&real)
            )
            .is_err()
        );

        // The same guardian twice is refused and nothing changes.
        assert!(
            enrol_guardian(
                &kit_path,
                &decoy,
                &ana.meta_address(),
                "Ana again",
                "Sam",
                1,
                2,
                1_800_000_000,
            )
            .is_err()
        );
        assert_eq!(fs::read(&kit_path).unwrap(), sealed);

        set_transfer_threshold(&kit_path, &decoy, Amount::from_credits(5).unwrap()).unwrap();
        assert_eq!(
            kit(&kit_path, &decoy).min_transfer,
            Amount::from_credits(5).unwrap()
        );
        assert!(set_transfer_threshold(&kit_path, &real, Amount::ZERO).is_err());

        // Removing the last guardian leaves random bytes of the same size.
        assert!(remove_guardian(&kit_path, &decoy, "Bob").is_err());
        assert_eq!(
            remove_guardian(&kit_path, &decoy, "ana").unwrap().label,
            "Ana"
        );
        assert_eq!(fs::read(&kit_path).unwrap().len(), SOS_KIT_FILE_LEN);
        assert!(open_kit(&kit_path, &decoy).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guardian_book_on_disk_takes_packs_and_belongs_to_one_wallet() {
        let dir = temp("book");
        let kit_path = dir.join("owner.sos");
        let book_path = dir.join("ana.sosguard");
        let decoy = [7u8; 32];
        let ana_seed = [1u8; 32];
        let ana = xcr_sdk::stealth_keypair(&ana_seed);
        let pack = enrol_guardian(
            &kit_path,
            &decoy,
            &ana.meta_address(),
            "Ana",
            "Sam",
            1,
            2,
            1_800_000_000,
        )
        .unwrap()
        .pack_code;

        assert!(
            guardian_book(&book_path, &ana_seed)
                .unwrap()
                .wards
                .is_empty()
        );
        // Someone else can't take in Ana's pack.
        assert!(add_ward(&book_path, &[2u8; 32], &pack, None, 1).is_err());
        assert!(!book_path.exists());
        let ward = add_ward(&book_path, &ana_seed, &pack, None, 1).unwrap();
        assert_eq!(ward.label, "Sam");
        assert_eq!(ward.owner(), xcr_sdk::pocket_keypair(&decoy).address());
        assert_eq!(guardian_book(&book_path, &ana_seed).unwrap().wards.len(), 1);
        // The file is sealed: another wallet can't read it, and is told so rather than shown
        // an empty book it might overwrite.
        assert!(guardian_book(&book_path, &[2u8; 32]).is_err());
        assert_eq!(
            remove_ward(&book_path, &ana_seed, "sam").unwrap().label,
            "Sam"
        );
        assert!(
            guardian_book(&book_path, &ana_seed)
                .unwrap()
                .wards
                .is_empty()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every source file of this crate, in `src` and the folders under it.
    fn source_files(dir: &Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(source_files(&path));
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
        files
    }

    /// Every `NodeRpcRequest::Name` written anywhere in this crate's sources.
    fn requests_this_crate_sends() -> std::collections::BTreeSet<String> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut names = std::collections::BTreeSet::new();
        for path in source_files(&src) {
            let text = fs::read_to_string(path).unwrap();
            for part in text.split("NodeRpcRequest::").skip(1) {
                let name: String = part
                    .chars()
                    .take_while(char::is_ascii_alphanumeric)
                    .collect();
                // `NodeRpcRequest::decode` and the like are functions, not requests.
                if name.starts_with(char::is_uppercase) && name != "Name" {
                    names.insert(name);
                }
            }
        }
        names
    }

    fn is_read(name: &str) -> bool {
        ["Get", "List", "Lookup", "Resolve", "Check", "Inspect"]
            .iter()
            .any(|p| name.starts_with(p))
    }

    #[test]
    fn every_request_this_crate_sends_is_either_covered_or_left_out_for_a_stated_reason() {
        let covered: Vec<&str> = SOS_COVERED_REQUESTS.iter().map(|(n, _)| *n).collect();
        let uncovered: Vec<&str> = SOS_UNCOVERED_REQUESTS.iter().map(|(n, _)| *n).collect();
        let sent = requests_this_crate_sends();
        assert!(sent.len() > 60, "the scan found the sources: {sent:?}");
        for name in &sent {
            let places = usize::from(covered.contains(&name.as_str()))
                + usize::from(uncovered.contains(&name.as_str()))
                + usize::from(is_read(name));
            assert_eq!(
                places, 1,
                "`{name}` must be in exactly one of SOS_COVERED_REQUESTS, SOS_UNCOVERED_REQUESTS, or be a read"
            );
        }
        // Nothing listed that this crate doesn't send, so the lists can't rot.
        for name in covered.iter().chain(&uncovered) {
            assert!(sent.contains(*name), "`{name}` is listed but never sent");
        }
        for (name, why) in SOS_COVERED_REQUESTS.iter().chain(SOS_UNCOVERED_REQUESTS) {
            assert!(!why.is_empty(), "{name}");
        }
        // The paths the wallet moves value by, by name.
        for must in [
            "VaultQueueWithdrawal",
            "SubmitBulletproofFastPay",
            "FreeDailyTransfer",
            "ParallelLanePay",
            "ExecuteBundle",
            "CreateCancellableSend",
            "CreateHeldPayment",
            "CreateDrop",
            "SendToken",
            "TokenFeeTransfer",
            "LocalCurrencyPayment",
            "ConvertingPayment",
            "BestPriceSwap",
            "LockHtlc",
            "OpenPayChannel",
            "OpenOfflineAllowance",
            "ExecuteLimitedKey",
            "PqPoolTransact",
        ] {
            assert!(covered.contains(&must), "{must}");
        }
    }

    #[test]
    fn every_request_goes_through_the_one_place_that_watches() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // Split so that this test's own text doesn't match.
        let direct = [
            ["xcr_net::", "rpc_call"].concat(),
            ["xcr_net::", "PersistentRpcChannel"].concat(),
            ["rpc_call", "_with"].concat(),
        ];
        for path in source_files(&src) {
            let name = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let text = fs::read_to_string(&path).unwrap();
            if name != "node_rpc.rs" {
                for d in &direct {
                    assert!(!text.contains(d.as_str()), "{name} calls {d} directly");
                }
            }
            // Whatever a file imports from `xcr_net`, it isn't a way to send a request.
            for import in text.split("use xcr_net::").skip(1) {
                let list = import.split(';').next().unwrap();
                for banned in ["rpc_call", "PersistentRpcChannel"] {
                    assert!(
                        !list
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .any(|word| word == banned),
                        "{name} imports {banned} from xcr_net"
                    );
                }
            }
        }
    }

    fn fast_pay(from: Address, amount: Amount) -> NodeRpcRequest {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx: xcr_types::Transaction {
                id: xcr_types::Hash32([1; 32]),
                kind: xcr_types::TransactionKind::FastTransfer {
                    from,
                    to_stealth: Address([2; 32]),
                    stealth_view_tag: 0,
                    amount,
                    fee: sos_carrier_fee(),
                    nonce: 0,
                    commitment: xcr_types::Hash32([3; 32]),
                    innocence_nullifier: None,
                },
                signature_bytes: vec![0; 5_000],
            },
            value_commitment: [0; 32],
            bulletproof_672: vec![0; 672],
        }
    }

    fn queue(owner: Address, destination: Address, amount: Amount) -> NodeRpcRequest {
        let kp = xcr_sdk::pocket_keypair(&[9u8; 32]);
        NodeRpcRequest::VaultQueueWithdrawal(xcr_net::VaultQueueWire {
            tx_id: xcr_types::Hash32([1; 32]),
            owner,
            owner_pubkey: kp.public_key(),
            destination,
            amount,
            fee: sos_carrier_fee(),
            salt: [0; 16],
            sig: vec![0; 5_000],
        })
    }

    #[test]
    fn what_the_decoy_is_made_to_do_is_recognised_by_what_it_sends() {
        let me = xcr_sdk::pocket_keypair(&[7u8; 32]).address();
        let other = xcr_sdk::pocket_keypair(&[8u8; 32]).address();
        let five = Amount::from_credits(5).unwrap();

        assert_eq!(
            request_name(&fast_pay(me, five)),
            "SubmitBulletproofFastPay"
        );
        assert_eq!(request_name(&NodeRpcRequest::GetStatus), "GetStatus");
        assert_eq!(
            request_name(&queue(me, other, five)),
            "VaultQueueWithdrawal"
        );

        assert_eq!(
            coerced(&queue(me, other, five), &me),
            Some(Coerced::Withdrawal {
                destination: other,
                amount: five
            })
        );
        assert_eq!(coerced(&queue(other, me, five), &me), None);
        assert_eq!(
            coerced(&fast_pay(me, five), &me),
            Some(Coerced::Transfer { amount: Some(five) })
        );
        // The courier's own payments, sent by the same program, are not the decoy's.
        assert_eq!(coerced(&fast_pay(other, five), &me), None);
        // Covered by name alone.
        let refund = NodeRpcRequest::RefundHtlc {
            escrow_id: xcr_types::Hash32([1; 32]),
        };
        assert_eq!(coerced(&refund, &me), None);
        for read in [
            NodeRpcRequest::GetStatus,
            NodeRpcRequest::GetPocket { address: me },
            NodeRpcRequest::GetVaultState { owner: me },
        ] {
            assert_eq!(coerced(&read, &me), None);
        }
        // Every covered name is found by the lookup `coerced` falls back on.
        for (name, _) in SOS_COVERED_REQUESTS {
            assert!(
                SOS_COVERED_REQUESTS
                    .iter()
                    .filter(|(n, _)| n == name)
                    .count()
                    == 1,
                "{name} listed twice"
            );
        }

        // Only a plain refusal stops the alarm.
        let receipt = |accepted| NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id: xcr_types::Hash32([0; 32]),
            amount: Amount::ZERO,
            new_state_root: xcr_types::Hash32([0; 32]),
            message: String::new(),
        };
        assert!(accepted(&receipt(true)));
        assert!(!accepted(&receipt(false)));
        assert!(!accepted(&NodeRpcResponse::Error(String::from("no"))));
    }

    /// The one private-payment sender is quiet exactly when it is not gated by the shield, and
    /// the only callers that ask for that are this module and the co-pilot's notes.
    #[test]
    fn payments_nobody_chose_pass_the_shield_and_raise_nothing() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // A Windows checkout has CRLF line ends; the text below is matched with LF.
        let transfers = fs::read_to_string(src.join("transfers.rs"))
            .unwrap()
            .replace("\r\n", "\n");
        assert!(transfers.contains("let _quiet = (!guard).then(crate::silent_sos::quiet);"));
        assert!(transfers.contains("if guard {\n        crate::co_pilot::gate("));
        let mut unguarded = Vec::new();
        for path in source_files(&src) {
            let text = fs::read_to_string(&path).unwrap();
            let name = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let lines: Vec<&str> = text.lines().collect();
            for (at, _) in lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.contains("send_bulletproof_payment_with_memo_inner("))
            {
                // The call's last argument is on the line before the one that closes it.
                let close = (at + 1..lines.len())
                    .find(|i| lines[*i].trim_start().starts_with(')'))
                    .unwrap();
                if lines[close - 1].trim() == "false," {
                    unguarded.push(name.clone());
                }
            }
        }
        unguarded.sort();
        assert_eq!(unguarded, ["co_pilot.rs", "silent_sos.rs"]);
        // Every SOS, courier-paid or decoy-paid, and the courier's float use that one call.
        let own = fs::read_to_string(src.join("silent_sos.rs")).unwrap();
        let body = &own[..own.find("#[cfg(test)]").unwrap()];
        assert!(!body.contains("cli_send_bulletproof_payment"));
        assert!(!body.contains("cli_send_to_recipient"));
    }

    #[test]
    fn only_a_decoy_with_guardians_arms_the_watch() {
        let dir = temp("arm");
        let kit_path = dir.join("credit.sos");
        let decoy = [7u8; 32];
        let real = [8u8; 32];
        ensure_cover(&kit_path);
        assert!(armed_for(&kit_path, &decoy).is_none(), "no guardians yet");
        let ana = xcr_sdk::stealth_keypair(&[1u8; 32]);
        enrol_guardian(
            &kit_path,
            &decoy,
            &ana.meta_address(),
            "Ana",
            "Sam",
            1,
            1,
            1,
        )
        .unwrap();
        let armed = armed_for(&kit_path, &decoy).expect("the decoy is armed");
        assert_eq!(armed.owner, xcr_sdk::pocket_keypair(&decoy).address());
        assert_eq!(armed.kit.guardians.len(), 1);
        assert!(
            armed_for(&kit_path, &real).is_none(),
            "the real wallet isn't"
        );

        // A payment the decoy is made to send is one to tell the guardians about. One the
        // owner did not choose is not: the SOS carrier (also when the decoy itself pays for
        // it) and the co-pilot protocol's notes all go out on a quiet thread, so an alarm
        // never raises another.
        let taken = NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: xcr_types::Hash32([0; 32]),
            amount: Amount::ZERO,
            new_state_root: xcr_types::Hash32([0; 32]),
            message: String::new(),
        };
        let forced = fast_pay(armed.owner, Amount::from_credits(5).unwrap());
        assert!(alarm_for(&armed, &forced, &taken).is_some());
        {
            let _outer = quiet();
            assert_eq!(alarm_for(&armed, &forced, &taken), None);
            {
                let _inner = quiet();
                assert_eq!(alarm_for(&armed, &forced, &taken), None);
            }
            assert_eq!(alarm_for(&armed, &forced, &taken), None, "still quiet");
        }
        assert!(alarm_for(&armed, &forced, &taken).is_some(), "and then not");
        // Quiet belongs to the thread that asked for it.
        let _here = quiet();
        let elsewhere = armed.clone();
        let (request, response) = (forced.clone(), taken.clone());
        assert!(
            std::thread::spawn(move || alarm_for(&elsewhere, &request, &response).is_some())
                .join()
                .unwrap()
        );
        drop(_here);
        // Under the owner's threshold nothing is said.
        set_transfer_threshold(&kit_path, &decoy, Amount::from_credits(6).unwrap()).unwrap();
        let armed = armed_for(&kit_path, &decoy).unwrap();
        assert_eq!(alarm_for(&armed, &forced, &taken), None);

        remove_guardian(&kit_path, &decoy, "Ana").unwrap();
        assert!(armed_for(&kit_path, &decoy).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn alerts_read_plainly() {
        let owner = xcr_sdk::pocket_keypair(&[7u8; 32]).address();
        let alert = |reason, id, state| SosAlert {
            owner,
            message: SosMessage::new(reason, &owner, id, 1_800_000_000, [1; 8]),
            received_unix: 1_800_000_005,
            state,
        };
        let cancelled = describe_alert(
            "Sam",
            &alert(
                SosReason::VaultWithdrawal,
                3,
                AlertState::Cancelled {
                    restored: Amount::from_credits(5).unwrap(),
                },
            ),
        );
        assert!(
            cancelled.contains("Sam") && cancelled.contains("#3"),
            "{cancelled}"
        );
        assert!(cancelled.contains("cancelled; 5"), "{cancelled}");
        let drill = describe_alert("Sam", &alert(SosReason::Drill, 0, AlertState::Noted));
        assert!(
            drill.contains("only a test") && !drill.contains('#'),
            "{drill}"
        );
        let paid = describe_alert("Sam", &alert(SosReason::Transfer, 0, AlertState::Noted));
        assert!(paid.contains("reach them another way"), "{paid}");
    }

    /// A note's memo is read with the output's `memo_key` alone: a memo sealed under `kdf` (the
    /// witness the recipient publishes when claiming) is not taken as an alert, in the current
    /// format or the retired one; the retired format under `memo_key` still opens.
    #[test]
    fn sos_memos_open_under_the_memo_key_only_never_the_claim_witness() {
        let kp = xcr_crypto::StealthKeypair::from_seed(&[0x51; 32]);
        let (out, kdf, memo_key) =
            xcr_crypto::derive_stealth_output_with_memo_key(&kp.meta_address(), &[0x0f; 32])
                .unwrap();
        let (scan_kdf, scan_memo_key) = kp.scan_and_open_with_memo_key(&out).unwrap();
        assert_eq!((scan_kdf, scan_memo_key), (kdf, memo_key));

        let alert = "SOS test alert";
        let sealed = xcr_crypto::seal_stealth_memo(&memo_key, alert);
        assert_eq!(
            open_sos_memo(&scan_memo_key, &sealed).as_deref(),
            Some(alert)
        );
        let under_kdf = xcr_crypto::seal_stealth_memo(&kdf, alert);
        assert_eq!(open_sos_memo(&scan_memo_key, &under_kdf), None);

        // The retired SHA-256 keystream format (`XCR.STEALTH.MEMO_ENC.V1`), as old wallets sealed it.
        let legacy = |key: &[u8; 32]| {
            let ks0 = xcr_crypto::domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[0u8]]).0;
            let mut ct: Vec<u8> = alert.bytes().zip(ks0).map(|(b, k)| b ^ k).collect();
            let mac = xcr_crypto::domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[key, &ct]).0;
            ct.extend_from_slice(&mac[..16]);
            ct
        };
        assert_eq!(
            open_sos_memo(&scan_memo_key, &legacy(&memo_key)).as_deref(),
            Some(alert)
        );
        assert_eq!(open_sos_memo(&scan_memo_key, &legacy(&kdf)), None);
    }
}
