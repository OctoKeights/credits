// SPDX-License-Identifier: Apache-2.0

//! Silent guardian SOS, wallet side (`xcr_sdk::silent_sos` has the formats and the rules).
//!
//! **Owner, in calm times, with the real wallet open**: [`decoy_seed_for_setup`] turns the
//! wallet password and the duress PIN into the decoy's seed; [`enrol_guardian`] adds a guardian
//! to the kit and returns the pack to hand them; [`send_drill`] checks they can hear.
//!
//! **Owner, under the duress PIN**: [`after_vault_withdrawal`] and [`after_transfer`] are called
//! by the ordinary withdrawal and payment functions once the network has accepted what was
//! asked. They do nothing unless the kit beside the wallet opens with the seed in use, which
//! only the decoy's does. Then one small private payment goes to each guardian, by the same
//! function every private payment uses, with the SOS as its note. Nothing is printed, returned,
//! logged or written.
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
//!   the first time it withdraws from its vault or pays ([`ensure_cover`]), so the file is there
//!   either way and reads as random bytes either way. It is written at enrolment and never when
//!   an SOS is sent.
//! - `<wallet>.sosguard`: the guardian's book, sealed with the guardian's seed.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, io};

use xcr_crypto::{StealthMetaAddress, StealthOutput, decrypt_stealth_memo, os_random_32};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, VaultCancelWire, rpc_call};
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
use crate::transfers::cli_send_bulletproof_payment_with_memo_with_seed;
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
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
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
    kit.guardians
        .iter()
        .map(|g| {
            let nonce: [u8; 8] = os_random_32()[..8].try_into().expect("8 bytes");
            let memo = SosMessage::new(reason, vault_owner, withdrawal_id, now_unix, nonce)
                .to_memo(&g.key);
            let to = g.meta.to_uri();
            // Twice: the pocket's nonce may just have moved under a payment made beside this.
            let mut outcome = Err(String::from("not sent"));
            for _ in 0..2 {
                outcome = match cli_send_bulletproof_payment_with_memo_with_seed(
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
    match cli_send_bulletproof_payment_with_memo_with_seed(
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

/// Called once the network has queued a Safety Vault withdrawal for the wallet whose seed is
/// `seed`. If `seed` opens the kit at `kit_path` (it is the decoy's, and guardians are
/// enrolled), every guardian is sent an SOS naming the withdrawal, in the background. In every
/// other case it only makes sure the kit-sized file exists. It returns nothing either way.
pub fn after_vault_withdrawal(
    kit_path: &Path,
    seed: &[u8; 32],
    destination: Address,
    amount: Amount,
    node: SocketAddr,
) {
    ensure_cover(kit_path);
    let Some(kit) = open_kit(kit_path, seed).filter(|k| !k.guardians.is_empty()) else {
        return;
    };
    let seed = *seed;
    in_background(move || {
        let owner = xcr_sdk::pocket_keypair(&seed).address();
        let id = queued_withdrawal_id(&owner, &destination, amount, node);
        let _ = raise(
            &kit,
            &payer_for(&seed, kit.guardians.len(), node),
            &owner,
            SosReason::VaultWithdrawal,
            id,
            now_unix(),
            node,
        );
    });
}

/// Called once the network has taken a payment of `amount` from the wallet whose seed is
/// `seed`. As [`after_vault_withdrawal`], for a payment at least as large as the kit's
/// threshold: the guardians are told, though a payment can't be taken back.
pub fn after_transfer(kit_path: &Path, seed: &[u8; 32], amount: Amount, node: SocketAddr) {
    ensure_cover(kit_path);
    let Some(kit) =
        open_kit(kit_path, seed).filter(|k| !k.guardians.is_empty() && amount >= k.min_transfer)
    else {
        return;
    };
    let seed = *seed;
    in_background(move || {
        let owner = xcr_sdk::pocket_keypair(&seed).address();
        let _ = raise(
            &kit,
            &payer_for(&seed, kit.guardians.len(), node),
            &owner,
            SosReason::Transfer,
            0,
            now_unix(),
            node,
        );
    });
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
    let pack = GuardianPack::open(pack_code, &xcr_sdk::stealth_keypair(seed))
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
    /// Notes shaped like an SOS that no guarded owner made. Ignored.
    pub forged: usize,
    /// Genuine but dated too long ago, or in the future. Ignored.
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
            let (kdf, memo_key) = opened?;
            decrypt_stealth_memo(&memo_key, sealed).or_else(|| decrypt_stealth_memo(&kdf, sealed))
        })
        .collect())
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
            tx_id: ticket.tx_id(&owner),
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
            SosVerdict::NotSos | SosVerdict::Replayed => {}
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
        let pack = GuardianPack::open(&enrolled.pack_code, &ana).unwrap();
        assert_eq!(pack.owner(), enrolled.vault_owner);
        assert_eq!(pack.owner_label, "Sam");
        assert_eq!(pack.tickets.len(), 2);
        assert!(GuardianPack::open(&enrolled.pack_code, &xcr_sdk::stealth_keypair(&real)).is_err());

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
}
