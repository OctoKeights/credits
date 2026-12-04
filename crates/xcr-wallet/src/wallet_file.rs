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

//! The wallet file on disk: creating, loading, encrypting and moving it, the passphrase and
//! the network whose keys are in use.

use std::net::SocketAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_consensus::NetworkProfile;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    ActivityEntry, EncryptedActivityLog, OpenedWallet, SlotRole, ZeroizingPassphrase,
    ZeroizingSeed, is_encrypted_wallet_bytes, is_paired_wallet_bytes, keystore_needs_upgrade,
    open_and_pair, open_any_wallet, reseal_slot, seal_paired_wallet,
};

use crate::duress_pin::{
    forget_migration_backups, keystore_io_err as keystore_err, migrate_wallet_file,
    read_wallet_file,
};
use xcr_types::{Address, Amount};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::safe_send::{SafeSendError, cli_move_to_new_wallet_with_seeds};

/// Persisted 32-byte wallet master seed stored locally on disk (`XCRSEED1` + 32 bytes). The
/// magic is the plain format and its version ([`xcr_sdk::key_file::PLAIN_WALLET`]).
pub const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";

/// Asks for the passphrase of the wallet file at the path given, when it turns out to be
/// encrypted. `xcr-cli` passes a no-echo terminal prompt; an app passes nothing and gives the
/// passphrase up front ([`WalletFile::with_passphrase`]).
pub type PassphrasePrompt = Arc<dyn Fn(&Path) -> io::Result<ZeroizingPassphrase> + Send + Sync>;

#[derive(Clone)]
enum PassphraseSource {
    None,
    Given(ZeroizingPassphrase),
    Ask {
        prompt: PassphrasePrompt,
        answer: Arc<OnceLock<ZeroizingPassphrase>>,
        asking: Arc<Mutex<()>>,
    },
}

/// A wallet file and how to get the passphrase that opens it.
///
/// Every wallet function that opens the file takes one of these, so the passphrase travels with
/// the call that needs it: there is no process-wide password, no environment variable, and two
/// threads opening two wallets never see each other's passphrase. It dereferences to the file's
/// [`Path`], for the side files kept beside it.
#[derive(Clone)]
pub struct WalletFile {
    path: PathBuf,
    source: PassphraseSource,
}

impl std::fmt::Debug for WalletFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl WalletFile {
    /// A wallet file opened without a passphrase: only a plain (`XCRSEED1`) file opens, and a
    /// new file is written unencrypted.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            source: PassphraseSource::None,
        }
    }

    /// A wallet file with its passphrase. A new file is sealed with it.
    pub fn with_passphrase(path: impl Into<PathBuf>, passphrase: ZeroizingPassphrase) -> Self {
        let source = if passphrase.is_empty() {
            PassphraseSource::None
        } else {
            PassphraseSource::Given(passphrase)
        };
        Self {
            path: path.into(),
            source,
        }
    }

    /// A wallet file whose passphrase is asked for with `prompt` the first time an encrypted file
    /// is opened, and then kept by this value (and its clones) only. A new file is written
    /// unencrypted: choosing a passphrase is always explicit.
    pub fn asking(path: impl Into<PathBuf>, prompt: PassphrasePrompt) -> Self {
        Self {
            path: path.into(),
            source: PassphraseSource::Ask {
                prompt,
                answer: Arc::new(OnceLock::new()),
                asking: Arc::new(Mutex::new(())),
            },
        }
    }

    /// The same way of getting a passphrase, for another file (a new wallet, a sponsor's wallet).
    pub fn at(&self, path: impl Into<PathBuf>) -> Self {
        let source = match &self.source {
            PassphraseSource::Ask { prompt, .. } => PassphraseSource::Ask {
                prompt: prompt.clone(),
                answer: Arc::new(OnceLock::new()),
                asking: Arc::new(Mutex::new(())),
            },
            PassphraseSource::Given(_) | PassphraseSource::None => PassphraseSource::None,
        };
        Self {
            path: path.into(),
            source,
        }
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The passphrase a new file is sealed with: only one given explicitly.
    pub fn new_file_passphrase(&self) -> Option<&str> {
        match &self.source {
            PassphraseSource::Given(p) => Some(p.as_str()),
            _ => None,
        }
    }

    /// The passphrase to open a file whose bytes are `raw`: `None` for a plain file, otherwise the
    /// given one or the prompt's answer (asked once).
    pub fn passphrase_for(&self, raw: &[u8]) -> io::Result<Option<&str>> {
        if !is_encrypted_wallet_bytes(raw) {
            return Ok(None);
        }
        match &self.source {
            PassphraseSource::None => Ok(None),
            PassphraseSource::Given(p) => Ok(Some(p.as_str())),
            PassphraseSource::Ask {
                prompt,
                answer,
                asking,
            } => {
                let _one_at_a_time = asking.lock().unwrap_or_else(|e| e.into_inner());
                if answer.get().is_none() {
                    let typed = prompt(&self.path)?;
                    let _ = answer.set(typed);
                }
                Ok(answer.get().map(ZeroizingPassphrase::as_str))
            }
        }
    }
}

impl Deref for WalletFile {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for WalletFile {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// Anything a wallet can be opened from: a [`WalletFile`], or a bare path (plain files only).
pub trait WalletSource {
    /// The wallet file's path.
    fn wallet_path(&self) -> &Path;
    /// The passphrase for a file whose bytes are `raw` ([`WalletFile::passphrase_for`]).
    fn passphrase_for(&self, raw: &[u8]) -> io::Result<Option<&str>>;
}

impl WalletSource for WalletFile {
    fn wallet_path(&self) -> &Path {
        &self.path
    }
    fn passphrase_for(&self, raw: &[u8]) -> io::Result<Option<&str>> {
        WalletFile::passphrase_for(self, raw)
    }
}

impl WalletSource for Path {
    fn wallet_path(&self) -> &Path {
        self
    }
    fn passphrase_for(&self, _raw: &[u8]) -> io::Result<Option<&str>> {
        Ok(None)
    }
}

impl WalletSource for PathBuf {
    fn wallet_path(&self) -> &Path {
        self
    }
    fn passphrase_for(&self, _raw: &[u8]) -> io::Result<Option<&str>> {
        Ok(None)
    }
}

/// Writes `bytes` to `path` through a temporary file and a rename, so a crash never leaves half a
/// wallet file, creating the folder first. A wallet file a newer version wrote is never replaced
/// ([`crate::duress_pin::write_wallet_file`]).
pub(crate) fn write_wallet_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    crate::duress_pin::write_wallet_file(path, bytes)
}

/// The bytes of a new wallet file holding `seed`: the two-slot `XCRENC06` file
/// ([`xcr_sdk::seal_paired_wallet`]) under `passphrase`, the same shape every app writes, or a
/// plain `XCRSEED1` file when there is none.
pub fn new_wallet_file_bytes(seed: &[u8; 32], passphrase: Option<&str>) -> io::Result<Vec<u8>> {
    match passphrase.filter(|p| !p.is_empty()) {
        Some(pw) => Ok(seal_paired_wallet(seed, pw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            .to_vec()),
        None => {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(&WALLET_FILE_MAGIC);
            buf.extend_from_slice(seed);
            Ok(buf)
        }
    }
}

/// Saves `seed` as the new wallet file `wallet`: sealed in the two-slot `XCRENC06` format when
/// a passphrase was given for it ([`WalletFile::new_file_passphrase`]), so the seed never
/// touches the disk in the clear; a plain `XCRSEED1` file otherwise.
///
/// It never replaces a file that is already there (`init-wallet`, `recover`, `century-recover`,
/// `combine-backup` and every other command that makes a wallet). That file may hold the only
/// copy of a seed whose recovery words were never written down, and writing over it would
/// lose those funds for good. A file from a newer version of Credits gets that refusal
/// instead ([`read_wallet_file`]).
pub fn save_wallet_seed(wallet: &WalletFile, seed: &[u8; 32]) -> io::Result<()> {
    let path = wallet.path();
    if fs::symlink_metadata(path).is_ok() {
        if let Ok(raw) = fs::read(path) {
            crate::duress_pin::refuse_newer_wallet(path, &raw)?;
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists and may hold a wallet; it was left as it is. Choose another file name, or move the old file somewhere safe first (keep it until its recovery words are written down and checked)",
                path.display()
            ),
        ));
    }
    write_wallet_bytes(
        wallet.path(),
        &new_wallet_file_bytes(seed, wallet.new_file_passphrase())?,
    )
}

/// Opens the wallet file `wallet`.
///
/// - An older format ([`keystore_needs_upgrade`]) is written again as a two-slot `XCRENC06` file
///   once it has opened (a legacy file with a decoy stays until its duress PIN is set again: see
///   [`xcr_sdk::open_and_pair`]). The old file is kept beside it as `<name>.v<old>.bak`,
///   owner-only ([`migrate_wallet_file`]).
/// - A current encrypted file that opens deletes any such backup ([`forget_migration_backups`]).
/// - A file a newer version of Credits wrote is refused and left as it is ([`read_wallet_file`]).
pub fn open_wallet_file<W: WalletSource + ?Sized>(wallet: &W) -> io::Result<OpenedWallet> {
    let path = wallet.wallet_path();
    let raw = read_wallet_file(path)?;
    let pass = wallet.passphrase_for(&raw)?;
    match pass {
        Some(pw) if keystore_needs_upgrade(&raw) => {
            let (opened, upgraded) = open_and_pair(&raw, pw).map_err(keystore_err)?;
            if let Some(file) = upgraded {
                migrate_wallet_file(path, &raw, &file)?;
            }
            Ok(opened)
        }
        _ => {
            let opened = open_any_wallet(&raw, pass).map_err(keystore_err)?;
            if pass.is_some() {
                forget_migration_backups(path);
            }
            Ok(opened)
        }
    }
}

static CLI_NETWORK: Mutex<NetworkProfile> = Mutex::new(NetworkProfile::Mainnet);

/// Sets the network this `xcr-cli` run is for (`--testnet`, `--devnet`; mainnet otherwise). It
/// picks which of the wallet's keys every command uses ([`xcr_sdk::network_seed`]).
pub fn set_cli_network(network: NetworkProfile) {
    if let Ok(mut guard) = CLI_NETWORK.lock() {
        *guard = network;
    }
}

/// The network this run is for ([`set_cli_network`]); mainnet unless set.
pub fn cli_network() -> NetworkProfile {
    CLI_NETWORK
        .lock()
        .map(|g| *g)
        .unwrap_or(NetworkProfile::Mainnet)
}

/// What every signature this run makes commits to: its network and that network's genesis
/// ([`NetworkProfile::chain_domain`]). A signature made on one network is refused on any other.
pub fn cli_chain() -> xcr_types::ChainDomain {
    cli_network().chain_domain()
}

/// The node a wallet at `wallet_path` talks to on this run's network, from its own list of nodes
/// saved beside the wallet (`peers-<network>.txt`, [`xcr_net::PeerBook`]). The network's
/// built-in seeds only introduce the wallet to other nodes; they answer requests only while the
/// wallet knows nothing else.
pub fn cli_wallet_node(wallet_path: &Path) -> SocketAddr {
    let network = cli_network();
    let seeds: Vec<SocketAddr> = network
        .seed_nodes()
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let dir = wallet_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file = dir.join(format!("peers-{}.txt", network_file_name(network)));
    let mut book = xcr_net::PeerBook::open(Some(file), &seeds);
    if book.needs_introductions() {
        book.introduce_over_rpc(Duration::from_secs(2));
    }
    book.current(&xcr_crypto::os_random_32())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9400)))
}

pub(crate) fn network_file_name(network: NetworkProfile) -> &'static str {
    match network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    }
}

/// Returns the network-scoped sidecar path beside `wallet_path`:
/// `<stem>.<ext>` on `Mainnet`, `<stem>.testnet.<ext>` on `TestnetBeta`, and
/// `<stem>.devnet.<ext>` on `LocalDevnet`, so Testnet/Devnet history, subscriptions, pool caches,
/// receipts, deeds, and cancellable journals never collide with Mainnet state.
pub fn sidecar_path_for_network(wallet_path: &Path, network: NetworkProfile, ext: &str) -> PathBuf {
    match network {
        NetworkProfile::Mainnet => wallet_path.with_extension(ext),
        NetworkProfile::TestnetBeta => wallet_path.with_extension(format!("testnet.{ext}")),
        NetworkProfile::LocalDevnet => wallet_path.with_extension(format!("devnet.{ext}")),
    }
}

/// Network-scoped sidecar path for the active [`cli_network`].
pub fn cli_sidecar_path(wallet_path: &Path, ext: &str) -> PathBuf {
    sidecar_path_for_network(wallet_path, cli_network(), ext)
}

/// The seed `master_seed` gives on this run's network: what every key comes from.
pub fn cli_keys_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    xcr_sdk::network_seed(master_seed, cli_network())
}

/// The wallet's seed on this run's network ([`cli_network`]). Every command that signs, receives
/// or shows an address uses this; only the recovery words, backups and the release key use the
/// master seed itself ([`load_master_seed`]).
///
/// Opening a wallet file also tells this process where that wallet keeps its new-recipient
/// shield settings ([`crate::co_pilot::register_shield_store`]), so every send from it is
/// checked against them.
pub fn load_wallet_seed<W: WalletSource + ?Sized>(wallet: &W) -> io::Result<[u8; 32]> {
    let path = wallet.wallet_path();
    let seed = cli_keys_seed(&load_master_seed(wallet)?);
    crate::co_pilot::register_shield_store(
        &seed,
        crate::co_pilot::cli_co_pilot_path_for(path, &seed),
    );
    // Every wallet, the same call: see `silent_sos::arm`.
    crate::silent_sos::arm(&crate::silent_sos::sos_kit_path(path), &seed);
    Ok(seed)
}

/// The wallet file's master seed, the same on every network. For the recovery words, backups and
/// the release key only; keys come from [`load_wallet_seed`].
pub fn load_master_seed<W: WalletSource + ?Sized>(wallet: &W) -> io::Result<[u8; 32]> {
    Ok(*open_wallet_file(wallet)?.seed.as_bytes())
}

/// Opens the wallet file at `path` with `password` (plain, one-slot or two-slot), returning a
/// `ZeroizingSeed` that scrubs RAM on `Drop`. It never rewrites the file.
pub fn load_wallet_seed_with_password(
    path: &Path,
    password: Option<&str>,
) -> io::Result<ZeroizingSeed> {
    let raw = read_wallet_file(path)?;
    open_any_wallet(&raw, password)
        .map(|o| o.seed)
        .map_err(keystore_err)
}

/// Encrypts the wallet file `wallet` under `new_password`, or changes its password.
///
/// A two-slot file keeps both slots: only the slot `wallet`'s passphrase opens is sealed again,
/// so a decoy in the other slot keeps opening ([`xcr_sdk::reseal_slot`]). Any other file (plain,
/// one-slot, or older) becomes a two-slot `XCRENC06` file with random bytes in the other slot,
/// the same shape every wallet file has. Written through a temporary file and a rename.
pub fn cli_encrypt_wallet_file(wallet: &WalletFile, new_password: &str) -> io::Result<()> {
    if new_password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the new passphrase must not be empty",
        ));
    }
    let raw = read_wallet_file(wallet.path())?;
    let opened = open_any_wallet(&raw, wallet.passphrase_for(&raw)?).map_err(keystore_err)?;
    let file = match opened.slot {
        Some(slot) if is_paired_wallet_bytes(&raw) => reseal_slot(
            &raw,
            slot,
            opened.seed.as_bytes(),
            new_password,
            opened.role,
        )
        .map_err(keystore_err)?,
        _ => {
            debug_assert_eq!(opened.role, SlotRole::Alone);
            seal_paired_wallet(opened.seed.as_bytes(), new_password).map_err(keystore_err)?
        }
    };
    write_wallet_bytes(wallet.path(), &file)
}

/// Writes the seed of the encrypted wallet file `wallet` to a new plain `XCRSEED1` file at `out`.
///
/// The encrypted file is never touched. `out` must not exist yet (so nothing, least of all the
/// encrypted original, is overwritten); it is written through a temporary file and a rename and,
/// on Unix, readable by its owner only.
pub fn cli_decrypt_wallet_file(wallet: &WalletFile, out: &Path) -> io::Result<()> {
    let raw = read_wallet_file(wallet.path())?;
    if !is_encrypted_wallet_bytes(&raw) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not encrypted", wallet.path().display()),
        ));
    }
    let same = out == wallet.path()
        || matches!(
            (fs::canonicalize(out), fs::canonicalize(wallet.path())),
            (Ok(a), Ok(b)) if a == b
        );
    if same || out.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists; name a new file for the decrypted copy",
                out.display()
            ),
        ));
    }
    let opened = open_any_wallet(&raw, wallet.passphrase_for(&raw)?).map_err(keystore_err)?;
    let plain = new_wallet_file_bytes(opened.seed.as_bytes(), None)?;
    write_new_private_file(out, &plain)
}

/// Writes `bytes` as the new file `out`: into a temporary file beside it that only the owner can
/// read (on Unix), flushed to disk, then linked into place without replacing anything. If `out`
/// appeared meanwhile, nothing is written.
fn write_new_private_file(out: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".{}.tmp",
        xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..6])
    ));
    let tmp = out.with_file_name(name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = opts.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    // A hard link never replaces an existing file; a file system without hard links gets a
    // rename after a last check instead.
    let placed = written.and_then(|()| match fs::hard_link(&tmp, out) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) if out.exists() => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(_) => fs::rename(&tmp, out),
    });
    let _ = fs::remove_file(&tmp);
    placed?;
    xcr_durable_fs::sync_parent_dir(out)
}

/// Reads and decrypts the local AEAD-encrypted `<wallet>.history` receipt log.
pub fn cli_read_activity_history(wallet_path: &WalletFile) -> io::Result<Vec<ActivityEntry>> {
    let master = load_wallet_seed(wallet_path)?;
    let log = EncryptedActivityLog::load(&cli_sidecar_path(wallet_path, "history"), &master);
    Ok(log.entries().to_vec())
}

/// Signs an `xcrown1_` proof that this wallet controls its pocket address, for an exchange that
/// must check a self-hosted wallet (`docs/FINANCIAL_REGULATION.md` 2.2).
pub fn cli_prove_address(
    wallet_path: &WalletFile,
    challenge: &str,
) -> io::Result<(Address, String)> {
    let master = load_wallet_seed(wallet_path)?;
    let proof = xcr_sdk::prove_pocket_ownership(&crate::cli_chain(), &master, challenge)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((
        xcr_sdk::wallet_keys::pocket_keypair(&master).address(),
        proof,
    ))
}

/// Whether a wallet file's seed is safe to keep (see `xcr_sdk::is_current_seed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedCheck {
    /// The wallet's pocket address.
    pub address: Address,
    /// `true` if the seed carries this version's mark. `false` means an earlier build made it and
    /// it may be guessable: move the money to a new wallet.
    pub current: bool,
    /// `true` if the file is an old keystore whose clear-text salt is half the seed.
    pub file_leaks_seed: bool,
}

/// Checks whether the wallet at `wallet_path` was made by this version or by an earlier build
/// whose seeds can be guessed.
pub fn cli_check_seed(wallet_path: &WalletFile) -> io::Result<SeedCheck> {
    let raw = read_wallet_file(wallet_path)?;
    let seed = load_master_seed(wallet_path)?;
    Ok(SeedCheck {
        address: xcr_sdk::pocket_keypair(&cli_keys_seed(&seed)).address(),
        current: xcr_sdk::is_current_seed(&seed),
        file_leaks_seed: xcr_sdk::keystore_leaks_seed(&raw, &seed),
    })
}

/// What [`cli_move_wallet`] did.
#[derive(Clone, Debug)]
pub struct MoveWalletReport {
    /// The new wallet's pocket address.
    pub new_address: Address,
    /// The new wallet's printable 24-word card, when this call created it. `None` when an earlier,
    /// interrupted move had already created it: its words were shown then.
    pub new_words_card: Option<String>,
    /// How much was moved; zero if the old wallet held nothing spendable.
    pub moved: Amount,
}

/// Replaces the wallet `old_wallet` with a new one, `new_wallet`, and moves its money across
/// ([`cli_move_to_new_wallet_with_seeds`]). The new wallet gets a fresh seed with this version's
/// mark, sealed in the two-slot format under `new_wallet`'s passphrase when one is given.
///
/// Safe to run again after a failure: an existing `new_path` holding a current seed is reused, so
/// the money never goes to a wallet whose words weren't shown.
pub fn cli_move_wallet(
    old_wallet: &WalletFile,
    new_wallet: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<MoveWalletReport> {
    let new_path = new_wallet.path();
    let old_seed = load_wallet_seed(old_wallet)?;
    let (new_seed, created) = if new_path.exists() {
        let seed = load_master_seed(new_wallet)?;
        if !xcr_sdk::is_current_seed(&seed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} was also made by an earlier build; choose a new file name",
                    new_path.display()
                ),
            ));
        }
        (seed, false)
    } else {
        let seed = xcr_sdk::new_master_seed();
        // Written encrypted from the start: the seed never touches the disk in the clear.
        save_wallet_seed(new_wallet, &seed)?;
        (seed, true)
    };
    let new_master = new_seed;
    let new_seed = cli_keys_seed(&new_master);
    if old_seed == new_seed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the old and new wallet files hold the same seed",
        ));
    }
    let spendable = match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket {
            address: xcr_sdk::pocket_keypair(&old_seed).address(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        _ => Amount::ZERO,
    };
    let moved = cli_move_to_new_wallet_with_seeds(&old_seed, &new_seed, spendable, node_addr)
        .map_err(|e| match e {
            SafeSendError::Network(e) => e,
            SafeSendError::Rejected(m) => io::Error::other(m),
        })?;
    Ok(MoveWalletReport {
        new_address: xcr_sdk::pocket_keypair(&new_seed).address(),
        new_words_card: created.then(|| xcr_sdk::format_backup_card_24(&new_master)),
        moved,
    })
}

/// Initializes a new local wallet seed file and registers its `Spending Pocket` key
/// on `node_addr` with an initial devnet worker grant (`20.000000 XCR`) and the protocol's
/// default daily limit (`DEFAULT_POCKET_DAILY_LIMIT`).
pub fn cli_init_wallet(
    wallet_path: &WalletFile,
    seed_entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    save_wallet_seed(wallet_path, &seed_entropy)?;
    let grant_from_miner = Amount::from_credits(20).unwrap();
    let daily_limit = xcr_types::DEFAULT_POCKET_DAILY_LIMIT;
    let (address, public_key, signature) = xcr_sdk::sign_pocket_registration(
        &cli_chain(),
        &cli_keys_seed(&seed_entropy),
        daily_limit,
        grant_from_miner,
    );
    let req = NodeRpcRequest::RegisterPocket {
        address,
        public_key,
        grant_from_miner,
        daily_limit,
        signature,
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    Ok((address, resp))
}
