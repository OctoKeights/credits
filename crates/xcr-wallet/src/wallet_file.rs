// SPDX-License-Identifier: Apache-2.0

//! The wallet file on disk: creating, loading, encrypting and moving it, the passphrase and
//! the network whose keys are in use.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_consensus::NetworkProfile;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    ActivityEntry, EncryptedActivityLog, ZeroizingSeed, encrypt_wallet_seed,
    is_encrypted_wallet_bytes, open_wallet_bytes,
};
use xcr_types::{Address, Amount};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::safe_send::{SafeSendError, cli_move_to_new_wallet_with_seeds};

/// Persisted 32-byte wallet master seed stored locally on disk (`XCRSEED1` + 32 bytes).
pub const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";

pub(crate) fn write_plain_wallet_seed(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut buf = Vec::with_capacity(40);
    buf.extend_from_slice(&WALLET_FILE_MAGIC);
    buf.extend_from_slice(seed);
    xcr_durable_fs::replace_file_durably(path, &buf)
}

/// Active CLI passphrase from `--password` or `XCR_WALLET_PASSWORD`, if non-empty.
pub fn active_cli_password() -> Option<String> {
    let override_pw = CLI_PASSWORD_OVERRIDE.lock().ok().and_then(|g| g.clone());
    override_pw
        .or_else(|| std::env::var("XCR_WALLET_PASSWORD").ok())
        .filter(|p| !p.is_empty())
}

/// Saves `seed` to `path`. When a passphrase is set (`--password` or `XCR_WALLET_PASSWORD`),
/// seals immediately in memory-hard `XCRENC03` format so plaintext `XCRSEED1` never touches disk.
pub fn save_wallet_seed(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    if let Some(pw) = active_cli_password() {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let sealed = encrypt_wallet_seed(seed, &pw, xcr_crypto::os_random_16(), 1)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        return xcr_durable_fs::replace_file_durably(path, &sealed);
    }
    write_plain_wallet_seed(path, seed)
}

static CLI_PASSWORD_OVERRIDE: Mutex<Option<String>> = Mutex::new(None);

/// Sets the in-process wallet passphrase supplied via `--password` on `xcr-cli`.
pub fn set_cli_wallet_password(password: Option<String>) {
    if let Ok(mut guard) = CLI_PASSWORD_OVERRIDE.lock() {
        *guard = password;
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
pub fn load_wallet_seed(path: &Path) -> io::Result<[u8; 32]> {
    let seed = cli_keys_seed(&load_master_seed(path)?);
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
pub fn load_master_seed(path: &Path) -> io::Result<[u8; 32]> {
    let override_pw = CLI_PASSWORD_OVERRIDE.lock().ok().and_then(|g| g.clone());
    let env_pass = override_pw.or_else(|| std::env::var("XCR_WALLET_PASSWORD").ok());
    let z = load_wallet_seed_with_password(path, env_pass.as_deref())?;
    Ok(*z.as_bytes())
}

/// Loads either a plaintext `XCRSEED1` wallet or an `XCRENC01` passphrase-encrypted wallet,
/// returning a `ZeroizingSeed` that scrubs RAM on `Drop`.
pub fn load_wallet_seed_with_password(
    path: &Path,
    password: Option<&str>,
) -> io::Result<ZeroizingSeed> {
    let raw = fs::read(path)?;
    open_wallet_bytes(&raw, password)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
}

/// Upgrades a wallet file on disk to the 80-byte memory-hard `XCRENC01` passphrase-encrypted format.
pub fn cli_encrypt_wallet_file(
    path: &Path,
    current_password: Option<&str>,
    new_password: &str,
    salt_entropy: [u8; 16],
) -> io::Result<()> {
    let z = load_wallet_seed_with_password(path, current_password)?;
    let sealed = encrypt_wallet_seed(z.as_bytes(), new_password, salt_entropy, 1)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    xcr_durable_fs::replace_file_durably(path, &sealed)
}

/// Decrypts an `XCRENC01` / `XCRENC03` wallet file back to plaintext `XCRSEED1` after verifying `password`.
pub fn cli_decrypt_wallet_file(path: &Path, password: &str) -> io::Result<()> {
    let raw = fs::read(path)?;
    if !is_encrypted_wallet_bytes(&raw) {
        return Ok(());
    }
    let z = open_wallet_bytes(&raw, Some(password))
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    write_plain_wallet_seed(path, z.as_bytes())
}

/// Reads and decrypts the local AEAD-encrypted `<wallet>.history` receipt log.
pub fn cli_read_activity_history(wallet_path: &Path) -> io::Result<Vec<ActivityEntry>> {
    let master = load_wallet_seed(wallet_path)?;
    let log = EncryptedActivityLog::load(&cli_sidecar_path(wallet_path, "history"), &master);
    Ok(log.entries().to_vec())
}

/// Signs an `xcrown1_` proof that this wallet controls its pocket address, for an exchange that
/// must check a self-hosted wallet (`docs/FINANCIAL_REGULATION.md` 2.2).
pub fn cli_prove_address(wallet_path: &Path, challenge: &str) -> io::Result<(Address, String)> {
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
pub fn cli_check_seed(wallet_path: &Path) -> io::Result<SeedCheck> {
    let raw = fs::read(wallet_path)?;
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

/// Replaces the wallet at `old_path` with a new one at `new_path` and moves its money across
/// ([`cli_move_to_new_wallet_with_seeds`]). The new wallet gets a fresh seed with this version's
/// mark, encrypted with `new_password` when one is given.
///
/// Safe to run again after a failure: an existing `new_path` holding a current seed is reused, so
/// the money never goes to a wallet whose words weren't shown.
pub fn cli_move_wallet(
    old_path: &Path,
    new_path: &Path,
    new_password: Option<&str>,
    node_addr: SocketAddr,
) -> io::Result<MoveWalletReport> {
    let old_seed = load_wallet_seed(old_path)?;
    let (new_seed, created) = if new_path.exists() {
        let raw = fs::read(new_path)?;
        let seed = *open_wallet_bytes(&raw, new_password)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?
            .as_bytes();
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
        if let Some(pw) = new_password.filter(|p| !p.is_empty()) {
            let sealed = encrypt_wallet_seed(&seed, pw, xcr_crypto::os_random_16(), 1)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            if let Some(parent) = new_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            xcr_durable_fs::replace_file_durably(new_path, &sealed)?;
        } else {
            save_wallet_seed(new_path, &seed)?;
        }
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
/// on `node_addr` with an initial devnet worker grant (`20.000000 XCR`, `25.000000 XCR` daily cap).
pub fn cli_init_wallet(
    wallet_path: &Path,
    seed_entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    save_wallet_seed(wallet_path, &seed_entropy)?;
    let grant_from_miner = Amount::from_credits(20).unwrap();
    let daily_limit = Amount::from_credits(25).unwrap();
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
