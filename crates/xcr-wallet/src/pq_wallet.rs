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

//! **Quantum-safe shielded pool wallet** (`docs/QUANTUM_READINESS.md` item 14, stage 5): shield,
//! send privately, unshield, and audit with viewing keys.
//!
//! The wallet's pool keys derive from its seed (separately from its Pocket keys). Scanning
//! downloads every published note, rebuilds the note tree locally (so no node learns which
//! notes are the wallet's), decrypts the wallet's notes with its incoming viewing key, and asks
//! the node which of their nullifiers are spent.
//!
//! A wallet keeps what it has scanned in an encrypted cache beside the wallet file
//! (`<wallet>.poolcache`), so the next scan downloads only notes published since. The cache
//! holds the note commitments (public) and the wallet's own encrypted notes; which notes are
//! the wallet's is private, so the whole file is encrypted with ChaCha20-Poly1305 under a key
//! derived from the incoming viewing key. Every scan still checks the rebuilt tree against the
//! node's root, and rescans from nothing if they differ.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::node_rpc::rpc_call;
use xcr_crypto::domain_hash;
use xcr_net::{MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse};
use xcr_stark::pool::{
    EncryptedNote, FullViewingKey, IncomingViewingKey, LegacySweepKey, Note, NoteTree, SpendingKey,
    create_note, digest_bytes, digest_from_bytes, nullifier,
};
use xcr_stark::pool_air::{LegacySweepInput, SpendInput};
use xcr_stark::pool_innocence::{
    CleanLeaf, CleanSet, PoolInnocence, prove_pool_innocence, verify_pool_innocence,
};
use xcr_stark::pool_tx::{
    Deposit, PoolTx, Withdrawal, address_from_uri, address_to_uri, build_legacy_sweep_pool_tx,
    build_pool_tx, note_from_bytes,
};
use xcr_stark::rpo::Digest;
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use crate::{WalletFile, load_wallet_seed};

/// Proving takes a second or more; verifying a few milliseconds.
const POOL_RPC_TIMEOUT: Duration = Duration::from_secs(20);

pub const IVK_PREFIX: &str = "xcrivk1_";
pub const FVK_PREFIX: &str = "xcrfvk1_";

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Domain tag for the wallet's shielded-pool keys.
pub const POOL_KEYS_TAG: &str = "XCR.WALLET.POOL_KEYS.V1";

/// The wallet's pool keys (domain-separated from its Pocket and stealth keys).
pub fn pool_spending_key(seed: &[u8; 32]) -> SpendingKey {
    SpendingKey::from_seed(&domain_hash(POOL_KEYS_TAG, &[seed]).0)
}

/// `(address/shielded: address, xcrivk1_ incoming viewing key, xcrfvk1_ full viewing key)`.
pub fn cli_pool_keys(wallet_path: &WalletFile) -> io::Result<(String, String, String)> {
    let key = pool_spending_key(&load_wallet_seed(wallet_path)?);
    Ok((
        address_to_uri(&key.address()),
        format!(
            "{IVK_PREFIX}{}",
            hex(&key.incoming_viewing_key().to_bytes())
        ),
        format!("{FVK_PREFIX}{}", hex(&key.full_viewing_key().to_bytes())),
    ))
}

/// A viewing key parsed from `xcrivk1_` or `xcrfvk1_`.
pub enum ViewingKey {
    Incoming(IncomingViewingKey),
    Full(FullViewingKey),
}

pub fn parse_viewing_key(s: &str) -> Option<ViewingKey> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix(FVK_PREFIX) {
        return FullViewingKey::from_bytes(&unhex(h)?).map(ViewingKey::Full);
    }
    IncomingViewingKey::from_bytes(&unhex(s.strip_prefix(IVK_PREFIX)?)?).map(ViewingKey::Incoming)
}

/// The pool as a wallet sees it after a scan.
pub struct PoolView {
    pub tree: NoteTree,
    pub pool_balance: Amount,
    /// This wallet's notes: `(note, position, spent)`. `spent` is `None` with only an incoming
    /// viewing key (it can't compute nullifiers).
    pub notes: Vec<(Note, u32, Option<bool>)>,
}

impl PoolView {
    /// Value of the notes known to be unspent.
    pub fn unspent_value(&self) -> u64 {
        self.notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .map(|(n, _, _)| n.value)
            .sum()
    }

    /// Value received (all notes found, spent or not).
    pub fn received_value(&self) -> u64 {
        self.notes.iter().map(|(n, _, _)| n.value).sum()
    }
}

const SCAN_CACHE_MAGIC: [u8; 8] = *b"XCRPSC01";

/// Where a wallet keeps its pool scan cache: beside the wallet file, scoped by network.
pub fn scan_cache_path(wallet_path: &Path) -> PathBuf {
    crate::cli_sidecar_path(wallet_path, "poolcache")
}

/// What a wallet has already scanned: every note commitment so far, and its own notes as
/// published (still encrypted to its viewing key) with their positions.
#[derive(Default, Debug, PartialEq)]
struct ScanCache {
    commitments: Vec<[u8; 32]>,
    own: Vec<(u32, Vec<u8>)>,
}

fn scan_cache_key(ivk: &IncomingViewingKey) -> [u8; 32] {
    domain_hash("XCR.WALLET.POOL_SCAN_CACHE.V1", &[&ivk.to_bytes()]).0
}

impl ScanCache {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.commitments.len() * 32);
        out.extend_from_slice(&(self.commitments.len() as u32).to_le_bytes());
        for cm in &self.commitments {
            out.extend_from_slice(cm);
        }
        out.extend_from_slice(&(self.own.len() as u32).to_le_bytes());
        for (pos, raw) in &self.own {
            out.extend_from_slice(&pos.to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(raw);
        }
        out
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = b.get(pos..pos.checked_add(n)?)?;
            pos += n;
            Some(s)
        };
        let count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let mut commitments = Vec::with_capacity(count.min(1 << 20));
        for _ in 0..count {
            commitments.push(take(32)?.try_into().ok()?);
        }
        let own_count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        let mut own = Vec::with_capacity(own_count.min(1 << 16));
        for _ in 0..own_count {
            let at = u32::from_le_bytes(take(4)?.try_into().ok()?);
            let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            own.push((at, take(len)?.to_vec()));
        }
        (pos == b.len()).then_some(Self { commitments, own })
    }

    /// Reads and decrypts the cache; `None` if it is missing, from another key, or damaged.
    fn load(path: &Path, ivk: &IncomingViewingKey) -> Option<Self> {
        let file = fs::read(path).ok()?;
        if file.len() < 8 + 12 + 16 || file[..8] != SCAN_CACHE_MAGIC {
            return None;
        }
        let nonce: [u8; 12] = file[8..20].try_into().ok()?;
        let tag: [u8; 16] = file[file.len() - 16..].try_into().ok()?;
        let mut body = file[20..file.len() - 16].to_vec();
        xcr_crypto::chacha20poly1305::open_in_place(
            &scan_cache_key(ivk),
            &nonce,
            &SCAN_CACHE_MAGIC,
            &mut body,
            &tag,
        )
        .then_some(())?;
        Self::decode(&body)
    }

    /// Encrypts and writes the cache atomically.
    fn save(&self, path: &Path, ivk: &IncomingViewingKey) -> io::Result<()> {
        let mut nonce = [0u8; 12];
        xcr_crypto::os_random_fill(&mut nonce);
        let mut body = self.encode();
        let tag = xcr_crypto::chacha20poly1305::seal_in_place(
            &scan_cache_key(ivk),
            &nonce,
            &SCAN_CACHE_MAGIC,
            &mut body,
        );
        let mut file = Vec::with_capacity(36 + body.len());
        file.extend_from_slice(&SCAN_CACHE_MAGIC);
        file.extend_from_slice(&nonce);
        file.extend_from_slice(&body);
        file.extend_from_slice(&tag);
        let tmp = path.with_extension("poolcache.tmp");
        xcr_durable_fs::write_synced(&tmp, &file)?;
        xcr_durable_fs::rename_durably(&tmp, path)
    }
}

/// Downloads the notes published since the last scan (all of them without a cache), rebuilds
/// the tree and finds this key's notes. With `cache`, picks up from what it saved last time and
/// saves the result.
pub fn scan_pool(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    cache: Option<&Path>,
) -> io::Result<PoolView> {
    let saved = cache.and_then(|p| ScanCache::load(p, ivk));
    let from_cache = saved.is_some();
    match scan_from(node_addr, ivk, nk, saved.unwrap_or_default()) {
        // The node's root disagrees with what the cache holds: start again from nothing.
        Err(e) if from_cache && e.kind() == io::ErrorKind::InvalidData => {
            scan_from(node_addr, ivk, nk, ScanCache::default())
        }
        other => other,
    }
    .and_then(|(view, updated)| {
        if let Some(path) = cache {
            updated.save(path, ivk)?;
        }
        Ok(view)
    })
}

/// Trial-decrypts `encs` with `ivk` across the machine's cores. Each attempt is an ML-KEM
/// decapsulation (about 80 µs) and must stay one, to keep the pool quantum-safe, so the
/// speed-up comes from doing them side by side (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.4).
fn decrypt_in_parallel(ivk: &IncomingViewingKey, encs: &[EncryptedNote]) -> Vec<Option<Note>> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16);
    if encs.len() < 8 || threads == 1 {
        return encs.iter().map(|e| ivk.decrypt(e)).collect();
    }
    let chunk = encs.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = encs
            .chunks(chunk)
            .map(|c| s.spawn(move || c.iter().map(|e| ivk.decrypt(e)).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

fn scan_from(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
    mut cache: ScanCache,
) -> io::Result<(PoolView, ScanCache)> {
    let mut tree = NoteTree::new();
    let mut found = Vec::new();
    for cm in &cache.commitments {
        tree.append(digest_from_bytes(cm).ok_or_else(|| bad("damaged scan cache"))?);
    }
    for (at, raw) in &cache.own {
        if let Some(n) = note_from_bytes(raw).and_then(|enc| ivk.decrypt(&enc))
            && (*at as usize) < tree.len()
        {
            found.push((n, *at));
        }
    }
    let (pool_balance, node_root) = loop {
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::GetPqPoolNotes {
                start_index: tree.len() as u32,
            },
            POOL_RPC_TIMEOUT,
        )?;
        let NodeRpcResponse::PqPoolNotes {
            total_notes,
            notes,
            pool_balance: bal,
            root,
            ..
        } = resp
        else {
            return Err(bad(format!("unexpected node response: {resp:?}")));
        };
        if notes.is_empty() {
            if tree.len() as u32 != total_notes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node returned an incomplete note listing",
                ));
            }
            break (bal, root);
        }
        let encs = notes
            .iter()
            .map(|raw| note_from_bytes(raw).ok_or_else(|| bad("malformed note from node")))
            .collect::<io::Result<Vec<_>>>()?;
        let mine = decrypt_in_parallel(ivk, &encs);
        for ((raw, enc), note) in notes.into_iter().zip(&encs).zip(mine) {
            let pos = tree.append(enc.cm);
            cache.commitments.push(digest_bytes(&enc.cm));
            if let Some(n) = note {
                found.push((n, pos));
                cache.own.push((pos, raw));
            }
        }
    };
    // The tree we rebuilt must be the node's: otherwise a node lied about the notes (or the
    // cache is stale).
    if digest_bytes(&tree.root()) != node_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "note tree doesn't match the node's root",
        ));
    }
    let mut notes = Vec::with_capacity(found.len());
    for chunk in found.chunks(MAX_PQ_NULLIFIER_QUERY) {
        let status: Vec<Option<bool>> = match nk {
            None => vec![None; chunk.len()],
            Some(nk) => {
                let nfs = chunk
                    .iter()
                    .map(|(n, pos)| digest_bytes(&nullifier(&n.commitment(), nk, *pos)))
                    .collect();
                match rpc_call(
                    node_addr,
                    &NodeRpcRequest::CheckPqNullifiers { nullifiers: nfs },
                    POOL_RPC_TIMEOUT,
                )? {
                    NodeRpcResponse::PqNullifierStatus { spent } if spent.len() == chunk.len() => {
                        spent.into_iter().map(Some).collect()
                    }
                    other => return Err(bad(format!("unexpected node response: {other:?}"))),
                }
            }
        };
        notes.extend(
            chunk
                .iter()
                .cloned()
                .zip(status)
                .map(|((n, p), s)| (n, p, s)),
        );
    }
    Ok((
        PoolView {
            tree,
            pool_balance,
            notes,
        },
        cache,
    ))
}

/// Scans with this wallet's own keys.
pub fn cli_pool_scan(wallet_path: &WalletFile, node_addr: SocketAddr) -> io::Result<PoolView> {
    let key = pool_spending_key(&load_wallet_seed(wallet_path)?);
    scan_pool(
        node_addr,
        &key.incoming_viewing_key(),
        Some(&key.nk),
        Some(&scan_cache_path(wallet_path)),
    )
}

/// Audits any wallet from an exported viewing key (incoming or full).
pub fn cli_pool_audit(viewing_key: &str, node_addr: SocketAddr) -> io::Result<PoolView> {
    match parse_viewing_key(viewing_key).ok_or_else(|| bad("invalid xcrivk1_ / xcrfvk1_ key"))? {
        ViewingKey::Incoming(ivk) => scan_pool(node_addr, &ivk, None, None),
        ViewingKey::Full(fvk) => {
            let nk = fvk.nk;
            scan_pool(node_addr, &fvk.incoming, Some(&nk), None)
        }
    }
}

fn entropy(label: &str) -> [u8; 32] {
    domain_hash(label, &[&xcr_crypto::os_random_32()]).0
}

/// How long a wallet keeps resending a pool spend that a node asked it to send again: one that
/// reached the committee while it was voting on a seal, or a busy node.
const POOL_RESEND_FOR: Duration = Duration::from_secs(30);

/// How long a wallet waits for a final pool spend to be settled by its epoch's seal.
pub const POOL_SETTLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether a refusal asks the wallet to send the same transaction again.
fn asks_to_resend(message: &str) -> bool {
    message.contains("again")
}

/// Sends a pool transaction. A pool spend is final when the node answers that it is accepted:
/// the committee has certified it (`docs/CONSENSUS_PONC.md` §4.3.1). One that the node asks to
/// have sent again (it reached the committee while it was voting on a seal) is resent for up to
/// [`POOL_RESEND_FOR`]; resending the same transaction can never pay twice.
pub(crate) fn submit(node_addr: SocketAddr, tx: &PoolTx) -> io::Result<NodeRpcResponse> {
    let started = Instant::now();
    loop {
        let answer = rpc_call(
            node_addr,
            &NodeRpcRequest::PqPoolTransact {
                tx_bytes: tx.to_bytes(),
            },
            POOL_RPC_TIMEOUT,
        )?;
        match &answer {
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } if asks_to_resend(message) && started.elapsed() < POOL_RESEND_FOR => {
                std::thread::sleep(Duration::from_millis(250));
            }
            _ => return Ok(answer),
        }
    }
}

/// Where a pool spend stands, as a node reports it (`GetPoolSpendStatus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSpendState {
    /// One of the `xcr_net::POOL_SPEND_*` values.
    pub state: u8,
    /// The epoch the spend was certified or settled in.
    pub epoch: u64,
    /// The spend's encrypted outputs, once it is final.
    pub notes: Vec<Vec<u8>>,
}

impl PoolSpendState {
    /// The state's name, for people.
    pub fn label(&self) -> &'static str {
        match self.state {
            xcr_net::POOL_SPEND_VOTING => "voting",
            xcr_net::POOL_SPEND_FINAL => "final",
            xcr_net::POOL_SPEND_SETTLED => "settled",
            xcr_net::POOL_SPEND_FROZEN => "frozen",
            xcr_net::POOL_SPEND_REFUSED => "refused",
            _ => "unknown",
        }
    }
}

/// Parses a pool spend's transaction id (64 hex digits, as `pool-send` prints it).
pub fn parse_pool_tx_id(text: &str) -> Option<Hash32> {
    let bytes: [u8; 32] = unhex(text.trim())?.try_into().ok()?;
    Some(Hash32(bytes))
}

/// Asks a node where the pool spend `tx_id` stands.
pub fn cli_pool_spend_status(tx_id: Hash32, node_addr: SocketAddr) -> io::Result<PoolSpendState> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPoolSpendStatus { tx_id },
        POOL_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PoolSpendStatus {
            tx_id: answered,
            state,
            epoch,
            notes,
        } if answered == tx_id => Ok(PoolSpendState {
            state,
            epoch,
            notes,
        }),
        other => Err(bad(format!("unexpected node response: {other:?}"))),
    }
}

/// Waits until the pool spend `tx_id` is settled: its outputs have places in the note tree and
/// can be spent. Fails if the spend is frozen or refused, or after `timeout`.
pub fn wait_pool_spend_settled(
    tx_id: Hash32,
    node_addr: SocketAddr,
    timeout: Duration,
) -> io::Result<PoolSpendState> {
    let started = Instant::now();
    loop {
        let status = cli_pool_spend_status(tx_id, node_addr)?;
        match status.state {
            xcr_net::POOL_SPEND_SETTLED => return Ok(status),
            xcr_net::POOL_SPEND_FROZEN | xcr_net::POOL_SPEND_REFUSED => {
                return Err(bad(format!("pool spend {tx_id} was {}", status.label())));
            }
            _ if started.elapsed() >= timeout => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "pool spend {tx_id} is {} and not settled yet",
                        status.label()
                    ),
                ));
            }
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// Waits for the spend an accepted pool receipt names to be settled. Any other answer is
/// returned as it is.
pub fn wait_receipt_settled(
    answer: NodeRpcResponse,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id,
        ..
    } = &answer
    {
        wait_pool_spend_settled(*contract_id, node_addr, POOL_SETTLE_TIMEOUT)?;
    }
    Ok(answer)
}

/// The notes among a final spend's encrypted outputs that `ivk` opens: what a recipient was
/// paid. Any other key opens none of them (`docs/ZK_COMPLIANCE.md` §2).
pub fn notes_received(ivk: &IncomingViewingKey, outputs: &[Vec<u8>]) -> Vec<Note> {
    outputs
        .iter()
        .filter_map(|raw| note_from_bytes(raw).and_then(|enc| ivk.decrypt(&enc)))
        .collect()
}

/// How much the pool spend `tx_id` paid this wallet, as soon as it is final: `None` while it is
/// not final yet.
pub fn cli_pool_received(
    wallet_path: &WalletFile,
    tx_id: Hash32,
    node_addr: SocketAddr,
) -> io::Result<(PoolSpendState, Option<u64>)> {
    let key = pool_spending_key(&load_wallet_seed(wallet_path)?);
    let status = cli_pool_spend_status(tx_id, node_addr)?;
    let paid = matches!(
        status.state,
        xcr_net::POOL_SPEND_FINAL | xcr_net::POOL_SPEND_SETTLED
    )
    .then(|| {
        notes_received(&key.incoming_viewing_key(), &status.notes)
            .iter()
            .map(|n| n.value)
            .sum()
    });
    Ok((status, paid))
}

fn new_note(
    to: &xcr_stark::pool::ShieldedAddress,
    value: u64,
    memo: &[u8],
) -> io::Result<(Note, EncryptedNote)> {
    create_note(to, value, memo, &entropy("XCR.WALLET.POOL.NOTE.V1"))
        .ok_or_else(|| bad("note value too large or memo too long"))
}

/// Builds a deposit of `amount` from this wallet's Pocket into its own pool address. The note
/// is worth `amount - fee`.
pub fn build_shield_tx(
    wallet_path: &WalletFile,
    amount: Amount,
    fee: Amount,
    root: xcr_stark::rpo::Digest,
) -> io::Result<PoolTx> {
    let seed = load_wallet_seed(wallet_path)?;
    let key = pool_spending_key(&seed);
    let mut pocket = xcr_sdk::pocket_keypair(&seed);
    let value = amount
        .bits()
        .checked_sub(fee.bits())
        .filter(|v| *v > 0)
        .ok_or_else(|| bad("amount must exceed the fee"))?;
    let out = new_note(&key.address(), value, b"")?;
    let deposit = Deposit {
        from: pocket.address(),
        amount: amount.bits(),
        public_key: pocket.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &crate::cli_chain(),
        root,
        &[],
        &[out],
        fee.bits(),
        Some(deposit),
        None,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    let sig = xcr_sdk::sign_self_contained(&mut pocket, tx.tx_id(&crate::cli_chain()).as_bytes());
    tx.deposit.as_mut().unwrap().signature = sig;
    Ok(tx)
}

/// Shields `amount` (fee included) from the wallet's Pocket into its pool notes.
pub fn cli_pool_shield(
    wallet_path: &WalletFile,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let view = cli_pool_scan(wallet_path, node_addr)?;
    let tx = build_shield_tx(wallet_path, amount, fee, view.tree.root())?;
    submit(node_addr, &tx)
}

/// Picks up to two unspent notes covering `need`, largest first.
fn select_notes(view: &PoolView, need: u64) -> io::Result<Vec<(Note, u32)>> {
    select_notes_where(view, need, |_, _| true)
}

/// Picks up to two unspent notes that pass `eligible` covering `need`, largest first.
fn select_notes_where(
    view: &PoolView,
    need: u64,
    eligible: impl Fn(&Note, u32) -> bool,
) -> io::Result<Vec<(Note, u32)>> {
    let mut unspent: Vec<(Note, u32)> = view
        .notes
        .iter()
        .filter(|(n, p, s)| *s == Some(false) && eligible(n, *p))
        .map(|(n, p, _)| (n.clone(), *p))
        .collect();
    unspent.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
    for k in 1..=2.min(unspent.len()) {
        let pick = &unspent[..k];
        if pick.iter().map(|(n, _)| n.value).sum::<u64>() >= need {
            return Ok(pick.to_vec());
        }
    }
    Err(bad(format!(
        "not enough in two notes: need {}, largest two hold {}",
        Amount::from_bits(need).format_symbolic(),
        Amount::from_bits(unspent.iter().take(2).map(|(n, _)| n.value).sum()).format_symbolic()
    )))
}

/// Builds a spend: `pay` (to a shielded address) and/or `withdraw` (to a Pocket), with change
/// back to this wallet.
pub fn build_spend_tx(
    wallet_path: &WalletFile,
    view: &PoolView,
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<PoolTx> {
    let key = pool_spending_key(&load_wallet_seed(wallet_path)?);
    let pay_value = pay.map_or(0, |(_, a, _)| a.bits());
    let out_value = withdraw.map_or(0, |(_, a)| a.bits());
    let need = pay_value + out_value + fee.bits();
    let picked = select_notes(view, need)?;
    spend_picked(&crate::cli_chain(), &key, view, &picked, pay, withdraw, fee).map(|(tx, _)| tx)
}

/// Builds a spend of exactly the notes `picked`, returning the transaction and its inputs.
fn spend_picked(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    picked: &[(Note, u32)],
    pay: Option<(&str, Amount, &[u8])>,
    withdraw: Option<(Address, Amount)>,
    fee: Amount,
) -> io::Result<(PoolTx, Vec<SpendInput>)> {
    let pay_value = pay.map_or(0, |(_, a, _)| a.bits());
    let out_value = withdraw.map_or(0, |(_, a)| a.bits());
    let need = pay_value + out_value + fee.bits();
    let total: u64 = picked.iter().map(|(n, _)| n.value).sum();
    let inputs: Vec<SpendInput> = picked
        .iter()
        .map(|(note, pos)| SpendInput {
            note: note.clone(),
            position: *pos,
            path: view.tree.path(*pos).unwrap(),
            ask: key.ask,
            nk: key.nk,
        })
        .collect();
    let mut outputs = Vec::new();
    if let Some((to, amount, memo)) = pay {
        let addr = address_from_uri(to).ok_or_else(|| bad("invalid address/shielded: address"))?;
        outputs.push(new_note(&addr, amount.bits(), memo)?);
    }
    let change = total - need;
    // Every transaction has at least one output; an unshield with no change sends 0 to self.
    if change > 0 || outputs.is_empty() {
        outputs.push(new_note(&key.address(), change, b"change")?);
    }
    let withdrawal = withdraw.map(|(to, a)| Withdrawal {
        to,
        amount: a.bits(),
    });
    let tx = build_pool_tx(
        chain,
        view.tree.root(),
        &inputs,
        &outputs,
        fee.bits(),
        None,
        withdrawal,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    Ok((tx, inputs))
}

/// A pool payment with its zero-knowledge Proof of Innocence (`docs/ZK_COMPLIANCE.md` §4), as
/// the payer hands it to the recipient. The payer does not submit it: the recipient checks the
/// proof first and then has the network accept this very transaction
/// ([`accept_innocent_payment`]), so funds that fail the check never arrive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnocentPayment {
    pub tx: PoolTx,
    pub poi: PoolInnocence,
}

const INNOCENT_PAYMENT_MAGIC: [u8; 4] = *b"XPP1";

impl InnocentPayment {
    pub fn to_bytes(&self) -> Vec<u8> {
        let tx = self.tx.to_bytes();
        let mut out = INNOCENT_PAYMENT_MAGIC.to_vec();
        out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        out.extend_from_slice(&tx);
        out.extend_from_slice(&self.poi.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(&INNOCENT_PAYMENT_MAGIC)?;
        let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let tx = PoolTx::from_bytes(rest.get(4..4usize.checked_add(len)?)?)?;
        let poi = PoolInnocence::from_bytes(rest.get(4 + len..)?)?;
        Some(Self { tx, poi })
    }
}

/// Builds a private payment of `amount` to the `address/shielded:` address `to` that spends only notes
/// in the clean-deposit set `clean`, with a Proof of Innocence for every note it spends. Notes
/// are never merged first: a merged note is a new commitment that is in no clean set.
#[allow(clippy::too_many_arguments)]
pub fn build_innocent_payment(
    chain: &ChainDomain,
    key: &SpendingKey,
    view: &PoolView,
    to: &str,
    amount: Amount,
    memo: &[u8],
    fee: Amount,
    clean: &CleanSet,
) -> io::Result<InnocentPayment> {
    let need = amount.bits().saturating_add(fee.bits());
    let picked = select_notes_where(view, need, |n, p| clean.contains(&n.commitment(), p))
        .map_err(|e| bad(format!("in notes from the clean-deposit set: {e}")))?;
    let (tx, inputs) = spend_picked(
        chain,
        key,
        view,
        &picked,
        Some((to, amount, memo)),
        None,
        fee,
    )?;
    let leaves: Vec<CleanLeaf> = inputs
        .iter()
        .map(|i| clean.leaf(&i.note.commitment(), i.position))
        .collect::<Option<_>>()
        .ok_or_else(|| bad("a picked note is not in the clean-deposit set"))?;
    let poi = prove_pool_innocence(
        chain,
        &tx,
        &inputs,
        &leaves,
        clean.root(),
        entropy("XCR.WALLET.POOL.POI.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    Ok(InnocentPayment { tx, poi })
}

/// Scans the pool and builds an [`InnocentPayment`] from this wallet against the clean-deposit
/// set `clean_set` (its published leaves, 32 bytes each). Nothing is submitted.
pub fn cli_pool_pay_innocent(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    clean_set: &[u8],
    node_addr: SocketAddr,
) -> io::Result<InnocentPayment> {
    let clean = CleanSet::from_bytes(clean_set).ok_or_else(|| bad("malformed clean set"))?;
    let seed = load_wallet_seed(wallet_path)?;
    crate::co_pilot::gate(&seed, &crate::co_pilot::ShieldTo::text(to), amount)?;
    let key = pool_spending_key(&seed);
    let view = cli_pool_scan(wallet_path, node_addr)?;
    build_innocent_payment(
        &crate::cli_chain(),
        &key,
        &view,
        to,
        amount,
        memo.as_bytes(),
        fee,
        &clean,
    )
}

/// The recipient's side of an [`InnocentPayment`]: checks the Proof of Innocence against the
/// clean-deposit sets it accepts, checks the payment pays this wallet (`ivk`), then has the
/// network accept this very transaction with `submit`. Returns the notes received. Refused if
/// any check fails or the network refuses the transaction (for instance because the payer spent
/// the proven note in another payment).
pub fn accept_innocent_payment(
    chain: &ChainDomain,
    payment: &InnocentPayment,
    accepted_roots: &[Digest],
    ivk: &IncomingViewingKey,
    submit: impl FnOnce(&PoolTx) -> io::Result<NodeRpcResponse>,
) -> io::Result<Vec<Note>> {
    verify_pool_innocence(chain, &payment.tx, &payment.poi, accepted_roots)
        .map_err(|e| bad(format!("Proof of Innocence refused: {e}")))?;
    let received: Vec<Note> = payment
        .tx
        .outputs
        .iter()
        .filter_map(|o| ivk.decrypt(o))
        .collect();
    if received.is_empty() {
        return Err(bad("this payment pays someone else"));
    }
    match submit(&payment.tx)? {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => Ok(received),
        NodeRpcResponse::ContractReceipt { message, .. } => {
            Err(bad(format!("the network refused the payment: {message}")))
        }
        other => Err(bad(format!("unexpected response: {other:?}"))),
    }
}

/// [`accept_innocent_payment`] for this wallet, submitting through `node_addr`. `accepted_roots`
/// are the clean-deposit set roots the recipient accepts (32 bytes each, as published).
pub fn cli_pool_accept_innocent(
    wallet_path: &WalletFile,
    payment: &[u8],
    accepted_roots: &[[u8; 32]],
    node_addr: SocketAddr,
) -> io::Result<Vec<Note>> {
    let payment =
        InnocentPayment::from_bytes(payment).ok_or_else(|| bad("malformed pool payment"))?;
    let roots = accepted_roots
        .iter()
        .map(|r| digest_from_bytes(r))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| bad("malformed clean-deposit set root"))?;
    let key = pool_spending_key(&load_wallet_seed(wallet_path)?);
    accept_innocent_payment(
        &crate::cli_chain(),
        &payment,
        &roots,
        &key.incoming_viewing_key(),
        |tx| submit(node_addr, tx),
    )
}

/// Automatically consolidates pairs of unspent shielded notes (`2 -> 1` self-transfers) whenever
/// `need` cannot be covered by two notes alone, until the largest two unspent notes cover `need`.
pub fn consolidate_until_covered(
    wallet_path: &WalletFile,
    need: u64,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<PoolView> {
    let seed = load_wallet_seed(wallet_path)?;
    let key = pool_spending_key(&seed);
    let self_uri = address_to_uri(&key.address());
    let mut view = cli_pool_scan(wallet_path, node_addr)?;
    while select_notes(&view, need).is_err() {
        let mut unspent: Vec<(Note, u32)> = view
            .notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false))
            .map(|(n, p, _)| (n.clone(), *p))
            .collect();
        if unspent.len() <= 2 {
            break;
        }
        let total_unspent: u64 = unspent.iter().map(|(n, _)| n.value).sum();
        if total_unspent < need.saturating_add(fee.bits()) {
            return Err(bad(format!(
                "insufficient shielded pool balance: need {} (plus merge fee), total unspent is {}",
                Amount::from_bits(need).format_symbolic(),
                Amount::from_bits(total_unspent).format_symbolic(),
            )));
        }
        // Merge the two largest notes first so fewer consolidation rounds are needed.
        unspent.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
        let pair = &unspent[..2];
        let pair_sum = pair[0].0.value + pair[1].0.value;
        let Some(merged_val) = pair_sum.checked_sub(fee.bits()).filter(|&v| v > 0) else {
            return Err(bad(
                "unspent notes are too small to cover consolidation fee",
            ));
        };
        let inputs: Vec<SpendInput> = pair
            .iter()
            .map(|(note, pos)| SpendInput {
                note: note.clone(),
                position: *pos,
                path: view.tree.path(*pos).unwrap(),
                ask: key.ask,
                nk: key.nk,
            })
            .collect();
        let out = new_note(&address_from_uri(&self_uri).unwrap(), merged_val, b"merge")?;
        let merge_tx = build_pool_tx(
            &crate::cli_chain(),
            view.tree.root(),
            &inputs,
            &[out],
            fee.bits(),
            None,
            None,
            entropy("XCR.WALLET.POOL.MERGE.V1"),
        )
        .map_err(|e| bad(e.to_string()))?;
        match submit(node_addr, &merge_tx)? {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                ..
            } => {
                // The merged note can be spent once the seal has placed it in the tree.
                wait_pool_spend_settled(contract_id, node_addr, POOL_SETTLE_TIMEOUT)?;
                view = cli_pool_scan(wallet_path, node_addr)?;
            }
            NodeRpcResponse::ContractReceipt { message, .. } => {
                return Err(bad(format!("note consolidation rejected: {message}")));
            }
            other => {
                return Err(bad(format!("unexpected consolidation response: {other:?}")));
            }
        }
    }
    Ok(view)
}

/// Sends `amount` privately to an `address/shielded:` address, auto-consolidating notes if needed.
pub fn cli_pool_send(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    crate::co_pilot::gate(
        &load_wallet_seed(wallet_path)?,
        &crate::co_pilot::ShieldTo::text(to),
        amount,
    )?;
    let need = amount.bits().saturating_add(fee.bits());
    let view = consolidate_until_covered(wallet_path, need, fee, node_addr)?;
    let tx = build_spend_tx(
        wallet_path,
        &view,
        Some((to, amount, memo.as_bytes())),
        None,
        fee,
    )?;
    submit(node_addr, &tx)
}

/// Unshields `amount` from the pool to a public Pocket, auto-consolidating notes if needed.
pub fn cli_pool_unshield(
    wallet_path: &WalletFile,
    to: Address,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let need = amount.bits().saturating_add(fee.bits());
    let view = consolidate_until_covered(wallet_path, need, fee, node_addr)?;
    let tx = build_spend_tx(wallet_path, &view, None, Some((to, amount)), fee)?;
    submit(node_addr, &tx)
}

/// Exports the restricted `xcrlegacy1_...` [`LegacySweepKey`] for an estate executor. Contains zero
/// `ask` spend secret: it can never spend while the owner is alive, and after Legacy finalization
/// can only route `100%` of shielded notes into the owner's finalized `LegacySplitPolicy`.
pub fn cli_pool_export_legacy_sweep_key(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    Ok(export_legacy_sweep_key_with_seed(&seed))
}

pub fn export_legacy_sweep_key_with_seed(seed: &[u8; 32]) -> (Address, String) {
    let pocket_addr = xcr_sdk::pocket_keypair(seed).address();
    let lsk = pool_spending_key(seed).legacy_sweep_key();
    (pocket_addr, lsk.to_uri())
}

/// Scans all unspent shielded notes belonging to `legacy_key_uri` (`xcrlegacy1_...`) and sweeps
/// them in `1..=2`-note STARK proofs (`LegacySweepAir`) into `deceased_account`'s finalized
/// on-chain `LegacySplitPolicy` percentage router.
pub fn cli_pool_legacy_sweep(
    legacy_key_uri: &str,
    deceased_account: Address,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    let lsk = LegacySweepKey::from_uri(legacy_key_uri)
        .ok_or_else(|| bad("invalid `xcrlegacy1_...` LegacySweepKey URI"))?;
    let mut results = Vec::new();
    loop {
        let view = scan_pool(node_addr, &lsk.fvk.incoming, Some(&lsk.fvk.nk), None)?;
        let mut unspent: Vec<(Note, u32)> = view
            .notes
            .iter()
            .filter(|(_, _, s)| *s == Some(false) && n_gt_zero(&n_val(s)))
            .map(|(n, p, _)| (n.clone(), *p))
            .filter(|(n, _)| n.value > 0)
            .collect();
        if unspent.is_empty() {
            break;
        }
        unspent.sort_by_key(|(n, _)| std::cmp::Reverse(n.value));
        let batch: Vec<(Note, u32)> = unspent.into_iter().take(2).collect();
        let batch_sum: u64 = batch.iter().map(|(n, _)| n.value).sum();
        let Some(swept_bits) = batch_sum.checked_sub(fee.bits()).filter(|&v| v > 0) else {
            break;
        };
        let inputs: Vec<LegacySweepInput> = batch
            .iter()
            .map(|(note, pos)| LegacySweepInput {
                note: note.clone(),
                position: *pos,
                path: view.tree.path(*pos).unwrap(),
                ak: lsk.ak,
                nk: lsk.fvk.nk,
                lsk: lsk.lsk,
            })
            .collect();
        let dummy = new_note(&lsk.dummy_address(), 0, b"")?;
        let tx = build_legacy_sweep_pool_tx(
            &crate::cli_chain(),
            view.tree.root(),
            deceased_account,
            &inputs,
            dummy,
            fee.bits(),
            entropy("XCR.WALLET.POOL.LEGACY_SWEEP.V1"),
        )
        .map_err(|e| bad(e.to_string()))?;
        let resp = submit(node_addr, &tx)?;
        let ok = matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        );
        results.push((Amount::from_bits(swept_bits), resp));
        if !ok {
            break;
        }
    }
    Ok(results)
}

#[inline]
fn n_val(_s: &Option<bool>) -> u64 {
    1
}

#[inline]
fn n_gt_zero(v: &u64) -> bool {
    *v > 0
}

/// Submits an already-built transaction (for tests and offline signing).
pub fn cli_pool_submit(tx: &PoolTx, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    submit(node_addr, tx)
}

/// A clean-set publisher's side of an [`InnocentPayment`] (`docs/ZK_COMPLIANCE.md` §4 item 6):
/// checks the proofs against the roots `set` has published, has the network accept this very
/// transaction with `submit`, then adds the payment's outputs at their positions in the pool
/// (`pool` returns the pool's note commitments in order). Returns how many outputs were added; a
/// payment carried forward before adds none. The publisher needs no key and learns only what is
/// public and the zero-knowledge proofs.
pub fn admit_innocent_payment(
    chain: &ChainDomain,
    set: &mut CleanSet,
    payment: &InnocentPayment,
    submit: impl FnOnce(&PoolTx) -> io::Result<NodeRpcResponse>,
    pool: impl FnOnce() -> io::Result<Vec<Digest>>,
) -> io::Result<usize> {
    verify_pool_innocence(chain, &payment.tx, &payment.poi, set.roots())
        .map_err(|e| bad(format!("Proof of Innocence refused: {e}")))?;
    match submit(&payment.tx)? {
        NodeRpcResponse::ContractReceipt { accepted: true, .. } => {}
        NodeRpcResponse::ContractReceipt { message, .. } => {
            return Err(bad(format!("the network refused the payment: {message}")));
        }
        other => return Err(bad(format!("unexpected response: {other:?}"))),
    }
    set.carry_forward(chain, &payment.tx, &payment.poi, &pool()?)
        .map_err(|e| bad(format!("not carried forward: {e}")))
}

/// Every note commitment in the pool, in order, checked against the node's root.
pub fn fetch_pool_commitments(node_addr: SocketAddr) -> io::Result<Vec<Digest>> {
    let mut tree = NoteTree::new();
    let mut out = Vec::new();
    loop {
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::GetPqPoolNotes {
                start_index: out.len() as u32,
            },
            POOL_RPC_TIMEOUT,
        )?;
        let NodeRpcResponse::PqPoolNotes {
            total_notes,
            notes,
            root,
            ..
        } = resp
        else {
            return Err(bad(format!("unexpected node response: {resp:?}")));
        };
        if notes.is_empty() {
            if out.len() as u32 != total_notes || digest_bytes(&tree.root()) != root {
                return Err(bad("node returned an inconsistent note listing"));
            }
            return Ok(out);
        }
        for raw in &notes {
            let cm = note_from_bytes(raw)
                .ok_or_else(|| bad("malformed note from node"))?
                .cm;
            tree.append(cm);
            out.push(cm);
        }
    }
}

/// [`admit_innocent_payment`] for the clean set saved at `set_path`, through `node_addr`; saves
/// the set if anything was added.
pub fn cli_pool_carry_forward(
    set_path: &Path,
    payment: &[u8],
    node_addr: SocketAddr,
) -> io::Result<(usize, Digest)> {
    let mut set =
        CleanSet::from_bytes(&fs::read(set_path)?).ok_or_else(|| bad("malformed clean set"))?;
    let payment =
        InnocentPayment::from_bytes(payment).ok_or_else(|| bad("malformed pool payment"))?;
    let added = admit_innocent_payment(
        &crate::cli_chain(),
        &mut set,
        &payment,
        |tx| submit(node_addr, tx),
        || fetch_pool_commitments(node_addr),
    )?;
    if added > 0 {
        let tmp = set_path.with_extension("tmp");
        fs::write(&tmp, set.to_bytes())?;
        fs::rename(&tmp, set_path)?;
    }
    Ok((added, set.root()))
}

#[cfg(test)]
mod scan_cache_tests {
    use super::*;

    #[test]
    fn scan_cache_round_trips_and_only_opens_with_its_key() {
        let key = SpendingKey::from_seed(&[4; 32]);
        let other = SpendingKey::from_seed(&[5; 32]);
        let cache = ScanCache {
            commitments: vec![[1; 32], [2; 32], [3; 32]],
            own: vec![(1, vec![9; 40])],
        };
        let dir = std::env::temp_dir().join(format!("xcr_scan_cache_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.poolcache");
        cache.save(&path, &key.incoming_viewing_key()).unwrap();
        assert_eq!(
            ScanCache::load(&path, &key.incoming_viewing_key()),
            Some(cache)
        );
        assert_eq!(ScanCache::load(&path, &other.incoming_viewing_key()), None);
        // The file reveals nothing in clear, and any change to it is refused.
        let mut bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(32).any(|w| w == [2u8; 32]));
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(ScanCache::load(&path, &key.incoming_viewing_key()), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The pool commands open the wallet the way every other command does: an encrypted wallet
    /// opens with its passphrase, and without it nothing is derived.
    #[test]
    fn pool_keys_come_from_an_encrypted_wallet_opened_with_its_passphrase() {
        let dir = std::env::temp_dir().join(format!("xcr_pq_sealed_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealed.wallet");
        let master = [0x3c; 32];
        let wallet = WalletFile::with_passphrase(&path, "correct horse battery".into());
        crate::save_wallet_seed(&wallet, &master).unwrap();
        assert!(xcr_sdk::is_encrypted_wallet_bytes(
            &fs::read(&path).unwrap()
        ));

        let key = pool_spending_key(&crate::cli_keys_seed(&master));
        let (address, ivk, fvk) = cli_pool_keys(&wallet).unwrap();
        assert_eq!(address, address_to_uri(&key.address()));
        assert_eq!(
            ivk,
            format!(
                "{IVK_PREFIX}{}",
                hex(&key.incoming_viewing_key().to_bytes())
            )
        );
        assert!(fvk.starts_with(FVK_PREFIX));

        assert!(cli_pool_keys(&WalletFile::new(&path)).is_err());
        let wrong = WalletFile::with_passphrase(&path, "wrong".into());
        assert!(cli_pool_keys(&wrong).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod innocence_tests {
    use super::*;
    use xcr_types::Hash32;

    const CHAIN: ChainDomain = ChainDomain::new("xcr-wallet-poi-test", Hash32([0x4e; 32]));

    fn receipt(accepted: bool) -> NodeRpcResponse {
        NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id: Hash32::ZERO,
            amount: Amount::ZERO,
            new_state_root: Hash32::ZERO,
            message: if accepted { "ok" } else { "double spend" }.into(),
        }
    }

    /// Alice's wallet holds a clean note (in the published set) and a dirty one.
    fn alice_view(alice: &SpendingKey) -> (PoolView, CleanSet) {
        let mut tree = NoteTree::new();
        let mut notes = Vec::new();
        let mut clean_notes = Vec::new();
        for (value, seed, clean) in [(5_000u64, 1u8, true), (90_000, 2, false)] {
            let (note, enc) = create_note(&alice.address(), value, b"", &[seed; 32]).unwrap();
            let pos = tree.append(enc.cm);
            if clean {
                clean_notes.push((enc.cm, pos));
            }
            notes.push((note, pos, Some(false)));
        }
        let view = PoolView {
            tree,
            pool_balance: Amount::ZERO,
            notes,
        };
        (view, CleanSet::from_notes(&clean_notes))
    }

    /// Proves CLAIM-PRIV-02: the wallet attaches the zero-knowledge proof, spending only clean
    /// notes, and the recipient's wallet verifies it before the payment is accepted; a payment it
    /// cannot vouch for is refused at each end.
    #[test]
    fn the_wallet_attaches_the_clean_origin_proof_and_the_recipient_verifies_it() {
        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let bob = SpendingKey::from_seed(&[0x52; 32]);
        let carol = SpendingKey::from_seed(&[0x53; 32]);
        let (view, clean) = alice_view(&alice);
        let bob_uri = address_to_uri(&bob.address());
        let fee = Amount::from_bits(10);

        // Allowed: 4,000 fits in the clean note; the proof travels with the payment.
        let paid = build_innocent_payment(
            &CHAIN,
            &alice,
            &view,
            &bob_uri,
            Amount::from_bits(4_000),
            b"order 7",
            fee,
            &clean,
        )
        .unwrap();
        let wire = InnocentPayment::from_bytes(&paid.to_bytes()).unwrap();
        assert_eq!(wire, paid);
        let mut submitted = false;
        let got = accept_innocent_payment(
            &CHAIN,
            &wire,
            &[clean.root()],
            &bob.incoming_viewing_key(),
            |_| {
                submitted = true;
                Ok(receipt(true))
            },
        )
        .unwrap();
        assert!(submitted);
        assert_eq!(got.iter().map(|n| n.value).sum::<u64>(), 4_000);

        // Refused by the payer's wallet: 20,000 needs the dirty note.
        assert!(
            build_innocent_payment(
                &CHAIN,
                &alice,
                &view,
                &bob_uri,
                Amount::from_bits(20_000),
                b"",
                fee,
                &clean,
            )
            .is_err()
        );

        // Refused by the recipient, before anything is submitted: a set it does not accept,
        // a payment to someone else, or a proof from another payment.
        let never = |_: &PoolTx| -> io::Result<NodeRpcResponse> { panic!("must not submit") };
        let other_set = CleanSet::from_notes(&[([xcr_stark::Fp::ONE; 4], 0)]).root();
        let refused = [
            accept_innocent_payment(
                &CHAIN,
                &wire,
                &[other_set],
                &bob.incoming_viewing_key(),
                never,
            ),
            accept_innocent_payment(
                &CHAIN,
                &wire,
                &[clean.root()],
                &carol.incoming_viewing_key(),
                never,
            ),
        ];
        assert!(refused.iter().all(|r| r.is_err()));
        let another = build_innocent_payment(
            &CHAIN,
            &alice,
            &view,
            &bob_uri,
            Amount::from_bits(3_000),
            b"",
            fee,
            &clean,
        )
        .unwrap();
        let swapped = InnocentPayment {
            tx: another.tx,
            poi: paid.poi.clone(),
        };
        assert!(
            accept_innocent_payment(
                &CHAIN,
                &swapped,
                &[clean.root()],
                &bob.incoming_viewing_key(),
                never
            )
            .is_err()
        );

        // The publisher carries the accepted payment forward to its outputs, once; it needs no
        // key, only the payment, the proofs and the pool's public commitments.
        let mut set = clean.clone();
        let pool = || {
            let mut cms: Vec<Digest> = (0..view.tree.len() as u32)
                .map(|p| view.tree.leaf(p).unwrap())
                .collect();
            cms.extend(wire.tx.outputs.iter().map(|o| o.cm));
            Ok(cms)
        };
        let ok = |_: &PoolTx| Ok(receipt(true));
        assert_eq!(
            admit_innocent_payment(&CHAIN, &mut set, &wire, ok, pool).unwrap(),
            wire.tx.outputs.len()
        );
        assert_eq!(
            admit_innocent_payment(&CHAIN, &mut set, &wire, ok, pool).unwrap(),
            0
        );
        let restored = CleanSet::from_bytes(&set.to_bytes()).unwrap();
        assert_eq!(restored.roots(), set.roots());
        // Refused by a publisher whose set the proof is not against, before submitting.
        let mut foreign = CleanSet::from_notes(&[([xcr_stark::Fp::ONE; 4], 0)]);
        assert!(admit_innocent_payment(&CHAIN, &mut foreign, &wire, never, pool).is_err());

        // Refused when the network will not accept this very transaction.
        assert!(
            accept_innocent_payment(
                &CHAIN,
                &wire,
                &[clean.root()],
                &bob.incoming_viewing_key(),
                |_| Ok(receipt(false))
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod disclosure_tests {
    use super::*;
    use xcr_stark::pool_tx::note_bytes;

    /// Proves CLAIM-PRIV-12.
    #[test]
    fn only_the_recipients_viewing_key_opens_what_a_payment_paid() {
        let bob = SpendingKey::from_seed(&[0xb0; 32]);
        let carol = SpendingKey::from_seed(&[0xc0; 32]);
        let alice = SpendingKey::from_seed(&[0xa0; 32]);
        let (_, to_bob) = create_note(&bob.address(), 600, b"rent", &[1; 32]).unwrap();
        let (_, change) = create_note(&alice.address(), 390, b"change", &[2; 32]).unwrap();
        let outputs = vec![note_bytes(&to_bob), note_bytes(&change)];

        // Bob's incoming viewing key opens his payment and nothing else.
        let seen = notes_received(&bob.incoming_viewing_key(), &outputs);
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].value, seen[0].memo.as_slice()),
            (600, &b"rent"[..])
        );
        // The full viewing key Bob may give an auditor opens the same, and still cannot spend.
        let fvk = parse_viewing_key(&format!(
            "{FVK_PREFIX}{}",
            hex(&bob.full_viewing_key().to_bytes())
        ));
        let Some(ViewingKey::Full(fvk)) = fvk else {
            panic!("a full viewing key parses");
        };
        assert_eq!(notes_received(&fvk.incoming, &outputs), seen);
        // Anyone else, including a node holding the same bytes, opens nothing of Bob's.
        assert!(notes_received(&carol.incoming_viewing_key(), &outputs).is_empty());
        let alices = notes_received(&alice.incoming_viewing_key(), &outputs);
        assert_eq!(alices.iter().map(|n| n.value).collect::<Vec<_>>(), [390]);
        // A damaged output opens for no one.
        let mut damaged = outputs[0].clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(notes_received(&bob.incoming_viewing_key(), &[damaged]).is_empty());
    }
}
