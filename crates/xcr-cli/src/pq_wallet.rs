//! **Quantum-safe shielded pool wallet** (`docs/QUANTUM_READINESS.md` item 14, stage 5): shield,
//! send privately, unshield, and audit with viewing keys.
//!
//! The wallet's pool keys derive from its seed (separately from its Pocket keys). Scanning
//! downloads every published note, rebuilds the note tree locally (so no node learns which
//! notes are the wallet's), decrypts the wallet's notes with its incoming viewing key, and asks
//! the node which of their nullifiers are spent.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use xcr_crypto::domain_hash;
use xcr_net::{MAX_PQ_NULLIFIER_QUERY, NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_stark::pool::{
    EncryptedNote, FullViewingKey, IncomingViewingKey, Note, NoteTree, SpendingKey, create_note,
    digest_bytes, nullifier,
};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_tx::{
    Deposit, PoolTx, Withdrawal, address_from_uri, address_to_uri, build_pool_tx, note_from_bytes,
};
use xcr_types::{Address, Amount};

use crate::load_wallet_seed;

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

/// The wallet's pool keys (domain-separated from its Pocket and stealth keys).
pub fn pool_spending_key(seed: &[u8; 32]) -> SpendingKey {
    SpendingKey::from_seed(&domain_hash("XCR.WALLET.POOL_KEYS.V1", &[seed]).0)
}

/// `(xcrshield1_ address, xcrivk1_ incoming viewing key, xcrfvk1_ full viewing key)`.
pub fn cli_pool_keys(wallet_path: &Path) -> io::Result<(String, String, String)> {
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

/// Downloads every note, rebuilds the tree and finds this key's notes.
pub fn scan_pool(
    node_addr: SocketAddr,
    ivk: &IncomingViewingKey,
    nk: Option<&[xcr_stark::Fp; 4]>,
) -> io::Result<PoolView> {
    let mut tree = NoteTree::new();
    let mut found = Vec::new();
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
                return Err(bad("node returned an incomplete note listing"));
            }
            break (bal, root);
        }
        for raw in notes {
            let enc = note_from_bytes(&raw).ok_or_else(|| bad("malformed note from node"))?;
            let pos = tree.append(enc.cm);
            if let Some(n) = ivk.decrypt(&enc) {
                found.push((n, pos));
            }
        }
    };
    // The tree we rebuilt must be the node's: otherwise a node lied about the notes.
    if digest_bytes(&tree.root()) != node_root {
        return Err(bad("note tree doesn't match the node's root"));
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
    Ok(PoolView {
        tree,
        pool_balance,
        notes,
    })
}

/// Scans with this wallet's own keys.
pub fn cli_pool_scan(wallet_path: &Path, node_addr: SocketAddr) -> io::Result<PoolView> {
    let key = pool_spending_key(&load_wallet_seed(wallet_path)?);
    scan_pool(node_addr, &key.incoming_viewing_key(), Some(&key.nk))
}

/// Audits any wallet from an exported viewing key (incoming or full).
pub fn cli_pool_audit(viewing_key: &str, node_addr: SocketAddr) -> io::Result<PoolView> {
    match parse_viewing_key(viewing_key).ok_or_else(|| bad("invalid xcrivk1_ / xcrfvk1_ key"))? {
        ViewingKey::Incoming(ivk) => scan_pool(node_addr, &ivk, None),
        ViewingKey::Full(fvk) => {
            let nk = fvk.nk;
            scan_pool(node_addr, &fvk.incoming, Some(&nk))
        }
    }
}

fn entropy(label: &str) -> [u8; 32] {
    domain_hash(label, &[&xcr_crypto::os_random_32()]).0
}

fn submit(node_addr: SocketAddr, tx: &PoolTx) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        },
        POOL_RPC_TIMEOUT,
    )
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
    wallet_path: &Path,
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
        root,
        &[],
        &[out],
        fee.bits(),
        Some(deposit),
        None,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))?;
    let sig = xcr_sdk::sign_self_contained(&mut pocket, tx.tx_id().as_bytes());
    tx.deposit.as_mut().unwrap().signature = sig;
    Ok(tx)
}

/// Shields `amount` (fee included) from the wallet's Pocket into its pool notes.
pub fn cli_pool_shield(
    wallet_path: &Path,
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
    let mut unspent: Vec<(Note, u32)> = view
        .notes
        .iter()
        .filter(|(_, _, s)| *s == Some(false))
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
    wallet_path: &Path,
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
        let addr = address_from_uri(to).ok_or_else(|| bad("invalid xcrshield1_ address"))?;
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
    build_pool_tx(
        view.tree.root(),
        &inputs,
        &outputs,
        fee.bits(),
        None,
        withdrawal,
        entropy("XCR.WALLET.POOL.PROVE.V1"),
    )
    .map_err(|e| bad(e.to_string()))
}

/// Sends `amount` privately to an `xcrshield1_` address.
pub fn cli_pool_send(
    wallet_path: &Path,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let view = cli_pool_scan(wallet_path, node_addr)?;
    let tx = build_spend_tx(
        wallet_path,
        &view,
        Some((to, amount, memo.as_bytes())),
        None,
        fee,
    )?;
    submit(node_addr, &tx)
}

/// Unshields `amount` from the pool to a public Pocket.
pub fn cli_pool_unshield(
    wallet_path: &Path,
    to: Address,
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let view = cli_pool_scan(wallet_path, node_addr)?;
    let tx = build_spend_tx(wallet_path, &view, None, Some((to, amount)), fee)?;
    submit(node_addr, &tx)
}

/// Submits an already-built transaction (for tests and offline signing).
pub fn cli_pool_submit(tx: &PoolTx, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    submit(node_addr, tx)
}
