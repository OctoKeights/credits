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

use xcr_net::{MAX_LIMITED_KEY_QUERY, NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_sdk::{
    LimitedKeyGrant, hex_decode, hex_encode, sign_limited_key_revoke, url_decode, url_encode,
};
use xcr_types::{Address, Amount, Hash32};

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
}

impl PaymentsAction {
    /// What the app shows while the action runs, for actions that take a moment.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::IssueLimitedKey { .. } => Some("Making the key…"),
            Self::RevokeLimitedKey { .. } => Some("Revoking…"),
            Self::DismissNewLimitedKey | Self::RefreshLimitedKeys => None,
        }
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
