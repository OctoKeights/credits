//! Deeds, endorsements and the deposit filter: the backend half. The panels live in
//! `crate::ownership_ui`; they build a review and send an [`OwnershipCommand`] on confirm. The
//! commands themselves are shared with Credits Mobile (`xcr_cli::ownership_panel`).

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::ownership_panel::{self, OwnershipCtx};
pub use xcr_cli::ownership_panel::{LookupResult, OwnershipCommand};
use xcr_types::Address;

use super::{
    ActiveNetworkMode, CommandCtx, mutate_state, read_state, seed_rpc_endpoint, set_toast,
};

/// What the panels show, for one wallet on one network.
pub type OwnershipSnapshot = ownership_panel::OwnershipSnapshot<(Address, ActiveNetworkMode)>;

/// Runs one command on the backend thread. Always returns `true` (the backend keeps running).
pub(super) fn handle(cmd: OwnershipCommand, ctx: &CommandCtx<'_>) -> bool {
    let state = ctx.state;
    let Some(seed) = ctx
        .unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return true;
    };
    let snap = read_state(state);
    let key = (snap.pocket_address, snap.active_mode);
    let net = match snap.active_mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    };
    let journal = ctx.app_dir.join(ownership_panel::journal_file_name(
        &snap.pocket_address,
        net,
    ));
    mutate_state(state, |st| st.ownership.busy = true);
    let update = ownership_panel::run(
        cmd,
        &OwnershipCtx {
            seed: &seed,
            journal: &journal,
            node: seed_rpc_endpoint(snap.active_mode),
            now_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            needs_load: !snap.ownership.is_loaded_for(&key),
        },
    );
    mutate_state(state, |st| {
        if let Some((msg, ok)) = update.toast.clone() {
            let msg = if ok { format!("✔ {msg}") } else { msg };
            set_toast(st, msg, ok);
        }
        st.ownership.apply(update, key);
        st.ownership.busy = false;
    });
    true
}
