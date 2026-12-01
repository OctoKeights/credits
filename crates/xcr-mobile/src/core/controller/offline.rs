//! Paying with no internet and sending with poor internet (`docs/OFFLINE.md`).
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic is shared with Credits Desktop in `xcr_cli::offline`.

use xcr_cli::offline::{OfflineAction, OfflineCtx, load_on_chain, run};

use super::{Worker, mutate, now_secs, read};
use crate::core::net::Network;

impl Worker {
    pub(super) fn offline(&self, action: OfflineAction) {
        let snap = read(&self.state);
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let network = match snap.network {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let node = self.endpoint();
        let ctx = OfflineCtx {
            seed,
            node,
            dir: &self.paths.dir,
            network,
            now_unix: now_secs(),
        };
        let quiet = action.is_background();
        let refresh = action == OfflineAction::Refresh;
        let mut view = snap.offline.clone();
        let res = run(action, &ctx, &mut view);
        if refresh && view.online {
            load_on_chain(node, &mut view);
        }
        mutate(&self.state, |st| st.offline = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}
