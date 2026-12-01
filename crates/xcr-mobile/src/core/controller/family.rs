//! Family Pockets and the vault guardian key on the command thread. The wallet logic is shared
//! with Credits Desktop in `xcr_cli::family` and `xcr_cli::guardian`; anything that signs
//! arrives here only after the review sheet.

use xcr_cli::family::FamilyAction;
use xcr_cli::guardian::GuardianAction;
use xcr_cli::payments::PaymentsCtx;

use super::{Worker, mutate, now_secs, read};
use crate::core::net::Network;

impl Worker {
    fn wallet_ctx(&self, network: Network) -> PaymentsCtx<'_> {
        PaymentsCtx {
            seed: self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()),
            node: self.endpoint(),
            dir: &self.paths.dir,
            network: match network {
                Network::Testnet => "practice",
                Network::Mainnet => "mainnet",
            },
            now_unix: now_secs(),
        }
    }

    pub(super) fn family(&self, action: FamilyAction) {
        let snap = read(&self.state);
        let ctx = self.wallet_ctx(snap.network);
        // Background refreshes stay quiet when they fail; the screen keeps what it had.
        let quiet = action.is_background();
        let mut view = snap.family.clone();
        let res = xcr_cli::family::run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.family = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }

    pub(super) fn guardian(&self, action: GuardianAction) {
        let snap = read(&self.state);
        let ctx = self.wallet_ctx(snap.network);
        let quiet = action.is_background();
        let mut view = snap.guardian.clone();
        let res = xcr_cli::guardian::run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.guardian = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}
