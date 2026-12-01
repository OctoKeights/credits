//! Receipts, travel-rule details, private refunds and reserves checks. The logic is in
//! `xcr_cli::merchant`, shared with Credits Desktop, `xcr-cli` and `xcr-gateway`.

use super::{Network, Worker, mutate, now_secs, read};

impl Worker {
    pub(super) fn merchant(&self, action: xcr_cli::merchant::MerchantAction) {
        use xcr_cli::merchant::{MerchantCtx, run};
        let snap = read(&self.state);
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let network = match snap.network {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let ctx = MerchantCtx {
            seed,
            node: self.endpoint(),
            dir: &self.paths.dir,
            network,
            now_unix: now_secs(),
        };
        let quiet = action.is_background();
        let mut view = snap.merchant.clone();
        let res = run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.merchant = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}
