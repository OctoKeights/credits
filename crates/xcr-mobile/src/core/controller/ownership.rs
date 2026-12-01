//! Deeds, endorsements and the deposit filter on the command thread. The commands themselves
//! are shared with Credits Desktop (`xcr_cli::ownership_panel`).

use xcr_cli::ownership_panel::{self, OwnershipCommand, OwnershipCtx};

use super::{Network, Worker, mutate, now_secs, read, toast};

impl Worker {
    pub(super) fn handle_ownership(&self, cmd: OwnershipCommand) {
        let Some(seed) = self.seed() else { return };
        let snap = read(&self.state);
        let key = (snap.address, snap.network);
        let net = match snap.network {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let journal = self
            .paths
            .data()
            .join(ownership_panel::journal_file_name(&snap.address, net));
        let signs = !matches!(
            cmd,
            OwnershipCommand::Refresh
                | OwnershipCommand::Lookup { .. }
                | OwnershipCommand::CheckProof { .. }
        );
        mutate(&self.state, |st| {
            st.ownership.busy = true;
            if signs {
                st.busy = Some("Signing…".to_owned());
            }
        });
        self.repaint();
        let update = ownership_panel::run(
            cmd,
            &OwnershipCtx {
                seed: &seed,
                journal: &journal,
                node: self.endpoint(),
                now_unix: now_secs(),
                needs_load: !snap.ownership.is_loaded_for(&key),
            },
        );
        mutate(&self.state, |st| {
            if let Some((msg, ok)) = update.toast.clone() {
                toast(st, msg, ok);
            }
            st.ownership.apply(update, key);
            st.ownership.busy = false;
            if signs {
                st.busy = None;
            }
        });
        self.repaint();
    }
}
