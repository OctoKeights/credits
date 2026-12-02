//! The read-only snapshot the UI renders every frame.

use std::collections::VecDeque;
use std::time::Instant;

use xcr_cli::ownership_panel::OwnershipSnapshot;
use xcr_cli::swaps::{AtomicSwapSnapshot, P2pFiatSnapshot};
use xcr_cli::vault_and_legacy_cli::DiscoveredFinalizedLegacy;
use xcr_net::LegacyOwnerStatusWire;
use xcr_sdk::ShamirShare;
use xcr_types::{Address, Amount, Hash32, VaultState};

use super::market::MarketSnapshot;
use super::net::Network;
use super::secure::Biometric;

/// Heartbeat Legacy Split owner status, exported executor card, and finalized incoming gifts.
///
/// Follows the strict **"Never Inform While Alive"** invariant: `finalized_gifts` holds only
/// finalized distributions (`finalized_epoch > 0`), never living or grace-window policies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyView {
    /// Metadata-only status for this wallet's own Heartbeat Legacy Split plan.
    pub status: LegacyOwnerStatusWire,
    /// True once `status` has been queried on the active network.
    pub synced: bool,
    /// Exported shielded-pool Executor Card (`(owner_address, "xcrlegacy1_...")`), if shown.
    pub executor_card: Option<(Address, String)>,
    /// Finalized Legacy Split shares addressed to this wallet (`finalized_epoch.is_some()`).
    pub finalized_gifts: Vec<DiscoveredFinalizedLegacy>,
    /// True once the user has run a finalized-gifts check in this session.
    pub scanned: bool,
}

/// Result of reconstructing a master seed from `k` Shamir Guardian Shares in Safeguards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShamirCombineOutcome {
    /// True when the combined secret matches the currently unlocked wallet's master seed.
    pub matches_current_wallet: bool,
    /// Short Pocket address on the active network derived from the reconstructed seed.
    pub recovered_short_address: String,
    /// Reconstructed 24-word recovery phrase (`encode_mnemonic_24`).
    pub recovery_words: String,
}

/// Shamir `k`-of-`n` Guardian Share backup state for the Safeguards screen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShamirView {
    /// Newly split Guardian Shares for the unlocked wallet (cleared on lock or network switch).
    pub shares: Vec<ShamirShare>,
    /// Outcome of the latest `combine_secret_shamir` check (cleared on lock or network switch).
    pub combined: Option<ShamirCombineOutcome>,
}

/// One line in the activity feed.
#[derive(Clone, Debug)]
pub struct Activity {
    pub text: String,
    pub ok: bool,
    /// When it happened, in seconds since the Unix epoch (UTC).
    pub at_unix: u64,
}

/// Moving to a new wallet, for a wallet whose seed an earlier build made guessable
/// (`xcr_sdk::is_current_seed`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WalletMove {
    #[default]
    Idle,
    /// The new wallet is made and saved. The user writes down its words before any money moves.
    Ready { words: String, new_short: String },
    /// The move payment is on its way.
    Moving,
    /// Done: `moved` went to the new wallet, which is now the wallet in use.
    Done { moved: Amount },
}

/// Everything the UI needs to draw a frame. The controller swaps in a new `Arc<Snapshot>` when
/// something changes, so the UI never blocks on the network.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// A wallet file exists on this device.
    pub initialized: bool,
    /// The wallet file exists but the seed isn't in memory yet.
    pub locked: bool,
    /// The user has seen and confirmed their 24 recovery words.
    pub backup_confirmed: bool,

    pub appearance: Appearance,
    pub hide_figures: bool,
    pub network: Network,

    pub address: Address,
    pub short_address: String,
    pub full_address_hex: String,
    pub stealth_uri: String,
    /// Short code (`xcrsid1_`) for `stealth_uri` once it's published to the node; empty until then.
    pub stealth_code: String,
    pub handle: String,
    /// The wallet file only opens on this device (see `secure`).
    pub device_bound: bool,
    /// The biometric this phone offers, if any, and whether unlock with it is on.
    pub biometric: Option<Biometric>,
    pub biometric_unlock: bool,
    /// Phone mining: the user's choices, whether the phone may mine now, and what it has done.
    pub mining: crate::core::mining::MiningView,
    /// The seed was made by an earlier build and can be guessed: move to a new wallet.
    pub seed_outdated: bool,
    pub wallet_move: WalletMove,
    /// Deeds, endorsements and the deposit filter, for this wallet on this network.
    pub ownership: OwnershipSnapshot<(Address, Network)>,

    pub balance: Amount,
    pub vault: VaultState,
    pub market: MarketSnapshot,
    /// Cross-chain swap offers, HTLCs and our saved swap secrets.
    pub swaps: AtomicSwapSnapshot,
    /// P2P fiat offers, our escrows and trade reputation.
    pub fiat: P2pFiatSnapshot,
    /// Our public key as the hex a fiat seller asks a buyer for.
    pub trade_key_hex: String,

    pub online: bool,
    pub endpoint: String,
    pub epoch: u64,
    pub last_sync: Option<Instant>,

    /// A command is running in the background; the UI disables actions that would race it.
    pub busy: Option<String>,
    pub toast: Option<(String, bool, Instant)>,
    pub activity: VecDeque<Activity>,

    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency invoices.
    pub payments: xcr_cli::payments::PaymentsView,
    /// Receipts, refunds and reserves checks.
    pub merchant: xcr_cli::merchant::MerchantView,
    /// The Together screen: held payments, group pledges, burn receipts and polls.
    pub together: xcr_cli::community::CommunitySnapshot,
    /// Offline allowances and payments, and relayed payments.
    pub offline: xcr_cli::offline::OfflineView,
    /// Family Pockets, as parent and as child.
    pub family: xcr_cli::family::FamilyView,
    /// The vault guardian key.
    pub guardian: xcr_cli::guardian::GuardianView,
    /// Alerts, contacts, envelopes and the duress PIN (the Safeguards screen).
    pub safety: xcr_cli::wallet_safety::SafetyView,
    /// Heartbeat Legacy Split owner status, executor card, and finalized legacy gifts.
    pub legacy: LegacyView,
    /// Shamir `k`-of-`n` Guardian Share backup and recovery verification state.
    pub shamir: ShamirView,
    /// Cancellable sends: pending payments both ways, and the new-recipient threshold.
    pub cancellable: xcr_cli::cancellable::CancellableView,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            initialized: false,
            locked: false,
            backup_confirmed: false,
            appearance: Appearance::System,
            hide_figures: false,
            network: Network::Testnet,
            address: Address::default(),
            short_address: String::new(),
            full_address_hex: String::new(),
            stealth_uri: String::new(),
            stealth_code: String::new(),
            handle: String::new(),
            device_bound: false,
            biometric: None,
            biometric_unlock: false,
            mining: crate::core::mining::MiningView::default(),
            seed_outdated: false,
            wallet_move: WalletMove::Idle,
            ownership: OwnershipSnapshot::default(),
            balance: Amount::ZERO,
            vault: VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO),
            market: MarketSnapshot::default(),
            swaps: AtomicSwapSnapshot::default(),
            fiat: P2pFiatSnapshot::default(),
            trade_key_hex: String::new(),
            online: false,
            endpoint: String::new(),
            epoch: 0,
            last_sync: None,
            busy: None,
            toast: None,
            activity: VecDeque::new(),
            payments: Default::default(),
            merchant: Default::default(),
            together: Default::default(),
            offline: Default::default(),
            family: Default::default(),
            guardian: Default::default(),
            safety: Default::default(),
            legacy: Default::default(),
            shamir: Default::default(),
            cancellable: Default::default(),
        }
    }
}

impl Snapshot {
    /// The wallet is set up, unlocked and ready to transact.
    pub fn ready(&self) -> bool {
        self.initialized && !self.locked
    }

    /// Funds held in the 24-hour Safety Vault (parked plus pending withdrawals).
    pub fn total_in_vault(&self) -> Amount {
        let pending = self
            .vault
            .pending
            .iter()
            .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
        self.vault.balance.saturating_add(pending)
    }

    /// XCR that can be spent right now.
    pub fn available(&self) -> Amount {
        self.balance
            .checked_sub(self.total_in_vault())
            .unwrap_or(Amount::ZERO)
    }

    /// XCR plus every asset valued at its market mid price.
    pub fn portfolio_value_bits(&self) -> u64 {
        let assets: u64 = self
            .market
            .assets
            .iter()
            .filter(|a| a.owner_balance > 0)
            .map(|a| {
                self.market
                    .mid_price_bits(&a.asset_id)
                    .map_or(0, |p| p.saturating_mul(a.owner_balance))
            })
            .fold(0u64, u64::saturating_add);
        self.balance.bits().saturating_add(assets)
    }

    /// Formats an amount, honouring the hide-figures toggle.
    pub fn show(&self, amount: Amount) -> String {
        super::format_xcr_bits(amount.bits(), self.hide_figures)
    }

    /// Open orders placed by this wallet.
    pub fn my_orders(&self) -> impl Iterator<Item = &super::market::OrderRow> {
        let me = self.address;
        self.market.orders.iter().filter(move |o| o.maker == me)
    }
}

/// Light, dark, or follow the phone (the default, as both Apple and Google recommend).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub fn code(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::System,
        }
    }
}
