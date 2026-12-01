//! Credits Desktop drawn whole, from a sample wallet: every sidebar destination and the send
//! review, at 1440×900 and 1024×768, light and dark (`docs/DESIGN.md` §9).
//!
//! `every_screen_draws` runs on every `cargo test`: it drives each screen through the test
//! harness (no GPU) and checks what's on it. `desktop_snapshots` renders the PNGs in
//! `tests/snapshots/desktop_*.png` with wgpu. Pixels differ a little between GPUs and drivers,
//! so it's opt-in, like the kit's gallery:
//!
//! ```text
//! cargo test -p xcr-desktop desktop_snapshots -- --ignored                     # compare
//! UPDATE_SNAPSHOTS=1 cargo test -p xcr-desktop desktop_snapshots -- --ignored  # refresh
//! ```

use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

use eframe::egui::{self, Vec2};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_cli::community::{
    CommunitySnapshot, GroupPledgeView, HeldPaymentRecord, HeldPaymentView, HeldStatus,
    PledgeOutcome,
};
use xcr_types::{Address, Amount, Hash32, PendingWithdrawal, VaultState};

use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::exchange::{ExchangeSnapshot, LiquidityPoolView, MarketAssetInfo, OrderbookRow};
use crate::nav::{Screen, Target};
use crate::review::{self, Review};
use crate::shell::{DesktopUi, Host, NoSecrets};

fn xcr(n: f64) -> Amount {
    Amount::from_bits((n * 1_000_000.0).round() as u64)
}

fn now_ms() -> u64 {
    crate::kit::now_unix() * 1000
}

/// A wallet a few days in: some XCR, savings in the vault with a withdrawal on its way, two
/// tokens with markets, a handle, a held payment and a pledge.
pub fn sample(dark: bool) -> UiSnapshot {
    let me = Address::from_bytes([0x3a; 32]);
    let usdx = Hash32([1; 32]);
    let gold = Hash32([2; 32]);
    let maker = Address::from_bytes([9; 32]);
    let mut exchange = ExchangeSnapshot {
        assets: vec![
            MarketAssetInfo {
                asset_id: usdx,
                asset_id_hex: "01".repeat(32),
                ticker: "USDX".into(),
                total_supply: 1_000_000,
                decimals: 0,
                owner_balance: 310,
            },
            MarketAssetInfo {
                asset_id: gold,
                asset_id_hex: "02".repeat(32),
                ticker: "GOLD".into(),
                total_supply: 50_000,
                decimals: 0,
                owner_balance: 0,
            },
        ],
        pools: vec![LiquidityPoolView {
            asset_id: usdx,
            ticker: "USDX".into(),
            reserve_xcr: xcr(5_200.0),
            reserve_asset: 10_400,
            total_lp_shares: 7_200,
        }],
        orders: vec![
            OrderbookRow {
                order_id: Hash32([3; 32]),
                maker,
                asset_id: usdx,
                is_sell_asset: true,
                remaining_units: 120,
                price_bits_per_unit: 510_000,
                escrowed_xcr: Amount::ZERO,
            },
            OrderbookRow {
                order_id: Hash32([4; 32]),
                maker,
                asset_id: usdx,
                is_sell_asset: false,
                remaining_units: 80,
                price_bits_per_unit: 490_000,
                escrowed_xcr: xcr(39.2),
            },
        ],
        selected_asset: Some(usdx),
        ..Default::default()
    };
    exchange.rebuild_derived_caches();
    let now = crate::kit::now_unix();
    let mut vault = VaultState::new(xcr(250.0), 86_400_000, 2, Hash32::ZERO);
    vault.pending.push(PendingWithdrawal {
        id: 1,
        destination: me,
        amount: xcr(40.0),
        unlock_at_ms: now_ms() + 9 * 3_600_000,
    });
    let history: Vec<f64> = (0..40)
        .map(|i| 1_520.0 + f64::from(i) * 1.6 + (f64::from(i) * 0.7).sin() * 4.0)
        .collect();
    UiSnapshot {
        initialized: true,
        onboarding_done: true,
        locked: false,
        encrypted_on_disk: true,
        dark_mode: dark,
        earning_enabled: true,
        hashrate_hps: 18_400,
        local_epoch_weight: 42,
        gpu_device_name: String::from("NVIDIA GeForce RTX 4070"),
        gpu_evals_per_sec: 1_250,
        active_mode: ActiveNetworkMode::PracticeTestnet,
        pocket_address: me,
        short_address: me.short_hex(),
        full_address_hex: "3a".repeat(32),
        stealth_uri: String::from("xcrstealth2_9f3k7m2h9x4c6t0w5n8r1y3j2l7p9d4s6"),
        viewing_key_uri: String::from("xcrview1_7a1c44e09b2f6d3a"),
        claimed_handle: String::from("@sam.xcr"),
        balance: xcr(1_584.52),
        session_earned: xcr(18.40),
        balance_history: history,
        epoch: 18_214,
        circulating_supply: xcr(4_812_330.0),
        total_burned: xcr(1_204.5),
        connected_peers: 14,
        active_miners: 211,
        node_online: true,
        seconds_to_mainnet: 30 * 86_400 + 4 * 3_600,
        last_epoch_change: Instant::now(),
        shielded_balance: xcr(75.0),
        vault,
        exchange,
        recent_events: [
            "Earned / Received +0.40 XCR (Epoch #18214)",
            "Sent 12.50 XCR to @maria",
            "Swapped 100.00 XCR for 196 USDX",
            "Received 25.00 XCR from @sam",
            "Vault withdrawal of 40.00 XCR queued: unlocks in 24h",
            "Earned / Received +0.38 XCR (Epoch #18213)",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        together: CommunitySnapshot {
            loaded: true,
            pledges: vec![GroupPledgeView {
                id: Hash32([5; 32]),
                title: "New roof for the hall".into(),
                pledged: xcr(40.0),
                goal: xcr(100.0),
                deadline_unix: now + 6 * 86_400,
                outcome: PledgeOutcome::Open,
            }],
            held: vec![HeldPaymentView {
                record: HeldPaymentRecord {
                    claim_id: Hash32([7; 32]),
                    recipient: Address::from_bytes([8; 32]),
                    amount: xcr(20.0),
                    expiry_unix: now + 2 * 86_400,
                },
                status: HeldStatus::Waiting,
            }],
            ..Default::default()
        },
        ..UiSnapshot::default()
    }
}

/// The send review a user sees after pressing "Review payment".
fn send_review() -> Review {
    // A whole address, 64 hex characters, as the review shows it.
    let to = format!("xcr1_{}", "9f3a7c2e".repeat(8));
    Review::new(
        "You're sending",
        "Send 25.00 XCR",
        UserCommand::SendSimplePayment {
            to: to.clone(),
            amount_str: String::from("25.000000"),
            memo: String::new(),
        },
    )
    .summary("You send 25.00 XCR to this address.")
    .detail("They receive 25.00 XCR.")
    .hero("25.00 XCR")
    .address("To", to)
    .first_time(true)
    .line("Type", "Public address")
    .line("Network fee (at most)", "0.01 XCR")
    .line("Total (at most)", "25.01 XCR")
    // Public addresses can take a cancel window, as the real send offers.
    .cancel_window(true, None, |window_secs| {
        UserCommand::Cancellable(crate::backend::cancellable::CancellableCommand::Send {
            to: String::from("sample"),
            amount_str: String::from("25.000000"),
            window_secs,
        })
    })
}

struct Scene {
    ui: DesktopUi,
    snap: UiSnapshot,
    tx: mpsc::Sender<UserCommand>,
    ready: bool,
}

fn harness(
    target: Target,
    size: Vec2,
    dark: bool,
    review: bool,
    gpu: bool,
) -> Harness<'static, Scene> {
    let (tx, _rx) = mpsc::channel();
    // The receiver is dropped: sends from the screens go nowhere, as in a screenshot.
    let mut b = Harness::builder()
        .with_size(size)
        .with_pixels_per_point(1.0)
        .with_max_steps(12);
    if gpu {
        b = b.wgpu();
    }
    let mut h = b.build_state(
        move |ctx, s: &mut Scene| {
            if !s.ready {
                crate::theme_qr::install_fonts(ctx);
                crate::theme_qr::apply_credits_theme(ctx, dark);
                if review {
                    review::request(ctx, send_review());
                }
                s.ready = true;
                ctx.request_repaint();
                return;
            }
            let host = Host {
                cmd_tx: &s.tx,
                app_dir: Path::new("C:/Users/you/AppData/Roaming/Credits"),
                secrets: &NoSecrets,
            };
            s.ui.show(ctx, &s.snap, &host);
        },
        Scene {
            ui: DesktopUi::new(target),
            snap: sample(dark),
            tx,
            ready: false,
        },
    );
    h.run();
    h
}

/// What must be on each screen.
fn expect(screen: Screen) -> &'static [&'static str] {
    match screen {
        Screen::Home => &[
            "Portfolio",
            "Available",
            "In vault",
            "Needs you",
            "Holdings",
            "Market",
        ],
        Screen::Activity => &["This session", "Export for taxes"],
        Screen::Pay => &[
            "Send XCR",
            "Enter a recipient",
            "Send a drop",
            "Pending payments",
        ],
        Screen::Trade => &["Swap", "Orders", "Other coins", "Cash"],
        Screen::Grow => &[
            "Safety Vault",
            "Withdrawals on their way",
            "Cancel withdrawal",
        ],
        Screen::Together => &["Together"],
        Screen::Ownership => &["Prove this wallet is yours"],
        Screen::Mining => &["Earn in the background", "Processor power"],
        Screen::Node => &[
            "Practice network",
            "Mainnet",
            "Offline and relayed payments",
        ],
        Screen::Security => &["Checkup", "Recovery phrase", "Safeguards", "Family pockets"],
        Screen::Settings => &[
            "Appearance and privacy",
            "Keyboard shortcuts",
            "Open-source licences",
        ],
        Screen::Advanced => &["Private balance", "Wallet details"],
    }
}

#[test]
fn every_screen_draws() {
    for dark in [false, true] {
        for screen in Screen::ALL {
            let h = harness(
                Target::screen(screen),
                Vec2::new(1440.0, 900.0),
                dark,
                false,
                false,
            );
            for label in expect(screen) {
                assert!(
                    h.query_all_by_label_contains(label).next().is_some(),
                    "{screen:?} (dark={dark}): nothing labelled {label:?}"
                );
            }
            // The sidebar is always there, with every destination.
            for s in Screen::ALL {
                assert!(
                    h.query_all_by_label(s.label()).next().is_some(),
                    "{screen:?}: sidebar has no {:?}",
                    s.label()
                );
            }
        }
    }
}

#[test]
fn the_sidebar_and_the_command_palette_navigate() {
    let mut h = harness(
        Target::screen(Screen::Home),
        Vec2::new(1440.0, 900.0),
        false,
        false,
        false,
    );
    // The sidebar item comes first; Home's market card also has a "Trade" link.
    h.query_all_by_label("Trade").next().unwrap().click();
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Trade);
    // Ctrl+K, type, Enter.
    h.get_by_label("Search or jump to (Ctrl+K)").click();
    h.run();
    // The palette's search field has focus as soon as it opens.
    h.query_all_by_role(egui::accesskit::Role::TextInput)
        .find(|n| n.is_focused())
        .expect("the palette's field has focus")
        .type_text("vault");
    h.run();
    h.query_all_by_role(egui::accesskit::Role::TextInput)
        .find(|n| n.is_focused())
        .expect("the field keeps focus")
        .press_keys(&[egui_kittest::kittest::Key::Enter]);
    h.run();
    assert_eq!(h.state().ui.screen, Screen::Grow);
}

#[test]
fn the_send_review_shows_the_whole_address_and_the_first_payment_note() {
    let h = harness(
        Target::segment(Screen::Pay, 0),
        Vec2::new(1440.0, 900.0),
        false,
        true,
        false,
    );
    assert!(
        h.query_all_by_label_contains("First payment")
            .next()
            .is_some()
    );
    assert!(h.query_by_label("Send 25.00 XCR").is_some());
}

/// (file name part, window size)
const SIZES: [(&str, Vec2); 2] = [
    ("1440x900", Vec2::new(1440.0, 900.0)),
    ("1024x768", Vec2::new(1024.0, 768.0)),
];

#[test]
#[ignore = "renders with wgpu; run with --ignored (UPDATE_SNAPSHOTS=1 to refresh)"]
fn desktop_snapshots() {
    let mut errors = Vec::new();
    for (size_name, size) in SIZES {
        for dark in [false, true] {
            let theme = if dark { "dark" } else { "light" };
            for screen in Screen::ALL {
                let mut h = harness(Target::screen(screen), size, dark, false, true);
                let name = format!("desktop_{}_{size_name}_{theme}", screen.link());
                if let Err(e) = h.try_snapshot(&name) {
                    errors.push(e.to_string());
                }
            }
            let mut h = harness(Target::segment(Screen::Pay, 0), size, dark, true, true);
            if let Err(e) = h.try_snapshot(&format!("desktop_send_review_{size_name}_{theme}")) {
                errors.push(e.to_string());
            }
        }
    }
    assert!(errors.is_empty(), "{errors:#?}");
}
