//! A believable, fully offline wallet for UI screenshots and the preview's demo mode
//! (`XCR_MOBILE_DEMO=1`). Nothing here touches the network or a real key.

use std::collections::VecDeque;
use std::time::Instant;

use xcr_cli::swaps::{
    AtomicSwapSnapshot, HtlcView, LocalFiatEscrow, P2pFiatSnapshot,
    default_community_mediator_pubkey,
};
use xcr_sdk::{AtomicSwapOffer, CredScript};
use xcr_types::{Address, Amount, Hash32, PendingWithdrawal, VaultState};

use super::market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
use super::state::{Activity, Appearance, Snapshot};

fn id(b: u8) -> Hash32 {
    Hash32([b; 32])
}

fn xcr(whole: u64, frac_bits: u64) -> Amount {
    Amount::from_bits(whole * xcr_types::BITS_PER_CREDIT + frac_bits)
}

/// Cross-chain offers from others and one of ours, an outgoing swap, cash offers, and two
/// cash trades: one we're buying (waiting for us to pay) and one we're selling.
fn demo_p2p(seed: &[u8; 32]) -> (AtomicSwapSnapshot, P2pFiatSnapshot) {
    let expiry = 4_000_000_000;
    let offer = |s: u8, xcr_whole: u64, asset: &str, amount: &str| {
        let (_, hl) = xcr_sdk::generate_htlc_secret(&[s; 32]);
        AtomicSwapOffer::sign_new(
            &[s; 32],
            xcr(xcr_whole, 0),
            asset,
            amount,
            hl,
            7_200,
            expiry,
        )
        .expect("demo offer")
    };
    let mine = |hl_seed: u8| {
        let (_, hl) = xcr_sdk::generate_htlc_secret(&[hl_seed; 32]);
        AtomicSwapOffer::sign_new(seed, xcr(120, 0), "ETH", "0.035", hl, 7_200, expiry)
            .expect("demo offer")
    };
    let me = xcr_sdk::pocket_keypair(seed);
    let swaps = AtomicSwapSnapshot {
        offers: vec![
            offer(0x41, 25, "BTC", "0.00025"),
            offer(0x42, 400, "USDC-BASE", "380.00"),
            offer(0x43, 80, "LN-BTC", "0.0008"),
            mine(0x44),
        ],
        htlcs: vec![HtlcView {
            escrow_id: id(0x50),
            sender: me.address(),
            recipient: Address::from_bytes([0x41; 32]),
            amount: xcr(25, 0),
            hashlock: id(0x51),
            expiry_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                + 95 * 60,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        }],
        ..Default::default()
    };

    let fiat_offer = |s: u8, xcr_whole: u64, rail: &str, price: &str| {
        AtomicSwapOffer::sign_new(
            &[s; 32],
            xcr(xcr_whole, 0),
            rail,
            price,
            id(s),
            86_400,
            expiry,
        )
        .expect("demo offer")
    };
    let seller = xcr_sdk::pocket_keypair(&[0x61; 32]);
    let buyer = xcr_sdk::pocket_keypair(&[0x62; 32]);
    let escrow = |buyer: &xcr_crypto::Keypair,
                  seller: &xcr_crypto::Keypair,
                  n: u8,
                  trade: u64,
                  label: &str| {
        let med = default_community_mediator_pubkey();
        LocalFiatEscrow {
            vault_id: id(n),
            script_uri: CredScript::two_of_three_escrow(
                buyer.public_key(),
                seller.public_key(),
                med,
            )
            .to_uri(),
            seller_address: seller.address(),
            buyer_address: buyer.address(),
            buyer_pubkey: buyer.public_key(),
            seller_pubkey: seller.public_key(),
            mediator_pubkey: med,
            trade_xcr: xcr(trade, 0),
            seller_bond_xcr: xcr(trade * 15 / 100, 0),
            fiat_label: label.into(),
            buyer_cosig_hex: String::new(),
            settled: false,
        }
    };
    let fiat = P2pFiatSnapshot {
        fiat_offers: vec![
            fiat_offer(0x63, 150, "FIAT:AUD:PayID", "225.00 AUD"),
            fiat_offer(0x64, 60, "FIAT:EUR:SEPA", "55.00 EUR"),
        ],
        escrows: vec![
            escrow(&buyer, &me, 0x71, 40, "XCR-4471"),
            escrow(&me, &seller, 0x70, 100, "XCR-2093"),
        ],
        my_completed_trades: 1,
        network_trade_endorsements: vec![(xcr_sdk::pocket_keypair(&[0x63; 32]).address(), 3)],
    };
    (swaps, fiat)
}

/// An unlocked, synced wallet with tokens, pools, open orders and a pending vault withdrawal.
pub fn demo_snapshot(appearance: Appearance) -> Snapshot {
    let seed = [0x5a; 32];
    let me = xcr_sdk::pocket_keypair(&seed).address();
    let other = Address::from_bytes([0x33; 32]);

    let assets = vec![
        MarketAsset {
            asset_id: id(1),
            ticker: "SUN".into(),
            total_supply: 1_000_000,
            decimals: 0,
            owner_balance: 420,
        },
        MarketAsset {
            asset_id: id(2),
            ticker: "KOI".into(),
            total_supply: 50_000,
            decimals: 0,
            owner_balance: 18,
        },
        MarketAsset {
            asset_id: id(3),
            ticker: "MAPLE".into(),
            total_supply: 2_000_000,
            decimals: 0,
            owner_balance: 0,
        },
    ];
    let pools = vec![
        PoolView {
            asset_id: id(1),
            ticker: "SUN".into(),
            reserve_xcr: xcr(12_500, 0),
            reserve_asset: 250_000,
            total_lp_shares: 55_900,
        },
        PoolView {
            asset_id: id(2),
            ticker: "KOI".into(),
            reserve_xcr: xcr(3_200, 0),
            reserve_asset: 1_600,
            total_lp_shares: 2_262,
        },
    ];
    let order = |n: u8, maker, asset, sell, units, price| OrderRow {
        order_id: Hash32([n; 32]),
        maker,
        asset_id: id(asset),
        is_sell_asset: sell,
        remaining_units: units,
        price_bits_per_unit: price,
        escrowed_xcr: Amount::from_bits(units * price),
    };
    let orders = vec![
        order(10, other, 1, true, 900, 52_000),
        order(11, other, 1, true, 1_500, 54_500),
        order(12, other, 1, false, 700, 48_000),
        order(13, other, 1, false, 2_000, 46_000),
        order(14, me, 1, false, 100, 45_000),
        order(15, me, 2, true, 5, 2_100_000),
    ];

    let mut vault = VaultState::new(xcr(250, 0), 86_400_000, 2, Hash32::ZERO);
    vault.next_withdrawal_id = 2;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    vault.pending.push(PendingWithdrawal {
        id: 1,
        destination: me,
        amount: xcr(40, 0),
        unlock_at_ms: now_ms + 15 * 3_600_000 + 20 * 60_000,
    });

    // Minutes ago: two today, the rest over the last few days.
    let now = now_ms / 1000;
    let activity: VecDeque<Activity> = [
        ("Received a private payment of 12.5 XCR", true, 12),
        ("Swap filled: bought 200 SUN", true, 95),
        ("Sent 3 XCR to @maya", true, 26 * 60),
        (
            "Couldn't send to xcr1_9f2c41aa0b7e: isn't a registered address.",
            false,
            27 * 60,
        ),
        ("Received +100 XCR", true, 3 * 24 * 60),
    ]
    .into_iter()
    .map(|(t, ok, mins)| Activity {
        text: t.into(),
        ok,
        at_unix: now.saturating_sub(mins * 60),
    })
    .collect();

    let (swaps, fiat) = demo_p2p(&seed);

    Snapshot {
        initialized: true,
        trade_key_hex: xcr_cli::swaps::my_trade_pubkey_hex(&seed),
        swaps,
        fiat,
        locked: false,
        backup_confirmed: true,
        appearance,
        address: me,
        short_address: me.short_hex(),
        full_address_hex: Hash32(me.0).to_hex(),
        stealth_uri: xcr_sdk::stealth_keypair(&seed).meta_address().to_uri(),
        handle: "@sam.xcr".into(),
        device_bound: true,
        biometric: Some(super::secure::Biometric::FaceId),
        biometric_unlock: true,
        balance: xcr(1_284, 520_000),
        vault,
        market: MarketSnapshot::new(assets, pools, orders),
        online: true,
        endpoint: "162.243.166.102:9501".into(),
        epoch: 48_211,
        last_sync: Some(Instant::now()),
        activity,
        ownership: demo_ownership(me),
        together: demo_together(me),
        offline: demo_offline(),
        family: demo_family(),
        guardian: xcr_cli::guardian::GuardianView {
            status: xcr_cli::guardian::GuardianStatus::Ready {
                generation: 1,
                signatures_left: 1_021,
            },
            record: None,
        },
        mining: demo_mining(),
        cancellable: demo_cancellable(me),
        ..Snapshot::default()
    }
}

/// The Family screen: one child's pocket with some spending.
fn demo_family() -> xcr_cli::family::FamilyView {
    use xcr_cli::family::{FamilySpend, FamilyView, PocketView};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    FamilyView {
        children: vec![PocketView {
            session_id: id(60),
            name: "Maya".into(),
            other: Address::from_bytes([61; 32]),
            cap: xcr(20, 0),
            expiry_unix: now + 23 * 86_400,
            version: 1,
            spent: Some(xcr(7, 1_000)),
            revoked: false,
            recent: vec![
                FamilySpend {
                    to: Address::from_bytes([62; 32]),
                    amount: xcr(4, 500_000),
                    fee: Amount::from_bits(500),
                    unix: now - 2 * 3_600,
                },
                FamilySpend {
                    to: Address::from_bytes([63; 32]),
                    amount: xcr(2, 499_000),
                    fee: Amount::from_bits(500),
                    unix: now - 3 * 86_400,
                },
            ],
            code: "xcrlimitkey1_00".into(),
        }],
        ..FamilyView::default()
    }
}

/// A ticket held, an endorsement received and one issued, for the deeds and endorsements screen.
fn demo_ownership(
    me: Address,
) -> xcr_cli::ownership_panel::OwnershipSnapshot<(Address, super::net::Network)> {
    use xcr_cli::deeds_and_endorsements::{DeedView, EndorsementView, WalletHoldings};
    let venue = Address::from_bytes([0x44; 32]);
    let auditor = Address::from_bytes([0x55; 32]);
    let endorsement = |id: u8, endorser, subject, schema: &str| EndorsementView {
        id: Hash32::from_bytes([id; 32]),
        endorser,
        subject,
        schema: schema.into(),
        claim_commitment: Hash32::ZERO,
        expiry_unix: 0,
        revoked: false,
    };
    xcr_cli::ownership_panel::OwnershipSnapshot {
        loaded_for: Some((me, super::net::Network::Testnet)),
        holdings: WalletHoldings {
            deeds: vec![DeedView {
                id: Hash32::from_bytes([0x71; 32]),
                issuer: venue,
                holder: me,
                collection: "EXPO-2027".into(),
                title: "Row A, Seat 12".into(),
                content_hash: xcr_sdk::deed_content_hash("Expo 2027, 3 March, Row A Seat 12"),
            }],
            about_me: vec![endorsement(0x72, auditor, me, "AUDIT-PASS")],
            issued: vec![(
                endorsement(0x73, me, venue, "TRUSTED-SELLER"),
                Some("xcrclaim1_demo".into()),
            )],
        },
        deposit_filter: Some(xcr_cli::deposit_filter::DepositFilterView {
            active: true,
            min_deposit: Amount::from_credits(1).unwrap_or(Amount::ZERO),
            only_approved: false,
            allowlist: Vec::new(),
        }),
        ..Default::default()
    }
}

/// The Offline screen: 20 XCR set aside with 12.50 left, a payment received offline that
/// settled and one waiting, and a payment signed for someone else to pass on.
fn demo_offline() -> xcr_cli::offline::OfflineView {
    use xcr_cli::offline::{
        AllowanceOnChain, AllowanceView, OfflineView, ReceivedStatus, ReceivedView, RelayStatus,
        RelayView,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let shop = Address::from_bytes([0x5a; 32]);
    OfflineView {
        allowances: vec![AllowanceView {
            id: Hash32([0x0f; 32]),
            amount: xcr(20, 0),
            spent: xcr(7, 500_000),
            payments: 2,
            pay_until_unix: now + 5 * 86_400,
            returns_from_unix: now + 12 * 86_400 + 3_600,
            on_chain: Some(AllowanceOnChain {
                paid_out: xcr(4, 0),
                handed_in: 1,
                double_spent: false,
                closed: false,
            }),
            known_here: true,
        }],
        received: vec![
            ReceivedView {
                payment_id: Hash32([0x21; 32]),
                from: Address::from_bytes([0x7c; 32]),
                amount: xcr(3, 0),
                made_unix: now - 600,
                status: ReceivedStatus::Waiting,
            },
            ReceivedView {
                payment_id: Hash32([0x22; 32]),
                from: Address::from_bytes([0x3e; 32]),
                amount: xcr(1, 250_000),
                made_unix: now - 86_400,
                status: ReceivedStatus::Paid,
            },
        ],
        outbox: vec![RelayView {
            tx_id: Hash32([0x31; 32]),
            to: shop,
            amount: xcr(6, 0),
            made_unix: now - 1_800,
            via: "text message".into(),
            status: RelayStatus::Waiting,
        }],
        accept_limit: xcr(25, 0),
        network_cap: xcr(100, 0),
        online: true,
        ..OfflineView::default()
    }
}

/// The Together screen: a pledge we backed, one that paid out, a poll, a held payment waiting
/// and one taken back, and a burn receipt.
fn demo_together(me: Address) -> xcr_cli::community::CommunitySnapshot {
    use xcr_cli::community::{
        BurnReceipt, CommunitySnapshot, GroupPledgeView, HeldPaymentRecord, HeldPaymentView,
        HeldStatus, PledgeOutcome, PollView,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let held = |b: u8, amt: Amount, expiry: u64, status| HeldPaymentView {
        record: HeldPaymentRecord {
            claim_id: id(b),
            recipient: Address::from_bytes([b; 32]),
            amount: amt,
            expiry_unix: expiry,
        },
        status,
    };
    CommunitySnapshot {
        loaded: true,
        polls_allowed: true,
        pledges: vec![
            GroupPledgeView {
                id: id(40),
                title: "New roof for the community hall".into(),
                pledged: xcr(640, 0),
                goal: xcr(1_000, 0),
                deadline_unix: now + 9 * 86_400,
                outcome: PledgeOutcome::Open,
            },
            GroupPledgeView {
                id: id(41),
                title: "Library books".into(),
                pledged: xcr(300, 0),
                goal: xcr(250, 0),
                deadline_unix: now - 3 * 86_400,
                outcome: PledgeOutcome::Funded,
            },
        ],
        my_pledges: vec![id(40)],
        polls: vec![PollView {
            id: id(50),
            title: "Keep the hall open on Sundays?".into(),
            topic: "public_goods_signal".into(),
            value: 0,
            yes: 6_200_000_000,
            no: 1_900_000_000,
            abstain: 400_000_000,
            deadline_unix: now + 4 * 86_400,
        }],
        poll_delegates: 12,
        held: vec![
            held(60, xcr(25, 0), now + 5 * 86_400, HeldStatus::Waiting),
            held(61, xcr(10, 0), now - 86_400, HeldStatus::Reclaimed),
        ],
        burns: vec![BurnReceipt {
            burner: me,
            asset_id: None,
            amount: xcr(5, 0).bits(),
            memo: "Retiring the raffle float".into(),
            salt: [7; 16],
        }],
        ..CommunitySnapshot::default()
    }
}

/// The Earn screen: mining on, on the charger and on Wi-Fi, a few shares in today.
fn demo_mining() -> crate::core::mining::MiningView {
    use crate::core::mining::{Decision, DeviceReading, MiningPrefs, MiningView};
    MiningView {
        prefs: MiningPrefs {
            enabled: true,
            ..MiningPrefs::default()
        },
        decision: Some(Decision::Run),
        reading: DeviceReading {
            charging: Some(true),
            unmetered_network: Some(true),
            battery_percent: Some(91),
            temperature_c: Some(33.0),
            heat_stress: Some(false),
        },
        shares_today: 7,
        hashes_per_sec: 3.4,
        epoch: Some(48_211),
        last_message: "share accepted (weight 51,840)".into(),
        supported: true,
    }
}

/// A payment on its way in that the sender can still cancel, and one of ours still cancellable.
fn demo_cancellable(me: Address) -> xcr_cli::cancellable::CancellableView {
    use xcr_cli::cancellable::{CancellableView, PendingSend};
    use xcr_sdk::cancellable_sends::CancellableStatus;
    let pending =
        |n: u8, sender: Address, recipient: Address, amount: Amount, left: u64| PendingSend {
            send_id: Hash32([n; 32]),
            sender,
            recipient,
            amount,
            cancel_until_unix: 1_900_000_000 + left,
            settles_at_unix: 1_900_000_300 + left,
            outgoing: sender == me,
            status: CancellableStatus::Cancellable,
            cancel_secs_left: left,
            settle_secs_left: left + 300,
        };
    let maya = xcr_sdk::pocket_keypair(&[0x4d; 32]).address();
    let shop = xcr_sdk::pocket_keypair(&[0x53; 32]).address();
    CancellableView {
        pending: vec![
            pending(1, maya, me, xcr(150, 0), 38 * 60),
            pending(2, me, shop, xcr(420, 0), 3 * 3_600 + 12 * 60),
        ],
        ..CancellableView::default()
    }
}
