//! A believable, fully offline wallet for UI screenshots and the preview's demo mode
//! (`XCR_MOBILE_DEMO=1`). Nothing here touches the network or a real key.

use std::collections::VecDeque;
use std::time::Instant;

use xcr_types::{Address, Amount, Hash32, PendingWithdrawal, VaultState};

use super::market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
use super::state::{Activity, Appearance, Snapshot};

fn id(b: u8) -> Hash32 {
    Hash32([b; 32])
}

fn xcr(whole: u64, frac_bits: u64) -> Amount {
    Amount::from_bits(whole * xcr_types::BITS_PER_CREDIT + frac_bits)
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

    let activity: VecDeque<Activity> = [
        ("Received a private payment of 12.5 XCR", true),
        ("Swap filled: bought 200 SUN", true),
        ("Sent 3 XCR to @maya", true),
        (
            "Couldn't send to xcr1_9f2c41aa0b7e: isn't a registered address.",
            false,
        ),
        ("Received +100 XCR", true),
    ]
    .into_iter()
    .map(|(t, ok)| Activity { text: t.into(), ok })
    .collect();

    Snapshot {
        initialized: true,
        locked: false,
        backup_confirmed: true,
        appearance,
        address: me,
        short_address: me.short_hex(),
        full_address_hex: Hash32(me.0).to_hex(),
        stealth_uri: xcr_sdk::stealth_keypair(&seed).meta_address().to_uri(),
        handle: "@sam.xcr".into(),
        balance: xcr(1_284, 520_000),
        vault,
        market: MarketSnapshot::new(assets, pools, orders),
        online: true,
        endpoint: "162.243.166.102:9501".into(),
        epoch: 48_211,
        last_sync: Some(Instant::now()),
        activity,
        ..Snapshot::default()
    }
}
