// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Paging returns every unclaimed output exactly once, in address order, however many
/// there are. Nodes used to list only the first 32.
#[test]
fn stealth_pages_cover_every_unclaimed_output() {
    let dir = std::env::temp_dir().join(format!("xcr_stealth_pages_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let mut announcements = BTreeMap::new();
    for i in 0..150u32 {
        let addr = Address::from_bytes(domain_hash("TEST.STEALTH", &[&i.to_le_bytes()]).0);
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: domain_hash("TEST.TX", &[&i.to_le_bytes()]),
                sender: Address::from_bytes([0; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: addr,
                // Every tenth output is already claimed (zero) and must not be listed.
                stealth_amount: Amount::from_bits(u64::from(i % 10)),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
            })
            .unwrap();
        announcements.insert(addr, ([1u8; 32], 7u8, vec![2u8; 4]));
    }
    let memos = BTreeMap::new();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = stealth_output_page(&ledger, &announcements, &memos, after);
        assert!(page.len() <= xcr_net::STEALTH_OUTPUTS_PER_PAGE);
        let full = page.len() == xcr_net::STEALTH_OUTPUTS_PER_PAGE;
        after = page.last().map(|o| o.0);
        seen.extend(page.into_iter().map(|o| o.0));
        if !full {
            break;
        }
    }
    assert_eq!(seen.len(), 135);
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "in order, no repeats");
    let _ = fs::remove_dir_all(&dir);
}
