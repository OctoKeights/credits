//! Decisions the node log does not recheck from a pinned file: which error is a daily limit,
//! a log opened twice, and a header, a torn tail or damage in the middle.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};

use crate::ledger::{CheckOnlyStop, group_pending_path};
use crate::wal_codec::{WalFrame, record_mac_16};
use crate::{
    DailyLimitExceeded, FreeTransferOffSealDay, PersistentLedger, SCRUB_SECTOR_BYTES, WAL_MAGIC,
    WalRecord, cut_wal_at_damage, free_transfer_off_seal_day, is_check_only_stop, over_daily_limit,
    undeclared_spender, unknown_pocket, verify_and_heal_wal_file, write_wal_parity_sidecar,
};

/// The log store's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    error_decisions()?;
    let scratch = Scratch::new("wal")?;
    log_decisions(scratch.path())?;
    parity_decisions(scratch.path())?;
    scratch.finish()?;
    Ok(vec![
        "component xcr-storage daily_limit_named other_error_not reopened_same \
         bad_magic_refused truncated_header_refused torn_tail_cut \
         intact_bad_payload_refused middle_damage_refused parity_healed \
         parity_over_two_refused group_commit pending_restored"
            .to_owned(),
    ])
}

fn fail<T>(decision: &str) -> Result<T, String> {
    Err(format!("xcr-storage {decision}"))
}

fn check(decision: &str, holds: bool) -> Result<(), String> {
    if holds { Ok(()) } else { fail(decision) }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "xcr_storage_release_probe_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .map_err(|error| format!("xcr-storage could not make a temp dir: {error}"))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn finish(self) -> Result<(), String> {
        let path = self.0.clone();
        drop(self);
        if path.exists() {
            return fail("left its temp dir behind");
        }
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn error_decisions() -> Result<(), String> {
    let address = Address::from_bytes([0x51; 32]);
    let refused = io::Error::new(
        io::ErrorKind::InvalidData,
        DailyLimitExceeded {
            address,
            remaining_today: Amount::ZERO,
            requested: Amount::from_bits(1),
        },
    );
    let other = io::Error::other("something else");
    let free = io::Error::new(
        io::ErrorKind::InvalidInput,
        FreeTransferOffSealDay {
            sender: address,
            day: 0,
            seal_day: 1,
        },
    );
    let stop = io::Error::other(CheckOnlyStop);
    check(
        "did not recognise its own daily-limit error",
        over_daily_limit(&refused) == Some(address),
    )?;
    check(
        "treated another error as a daily limit",
        over_daily_limit(&other).is_none()
            && over_daily_limit(&free).is_none()
            && over_daily_limit(&stop).is_none(),
    )?;
    check(
        "did not recognise its own free-transfer error",
        free_transfer_off_seal_day(&free) == Some(address),
    )?;
    check(
        "treated a daily limit as a free transfer",
        free_transfer_off_seal_day(&refused).is_none()
            && free_transfer_off_seal_day(&other).is_none(),
    )?;
    check(
        "did not recognise a check-only stop",
        is_check_only_stop(&stop),
    )?;
    check(
        "treated a daily limit as a check-only stop",
        !is_check_only_stop(&refused) && !is_check_only_stop(&other),
    )?;

    // The spender and unknown-pocket errors keep their fields private. Appending builds them.
    let dir = Scratch::new("errors")?;
    let path = dir.path().join("classify.wal");
    let mut ledger =
        PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    let owner = Address::from_bytes([0x52; 32]);
    let missing = Address::from_bytes([0x99; 32]);
    let before = ledger.record_count();
    let unknown = ledger
        .append(debit(missing, Hash32::from_bytes([1; 32]), 0))
        .expect_err("a balance for a missing pocket");
    check(
        "did not name the pocket a record tried to set",
        unknown_pocket(&unknown) == Some(missing) && over_daily_limit(&unknown).is_none(),
    )?;
    check(
        "counted a record it refused",
        ledger.record_count() == before,
    )?;
    ledger
        .append(open_pocket(owner, 100, 10))
        .map_err(|error| format!("xcr-storage: {error}"))?;

    ledger.allow_spenders(BTreeSet::new());
    let remainder_ok = ledger.append(remainder(0x61));
    check(
        "refused a record that spends from nobody",
        remainder_ok.is_ok() && undeclared_spender(&other).is_none(),
    )?;
    let blocked = ledger
        .append(debit(owner, Hash32::from_bytes([2; 32]), 99))
        .expect_err("a debit outside the allowed set");
    check(
        "did not name a pocket it was not allowed to spend",
        undeclared_spender(&blocked) == Some(owner) && unknown_pocket(&blocked).is_none(),
    )?;
    let watched = ledger.end_spend_guard();
    check(
        "forgot a pocket a refused record tried to spend",
        watched.contains(&owner) && ledger.end_spend_guard().is_empty(),
    )?;

    let mut allowed = BTreeSet::new();
    allowed.insert(owner);
    ledger.allow_spenders(allowed);
    ledger
        .append(debit(owner, Hash32::from_bytes([3; 32]), 98))
        .map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "an allowed debit was not recorded",
        ledger.end_spend_guard().contains(&owner),
    )?;

    let held = ledger.record_count();
    let (stopped_append, stopped) = ledger.check_only(|ledger| ledger.append(remainder(0x62)));
    let stopped_append = stopped_append.expect_err("check-only must refuse");
    check(
        "a check-only append was not the check-only stop",
        stopped
            && is_check_only_stop(&stopped_append)
            && over_daily_limit(&stopped_append).is_none(),
    )?;
    check(
        "a check-only append changed the record count",
        ledger.record_count() == held,
    )?;

    let over = ledger
        .append(debit(owner, Hash32::from_bytes([4; 32]), 0))
        .expect_err("a debit past the daily limit");
    check(
        "an append past the daily limit was not named as one",
        over_daily_limit(&over) == Some(owner),
    )?;
    let within = ledger.record_count();
    ledger
        .append(debit(owner, Hash32::from_bytes([5; 32]), 90))
        .map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a debit of the remaining limit did not count",
        ledger.record_count() == within + 1,
    )?;
    let past = ledger
        .append(debit(owner, Hash32::from_bytes([6; 32]), 89))
        .expect_err("one bit past the limit");
    check(
        "one bit past the limit was not a daily-limit error",
        over_daily_limit(&past) == Some(owner) && ledger.record_count() == within + 1,
    )?;

    ledger
        .append(WalRecord::OpenSeal {
            epoch: EpochId(1),
            time_unix: 86_400,
        })
        .map_err(|error| format!("xcr-storage: {error}"))?;
    let wrong_day = ledger
        .append(free_transfer(owner, 0))
        .expect_err("a free transfer for the day before the seal");
    check(
        "a free transfer on the wrong day was not named as one",
        free_transfer_off_seal_day(&wrong_day) == Some(owner)
            && over_daily_limit(&wrong_day).is_none(),
    )?;
    ledger
        .append(free_transfer(owner, 1))
        .map_err(|error| format!("xcr-storage: {error}"))?;
    let saved = ledger.record_count();
    drop(ledger);
    let again = PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "reopening a log changed its record count",
        again.record_count() == saved,
    )?;
    drop(again);
    dir.finish()?;
    Ok(())
}

fn open_pocket(address: Address, balance: u64, limit: u64) -> WalRecord {
    WalRecord::UpsertPocket {
        address,
        public_key: PublicKey {
            scheme: SignatureScheme::PocketSchnorr25519,
            merkle_root: Hash32::ZERO,
        },
        state: PocketState::new(Amount::from_bits(balance), Amount::from_bits(limit)),
    }
}

fn debit(address: Address, check_id: Hash32, new_balance: u64) -> WalRecord {
    WalRecord::SettleCheck {
        check_id,
        pocket_updates: vec![(address, Amount::from_bits(new_balance))],
        fee_burned: Amount::ZERO,
        auto_onboard_pocket: None,
    }
}

fn remainder(mark: u8) -> WalRecord {
    WalRecord::KeepStealthRemainder {
        one_time_address: Address::from_bytes([mark; 32]),
        amount: Amount::from_bits(1),
    }
}

fn free_transfer(sender: Address, day: u64) -> WalRecord {
    WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: Hash32::ZERO,
        oracle_report: None,
        free_slot: Some((sender, day, 0)),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    }
}

fn frame_of(seq: u64, record: &WalRecord) -> Result<Vec<u8>, String> {
    let mut frame = Vec::new();
    record
        .encode_frame_into(seq, &mut frame)
        .map_err(|error| format!("xcr-storage: {error}"))?;
    Ok(frame)
}

fn log_decisions(dir: &Path) -> Result<(), String> {
    let fresh_path = dir.join("fresh.wal");
    let opened =
        PersistentLedger::open(&fresh_path).map_err(|error| format!("xcr-storage: {error}"))?;
    let count = opened.record_count();
    drop(opened);
    let reopened =
        PersistentLedger::open(&fresh_path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "reopening an untouched log changed its record count",
        reopened.record_count() == count,
    )?;
    drop(reopened);

    let empty_path = dir.join("empty.wal");
    fs::write(&empty_path, b"").map_err(|error| format!("xcr-storage: {error}"))?;
    let empty =
        PersistentLedger::open(&empty_path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "an existing empty file did not open like a new log",
        empty.record_count() == count,
    )?;
    drop(empty);

    for (name, bytes) in [
        ("one-byte.wal", &b"X"[..]),
        ("seven-bytes.wal", &b"XCRWAL0"[..]),
    ] {
        let path = dir.join(name);
        fs::write(&path, bytes).map_err(|error| format!("xcr-storage: {error}"))?;
        let before = fs::read(&path).unwrap();
        let error = PersistentLedger::open(&path)
            .err()
            .ok_or_else(|| "xcr-storage accepted a log shorter than its header".to_owned())?;
        check(
            "a short header was not invalid data, or the file was rewritten",
            error.kind() == io::ErrorKind::InvalidData && fs::read(&path).unwrap() == before,
        )?;
    }

    let bad_magic = dir.join("bad-magic.wal");
    let wrong = *b"NOTAWAL!";
    fs::write(&bad_magic, wrong).map_err(|error| format!("xcr-storage: {error}"))?;
    let error = PersistentLedger::open(&bad_magic)
        .err()
        .ok_or_else(|| "xcr-storage accepted a log with the wrong magic".to_owned())?;
    check(
        "bad magic was not invalid data, or the file was rewritten",
        error.kind() == io::ErrorKind::InvalidData && fs::read(&bad_magic).unwrap() == wrong,
    )?;

    let magic_only = dir.join("magic.wal");
    fs::write(&magic_only, WAL_MAGIC).map_err(|error| format!("xcr-storage: {error}"))?;
    let magic =
        PersistentLedger::open(&magic_only).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a header and nothing else did not open like a new log",
        magic.record_count() == count,
    )?;
    drop(magic);
    check(
        "cut_wal_at_damage reported damage in a healthy log",
        cut_wal_at_damage(&magic_only)
            .map_err(|error| format!("xcr-storage: {error}"))?
            .is_none(),
    )?;

    let record = remainder(0x71);
    let frame = frame_of(1, &record)?;
    let torn = dir.join("torn.wal");
    let mut torn_bytes = WAL_MAGIC.to_vec();
    torn_bytes.extend_from_slice(&frame[..frame.len() - 1]);
    fs::write(&torn, &torn_bytes).map_err(|error| format!("xcr-storage: {error}"))?;
    let torn_ledger =
        PersistentLedger::open(&torn).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a torn tail was applied or was not cut back to the header",
        torn_ledger.record_count() == count
            && fs::metadata(&torn).unwrap().len() == WAL_MAGIC.len() as u64,
    )?;
    drop(torn_ledger);

    let flipped = dir.join("flipped-mac.wal");
    let mut bad_mac = WAL_MAGIC.to_vec();
    bad_mac.extend_from_slice(&frame);
    let mac_end = bad_mac.len() - 1;
    bad_mac[mac_end] ^= 0xff;
    fs::write(&flipped, &bad_mac).map_err(|error| format!("xcr-storage: {error}"))?;
    let flipped_ledger =
        PersistentLedger::open(&flipped).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a frame with a flipped check value was kept",
        flipped_ledger.record_count() == count
            && fs::metadata(&flipped).unwrap().len() == WAL_MAGIC.len() as u64,
    )?;
    drop(flipped_ledger);
    check(
        "a torn tail was reported as damage in the middle",
        cut_wal_at_damage(&flipped)
            .map_err(|error| format!("xcr-storage: {error}"))?
            .is_none(),
    )?;

    let intact = dir.join("bad-payload.wal");
    let payload = [1u8, 2, 3];
    let mut bad_payload = WAL_MAGIC.to_vec();
    bad_payload.extend_from_slice(&1u64.to_le_bytes());
    bad_payload.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    bad_payload.push(1);
    bad_payload.extend_from_slice(&payload);
    bad_payload.extend_from_slice(&record_mac_16(1, 1, &payload));
    let intact_len = bad_payload.len() as u64;
    fs::write(&intact, &bad_payload).map_err(|error| format!("xcr-storage: {error}"))?;
    let error = PersistentLedger::open(&intact).err().ok_or_else(|| {
        "xcr-storage accepted a record whose check matches and whose body does not".to_owned()
    })?;
    check(
        "a bad payload was not invalid data, or the file was cut",
        error.kind() == io::ErrorKind::InvalidData
            && fs::metadata(&intact).unwrap().len() == intact_len,
    )?;

    let damaged = dir.join("middle.wal");
    let mut middle = WAL_MAGIC.to_vec();
    middle.extend_from_slice(&[0xa5u8; 29]);
    middle.extend_from_slice(&frame);
    let middle_len = middle.len() as u64;
    fs::write(&damaged, &middle).map_err(|error| format!("xcr-storage: {error}"))?;
    let error = PersistentLedger::open(&damaged)
        .err()
        .ok_or_else(|| "xcr-storage opened a log that is damaged in the middle".to_owned())?;
    check(
        "middle damage was not invalid data, or the file was cut",
        error.kind() == io::ErrorKind::InvalidData
            && fs::metadata(&damaged).unwrap().len() == middle_len,
    )?;
    let cut = cut_wal_at_damage(&damaged)
        .map_err(|error| format!("xcr-storage: {error}"))?
        .ok_or_else(|| "xcr-storage found no damage in a log damaged in the middle".to_owned())?;
    check("a damage cut removed nothing", cut.bytes_cut > 0)?;
    let after =
        PersistentLedger::open(&damaged).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a cut log did not open as a log with no records",
        after.record_count() == count,
    )?;
    drop(after);

    group_decisions(dir, count)?;
    pending_decisions(dir, count, &frame)?;
    Ok(())
}

fn group_decisions(dir: &Path, fresh_count: u64) -> Result<(), String> {
    let path = dir.join("group.wal");
    let mut ledger =
        PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    ledger
        .commit_group()
        .map_err(|error| format!("xcr-storage: {error}"))?;
    ledger.begin_group();
    ledger
        .commit_group()
        .map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "an empty group changed the record count",
        ledger.record_count() == fresh_count,
    )?;
    ledger.begin_group();
    ledger
        .append(remainder(0x81))
        .map_err(|error| format!("xcr-storage: {error}"))?;
    let in_memory = ledger.record_count();
    check(
        "a grouped record was not counted in memory",
        in_memory == fresh_count + 1,
    )?;
    drop(ledger);
    let dropped = PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "an uncommitted group was still in the log",
        dropped.record_count() == fresh_count,
    )?;
    drop(dropped);

    let mut ledger =
        PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    ledger.begin_group();
    ledger
        .append(remainder(0x82))
        .map_err(|error| format!("xcr-storage: {error}"))?;
    ledger
        .commit_group()
        .map_err(|error| format!("xcr-storage: {error}"))?;
    let committed = ledger.record_count();
    drop(ledger);
    let again = PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a committed group did not survive reopening",
        again.record_count() == committed && committed == fresh_count + 1,
    )?;
    drop(again);
    Ok(())
}

fn pending_decisions(dir: &Path, fresh_count: u64, frame: &[u8]) -> Result<(), String> {
    let path = dir.join("pending.wal");
    let ledger = PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    let len_before = fs::metadata(&path).unwrap().len();
    drop(ledger);

    let pending = group_pending_path(&path);
    fs::write(&pending, b"short").map_err(|error| format!("xcr-storage: {error}"))?;
    let ignored = PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a truncated pending file changed the log",
        ignored.record_count() == fresh_count && !pending.exists(),
    )?;
    drop(ignored);

    let mut mismatch = Vec::new();
    mismatch.extend_from_slice(&0u64.to_le_bytes());
    mismatch.extend_from_slice(frame);
    fs::write(&pending, &mismatch).map_err(|error| format!("xcr-storage: {error}"))?;
    let skipped = PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a pending file for a different log changed this one",
        skipped.record_count() == fresh_count && !pending.exists(),
    )?;
    drop(skipped);

    let mut staged = Vec::new();
    staged.extend_from_slice(&len_before.to_le_bytes());
    staged.extend_from_slice(frame);
    fs::write(&pending, &staged).map_err(|error| format!("xcr-storage: {error}"))?;
    let mut partial = fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(|error| format!("xcr-storage: {error}"))?;
    partial
        .write_all(&frame[..10])
        .map_err(|error| format!("xcr-storage: {error}"))?;
    partial
        .sync_all()
        .map_err(|error| format!("xcr-storage: {error}"))?;
    drop(partial);
    let restored =
        PersistentLedger::open(&path).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "an interrupted group was not finished on the next open",
        restored.record_count() == fresh_count + 1 && !pending.exists(),
    )?;
    drop(restored);
    Ok(())
}

fn parity_decisions(dir: &Path) -> Result<(), String> {
    let wal = dir.join("scrub.bin");
    let original: Vec<u8> = (0..3 * SCRUB_SECTOR_BYTES)
        .map(|i| (i.wrapping_mul(73) ^ (i >> 5)) as u8)
        .collect();
    fs::write(&wal, &original).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a missing parity sidecar was not treated as nothing to heal",
        verify_and_heal_wal_file(&wal).map_err(|error| format!("xcr-storage: {error}"))? == 0,
    )?;
    let sidecar = crate::parity_sidecar_path(&wal);
    let mut bad = vec![0u8; 64];
    bad[..8].copy_from_slice(b"NOTMAGIC");
    fs::write(&sidecar, &bad).map_err(|error| format!("xcr-storage: {error}"))?;
    let error = verify_and_heal_wal_file(&wal)
        .err()
        .ok_or_else(|| "xcr-storage accepted a parity sidecar with the wrong magic".to_owned())?;
    check(
        "a bad parity header was not invalid data",
        error.kind() == io::ErrorKind::InvalidData,
    )?;
    let _ = fs::remove_file(&sidecar);

    write_wal_parity_sidecar(&wal).map_err(|error| format!("xcr-storage: {error}"))?;
    check(
        "a clean file was healed",
        verify_and_heal_wal_file(&wal).map_err(|error| format!("xcr-storage: {error}"))? == 0
            && fs::read(&wal).unwrap() == original,
    )?;

    for sectors in [1usize, 2] {
        let mut damaged = original.clone();
        for sector in 0..sectors {
            let at = sector * SCRUB_SECTOR_BYTES;
            damaged[at] ^= 0xff;
        }
        fs::write(&wal, &damaged).map_err(|error| format!("xcr-storage: {error}"))?;
        let healed =
            verify_and_heal_wal_file(&wal).map_err(|error| format!("xcr-storage: {error}"))?;
        check(
            "a sector the parity can restore was not healed",
            healed == sectors && fs::read(&wal).unwrap() == original,
        )?;
    }

    let mut too_many = original.clone();
    for sector in 0..3 {
        too_many[sector * SCRUB_SECTOR_BYTES] ^= 0xff;
    }
    fs::write(&wal, &too_many).map_err(|error| format!("xcr-storage: {error}"))?;
    let error = verify_and_heal_wal_file(&wal)
        .err()
        .ok_or_else(|| "xcr-storage healed three bad sectors in one stripe".to_owned())?;
    check(
        "three bad sectors were not refused, or the file was rewritten",
        error.kind() == io::ErrorKind::InvalidData
            && error.to_string().contains("exceeds 2")
            && fs::read(&wal).unwrap() == too_many,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
