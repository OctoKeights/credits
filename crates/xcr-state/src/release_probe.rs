//! Decisions the pinned log vectors do not recheck: empty and bad tags, a truncated record,
//! length prefixes at their bounds, and a leaf that stays the same when hashed twice.
//!
//! It does not hash the record table. Those bytes are already pinned.

use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState, VaultState};

use crate::radix_merkle::RadixMerkleSet;
use crate::wal_codec::{decode_var_count, is_known_wal_tag, is_retired_wal_tag};
use crate::{
    DailyLimitExceeded, FreeTransferOffSealDay, LedgerState, MAX_NULLIFIERS_PER_RECORD, SealClock,
    TAG_KEEP_STEALTH_REMAINDER, TAG_RECORD_SPENT_NULLIFIERS, TAG_RELEASE_HANDLE,
    TAG_RETIRED_SHIELDED_POOL, TAG_UPSERT_POCKET, WalRecord, pocket_leaf_hash, smt_leaf_hash,
    utxo_leaf_hash,
};

#[cfg(any(test, feature = "samples"))]
const SAMPLE_TOKEN: &str = "sample_round_trip";
#[cfg(not(any(test, feature = "samples")))]
const SAMPLE_TOKEN: &str = "sample_not_compiled";

/// The ledger state's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    tag_decisions()?;
    record_decisions()?;
    length_decisions()?;
    #[cfg(any(test, feature = "samples"))]
    sample_round_trip()?;
    leaf_decisions()?;
    spend_decisions()?;
    merkle_decisions()?;
    Ok(vec![format!(
        "component xcr-state empty_refused bad_tag_refused truncated_refused \
         length_overclaim_refused noncanonical_count_refused {SAMPLE_TOKEN} leaf_stable \
         limit_boundary vault_exempt free_transfer_day merkle_proof"
    )])
}

fn fail<T>(decision: &str) -> Result<T, String> {
    Err(format!("xcr-state {decision}"))
}

fn check(decision: &str, holds: bool) -> Result<(), String> {
    if holds { Ok(()) } else { fail(decision) }
}

fn tag_decisions() -> Result<(), String> {
    check(
        "decoded an empty record",
        WalRecord::from_tagged_bytes(&[]).is_none(),
    )?;
    check(
        "decoded tag 0",
        WalRecord::from_tagged_bytes(&[0]).is_none() && !is_known_wal_tag(0),
    )?;
    check(
        "decoded tag 255",
        WalRecord::from_tagged_bytes(&[255]).is_none() && !is_known_wal_tag(255),
    )?;
    check(
        "a pocket tag is not known",
        is_known_wal_tag(TAG_UPSERT_POCKET) && !is_retired_wal_tag(TAG_UPSERT_POCKET),
    )?;
    check(
        "a retired pool tag is still known, or is not retired",
        is_retired_wal_tag(TAG_RETIRED_SHIELDED_POOL)
            && !is_known_wal_tag(TAG_RETIRED_SHIELDED_POOL)
            && WalRecord::from_tagged_bytes(&[TAG_RETIRED_SHIELDED_POOL]).is_none()
            && WalRecord::from_tagged_bytes(&[TAG_RETIRED_SHIELDED_POOL, 0, 0]).is_none(),
    )?;
    check(
        "a remainder tag is not known",
        is_known_wal_tag(TAG_KEEP_STEALTH_REMAINDER),
    )?;
    Ok(())
}

fn remainder(amount: u64) -> WalRecord {
    WalRecord::KeepStealthRemainder {
        one_time_address: Address::from_bytes([0x11; 32]),
        amount: Amount::from_bits(amount),
    }
}

fn record_decisions() -> Result<(), String> {
    let record = remainder(1);
    let bytes = record.to_tagged_bytes();
    check(
        "a remainder record did not round-trip",
        WalRecord::from_tagged_bytes(&bytes) == Some(record.clone()),
    )?;
    check(
        "a remainder tag was not where the record says it is",
        bytes.first() == Some(&TAG_KEEP_STEALTH_REMAINDER),
    )?;
    check(
        "accepted a remainder with its last byte dropped",
        WalRecord::from_tagged_bytes(&bytes[..bytes.len() - 1]).is_none(),
    )?;
    let mut extra = bytes.clone();
    extra.push(0);
    check(
        "accepted a remainder with a trailing byte",
        WalRecord::from_tagged_bytes(&extra).is_none(),
    )?;
    let mut bad_tag = bytes.clone();
    bad_tag[0] = 0xff;
    check(
        "decoded a remainder whose tag was replaced",
        WalRecord::from_tagged_bytes(&bad_tag).is_none(),
    )?;
    check(
        "decoded a known tag with no body",
        WalRecord::from_tagged_bytes(&[TAG_KEEP_STEALTH_REMAINDER]).is_none()
            && WalRecord::decode(TAG_UPSERT_POCKET, &[1, 2, 3]).is_none(),
    )?;

    let name_ok = WalRecord::ReleaseHandle {
        tx_id: Hash32::ZERO,
        name: "abc".to_owned(),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let short_name = WalRecord::ReleaseHandle {
        tx_id: Hash32::ZERO,
        name: "ab".to_owned(),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let at_name = WalRecord::ReleaseHandle {
        tx_id: Hash32::ZERO,
        name: "a".repeat(24),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let past_name = WalRecord::ReleaseHandle {
        tx_id: Hash32::ZERO,
        name: "a".repeat(25),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    let name_bytes = name_ok.to_tagged_bytes();
    check(
        "a three-letter handle release did not round-trip",
        WalRecord::from_tagged_bytes(&name_bytes) == Some(name_ok),
    )?;
    check(
        "accepted a handle name of 2 bytes",
        WalRecord::from_tagged_bytes(&short_name.to_tagged_bytes()).is_none(),
    )?;
    check(
        "refused a handle name of 24 bytes",
        WalRecord::from_tagged_bytes(&at_name.to_tagged_bytes()) == Some(at_name),
    )?;
    check(
        "accepted a handle name of 25 bytes",
        WalRecord::from_tagged_bytes(&past_name.to_tagged_bytes()).is_none(),
    )?;
    check(
        "a handle release layout shifted",
        name_bytes.len() == 46
            && name_bytes[0] == TAG_RELEASE_HANDLE
            && name_bytes[33] == 3
            && name_bytes[45] == 0,
    )?;
    let mut pockets = name_bytes.clone();
    pockets[45] = 1;
    check(
        "accepted a handle release whose pocket count claims a pocket that is not there",
        WalRecord::from_tagged_bytes(&pockets).is_none(),
    )?;
    let mut long_count = name_bytes.clone();
    long_count[45] = 0xff;
    long_count.extend_from_slice(&1u32.to_le_bytes());
    check(
        "accepted a pocket count written the long way when the short way would do",
        WalRecord::from_tagged_bytes(&long_count).is_none(),
    )?;
    let mut claimed = name_bytes;
    claimed[45] = 0xff;
    claimed.extend_from_slice(&255u32.to_le_bytes());
    check(
        "accepted a pocket count of 255 with no pockets after it",
        WalRecord::from_tagged_bytes(&claimed).is_none(),
    )?;

    let empty = WalRecord::RecordSpentNullifiers {
        nullifiers: Vec::new(),
    };
    let empty_bytes = empty.to_tagged_bytes();
    let mut expect = vec![TAG_RECORD_SPENT_NULLIFIERS];
    expect.extend_from_slice(&0u32.to_le_bytes());
    check(
        "an empty nullifier record did not round-trip",
        empty_bytes == expect && WalRecord::from_tagged_bytes(&empty_bytes) == Some(empty),
    )?;
    let mut short = vec![TAG_RECORD_SPENT_NULLIFIERS];
    short.extend_from_slice(&1u32.to_le_bytes());
    short.extend_from_slice(&[0u8; 31]);
    check(
        "accepted one nullifier with only 31 of its 32 bytes",
        WalRecord::from_tagged_bytes(&short).is_none(),
    )?;
    let one = WalRecord::RecordSpentNullifiers {
        nullifiers: vec![Hash32::ZERO],
    };
    check(
        "one nullifier did not round-trip",
        WalRecord::from_tagged_bytes(&one.to_tagged_bytes()) == Some(one),
    )?;
    let at = WalRecord::RecordSpentNullifiers {
        nullifiers: vec![Hash32::ZERO; MAX_NULLIFIERS_PER_RECORD],
    };
    check(
        "refused a full nullifier record",
        WalRecord::from_tagged_bytes(&at.to_tagged_bytes()) == Some(at),
    )?;
    let mut past = vec![TAG_RECORD_SPENT_NULLIFIERS];
    past.extend_from_slice(
        &u32::try_from(MAX_NULLIFIERS_PER_RECORD + 1)
            .unwrap()
            .to_le_bytes(),
    );
    check(
        "accepted one nullifier past the maximum",
        WalRecord::from_tagged_bytes(&past).is_none(),
    )?;
    Ok(())
}

fn length_decisions() -> Result<(), String> {
    check(
        "decoded a count from no bytes",
        decode_var_count(&[], &mut 0, 1, 4).is_none(),
    )?;
    let mut pos = 0;
    check(
        "refused a count of zero",
        decode_var_count(&[0], &mut pos, 32, 4) == Some(0) && pos == 1,
    )?;
    check(
        "accepted one 32-byte item when no bytes remain",
        decode_var_count(&[1], &mut 0, 32, 4).is_none(),
    )?;
    let mut exact = vec![1u8];
    exact.extend_from_slice(&[0u8; 32]);
    pos = 0;
    check(
        "refused one 32-byte item that is all there",
        decode_var_count(&exact, &mut pos, 32, 4) == Some(1),
    )?;
    check(
        "decoded a long count from only two bytes",
        decode_var_count(&[0xff, 1, 0], &mut 0, 1, 300).is_none(),
    )?;
    let mut small_long = vec![0xff];
    small_long.extend_from_slice(&10u32.to_le_bytes());
    check(
        "accepted the long count of a number the short count can hold",
        decode_var_count(&small_long, &mut 0, 1, 300).is_none(),
    )?;
    let mut at = vec![0xff];
    at.extend_from_slice(&255u32.to_le_bytes());
    at.extend_from_slice(&[0u8; 255]);
    pos = 0;
    check(
        "refused a long count of 255 with 255 bytes after it",
        decode_var_count(&at, &mut pos, 1, 300) == Some(255) && at.len() - pos == 255,
    )?;
    at.pop();
    check(
        "accepted a long count of 255 with 254 bytes after it",
        decode_var_count(&at, &mut 0, 1, 300).is_none(),
    )?;
    pos = 0;
    check(
        "refused a count equal to its maximum",
        decode_var_count(&[4, 0, 0, 0, 0], &mut pos, 1, 4) == Some(4),
    )?;
    check(
        "accepted a count one past its maximum",
        decode_var_count(&[5, 0, 0, 0, 0, 0], &mut 0, 1, 4).is_none(),
    )?;
    Ok(())
}

#[cfg(any(test, feature = "samples"))]
fn sample_round_trip() -> Result<(), String> {
    let samples = crate::wal_samples::all();
    let sample = samples
        .iter()
        .find(|sample| sample.name == "KeepStealthRemainder" && sample.mode == "smallest")
        .or_else(|| samples.iter().find(|sample| sample.mode == "smallest"))
        .ok_or_else(|| "xcr-state wal_samples has no smallest record".to_owned())?;
    let bytes = sample.record.to_tagged_bytes();
    if WalRecord::from_tagged_bytes(&bytes).as_ref() != Some(&sample.record) {
        return fail(&format!(
            "sample {} {} did not round-trip",
            sample.name, sample.mode
        ));
    }
    if bytes.len() > 1 && WalRecord::from_tagged_bytes(&bytes[..bytes.len() - 1]).is_some() {
        return fail(&format!(
            "accepted a truncated sample {} {}",
            sample.name, sample.mode
        ));
    }
    Ok(())
}

fn leaf_decisions() -> Result<(), String> {
    let address = Address::from_bytes([0x11; 32]);
    let pocket = PocketState::new(Amount::from_bits(1), Amount::from_bits(2));
    let once = pocket_leaf_hash(&address, &pocket);
    let twice = pocket_leaf_hash(&address, &pocket);
    check("a pocket leaf changed between two calls", once == twice)?;
    let shifted = PocketState::new(Amount::from_bits(2), Amount::from_bits(2));
    check(
        "a pocket leaf ignored the balance",
        pocket_leaf_hash(&address, &shifted) != once,
    )?;

    let record = remainder(1);
    let leaf = utxo_leaf_hash(&address, Amount::from_bits(1));
    check(
        "a remainder leaf changed between two calls",
        leaf == utxo_leaf_hash(&address, Amount::from_bits(1)),
    )?;
    check(
        "a remainder leaf ignored the amount",
        leaf != utxo_leaf_hash(&address, Amount::from_bits(2)),
    )?;

    let root = |record: WalRecord| {
        let mut ledger = LedgerState::new();
        ledger.apply_in_memory(record, true);
        ledger.state_merkle_root()
    };
    let empty = LedgerState::new().state_merkle_root();
    check(
        "an empty ledger root changed between two ledgers",
        empty == LedgerState::new().state_merkle_root(),
    )?;
    let with = root(record.clone());
    check(
        "the same remainder produced two roots",
        with == root(record),
    )?;
    check(
        "a remainder of one bit left the empty root unchanged",
        with != empty,
    )?;
    check(
        "a remainder of zero bits changed the root",
        root(remainder(0)) == empty,
    )?;
    check(
        "a remainder of two bits hashed like a remainder of one",
        root(remainder(2)) != with,
    )?;
    Ok(())
}

fn pocket(address: Address, balance: u64, limit: u64, spent: u64) -> WalRecord {
    let mut state = PocketState::new(Amount::from_bits(balance), Amount::from_bits(limit));
    state.daily_spent = Amount::from_bits(spent);
    WalRecord::UpsertPocket {
        address,
        public_key: PublicKey {
            scheme: SignatureScheme::PocketSchnorr25519,
            merkle_root: Hash32::ZERO,
        },
        state,
    }
}

fn debit(address: Address, new_balance: u64) -> WalRecord {
    WalRecord::SettleCheck {
        check_id: Hash32::from_bytes([new_balance as u8; 32]),
        pocket_updates: vec![(address, Amount::from_bits(new_balance))],
        fee_burned: Amount::ZERO,
        auto_onboard_pocket: None,
    }
}

fn spend_decisions() -> Result<(), String> {
    let owner = Address::from_bytes([0x22; 32]);
    let other = Address::from_bytes([0x33; 32]);
    let mut ledger = LedgerState::new();
    ledger.apply_in_memory(pocket(owner, 100, 10, 0), false);
    ledger.apply_in_memory(pocket(other, 100, 10, 0), false);

    check(
        "refused a debit of the whole remaining limit",
        ledger.refuse_over_daily_limit(&debit(owner, 90)).is_ok(),
    )?;
    match ledger.refuse_over_daily_limit(&debit(owner, 89)) {
        Err(DailyLimitExceeded { address, .. }) if address == owner => {}
        _ => return fail("accepted a debit one bit past the daily limit"),
    }
    check(
        "treated a balance that does not fall as a debit",
        ledger.refuse_over_daily_limit(&debit(owner, 100)).is_ok()
            && ledger.refuse_over_daily_limit(&debit(owner, 101)).is_ok(),
    )?;
    check(
        "charged a pocket the ledger does not hold",
        ledger
            .refuse_over_daily_limit(&debit(Address::from_bytes([0x99; 32]), 0))
            .is_ok(),
    )?;

    let mut spent = LedgerState::new();
    spent.apply_in_memory(pocket(owner, 100, 10, 10), false);
    check(
        "let a pocket that has used its limit spend another bit",
        spent.refuse_over_daily_limit(&debit(owner, 99)).is_err(),
    )?;
    spent.seal_clock = Some(SealClock::at(EpochId(0), 86_399));
    check(
        "reset a daily limit in the last second of its day",
        spent.refuse_over_daily_limit(&debit(owner, 99)).is_err(),
    )?;
    spent.seal_clock = Some(SealClock::at(EpochId(0), 86_400));
    check(
        "did not reset a daily limit on the first second of the next day",
        spent.refuse_over_daily_limit(&debit(owner, 99)).is_ok(),
    )?;

    let vault = |address: Address| WalRecord::UpsertVaultState {
        tx_id: None,
        owner,
        vault: VaultState::new(Amount::ZERO, 0, 0, Hash32::ZERO),
        pocket_updates: vec![(address, Amount::ZERO)],
        fee_burned: Amount::ZERO,
    };
    check(
        "charged an owner for moving money into their own vault",
        ledger.refuse_over_daily_limit(&vault(owner)).is_ok(),
    )?;
    match ledger.refuse_over_daily_limit(&vault(other)) {
        Err(DailyLimitExceeded { address, .. }) if address == other => {}
        _ => return fail("let a vault record empty someone else's pocket"),
    }
    match ledger.refuse_over_daily_limit(&debit(owner, 0)) {
        Err(DailyLimitExceeded { address, .. }) if address == owner => {}
        _ => return fail("treated a cheque like a deposit into the owner's vault"),
    }

    let transfer = |day: u64| WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: Hash32::ZERO,
        oracle_report: None,
        free_slot: Some((owner, day, 0)),
        pocket_updates: Vec::new(),
        fee_burned: Amount::ZERO,
    };
    ledger.seal_clock = None;
    check(
        "refused a free transfer while no seal is running",
        ledger
            .refuse_free_transfer_off_seal_day(&transfer(99))
            .is_ok(),
    )?;
    ledger.seal_clock = Some(SealClock::at(EpochId(1), 86_400));
    check(
        "refused a free transfer signed for the seal's day",
        ledger
            .refuse_free_transfer_off_seal_day(&transfer(1))
            .is_ok(),
    )?;
    match ledger.refuse_free_transfer_off_seal_day(&transfer(0)) {
        Err(FreeTransferOffSealDay {
            sender,
            day,
            seal_day,
        }) if sender == owner && day == 0 && seal_day == 1 => {}
        _ => return fail("accepted a free transfer signed for the day before the seal"),
    }
    check(
        "refused a record that is not a free transfer during a seal",
        ledger
            .refuse_free_transfer_off_seal_day(&debit(owner, 90))
            .is_ok(),
    )?;
    Ok(())
}

fn merkle_decisions() -> Result<(), String> {
    let mut tree = RadixMerkleSet::new();
    let key = Hash32::from_bytes([0x10; 32]);
    let other = Hash32::from_bytes([0x30; 32]);
    check(
        "an empty tree had a root or a proof",
        tree.is_empty()
            && tree.root() == Hash32::ZERO
            && tree.prove(&key).is_none()
            && !tree.remove(&key),
    )?;
    let leaf = smt_leaf_hash(&key);
    check(
        "a leaf hash changed between two calls",
        leaf == smt_leaf_hash(&key),
    )?;
    check(
        "two different keys had one leaf hash",
        leaf != smt_leaf_hash(&other),
    )?;
    check("the first insert was not new", tree.insert(key))?;
    check("inserting the same key again was new", !tree.insert(key))?;
    check(
        "one leaf was not the leaf hash",
        tree.root() == leaf && tree.len() == 1,
    )?;
    let proof = tree
        .prove(&key)
        .ok_or_else(|| "xcr-state a tree of one leaf did not prove that leaf".to_owned())?;
    check(
        "a one-leaf proof did not verify",
        proof.verify(&key, &tree.root()) && !proof.verify(&key, &Hash32::ZERO),
    )?;
    check(
        "a one-leaf proof verified for a different key",
        !proof.verify(&other, &tree.root()),
    )?;
    check("an absent key had a proof", tree.prove(&other).is_none())?;

    let mut forward = RadixMerkleSet::new();
    let mut reverse = RadixMerkleSet::new();
    check(
        "inserting the first of two keys failed",
        forward.insert(key) && forward.insert(other),
    )?;
    check(
        "inserting the same two keys in reverse failed",
        reverse.insert(other) && reverse.insert(key),
    )?;
    check(
        "insertion order changed the root",
        forward.root() == reverse.root() && forward.root() != leaf,
    )?;
    let member = forward
        .prove(&key)
        .ok_or_else(|| "xcr-state a tree of two leaves did not prove the first".to_owned())?;
    check(
        "a two-leaf proof did not verify",
        member.verify(&key, &forward.root()),
    )?;
    let mut tampered = member.clone();
    let step = tampered
        .steps
        .first_mut()
        .ok_or_else(|| "xcr-state a two-leaf proof had no step to flip".to_owned())?;
    step.sibling_hash.0[0] ^= 0xff;
    check(
        "a proof with a flipped sibling still verified",
        !tampered.verify(&key, &forward.root()),
    )?;
    check("removing a present key failed", forward.remove(&key))?;
    check("removing an absent key succeeded", !forward.remove(&key))?;
    check(
        "removing one of two leaves did not leave the other as the root",
        forward.root() == smt_leaf_hash(&other) && forward.prove(&other).is_some(),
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
