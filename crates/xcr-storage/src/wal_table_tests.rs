// SPDX-License-Identifier: Apache-2.0

//! Runs the record table beside the hand-written encoder and decoder and requires identical
//! results: the same bytes, tag and size for every sample, and the same accept or refuse
//! decision (and the same decoded record) for every truncated or corrupted input.

use xcr_contracts::wire::SampleMode;

use crate::wal_record::WalRecord;
use crate::wal_samples::{self, MODES};
use crate::wal_table;

/// Corrupted copies of `bytes`: truncations, one extra byte, and single-byte changes. Short
/// payloads are probed at every position; long ones at their start, their end and evenly
/// spaced positions between.
fn mutations(bytes: &[u8]) -> Vec<Vec<u8>> {
    let len = bytes.len();
    let (head, spread, values): (usize, usize, &[u8]) = if len <= 4 * 1024 {
        (len, 1, &[0, 1, 2, 3, 0x7f, 0xfe, 0xff])
    } else if len <= 128 * 1024 {
        (700, 300, &[0, 1, 0xff])
    } else {
        (300, 60, &[0xff])
    };
    let mut positions: Vec<usize> = (0..len.min(head)).collect();
    positions.extend((head..len).step_by((len / spread).max(1)));
    positions.extend(len.saturating_sub(48).max(head)..len);
    let mut out = Vec::new();
    for &i in &positions {
        out.push(bytes[..i].to_vec());
        for &value in values
            .iter()
            .chain(&[bytes[i] ^ 0x80, bytes[i].wrapping_add(1)])
        {
            if value != bytes[i] {
                let mut m = bytes.to_vec();
                m[i] = value;
                out.push(m);
            }
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    out.push(longer);
    out
}

/// Encodes `record` both ways and requires the same tag, bytes and size.
fn same_bytes(name: &str, record: &WalRecord) -> (u8, Vec<u8>) {
    let (mut old, mut new) = (Vec::new(), Vec::new());
    let old_tag = record.encode_payload_into(&mut old);
    let new_tag = wal_table::encode_into(record, &mut new);
    assert_eq!(old_tag, new_tag, "tag of {name}");
    assert!(old == new, "bytes of {name} differ");
    assert_eq!(
        wal_table::size_hint(record),
        new.len(),
        "new size of {name}"
    );
    (new_tag, new)
}

/// Decodes `bytes` both ways under every tag that is not `tag`: both must refuse or agree.
fn same_under_other_tags(name: &str, tag: u8, bytes: &[u8]) -> usize {
    let mut compared = 0;
    for other in (0..=u8::MAX).filter(|t| *t != tag) {
        let old = WalRecord::decode(other, bytes);
        assert!(
            old == wal_table::decode(other, bytes),
            "{name} read as tag {other}"
        );
        compared += 1;
    }
    compared
}

#[test]
fn the_table_and_the_hand_written_codec_agree_on_everything() {
    let mut samples: Vec<(String, WalRecord)> = wal_samples::all()
        .into_iter()
        .map(|s| (format!("{} {}", s.name, s.mode), s.record))
        .collect();
    for mode in MODES {
        for (record, (tag, name)) in wal_table::samples(mode).into_iter().zip(wal_table::TAGS) {
            samples.push((format!("table {name} tag {tag} {mode:?}"), record));
        }
    }
    let (mut corrupted, mut accepted, mut retagged, mut inexact_old_hints) = (0, 0, 0, 0);
    for (name, record) in &samples {
        let (tag, bytes) = same_bytes(name, record);
        if record.payload_size_hint() != bytes.len() {
            println!("old size hint of {name} is not exact");
            inexact_old_hints += 1;
        }
        assert_eq!(
            WalRecord::decode(tag, &bytes).as_ref(),
            Some(record),
            "old decoder on {name}"
        );
        assert_eq!(
            wal_table::decode(tag, &bytes).as_ref(),
            Some(record),
            "new decoder on {name}"
        );
        for m in mutations(&bytes) {
            let old = WalRecord::decode(tag, &m);
            let new = wal_table::decode(tag, &m);
            assert!(old == new, "decoders disagree on a corrupted {name}");
            accepted += usize::from(old.is_some());
            corrupted += 1;
        }
        if bytes.len() <= 16 * 1024 {
            retagged += same_under_other_tags(name, tag, &bytes);
        }
    }
    assert_eq!(inexact_old_hints, 0);

    // Records the decoder refuses: the encoders must still write the same bytes, and both
    // decoders must refuse them.
    let refused = wal_samples::refused();
    for sample in &refused {
        let (tag, bytes) = same_bytes(&sample.name, &sample.record);
        assert_eq!(sample.record.payload_size_hint(), bytes.len());
        assert_eq!(WalRecord::decode(tag, &bytes), None, "{}", sample.name);
        assert_eq!(wal_table::decode(tag, &bytes), None, "{}", sample.name);
    }
    println!(
        "{} samples and {} refused records encoded identically; {corrupted} corrupted inputs \
         compared ({accepted} accepted by both), {retagged} payloads under another tag",
        samples.len(),
        refused.len()
    );
    assert!(corrupted > 100_000);
    assert_eq!(wal_table::TAGS.len(), 33);
    assert_eq!(wal_table::samples(SampleMode::Typical).len(), 33);
}
