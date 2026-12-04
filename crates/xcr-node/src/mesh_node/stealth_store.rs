// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Stealth announcements, memos and the stealth address directory kept on disk.

use super::*;

/// A stealth output announcement: `(ephemeral_pub, view_tag, kem_ciphertext)`.
pub(crate) type StealthAnnouncement = ([u8; 32], u8, Vec<u8>);

/// One page of unclaimed stealth outputs, in address order, starting after `after` (or from the
/// first). At most `STEALTH_OUTPUTS_PER_PAGE`, about 80 KB.
pub(super) fn stealth_output_page(
    ledger: &PersistentLedger,
    announcements: &BTreeMap<Address, StealthAnnouncement>,
    memos: &BTreeMap<Address, Vec<u8>>,
    after: Option<Address>,
) -> Vec<xcr_net::StealthOutputRecordV2> {
    use std::ops::Bound;
    let from = after.map_or(Bound::Unbounded, Bound::Excluded);
    ledger
        .stealth_utxos
        .range((from, Bound::Unbounded))
        .filter(|(_, amt)| !amt.is_zero())
        .filter_map(|(&addr, &amt)| {
            let (eph, vt, kem_ct) = announcements.get(&addr)?;
            let memo = memos.get(&addr).cloned().unwrap_or_default();
            Some((addr, amt, *eph, *vt, memo, kem_ct.clone()))
        })
        .take(xcr_net::STEALTH_OUTPUTS_PER_PAGE)
        .collect()
}

/// On-disk announcement record: `one_time_address (32) ‖ ephemeral_pub (32) ‖ view_tag (1) ‖
/// ML-KEM-768 ciphertext (1,088)`. Hybrid outputs use a new file, so records written by
/// earlier (Schnorr-only, 65-byte) builds are never misread.
pub(super) const STEALTH_RECORD_BYTES: usize = 65 + STEALTH_KEM_CT_BYTES;

pub(super) const STEALTH_OUTPUTS_FILE: &str = "stealth_outputs_v2.bin";

pub(super) fn load_stealth_announcements(
    data_dir: &Path,
) -> BTreeMap<Address, StealthAnnouncement> {
    let mut map = BTreeMap::new();
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let clean_len = (raw.len() / STEALTH_RECORD_BYTES) * STEALTH_RECORD_BYTES;
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
    }
    for rec in raw[..clean_len].as_chunks::<STEALTH_RECORD_BYTES>().0 {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&rec[..32]);
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&rec[32..64]);
        map.insert(
            Address::from_bytes(addr),
            (eph, rec[64], rec[65..].to_vec()),
        );
    }
    map
}

pub(crate) fn append_stealth_announcement(
    data_dir: &Path,
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
) {
    if kem_ciphertext.len() != STEALTH_KEM_CT_BYTES {
        return;
    }
    let path = data_dir.join(STEALTH_OUTPUTS_FILE);
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let mut buf = Vec::with_capacity(STEALTH_RECORD_BYTES);
        buf.extend_from_slice(one_time_address.as_bytes());
        buf.extend_from_slice(ephemeral_pub);
        buf.push(view_tag);
        buf.extend_from_slice(kem_ciphertext);
        let _ = f.write_all(&buf);
        let _ = f.sync_data();
    }
}

/// Most published stealth addresses a node keeps (about 125 MB at 1,248 bytes each).
pub(super) const MAX_STEALTH_DIRECTORY: usize = 100_000;
pub(super) const STEALTH_DIRECTORY_FILE: &str = "stealth_directory.bin";

pub(crate) fn load_stealth_directory(data_dir: &Path) -> BTreeMap<Hash32, Vec<u8>> {
    let mut map = BTreeMap::new();
    let path = data_dir.join(STEALTH_DIRECTORY_FILE);
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let clean_len = (raw.len() / STEALTH_META_ADDRESS_BYTES) * STEALTH_META_ADDRESS_BYTES;
    if clean_len < raw.len()
        && let Ok(f) = fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = f.set_len(clean_len as u64);
        let _ = f.sync_all();
    }
    for rec in raw[..clean_len].as_chunks::<STEALTH_META_ADDRESS_BYTES>().0 {
        if StealthMetaAddress::from_bytes(rec).is_some() && map.len() < MAX_STEALTH_DIRECTORY {
            map.insert(stealth_address_id(rec), rec.to_vec());
        }
    }
    map
}

/// Stores a published stealth address under its id if it parses (with a valid ML-KEM key) and
/// there's room. Returns `(id, newly_added)`, or `None` if it was refused.
pub(crate) fn accept_stealth_address(
    directory: &mut BTreeMap<Hash32, Vec<u8>>,
    data_dir: &Path,
    meta_bytes: &[u8],
) -> Option<(Hash32, bool)> {
    StealthMetaAddress::from_bytes(meta_bytes)?;
    let id = stealth_address_id(meta_bytes);
    if directory.contains_key(&id) {
        return Some((id, false));
    }
    if directory.len() >= MAX_STEALTH_DIRECTORY {
        return None;
    }
    directory.insert(id, meta_bytes.to_vec());
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data_dir.join(STEALTH_DIRECTORY_FILE))
    {
        let _ = f.write_all(meta_bytes);
        let _ = f.sync_data();
    }
    Some((id, true))
}

pub(super) fn load_stealth_memos(data_dir: &Path) -> BTreeMap<Address, Vec<u8>> {
    let mut map = BTreeMap::new();
    let path = data_dir.join("stealth_memos.bin");
    let Ok(raw) = fs::read(&path) else {
        return map;
    };
    let mut pos = 0usize;
    while pos + 33 <= raw.len() {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[pos..pos + 32]);
        let len = raw[pos + 32] as usize;
        pos += 33;
        if len > 80 || pos + len > raw.len() {
            break;
        }
        map.insert(Address::from_bytes(addr), raw[pos..pos + len].to_vec());
        pos += len;
    }
    map
}

pub(super) fn append_stealth_memo(
    data_dir: &Path,
    one_time_address: &Address,
    encrypted_memo: &[u8],
) {
    if encrypted_memo.is_empty() || encrypted_memo.len() > 80 {
        return;
    }
    let path = data_dir.join("stealth_memos.bin");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(one_time_address.as_bytes());
        let _ = f.write_all(&[encrypted_memo.len() as u8]);
        let _ = f.write_all(encrypted_memo);
    }
}
