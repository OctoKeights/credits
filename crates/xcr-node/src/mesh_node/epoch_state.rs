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

//! The epoch state snapshot file: what a node saves so a restart resumes the same epoch.

use super::*;

pub(super) const EPOCH_STATE_FILE: &str = "epoch_state.bin";
pub(super) const EPOCH_STATE_MAGIC: [u8; 8] = *b"XCREPST1";

/// The node state that the write-ahead log doesn't hold: the active epoch's seed and
/// committee, the Security Endurance Pool and the fees waiting for the next payout.
///
/// Without it a restarted node lost the endurance pool and the waiting fees, and, having
/// no committee, sealed the current epoch at once, issuing its reward early (a single node
/// could mint an extra epoch's issuance on every restart).
#[derive(Clone, Debug, PartialEq)]
pub(super) struct EpochStateSnapshot {
    pub(super) active_epoch: EpochId,
    pub(super) active_epoch_seed: Hash32,
    pub(super) endurance_balance: Amount,
    pub(super) unsettled_fee_bits: i64,
    pub(super) members: Vec<QuorumMember>,
    pub(super) bundles: Vec<HybridKeyBundle>,
}

impl EpochStateSnapshot {
    pub(super) fn capture(
        active_epoch: EpochId,
        active_epoch_seed: Hash32,
        endurance_pool: &SecurityEndurancePool,
        unsettled_fee_bits: i64,
        committee: &Option<QuorumCommittee>,
        validator_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Self {
        let members: Vec<QuorumMember> = committee
            .as_ref()
            .filter(|c| c.epoch == active_epoch)
            .map(|c| c.members().to_vec())
            .unwrap_or_default();
        let bundles = members
            .iter()
            .filter_map(|m| validator_bundles.get(&m.address).cloned())
            .collect();
        Self {
            active_epoch,
            active_epoch_seed,
            endurance_balance: endurance_pool.balance,
            unsettled_fee_bits,
            members,
            bundles,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.bundles.len() * 2_048);
        out.extend_from_slice(&EPOCH_STATE_MAGIC);
        out.extend_from_slice(&self.active_epoch.0.to_le_bytes());
        out.extend_from_slice(self.active_epoch_seed.as_bytes());
        out.extend_from_slice(&self.endurance_balance.bits().to_le_bytes());
        out.extend_from_slice(&self.unsettled_fee_bits.to_le_bytes());
        out.extend_from_slice(&(self.members.len() as u32).to_le_bytes());
        for m in &self.members {
            SyncItem::CommitteeMember {
                address: m.address,
                public_key: m.public_key,
                weight: m.weight,
            }
            .encode_into(&mut out);
        }
        out.extend_from_slice(&(self.bundles.len() as u32).to_le_bytes());
        for b in &self.bundles {
            SyncItem::ValidatorKeyBundle(b.clone()).encode_into(&mut out);
        }
        let check = domain_hash("XCR.NODE.EPOCH_STATE.V1", &[&out]);
        out.extend_from_slice(check.as_bytes());
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        if domain_hash("XCR.NODE.EPOCH_STATE.V1", &[body]).as_bytes() != check
            || body.get(..8)? != EPOCH_STATE_MAGIC
        {
            return None;
        }
        let mut pos = 8;
        let mut take = |n: usize| -> Option<&[u8]> {
            let s = body.get(pos..pos + n)?;
            pos += n;
            Some(s)
        };
        let active_epoch = EpochId(u64::from_le_bytes(take(8)?.try_into().ok()?));
        let active_epoch_seed = Hash32::from_bytes(take(32)?.try_into().ok()?);
        let endurance_balance = Amount::from_bits(u64::from_le_bytes(take(8)?.try_into().ok()?));
        let unsettled_fee_bits = i64::from_le_bytes(take(8)?.try_into().ok()?);
        let member_count = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        if member_count > COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut members = Vec::with_capacity(member_count);
        for _ in 0..member_count {
            let SyncItem::CommitteeMember {
                address,
                public_key,
                weight,
            } = SyncItem::decode_from(body, &mut pos)?
            else {
                return None;
            };
            members.push(QuorumMember {
                address,
                public_key,
                weight,
                wan_rtt_ms: 165,
            });
        }
        let bundle_count = u32::from_le_bytes(body.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if bundle_count > COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut bundles = Vec::with_capacity(bundle_count);
        for _ in 0..bundle_count {
            let SyncItem::ValidatorKeyBundle(b) = SyncItem::decode_from(body, &mut pos)? else {
                return None;
            };
            bundles.push(b);
        }
        (pos == body.len()).then_some(Self {
            active_epoch,
            active_epoch_seed,
            endurance_balance,
            unsettled_fee_bits,
            members,
            bundles,
        })
    }
}

/// Writes epoch-state snapshots on a background thread, so the file write and rename stay
/// off the main loop. Only the newest waiting snapshot is written.
pub(super) struct EpochStateWriter {
    pub(super) tx: Option<mpsc::Sender<EpochStateSnapshot>>,
    pub(super) handle: Option<thread::JoinHandle<()>>,
}

impl EpochStateWriter {
    pub(super) fn spawn(data_dir: PathBuf) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<EpochStateSnapshot>();
        let handle = thread::Builder::new()
            .name("xcr-epoch-state".to_owned())
            .spawn(move || {
                while let Ok(mut latest) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        latest = newer;
                    }
                    if let Err(e) = save_epoch_state(&data_dir, &latest) {
                        eprintln!("[node] could not save epoch state: {e}");
                    }
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    pub(super) fn save(&self, state: EpochStateSnapshot) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(state);
        }
    }

    /// Writes `last` after anything still queued, and waits for it to reach the disk.
    pub(super) fn finish(&mut self, last: EpochStateSnapshot) {
        self.save(last);
        self.tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Saves the epoch state atomically (write and fsync temporary file, then rename over the old one).
pub(super) fn save_epoch_state(data_dir: &Path, state: &EpochStateSnapshot) -> io::Result<()> {
    let path = data_dir.join(EPOCH_STATE_FILE);
    let tmp = data_dir.join(format!("{EPOCH_STATE_FILE}.tmp"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&state.encode())?;
        f.sync_all()?;
    }
    xcr_durable_fs::rename_durably(&tmp, &path)
}

pub(super) fn load_epoch_state(data_dir: &Path) -> Option<EpochStateSnapshot> {
    EpochStateSnapshot::decode(&fs::read(data_dir.join(EPOCH_STATE_FILE)).ok()?)
}
