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

//! The node's record of every seal it applied, each with what proves it: Epoch 0's seal with its
//! shares, every later seal with its committee's certificate (`seal_chain.bin`).
//!
//! A restarted node resumes from the last seal recorded here, and a node serving catch-up hands
//! the whole chain to joiners, who check it from a point they already trust
//! (`xcr_kernel::seal_chain`). A seal is recorded, on disk, before its effects reach the ledger,
//! so the record is never behind the ledger; a record ahead of it after a crash is dropped on
//! the next start.

use super::*;
use xcr_kernel::seal_chain::{ChainTip, SealLink, SealProof};

/// The file holding the chain of applied seals.
pub(super) const SEAL_CHAIN_FILE: &str = "seal_chain.bin";
const SEAL_CHAIN_MAGIC: [u8; 8] = *b"XCRSCH01";
/// Longest record accepted: a link with Epoch 0's shares or a full certificate, a root and the
/// key bundles of a whole committee.
const MAX_RECORD_BYTES: usize = 512 * 1024;

/// The chain of seals this node has applied, as kept on disk and in memory.
pub(super) struct SealChainStore {
    path: PathBuf,
    /// Every seal applied, in order from Epoch 0.
    pub(super) links: Vec<SealLink>,
    /// Hybrid validator key bundles of every committee in the chain, so its certificates can be
    /// checked again by anyone this node hands it to.
    pub(super) bundles: BTreeMap<Address, HybridKeyBundle>,
    /// The state root this node's ledger had right after it applied the last seal, which its
    /// precommits attest (zero if unknown).
    last_root: Hash32,
}

/// One link as a sync item: the same bytes it travels in.
pub(super) fn link_item(link: &SealLink) -> SyncItem {
    match &link.proof {
        SealProof::Genesis(shares) => SyncItem::GenesisSealLink {
            header: link.header.clone(),
            shares: shares.clone(),
            next_committee: link.next_committee.clone(),
        },
        SealProof::Certified(certificate) => SyncItem::SealLink {
            header: link.header.clone(),
            certificate: certificate.clone(),
            next_committee: link.next_committee.clone(),
        },
    }
}

/// The link a sync item holds, if it is one.
pub(super) fn item_link(item: SyncItem) -> Option<SealLink> {
    match item {
        SyncItem::GenesisSealLink {
            header,
            shares,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Genesis(shares),
            next_committee,
        }),
        SyncItem::SealLink {
            header,
            certificate,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Certified(certificate),
            next_committee,
        }),
        _ => None,
    }
}

/// A record: a seal (or none, for bundles learnt later) and key bundles, with a checksum.
fn encode_record(link: Option<&SealLink>, bundles: &[HybridKeyBundle]) -> Vec<u8> {
    let mut body = Vec::new();
    match link {
        Some(link) => {
            body.push(1);
            link_item(link).encode_into(&mut body);
        }
        None => body.push(0),
    }
    body.extend_from_slice(&(bundles.len() as u32).to_le_bytes());
    for bundle in bundles {
        SyncItem::ValidatorKeyBundle(bundle.clone()).encode_into(&mut body);
    }
    let check = domain_hash("XCR.NODE.SEAL_CHAIN.V1", &[&body]);
    let mut out = Vec::with_capacity(4 + body.len() + 32);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(check.as_bytes());
    out
}

type Record = (Option<SealLink>, Vec<HybridKeyBundle>);

/// Reads one record at `pos`; `None` at the end of the file or at a torn or corrupt record.
fn decode_record(bytes: &[u8], pos: &mut usize) -> Option<Record> {
    let len = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    if len > MAX_RECORD_BYTES {
        return None;
    }
    let body = bytes.get(*pos + 4..(*pos + 4).checked_add(len)?)?;
    let check = bytes.get(*pos + 4 + len..*pos + 4 + len + 32)?;
    if domain_hash("XCR.NODE.SEAL_CHAIN.V1", &[body]).as_bytes() != check {
        return None;
    }
    let mut at = 1;
    let link = match body.first()? {
        1 => Some(item_link(SyncItem::decode_from(body, &mut at)?)?),
        0 => None,
        _ => return None,
    };
    let count = u32::from_le_bytes(body.get(at..at + 4)?.try_into().ok()?) as usize;
    at += 4;
    if count > COMMITTEE_DECODE_BOUND {
        return None;
    }
    let mut bundles = Vec::with_capacity(count);
    for _ in 0..count {
        let SyncItem::ValidatorKeyBundle(bundle) = SyncItem::decode_from(body, &mut at)? else {
            return None;
        };
        bundles.push(bundle);
    }
    if at != body.len() {
        return None;
    }
    *pos += 4 + len + 32;
    Some((link, bundles))
}

impl SealChainStore {
    /// Opens the chain in `data_dir`, keeping only seals before `active_epoch` (the epoch the
    /// ledger resumes in): a seal recorded just before a crash that kept it from the ledger is
    /// dropped, and is applied again when it arrives again. A torn last record is dropped too.
    pub(super) fn open(data_dir: &Path, active_epoch: EpochId) -> Self {
        let mut store = Self {
            path: data_dir.join(SEAL_CHAIN_FILE),
            links: Vec::new(),
            bundles: BTreeMap::new(),
            last_root: Hash32::ZERO,
        };
        let bytes = fs::read(&store.path).unwrap_or_default();
        let mut pos = SEAL_CHAIN_MAGIC.len();
        let mut kept = pos;
        if bytes.get(..pos) == Some(&SEAL_CHAIN_MAGIC[..]) {
            while let Some((link, bundles)) = decode_record(&bytes, &mut pos) {
                if let Some(link) = link {
                    if link.header.epoch >= active_epoch
                        || link.header.epoch.0 != store.links.len() as u64
                    {
                        break;
                    }
                    store.links.push(link);
                }
                for bundle in bundles {
                    store.bundles.insert(bundle_address(&bundle), bundle);
                }
                kept = pos;
            }
        }
        if bytes.len() != kept || bytes.is_empty() {
            let _ = store.rewrite();
        }
        if let Some((epoch, root)) = load_last_root(data_dir)
            && store.links.len() as u64 == epoch.0 + 1
        {
            store.last_root = root;
        }
        store
    }

    /// The last seal recorded, as the point a chain from a peer must lead from.
    pub(super) fn tip(&self, chain: &ChainDomain, epoch0_seed: Hash32) -> ChainTip {
        match self.links.last() {
            Some(link) => ChainTip::after(chain, link),
            None => ChainTip::genesis(epoch0_seed),
        }
    }

    /// The id of the last seal recorded (zero before Epoch 0 is sealed).
    pub(super) fn last_seal_id(&self, chain: &ChainDomain) -> Hash32 {
        self.links
            .last()
            .map_or(Hash32::ZERO, |link| link.seal_id(chain))
    }

    /// The state root this node held right after the last seal (zero if unknown).
    pub(super) fn last_root(&self) -> Hash32 {
        self.last_root
    }

    /// Records the seal this node is about to apply, with the key bundles of the committee it
    /// elects that the chain does not hold yet, and puts it on disk.
    pub(super) fn append(
        &mut self,
        link: SealLink,
        validator_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> io::Result<()> {
        if link.header.epoch.0 != self.links.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a seal recorded out of order",
            ));
        }
        let new_bundles: Vec<HybridKeyBundle> = link
            .next_committee
            .iter()
            .filter(|(address, _, _)| !self.bundles.contains_key(address))
            .filter_map(|(address, _, _)| validator_bundles.get(address).cloned())
            .collect();
        self.append_record(&encode_record(Some(&link), &new_bundles))?;
        for bundle in new_bundles {
            self.bundles.insert(bundle_address(&bundle), bundle);
        }
        self.links.push(link);
        self.last_root = Hash32::ZERO;
        Ok(())
    }

    fn append_record(&self, record: &[u8]) -> io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        if file.metadata()?.len() == 0 {
            file.write_all(&SEAL_CHAIN_MAGIC)?;
        }
        file.write_all(record)?;
        file.sync_data()
    }

    /// Notes the state root this node held right after applying the last seal, on disk, so a
    /// restarted validator still attests it.
    pub(super) fn note_root(&mut self, data_dir: &Path, root: Hash32) {
        self.last_root = root;
        if let Some(link) = self.links.last() {
            save_last_root(data_dir, link.header.epoch, root);
        }
    }

    /// Keeps `bundle` if it belongs to a member of a committee in the chain whose key the chain
    /// lacks (learnt after the seal that elected the member was recorded).
    pub(super) fn learn_bundle(&mut self, bundle: &HybridKeyBundle) {
        let address = bundle_address(bundle);
        if self.bundles.contains_key(&address)
            || !self.links.iter().rev().any(|link| {
                link.next_committee
                    .iter()
                    .any(|(member, _, _)| *member == address)
            })
            || self
                .append_record(&encode_record(None, std::slice::from_ref(bundle)))
                .is_err()
        {
            return;
        }
        self.bundles.insert(address, bundle.clone());
    }

    /// Replaces the chain with `links` (checked by the caller from a point this node trusted)
    /// once the node adopted the state taken right after the last of them, whose root is
    /// `root`.
    pub(super) fn adopt(
        &mut self,
        data_dir: &Path,
        links: Vec<SealLink>,
        root: Hash32,
        bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> io::Result<()> {
        self.links = links;
        for (address, bundle) in bundles {
            self.bundles
                .entry(*address)
                .or_insert_with(|| bundle.clone());
        }
        self.rewrite()?;
        self.note_root(data_dir, root);
        Ok(())
    }

    /// Writes the whole chain to the file again.
    fn rewrite(&self) -> io::Result<()> {
        let mut out = SEAL_CHAIN_MAGIC.to_vec();
        let mut written: BTreeSet<Address> = BTreeSet::new();
        for link in &self.links {
            let bundles: Vec<HybridKeyBundle> = link
                .next_committee
                .iter()
                .filter(|(address, _, _)| written.insert(*address))
                .filter_map(|(address, _, _)| self.bundles.get(address).cloned())
                .collect();
            out.extend_from_slice(&encode_record(Some(link), &bundles));
        }
        let tmp = self.path.with_extension("bin.tmp");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&out)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &self.path)
    }
}

const LAST_ROOT_FILE: &str = "seal_chain_root.bin";

fn save_last_root(data_dir: &Path, epoch: EpochId, root: Hash32) {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.extend_from_slice(root.as_bytes());
    let tmp = data_dir.join(format!("{LAST_ROOT_FILE}.tmp"));
    if fs::write(&tmp, out).is_ok() {
        let _ = fs::rename(&tmp, data_dir.join(LAST_ROOT_FILE));
    }
}

fn load_last_root(data_dir: &Path) -> Option<(EpochId, Hash32)> {
    let bytes = fs::read(data_dir.join(LAST_ROOT_FILE)).ok()?;
    if bytes.len() != 40 {
        return None;
    }
    Some((
        EpochId(u64::from_le_bytes(bytes[..8].try_into().ok()?)),
        Hash32::from_bytes(bytes[8..].try_into().ok()?),
    ))
}

/// The address of the validator whose hybrid key bundle this is.
pub(super) fn bundle_address(bundle: &HybridKeyBundle) -> Address {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: bundle.commitment(),
    }
    .to_address()
}
