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

//! What one device keeps: each group's tab, and the encrypted book of all of them.

use super::*;

/// What recording an entry or a signature changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The entry was new to this device.
    New,
    /// The entry was known; this many signatures were new.
    MoreSignatures(usize),
    /// Nothing new.
    Unchanged,
}

/// One group on one device: its roster and every entry the device has seen, fully signed or
/// still waiting for signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupTab {
    pub group: Group,
    /// In order of time, then id.
    pub(super) entries: Vec<SignedExpense>,
}

impl GroupTab {
    pub fn new(group: Group) -> Self {
        Self {
            group,
            entries: Vec::new(),
        }
    }

    /// Every entry, in order of time, then id.
    pub fn entries(&self) -> &[SignedExpense] {
        &self.entries
    }

    pub fn entry(&self, id: &Hash32) -> Option<&SignedExpense> {
        self.entries.iter().find(|e| e.id() == *id)
    }

    /// Entries still waiting for a signature. They don't count towards any balance.
    pub fn pending(&self) -> Vec<&SignedExpense> {
        self.entries.iter().filter(|e| !e.is_complete()).collect()
    }

    /// Records an entry, or the signatures a known entry has gained. The entry is checked
    /// against the roster and its signatures verified first; it need not be complete.
    pub fn record(&mut self, entry: &SignedExpense) -> Result<Recorded, TabError> {
        entry.verify_partial(&self.group)?;
        let id = entry.id();
        if let Some(known) = self.entries.iter_mut().find(|e| e.id() == id) {
            return Ok(match known.merge(entry)? {
                0 => Recorded::Unchanged,
                n => Recorded::MoreSignatures(n),
            });
        }
        let e = &entry.expense;
        if self
            .entries
            .iter()
            .any(|k| k.expense.payer == e.payer && k.expense.seq == e.seq)
        {
            return Err(TabError::SequenceReused {
                payer: e.payer,
                seq: e.seq,
            });
        }
        if self.entries.len() >= MAX_GROUP_ENTRIES {
            return Err(TabError::TooManyEntries);
        }
        let key = (e.at_unix, id);
        let at = self
            .entries
            .partition_point(|k| (k.expense.at_unix, k.id()) < key);
        self.entries.insert(at, entry.clone());
        Ok(Recorded::New)
    }

    /// Adds a member's countersignature to the entry it names.
    pub fn countersign(&mut self, c: &Countersignature) -> Result<Recorded, TabError> {
        if c.group_id != self.group.id {
            return Err(TabError::WrongGroup);
        }
        let known = self
            .entries
            .iter_mut()
            .find(|e| e.id() == c.entry_id)
            .ok_or(TabError::UnknownEntry)?;
        Ok(if known.add_signature(c.signature.clone())? {
            Recorded::MoreSignatures(1)
        } else {
            Recorded::Unchanged
        })
    }

    /// Forgets an entry that never gathered all its signatures. A fully signed entry is an
    /// agreement between its signers and is never removed. Returns whether one was removed.
    pub fn discard_pending(&mut self, id: &Hash32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id() != *id || e.is_complete());
        self.entries.len() != before
    }

    /// The next unused sequence number for `payer`, counting entries still waiting for
    /// signatures.
    pub fn next_seq(&self, payer: &Address) -> Result<u64, TabError> {
        match self
            .entries
            .iter()
            .filter(|e| e.expense.payer == *payer)
            .map(|e| e.expense.seq)
            .max()
        {
            Some(last) => last.checked_add(1).ok_or(TabError::Overflow),
            None => Ok(0),
        }
    }

    /// The ledger of this group's fully signed entries.
    pub fn ledger(&self) -> Result<TabLedger, TabError> {
        TabLedger::fold(
            self.group.clone(),
            self.entries.iter().filter(|e| e.is_complete()),
        )
    }
}

/// Every group tab on one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupTabBook {
    pub tabs: Vec<GroupTab>,
}

impl GroupTabBook {
    pub fn tab(&self, group_id: &Hash32) -> Option<&GroupTab> {
        self.tabs.iter().find(|t| t.group.id == *group_id)
    }

    pub fn tab_mut(&mut self, group_id: &Hash32) -> Option<&mut GroupTab> {
        self.tabs.iter_mut().find(|t| t.group.id == *group_id)
    }

    /// Finds a group by name (ignoring case) or by the first characters of its id in hex (at
    /// least four). Empty text finds the only group, if there is exactly one.
    pub fn resolve(&self, text: &str) -> Result<Hash32, TabError> {
        let wanted = text.trim().to_lowercase();
        let mut found = self.tabs.iter().filter(|t| {
            wanted.is_empty()
                || t.group.name.to_lowercase() == wanted
                || (wanted.len() >= 4 && t.group.id.to_hex().starts_with(&wanted))
        });
        match (found.next(), found.next()) {
            (Some(t), None) => Ok(t.group.id),
            (Some(_), Some(_)) => Err(TabError::AmbiguousGroup),
            _ => Err(TabError::NoSuchGroup),
        }
    }

    /// Adds a group, or merges its roster into the copy already here. Returns how many members
    /// were new to this device.
    pub fn add_group(&mut self, group: &Group) -> Result<usize, TabError> {
        group.check()?;
        match self.tab_mut(&group.id) {
            Some(tab) => tab.group.merge(group),
            None => {
                self.tabs.push(GroupTab::new(group.clone()));
                Ok(group.members().len())
            }
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(BOOK_MAGIC);
        out.extend_from_slice(&(self.tabs.len() as u32).to_le_bytes());
        for tab in &self.tabs {
            put_bytes32(&mut out, &tab.group.encode());
            out.extend_from_slice(&(tab.entries.len() as u32).to_le_bytes());
            for e in &tab.entries {
                put_bytes32(&mut out, &e.encode());
            }
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let mut r = Reader::new(raw);
        if r.take(BOOK_MAGIC.len()) != Some(BOOK_MAGIC.as_slice()) {
            return Err(TabError::BadBook);
        }
        let tab_count = r.u32().ok_or(TabError::BadBook)?;
        let mut tabs: Vec<GroupTab> = Vec::new();
        for _ in 0..tab_count {
            let group = Group::decode(r.bytes32().ok_or(TabError::BadBook)?)
                .map_err(|_| TabError::BadBook)?;
            if tabs.iter().any(|t| t.group.id == group.id) {
                return Err(TabError::BadBook);
            }
            let entry_count = r.u32().ok_or(TabError::BadBook)?;
            let mut entries = Vec::new();
            for _ in 0..entry_count {
                let e = SignedExpense::decode(r.bytes32().ok_or(TabError::BadBook)?)
                    .map_err(|_| TabError::BadBook)?;
                if e.expense.group_id != group.id {
                    return Err(TabError::BadBook);
                }
                entries.push(e);
            }
            tabs.push(GroupTab { group, entries });
        }
        if !r.done() {
            return Err(TabError::BadBook);
        }
        Ok(Self { tabs })
    }

    /// Seals the book with a key from the wallet's `seed`. `entropy` is fresh randomness.
    pub fn seal(&self, seed: &[u8; 32], entropy: [u8; 32]) -> Vec<u8> {
        crate::payment_receipts::seal_for_wallet(seed, BOOK_PURPOSE, &self.encode(), entropy)
    }

    /// Opens a sealed book. Refused if it was changed or `seed` is another wallet's.
    pub fn open(sealed: &[u8], seed: &[u8; 32]) -> Result<Self, TabError> {
        let plain = crate::payment_receipts::open_for_wallet(seed, BOOK_PURPOSE, sealed)
            .ok_or(TabError::BadBook)?;
        Self::decode(&plain)
    }

    /// Reads the book at `path`: empty if there is no file yet, an error if the file is there
    /// but can't be opened (so a damaged book is never silently replaced by an empty one).
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        match fs::read(path) {
            Ok(raw) => Self::open(&raw, seed)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Seals and saves the book through a temporary file.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        xcr_durable_fs::write_synced(&tmp, &self.seal(seed, xcr_crypto::os_random_32()))?;
        xcr_durable_fs::rename_durably(&tmp, path)
    }
}
