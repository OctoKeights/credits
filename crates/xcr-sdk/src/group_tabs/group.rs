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

//! A group, its members and its invitation code.

use super::*;

/// One member of a group: their pocket address and the name the group knows them by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub address: Address,
    pub name: String,
}

/// A group of friends sharing a tab, as one device knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// [`Group::compute_id`] of the four fields below.
    pub id: Hash32,
    pub name: String,
    pub creator: Address,
    pub created_unix: u64,
    pub salt: [u8; 16],
    /// In ascending address order, the creator among them.
    pub(super) members: Vec<GroupMember>,
}

impl Group {
    /// The id of a group: a hash of who created it, its name, when, and a salt. Nothing else
    /// has this id, and an invitation whose name or creator was changed no longer matches it.
    pub fn compute_id(name: &str, creator: &Address, created_unix: u64, salt: &[u8; 16]) -> Hash32 {
        domain_hash(
            GROUP_ID_DOMAIN,
            &[
                creator.as_bytes(),
                name.as_bytes(),
                &created_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Starts a group with its creator as the only member. `salt` should be fresh randomness.
    pub fn create(
        name: &str,
        creator: Address,
        creator_name: &str,
        created_unix: u64,
        salt: [u8; 16],
    ) -> Result<Self, TabError> {
        let name = clean_text(name, MAX_GROUP_NAME_BYTES, false).ok_or(TabError::BadName)?;
        let creator_name =
            clean_text(creator_name, MAX_MEMBER_NAME_BYTES, false).ok_or(TabError::BadName)?;
        Ok(Self {
            id: Self::compute_id(&name, &creator, created_unix, &salt),
            name,
            creator,
            created_unix,
            salt,
            members: vec![GroupMember {
                address: creator,
                name: creator_name,
            }],
        })
    }

    /// The members, in ascending address order.
    pub fn members(&self) -> &[GroupMember] {
        &self.members
    }

    pub fn is_member(&self, address: &Address) -> bool {
        self.members
            .binary_search_by_key(address, |m| m.address)
            .is_ok()
    }

    /// The name the group knows `address` by.
    pub fn member_name(&self, address: &Address) -> Option<&str> {
        self.members
            .binary_search_by_key(address, |m| m.address)
            .ok()
            .map(|i| self.members[i].name.as_str())
    }

    /// A member's name, or their short address if they aren't in the roster.
    pub fn label(&self, address: &Address) -> String {
        self.member_name(address)
            .map_or_else(|| address.short_hex(), str::to_owned)
    }

    /// Finds a member by full address (hex, with or without `address:`) or by name, ignoring case.
    pub fn resolve_member(&self, text: &str) -> Result<Address, TabError> {
        if let Some(address) = parse_address(text) {
            return if self.is_member(&address) {
                Ok(address)
            } else {
                Err(TabError::NotAMember(address))
            };
        }
        let wanted = text.trim().to_lowercase();
        let mut found = self
            .members
            .iter()
            .filter(|m| m.name.to_lowercase() == wanted);
        match (found.next(), found.next()) {
            (Some(m), None) => Ok(m.address),
            (Some(_), Some(_)) => Err(TabError::AmbiguousMember),
            _ => Err(TabError::UnknownMember),
        }
    }

    /// Adds a member. `Ok(false)` if they were already in the group (their name is kept).
    pub fn add_member(&mut self, address: Address, name: &str) -> Result<bool, TabError> {
        let name = clean_text(name, MAX_MEMBER_NAME_BYTES, false).ok_or(TabError::BadName)?;
        match self.members.binary_search_by_key(&address, |m| m.address) {
            Ok(_) => Ok(false),
            Err(_) if self.members.len() >= MAX_GROUP_MEMBERS => Err(TabError::TooManyMembers),
            Err(at) => {
                self.members.insert(at, GroupMember { address, name });
                Ok(true)
            }
        }
    }

    /// Takes in the members another device knows for the same group, and returns how many were
    /// new. Rosters only grow, so merging in any order ends with the same members everywhere.
    pub fn merge(&mut self, other: &Group) -> Result<usize, TabError> {
        if other.id != self.id {
            return Err(TabError::WrongGroup);
        }
        let mut merged = self.clone();
        let mut added = 0;
        for m in &other.members {
            if merged.add_member(m.address, &m.name)? {
                added += 1;
            }
        }
        *self = merged;
        Ok(added)
    }

    pub(super) fn check(&self) -> Result<(), TabError> {
        if !is_clean(&self.name, MAX_GROUP_NAME_BYTES, false)
            || self
                .members
                .iter()
                .any(|m| !is_clean(&m.name, MAX_MEMBER_NAME_BYTES, false))
        {
            return Err(TabError::BadName);
        }
        if self.members.len() > MAX_GROUP_MEMBERS {
            return Err(TabError::TooManyMembers);
        }
        let sorted = self.members.windows(2).all(|w| w[0].address < w[1].address);
        if !sorted
            || !self.is_member(&self.creator)
            || self.id != Self::compute_id(&self.name, &self.creator, self.created_unix, &self.salt)
        {
            return Err(TabError::BadCode);
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.members.len() * 64);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(self.creator.as_bytes());
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        out.extend_from_slice(&self.salt);
        put_str8(&mut out, &self.name);
        out.push(self.members.len() as u8);
        for m in &self.members {
            out.extend_from_slice(m.address.as_bytes());
            put_str8(&mut out, &m.name);
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let read = || -> Option<Self> {
            let mut r = Reader::new(raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let id = r.hash()?;
            let creator = r.address()?;
            let created_unix = r.u64()?;
            let salt = r.arr::<16>()?;
            let name = r.str8()?;
            let count = usize::from(r.u8()?);
            if count > MAX_GROUP_MEMBERS {
                return None;
            }
            let mut members = Vec::with_capacity(count);
            for _ in 0..count {
                members.push(GroupMember {
                    address: r.address()?,
                    name: r.str8()?,
                });
            }
            r.done().then_some(Self {
                id,
                name,
                creator,
                created_unix,
                salt,
                members,
            })
        };
        let group = read().ok_or(TabError::BadCode)?;
        group.check()?;
        Ok(group)
    }

    /// The invitation code: everything a joiner needs, including the members known so far.
    pub fn to_invite(&self) -> String {
        format!("{GROUP_INVITE_PREFIX}{}", b64url_encode(&self.encode()))
    }

    /// Reads an invitation code, checking that its id matches its name and creator.
    pub fn from_invite(code: &str) -> Result<Self, TabError> {
        Self::decode(&code_body(code, GROUP_INVITE_PREFIX)?)
    }
}
