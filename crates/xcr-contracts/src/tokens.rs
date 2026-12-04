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

//! **Tokens** (`xcrtoken1_`): fixed-supply tokens anyone can issue.
//!
//! Enables event tickets, loyalty points, compute vouchers, and community co-op shares directly
//! in Layer-1 integer state — **eliminating Solidity smart-contract vulnerabilities and the
//! `ERC-20 approve()` / `transferFrom()` wallet-drainer bug class**:
//! - Fixed, immutable `total_supply: u64` bound cryptographically into `asset_id`.
//! - Pure bearer ownership (`(Address, AssetId) -> u64`) with **zero** issuer freeze or clawback keys.

use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// Signed genesis mint definition for a fixed-supply native bearer asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenIssue {
    pub asset_id: Hash32,
    pub issuer: Address,
    pub issuer_pubkey: PublicKey,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig65: Vec<u8>,
}

impl TokenIssue {
    pub fn compute_asset_id(
        chain: &ChainDomain,
        issuer: &Address,
        ticker: &str,
        total_supply: u64,
        decimals: u8,
        fee: Amount,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.TOKEN.ISSUE_ID.V2",
            chain,
            &[
                issuer.as_bytes(),
                ticker.as_bytes(),
                &total_supply.to_le_bytes(),
                &[decimals],
                &fee.bits().to_le_bytes(),
                salt,
            ],
        )
    }

    pub fn is_valid_ticker(ticker: &str) -> bool {
        let b = ticker.as_bytes();
        (1..=12).contains(&b.len())
            && b.iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'-')
    }

    pub fn sign_new(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        ticker: &str,
        total_supply: u64,
        decimals: u8,
        fee: Amount,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        let t = ticker.trim().to_ascii_uppercase();
        if !Self::is_valid_ticker(&t) || total_supply == 0 || decimals > 9 {
            return Err("invalid asset ticker (1..=12 A-Z/0-9), zero supply, or decimals > 9");
        }
        let mut kp = crate::keys::pocket_keypair(master_seed);
        let issuer = kp.address();
        let issuer_pubkey = kp.public_key();
        let asset_id =
            Self::compute_asset_id(chain, &issuer, &t, total_supply, decimals, fee, &salt);
        let sig_vec = crate::keys::sign_self_contained(&mut kp, asset_id.as_bytes());
        let sig65 = sig_vec;
        Ok(Self {
            asset_id,
            issuer,
            issuer_pubkey,
            ticker: t,
            total_supply,
            decimals,
            fee,
            salt,
            sig65,
        })
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if !Self::is_valid_ticker(&self.ticker)
            || self.total_supply == 0
            || self.decimals > 9
            || !crate::key_rotation::may_act(keys, &self.issuer, &self.issuer_pubkey)
        {
            return false;
        }
        let expected = Self::compute_asset_id(
            chain,
            &self.issuer,
            &self.ticker,
            self.total_supply,
            self.decimals,
            self.fee,
            &self.salt,
        );
        if expected != self.asset_id {
            return false;
        }
        Signature::from_bytes(&self.sig65)
            .is_some_and(|sig| self.issuer_pubkey.verify(self.asset_id.as_bytes(), &sig))
    }
}

/// Canonical digest signed when transferring `units` of `asset_id` to `recipient`.
pub fn token_send_digest(
    chain: &ChainDomain,
    asset_id: &Hash32,
    sender: &Address,
    recipient: &Address,
    units: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.TOKEN.SEND.V2",
        chain,
        &[
            asset_id.as_bytes(),
            sender.as_bytes(),
            recipient.as_bytes(),
            &units.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Signs a direct peer-to-peer native bearer asset transfer (`0` smart contracts, `0` approvals).
pub fn sign_token_send(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: &Hash32,
    recipient: &Address,
    units: u64,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let pk = kp.public_key();
    let xfer_id = token_send_digest(chain, asset_id, &sender, recipient, units, fee, &salt);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, xfer_id.as_bytes());
    let sig65 = sig_vec;
    (sender, pk, xfer_id, sig65)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_bearer_asset_mint_and_transfer_signatures_verify() {
        let mint = TokenIssue::sign_new(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            "conf-vip27",
            1_000,
            0,
            Amount::from_bits(500),
            [5u8; 16],
        )
        .unwrap();
        assert_eq!(mint.ticker, "CONF-VIP27");
        assert!(mint.verify(&crate::TEST_CHAIN));

        let (_, pk, xfer_id, sig65) = sign_token_send(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            &mint.asset_id,
            &Address::from_bytes([0x77; 32]),
            2,
            Amount::from_bits(500),
            [6u8; 16],
        );
        assert!(pk.verify(xfer_id.as_bytes(), &Signature::from_bytes(&sig65).unwrap()));
    }
}
