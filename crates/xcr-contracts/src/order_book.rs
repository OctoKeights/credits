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

//! **Order book, converting payments and fees paid in tokens.**
//!
//! 1. **Order book (`LimitOrder`):** Makers post `Ask` (sell `asset_id` for `XCR`) or
//!    `Bid` (buy `asset_id` with escrowed `XCR`) orders matched via deterministic price-time
//!    priority at the maker's resting price (**zero EVM sandwich `MEV`**, zero `approve()` drainers).
//! 2. **Converting payments:** pay with token A while the recipient gets exact `XCR`, or token B
//!    (`A -> XCR -> B` across two order books), in one atomic step.
//! 3. **Fee paid in token:** someone holding no `XCR` can still send a token, by offering
//!    `fee_token_units` of it. The offer is sold at the best resting bids to pay the network fee.

use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// Signed Layer-1 limit order on the `(asset_id / XCR)` native orderbook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitOrder {
    pub order_id: Hash32,
    pub maker: Address,
    pub maker_pubkey: PublicKey,
    pub asset_id: Hash32,
    /// `true` = Ask (selling `asset_units` for `XCR`), `false` = Bid (buying `asset_units` with `XCR`).
    pub is_sell_asset: bool,
    pub asset_units: u64,
    /// Price per `1` asset unit expressed in `XCR` bits (`1 XCR = 1_000_000 bits`).
    pub price_bits_per_unit: u64,
    pub immediate_or_cancel: bool,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig65: Vec<u8>,
}

impl LimitOrder {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        maker: &Address,
        asset_id: &Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u64,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.ORDER_BOOK.ORDER_ID.V2",
            chain,
            &[
                maker.as_bytes(),
                asset_id.as_bytes(),
                &[is_sell_asset as u8],
                &asset_units.to_le_bytes(),
                &price_bits_per_unit.to_le_bytes(),
                &[immediate_or_cancel as u8],
                &fee.bits().to_le_bytes(),
                salt,
            ],
        )
    }

    /// Computes exact total `XCR` bits required for `units * price_bits_per_unit` using `u128` overflow checks.
    pub fn checked_quote_bits(units: u64, price_bits_per_unit: u64) -> Option<u64> {
        let prod = (units as u128).checked_mul(price_bits_per_unit as u128)?;
        u64::try_from(prod).ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        asset_id: Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u64,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if asset_units == 0 || price_bits_per_unit == 0 {
            return Err("asset_units and price_bits_per_unit must be > 0");
        }
        if Self::checked_quote_bits(asset_units, price_bits_per_unit).is_none() {
            return Err("order quote overflows u64 XCR bits");
        }
        let mut kp = crate::keys::pocket_keypair(master_seed);
        let maker = kp.address();
        let maker_pubkey = kp.public_key();
        let order_id = Self::compute_id(
            chain,
            &maker,
            &asset_id,
            is_sell_asset,
            asset_units,
            price_bits_per_unit,
            immediate_or_cancel,
            fee,
            &salt,
        );
        let sig65 = crate::keys::sign_self_contained(&mut kp, order_id.as_bytes());
        Ok(Self {
            order_id,
            maker,
            maker_pubkey,
            asset_id,
            is_sell_asset,
            asset_units,
            price_bits_per_unit,
            immediate_or_cancel,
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
        if self.asset_units == 0
            || self.price_bits_per_unit == 0
            || Self::checked_quote_bits(self.asset_units, self.price_bits_per_unit).is_none()
            || !crate::key_rotation::may_act(keys, &self.maker, &self.maker_pubkey)
        {
            return false;
        }
        let expected = Self::compute_id(
            chain,
            &self.maker,
            &self.asset_id,
            self.is_sell_asset,
            self.asset_units,
            self.price_bits_per_unit,
            self.immediate_or_cancel,
            self.fee,
            &self.salt,
        );
        if expected != self.order_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.sig65) else {
            return false;
        };
        self.maker_pubkey.verify(self.order_id.as_bytes(), &sig)
    }
}

pub fn order_cancel_digest(chain: &ChainDomain, maker: &Address, order_id: &Hash32) -> Hash32 {
    chain_domain_hash(
        "XCR.ORDER_BOOK.CANCEL.V2",
        chain,
        &[maker.as_bytes(), order_id.as_bytes()],
    )
}

pub fn sign_order_cancel(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    order_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let maker = kp.address();
    let digest = order_cancel_digest(chain, &maker, order_id);
    let sig65 = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (maker, kp.public_key(), sig65)
}

#[allow(clippy::too_many_arguments)]
pub fn converting_payment_digest(
    chain: &ChainDomain,
    payer: &Address,
    recipient: &Address,
    in_asset_id: &Hash32,
    max_in_units: u64,
    out_asset_id: Option<&Hash32>,
    min_out_amount_or_units: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    let mut out_tag = [0u8; 33];
    if let Some(aid) = out_asset_id {
        out_tag[0] = 1;
        out_tag[1..33].copy_from_slice(aid.as_bytes());
    }
    chain_domain_hash(
        "XCR.ORDER_BOOK.CONVERTING_PAY.V2",
        chain,
        &[
            payer.as_bytes(),
            recipient.as_bytes(),
            in_asset_id.as_bytes(),
            &max_in_units.to_le_bytes(),
            &out_tag,
            &min_out_amount_or_units.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_converting_payment(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    in_asset_id: &Hash32,
    max_in_units: u64,
    out_asset_id: Option<&Hash32>,
    min_out_amount_or_units: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if max_in_units == 0 || min_out_amount_or_units == 0 {
        return Err("max_in_units and min_out_amount_or_units must be > 0");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let payer = kp.address();
    let tx_id = converting_payment_digest(
        chain,
        &payer,
        recipient,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        fee,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((payer, kp.public_key(), tx_id, sig65))
}

/// Digest for a token transfer whose network fee is paid in the token (no XCR needed).
pub fn token_fee_transfer_digest(
    chain: &ChainDomain,
    asset_id: &Hash32,
    sender: &Address,
    recipient: &Address,
    units: u64,
    fee_token_units: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.TOKEN.SEND_FEE_IN_TOKEN.V2",
        chain,
        &[
            asset_id.as_bytes(),
            sender.as_bytes(),
            recipient.as_bytes(),
            &units.to_le_bytes(),
            &fee_token_units.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs a token transfer that pays the network fee in `asset_id` units.
pub fn sign_token_fee_transfer(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    asset_id: &Hash32,
    recipient: &Address,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if units == 0 || fee_token_units == 0 || units.checked_add(fee_token_units).is_none() {
        return Err("units and fee_token_units must be > 0 without overflow");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let xfer_id = token_fee_transfer_digest(
        chain,
        asset_id,
        &sender,
        recipient,
        units,
        fee_token_units,
        &salt,
    );
    let sig65 = crate::keys::sign_self_contained(&mut kp, xfer_id.as_bytes());
    Ok((sender, kp.public_key(), xfer_id, sig65))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dex_order_converting_pay_and_token_fee_signatures_verify() {
        let asset = Hash32::from_bytes([0x44; 32]);
        let ord = LimitOrder::sign_new(
            &crate::TEST_CHAIN,
            &[0x11; 32],
            asset,
            false,
            100,
            25_000,
            false,
            Amount::from_bits(500),
            [1u8; 16],
        )
        .unwrap();
        assert!(ord.verify(&crate::TEST_CHAIN));
        assert_eq!(LimitOrder::checked_quote_bits(100, 25_000), Some(2_500_000));

        let rcpt = Address::from_bytes([0x22; 32]);
        let (snd, pk, xid, sig) = sign_token_fee_transfer(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            &asset,
            &rcpt,
            50,
            2,
            [9u8; 16],
        )
        .unwrap();
        assert_eq!(pk.to_address(), snd);
        let s = Signature::from_bytes(&sig).unwrap();
        assert!(pk.verify(xid.as_bytes(), &s));
    }
}
