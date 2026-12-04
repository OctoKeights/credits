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

//! **Restricted keys.**
//!
//! A restricted key is a second key the owner of a Pocket binds to it for one narrow job. It can
//! never move the owner's money to anyone: a poll-only key casts advisory votes, and a
//! trade-only key places orders on the built-in order book, where whatever is bought or sold
//! stays the owner's.
//!
//! **Trade-only keys with a price band.** A key that can place any order can still lose the
//! owner's money: whoever holds it can sell the owner's tokens to themselves for almost nothing,
//! or buy a worthless token from themselves at any price, or burn the balance in fees. So the
//! owner binds a trade-only key together with a [`TradeKeyBand`]:
//!
//! - the one token the key may trade,
//! - the lowest price it may sell at and the highest price it may buy at,
//! - how many units it may put in one order and in one day,
//! - the highest fee it may attach to an order, and the most fees it may spend in one day.
//!
//! The band is the owner's own statement. No price feed is consulted: the on-chain feed can be
//! moved by whoever reports to it, and a rule that trusted it would hand the key's limits to
//! them.
//!
//! **What a thief holding the key can still take.** Call the token's real price `p`, the band's
//! lowest sell price `S` and its highest buy price `B`. A unit sold at `S` loses the owner
//! `p - S` when `p` is above `S`. A unit bought at `B` loses the owner `B - p` when `p` is below
//! `B`. The band must have `B <= S` ([`TradeKeyBand::validate`]), so at any one price at most
//! one of the two loses, and buying then selling the same units can never take XCR out: the
//! owner pays at most `B` and receives at least `S`. Without that condition a thief could buy
//! at `B` and sell back at `S < B` over and over, moving `B - S` per unit per round to
//! themselves with the owner's token balance unchanged, until the Pocket was empty. With it,
//! the loss in one day is at most
//!
//! ```text
//! max_units_per_day * max(p - S, B - p, 0)  +  max_fee_bits_per_day
//! ```
//!
//! and never more than the owner holds. A band the market has left behind (`p` far above `S` or
//! far below `B`) is as dangerous as no band, up to the daily caps: the owner must move the band
//! or revoke the key. Units count against the day when the order is placed, filled or not.

use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

pub const KEY_ROLE_REVOKE: u8 = 0;
pub const KEY_ROLE_POLL_ONLY: u8 = 1;
pub const KEY_ROLE_TRADE_ONLY: u8 = 2;

/// Seconds in the day the daily caps of a [`TradeKeyBand`] count over (days start at 00:00 UTC).
pub const TRADE_KEY_DAY_SECS: u64 = 86_400;

pub fn restricted_key_bind_digest(
    chain: &ChainDomain,
    owner: &Address,
    proxy_pubkey: &PublicKey,
    role: u8,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.BIND.V3",
        chain,
        &[
            owner.as_bytes(),
            &[proxy_pubkey.scheme as u8],
            proxy_pubkey.merkle_root.as_bytes(),
            &[role],
            salt,
        ],
    )
}

pub fn restricted_key_signing_digest(chain: &ChainDomain, tx_id: &Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.FEE_SIGN.V3",
        chain,
        &[tx_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

/// The id of one use of a restricted key (a vote or an order). It commits to `bind_id`, the
/// id of the bind in force when the key signed (a key's bind generation): once the owner
/// revokes or binds the key again, every use signed under the earlier bind is refused, even
/// one never sent and even one that would fit the new band.
#[allow(clippy::too_many_arguments)]
pub fn restricted_key_use_digest(
    chain: &ChainDomain,
    owner: &Address,
    bind_id: &Hash32,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.USE.V3",
        chain,
        &[
            owner.as_bytes(),
            bind_id.as_bytes(),
            &[role],
            target_id.as_bytes(),
            &[vote_choice_or_side],
            &units.to_le_bytes(),
            &price_bits.to_le_bytes(),
            salt,
        ],
    )
}

pub fn verify_restricted_key_sig(pubkey: &PublicKey, digest: &Hash32, sig65: &[u8]) -> bool {
    Signature::from_bytes(sig65).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

/// The limits an owner puts on one trade-only key. See the module text for what they bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradeKeyBand {
    /// The one token the key may trade.
    pub asset_id: Hash32,
    /// The key may not sell a unit for less than this many bits. Above zero.
    pub min_sell_price_bits: u64,
    /// The key may not buy a unit for more than this many bits. Never above
    /// `min_sell_price_bits`. Zero means the key cannot buy at all.
    pub max_buy_price_bits: u64,
    /// The most units in one order, if the owner sets one.
    pub max_units_per_order: Option<u64>,
    /// The most units, bought and sold together, in orders placed in one day.
    pub max_units_per_day: u64,
    /// The highest network fee the key may attach to one order.
    pub max_fee_bits_per_order: u64,
    /// The most network fees the key may spend in one day.
    pub max_fee_bits_per_day: u64,
}

/// Why a band is refused when the owner binds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeKeyBandError {
    /// `min_sell_price_bits` is zero: the key could sell for nothing.
    NoSellFloor,
    /// `max_buy_price_bits` is above `min_sell_price_bits`: the key could buy high and sell low
    /// again and again.
    BuyAboveSell,
    /// `max_units_per_order` is `Some(0)`.
    ZeroUnitsPerOrder,
    /// `max_units_per_day` is zero.
    ZeroUnitsPerDay,
    /// `max_units_per_order` is above `max_units_per_day`.
    OrderAboveDay,
    /// `max_fee_bits_per_order` is zero: the key could never pay for an order.
    ZeroFeePerOrder,
    /// `max_fee_bits_per_day` is below `max_fee_bits_per_order`.
    FeeDayBelowOrder,
}

impl core::fmt::Display for TradeKeyBandError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoSellFloor => "the lowest sell price must be above 0",
            Self::BuyAboveSell => "the highest buy price can't be above the lowest sell price",
            Self::ZeroUnitsPerOrder => "the most units in one order must be above 0",
            Self::ZeroUnitsPerDay => "the most units in one day must be above 0",
            Self::OrderAboveDay => "the most units in one order can't be above the most in one day",
            Self::ZeroFeePerOrder => "the highest fee for one order must be above 0",
            Self::FeeDayBelowOrder => {
                "the most fees in one day can't be below the highest fee for one order"
            }
        })
    }
}

impl TradeKeyBand {
    /// Bytes of an encoded band.
    pub const ENCODED_LEN: usize = 32 + 8 + 8 + 9 + 8 + 8 + 8;

    /// Whether an owner may bind this band.
    pub const fn validate(&self) -> Result<(), TradeKeyBandError> {
        if self.min_sell_price_bits == 0 {
            return Err(TradeKeyBandError::NoSellFloor);
        }
        if self.max_buy_price_bits > self.min_sell_price_bits {
            return Err(TradeKeyBandError::BuyAboveSell);
        }
        if self.max_units_per_day == 0 {
            return Err(TradeKeyBandError::ZeroUnitsPerDay);
        }
        if let Some(per_order) = self.max_units_per_order {
            if per_order == 0 {
                return Err(TradeKeyBandError::ZeroUnitsPerOrder);
            }
            if per_order > self.max_units_per_day {
                return Err(TradeKeyBandError::OrderAboveDay);
            }
        }
        if self.max_fee_bits_per_order == 0 {
            return Err(TradeKeyBandError::ZeroFeePerOrder);
        }
        if self.max_fee_bits_per_day < self.max_fee_bits_per_order {
            return Err(TradeKeyBandError::FeeDayBelowOrder);
        }
        Ok(())
    }

    /// The band's one encoding: what the bind digest commits to and what a request carries.
    /// `max_units_per_order` is a flag byte (0 or 1) and eight bytes, zero when the flag is 0.
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..32].copy_from_slice(self.asset_id.as_bytes());
        out[32..40].copy_from_slice(&self.min_sell_price_bits.to_le_bytes());
        out[40..48].copy_from_slice(&self.max_buy_price_bits.to_le_bytes());
        if let Some(per_order) = self.max_units_per_order {
            out[48] = 1;
            out[49..57].copy_from_slice(&per_order.to_le_bytes());
        }
        out[57..65].copy_from_slice(&self.max_units_per_day.to_le_bytes());
        out[65..73].copy_from_slice(&self.max_fee_bits_per_order.to_le_bytes());
        out[73..81].copy_from_slice(&self.max_fee_bits_per_day.to_le_bytes());
        out
    }

    /// Reads [`Self::encode`]. `None` for any other length, a flag byte other than 0 or 1, or
    /// non-zero bytes behind a 0 flag, so every band has exactly one encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; Self::ENCODED_LEN] = bytes.try_into().ok()?;
        let u64_at = |at: usize| -> Option<u64> {
            Some(u64::from_le_bytes(raw.get(at..at + 8)?.try_into().ok()?))
        };
        let per_order = u64_at(49)?;
        let max_units_per_order = match raw[48] {
            0 if per_order == 0 => None,
            1 => Some(per_order),
            _ => return None,
        };
        Some(Self {
            asset_id: Hash32::from_bytes(raw[0..32].try_into().ok()?),
            min_sell_price_bits: u64_at(32)?,
            max_buy_price_bits: u64_at(40)?,
            max_units_per_order,
            max_units_per_day: u64_at(57)?,
            max_fee_bits_per_order: u64_at(65)?,
            max_fee_bits_per_day: u64_at(73)?,
        })
    }
}

/// The id of binding trade-only key `proxy_pubkey` to `owner` under `band`. The owner signs
/// [`restricted_key_signing_digest`] of this id and the bind's fee, as for the first form.
///
/// It commits to the role as well, so it can never be read as a poll-only bind, and its domain
/// differs from [`restricted_key_bind_digest`], so a bind without a band is never a bind with
/// one.
pub fn trade_key_bind_digest(
    chain: &ChainDomain,
    owner: &Address,
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.BIND.V4",
        chain,
        &[
            owner.as_bytes(),
            &[proxy_pubkey.scheme as u8],
            proxy_pubkey.merkle_root.as_bytes(),
            &[KEY_ROLE_TRADE_ONLY],
            &band.encode(),
            salt,
        ],
    )
}

/// Signs binding `proxy_pubkey` as a trade-only key under `band`, paying `fee`:
/// `(owner, owner_pubkey, tx_id, signature)`. Refuses a band [`TradeKeyBand::validate`] refuses.
pub fn sign_trade_key_bind(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), TradeKeyBandError> {
    band.validate()?;
    let mut kp = crate::keys::pocket_keypair(owner_seed);
    let owner = kp.address();
    let tx_id = trade_key_bind_digest(chain, &owner, proxy_pubkey, band, &salt);
    let sign_msg = restricted_key_signing_digest(chain, &tx_id, fee);
    let sig = crate::keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((owner, kp.public_key(), tx_id, sig))
}

/// Checks the owner's signature on a banded bind: `owner_pubkey` is the owner's key, `tx_id` is
/// the bind's id for exactly these fields, the signature covers the id and the fee, and the
/// band is one an owner may bind.
///
/// Stateless: valid if the owner has not rotated its key. A node checks through the ledger
/// with [`verify_trade_key_bind_in`].
#[allow(clippy::too_many_arguments)]
pub fn verify_trade_key_bind(
    chain: &ChainDomain,
    owner: &Address,
    owner_pubkey: &PublicKey,
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    fee: Amount,
    salt: &[u8; 16],
    tx_id: &Hash32,
    sig: &[u8],
) -> Result<(), TradeKeyBindError> {
    verify_trade_key_bind_in(
        &crate::key_rotation::NotRotated,
        chain,
        owner,
        owner_pubkey,
        proxy_pubkey,
        band,
        fee,
        salt,
        tx_id,
        sig,
    )
}

/// [`verify_trade_key_bind`] as the ledger `keys` says: `owner_pubkey` must be the key that may
/// act for `owner` now, and the key to bind may be neither that key nor the address's first key.
#[allow(clippy::too_many_arguments)]
pub fn verify_trade_key_bind_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    chain: &ChainDomain,
    owner: &Address,
    owner_pubkey: &PublicKey,
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    fee: Amount,
    salt: &[u8; 16],
    tx_id: &Hash32,
    sig: &[u8],
) -> Result<(), TradeKeyBindError> {
    band.validate().map_err(TradeKeyBindError::Band)?;
    if !crate::key_rotation::may_act(keys, owner, owner_pubkey)
        || trade_key_bind_digest(chain, owner, proxy_pubkey, band, salt) != *tx_id
        || !verify_restricted_key_sig(
            owner_pubkey,
            &restricted_key_signing_digest(chain, tx_id, fee),
            sig,
        )
    {
        return Err(TradeKeyBindError::BadSignature);
    }
    if proxy_pubkey.to_address() == *owner
        || crate::key_rotation::may_act(keys, owner, proxy_pubkey)
    {
        return Err(TradeKeyBindError::OwnKey);
    }
    Ok(())
}

/// Why a banded bind is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeKeyBindError {
    Band(TradeKeyBandError),
    /// The id, the owner's key or the signature does not match the request.
    BadSignature,
    /// The key to bind is the owner's own key.
    OwnKey,
}

impl core::fmt::Display for TradeKeyBindError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Band(e) => write!(f, "invalid trade-only key limits: {e}"),
            Self::BadSignature => f.write_str("invalid RestrictedKey bind signature"),
            Self::OwnKey => f.write_str("a restricted key can't be the owner's own key"),
        }
    }
}

/// What a trade-only key has used of its daily caps. The ledger keeps one per bound key; a key
/// that has placed no order yet starts from [`TradeKeyUsage::NONE`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TradeKeyUsage {
    /// The day the counts below belong to: seal time divided by [`TRADE_KEY_DAY_SECS`].
    pub day: u64,
    /// Units in orders placed that day, bought and sold together.
    pub units: u64,
    /// Fees attached to orders placed that day, in bits.
    pub fee_bits: u64,
}

impl TradeKeyUsage {
    pub const NONE: Self = Self {
        day: 0,
        units: 0,
        fee_bits: 0,
    };
}

/// Why an order from a trade-only key is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeKeyOrderError {
    /// The order is for a token other than the band's.
    WrongAsset,
    /// Zero units or a zero price.
    EmptyOrder,
    /// `units * price_bits` does not fit in 64 bits.
    QuoteOverflow,
    /// A sell below the band's lowest sell price.
    SellBelowBand {
        price_bits: u64,
        min_sell_price_bits: u64,
    },
    /// A buy above the band's highest buy price.
    BuyAboveBand {
        price_bits: u64,
        max_buy_price_bits: u64,
    },
    /// More units than the band allows in one order.
    OrderTooLarge {
        units: u64,
        max_units_per_order: u64,
    },
    /// The order would take the day's units past the band's daily cap.
    DailyUnitsExceeded {
        used: u64,
        units: u64,
        max_units_per_day: u64,
    },
    /// A fee above the band's highest fee for one order.
    FeeTooHigh {
        fee_bits: u64,
        max_fee_bits_per_order: u64,
    },
    /// The fee would take the day's fees past the band's daily cap.
    DailyFeesExceeded {
        used: u64,
        fee_bits: u64,
        max_fee_bits_per_day: u64,
    },
}

impl core::fmt::Display for TradeKeyOrderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongAsset => f.write_str("this trade-only key may not trade that token"),
            Self::EmptyOrder => f.write_str("invalid restricted-key order"),
            Self::QuoteOverflow => f.write_str("order quote overflow"),
            Self::SellBelowBand {
                price_bits,
                min_sell_price_bits,
            } => write!(
                f,
                "this trade-only key may not sell below {min_sell_price_bits} bits a unit \
                 (order: {price_bits})"
            ),
            Self::BuyAboveBand {
                price_bits,
                max_buy_price_bits,
            } => write!(
                f,
                "this trade-only key may not buy above {max_buy_price_bits} bits a unit \
                 (order: {price_bits})"
            ),
            Self::OrderTooLarge {
                units,
                max_units_per_order,
            } => write!(
                f,
                "this trade-only key may place at most {max_units_per_order} units in one order \
                 (order: {units})"
            ),
            Self::DailyUnitsExceeded {
                used,
                units,
                max_units_per_day,
            } => write!(
                f,
                "this trade-only key may trade {max_units_per_day} units a day: {used} used, \
                 {units} asked"
            ),
            Self::FeeTooHigh {
                fee_bits,
                max_fee_bits_per_order,
            } => write!(
                f,
                "this trade-only key may pay at most {max_fee_bits_per_order} bits in fees for \
                 one order (order: {fee_bits})"
            ),
            Self::DailyFeesExceeded {
                used,
                fee_bits,
                max_fee_bits_per_day,
            } => write!(
                f,
                "this trade-only key may pay {max_fee_bits_per_day} bits in fees a day: {used} \
                 used, {fee_bits} asked"
            ),
        }
    }
}

/// Whether one order fits the band, looking at the order alone: the token, the side's price
/// edge and the size of one order. The daily caps and the fee are checked by
/// [`check_trade_key_order_with_caps`], which a handler calls instead.
///
/// `price_bits` is the price per unit in bits, as `LimitOrder::price_bits_per_unit`. A resting
/// order trades at exactly its own price, so the price checked here is the price paid.
pub fn check_trade_key_order(
    band: &TradeKeyBand,
    target_id: &Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u64,
) -> Result<(), TradeKeyOrderError> {
    if *target_id != band.asset_id {
        return Err(TradeKeyOrderError::WrongAsset);
    }
    if units == 0 || price_bits == 0 {
        return Err(TradeKeyOrderError::EmptyOrder);
    }
    if crate::order_book::LimitOrder::checked_quote_bits(units, price_bits).is_none() {
        return Err(TradeKeyOrderError::QuoteOverflow);
    }
    if is_sell {
        if price_bits < band.min_sell_price_bits {
            return Err(TradeKeyOrderError::SellBelowBand {
                price_bits,
                min_sell_price_bits: band.min_sell_price_bits,
            });
        }
    } else if price_bits > band.max_buy_price_bits {
        return Err(TradeKeyOrderError::BuyAboveBand {
            price_bits,
            max_buy_price_bits: band.max_buy_price_bits,
        });
    }
    if let Some(max_units_per_order) = band.max_units_per_order
        && units > max_units_per_order
    {
        return Err(TradeKeyOrderError::OrderTooLarge {
            units,
            max_units_per_order,
        });
    }
    Ok(())
}

/// The whole rule for an order from a trade-only key: [`check_trade_key_order`], then the fee
/// and the day's caps. Returns the usage to store if the order is placed.
///
/// `usage` is what the ledger holds for the key and `seal_time_unix` is the time of the seal
/// that runs the order. A new day starts the counts again. If the seal's time were ever before
/// the stored day, the stored day's counts stay in force, so the caps cannot be reset by time
/// going backwards.
#[allow(clippy::too_many_arguments)]
pub fn check_trade_key_order_with_caps(
    band: &TradeKeyBand,
    usage: &TradeKeyUsage,
    target_id: &Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u64,
    fee: Amount,
    seal_time_unix: u64,
) -> Result<TradeKeyUsage, TradeKeyOrderError> {
    check_trade_key_order(band, target_id, is_sell, units, price_bits)?;
    let fee_bits = fee.bits();
    if fee_bits > band.max_fee_bits_per_order {
        return Err(TradeKeyOrderError::FeeTooHigh {
            fee_bits,
            max_fee_bits_per_order: band.max_fee_bits_per_order,
        });
    }
    let today = seal_time_unix / TRADE_KEY_DAY_SECS;
    let (day, used_units, used_fee_bits) = if today > usage.day {
        (today, 0, 0)
    } else {
        (usage.day, usage.units, usage.fee_bits)
    };
    let new_units = used_units
        .checked_add(units)
        .filter(|total| *total <= band.max_units_per_day)
        .ok_or(TradeKeyOrderError::DailyUnitsExceeded {
            used: used_units,
            units,
            max_units_per_day: band.max_units_per_day,
        })?;
    let new_fee_bits = used_fee_bits
        .checked_add(fee_bits)
        .filter(|total| *total <= band.max_fee_bits_per_day)
        .ok_or(TradeKeyOrderError::DailyFeesExceeded {
            used: used_fee_bits,
            fee_bits,
            max_fee_bits_per_day: band.max_fee_bits_per_day,
        })?;
    Ok(TradeKeyUsage {
        day,
        units: new_units,
        fee_bits: new_fee_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset() -> Hash32 {
        Hash32::from_bytes([0xA5; 32])
    }

    fn band() -> TradeKeyBand {
        TradeKeyBand {
            asset_id: asset(),
            min_sell_price_bits: 1_100,
            max_buy_price_bits: 900,
            max_units_per_order: Some(50),
            max_units_per_day: 120,
            max_fee_bits_per_order: 1_000,
            max_fee_bits_per_day: 2_500,
        }
    }

    const DAY: u64 = TRADE_KEY_DAY_SECS;
    const T0: u64 = 20_000 * DAY + 7;

    fn place(
        b: &TradeKeyBand,
        u: &TradeKeyUsage,
        is_sell: bool,
        units: u64,
        price: u64,
        fee: u64,
        t: u64,
    ) -> Result<TradeKeyUsage, TradeKeyOrderError> {
        check_trade_key_order_with_caps(
            b,
            u,
            &asset(),
            is_sell,
            units,
            price,
            Amount::from_bits(fee),
            t,
        )
    }

    #[test]
    fn band_rules_at_bind() {
        assert_eq!(band().validate(), Ok(()));
        let bad = |f: &dyn Fn(&mut TradeKeyBand)| {
            let mut b = band();
            f(&mut b);
            b.validate()
        };
        assert_eq!(
            bad(&|b| b.min_sell_price_bits = 0),
            Err(TradeKeyBandError::NoSellFloor)
        );
        // A zero floor is refused even when buying is off.
        assert_eq!(
            bad(&|b| {
                b.min_sell_price_bits = 0;
                b.max_buy_price_bits = 0;
            }),
            Err(TradeKeyBandError::NoSellFloor)
        );
        assert_eq!(
            bad(&|b| b.max_buy_price_bits = 1_101),
            Err(TradeKeyBandError::BuyAboveSell)
        );
        assert_eq!(
            bad(&|b| b.max_buy_price_bits = u64::MAX),
            Err(TradeKeyBandError::BuyAboveSell)
        );
        // Equal edges are the tightest band that still lets the key do both.
        assert_eq!(bad(&|b| b.max_buy_price_bits = 1_100), Ok(()));
        assert_eq!(bad(&|b| b.max_buy_price_bits = 0), Ok(()));
        assert_eq!(bad(&|b| b.min_sell_price_bits = u64::MAX), Ok(()));
        assert_eq!(
            bad(&|b| b.max_units_per_order = Some(0)),
            Err(TradeKeyBandError::ZeroUnitsPerOrder)
        );
        assert_eq!(
            bad(&|b| b.max_units_per_order = Some(121)),
            Err(TradeKeyBandError::OrderAboveDay)
        );
        assert_eq!(bad(&|b| b.max_units_per_order = None), Ok(()));
        assert_eq!(
            bad(&|b| b.max_units_per_day = 0),
            Err(TradeKeyBandError::ZeroUnitsPerDay)
        );
        assert_eq!(
            bad(&|b| b.max_fee_bits_per_order = 0),
            Err(TradeKeyBandError::ZeroFeePerOrder)
        );
        assert_eq!(
            bad(&|b| b.max_fee_bits_per_day = 999),
            Err(TradeKeyBandError::FeeDayBelowOrder)
        );
        assert!(
            TradeKeyBandError::BuyAboveSell
                .to_string()
                .contains("highest buy price")
        );
    }

    #[test]
    fn band_encoding_is_canonical() {
        let b = band();
        let raw = b.encode();
        assert_eq!(raw.len(), 81);
        assert_eq!(TradeKeyBand::decode(&raw), Some(b));
        let mut none = b;
        none.max_units_per_order = None;
        assert_eq!(TradeKeyBand::decode(&none.encode()), Some(none));
        assert_ne!(none.encode(), b.encode());
        // No order cap and "a cap of zero" are different bytes, and only one of them decodes.
        let mut zero = b;
        zero.max_units_per_order = Some(0);
        assert_ne!(zero.encode(), none.encode());
        // Wrong lengths, a flag that is not 0 or 1, and bytes behind a 0 flag are refused.
        assert!(TradeKeyBand::decode(&raw[..80]).is_none());
        let mut long = raw.to_vec();
        long.push(0);
        assert!(TradeKeyBand::decode(&long).is_none());
        let mut flag = raw;
        flag[48] = 2;
        assert!(TradeKeyBand::decode(&flag).is_none());
        let mut junk = none.encode();
        junk[50] = 1;
        assert!(TradeKeyBand::decode(&junk).is_none());
    }

    #[test]
    fn bind_digest_commits_to_every_limit_and_never_aliases_the_first_form() {
        let owner = Address::from_bytes([1; 32]);
        let proxy = crate::keys::pocket_keypair(&[2; 32]).public_key();
        let salt = [7u8; 16];
        let base = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &band(), &salt);
        assert_ne!(
            base,
            restricted_key_bind_digest(
                &crate::TEST_CHAIN,
                &owner,
                &proxy,
                KEY_ROLE_TRADE_ONLY,
                &salt
            )
        );
        let mut seen = vec![base];
        let edits: [&dyn Fn(&mut TradeKeyBand); 9] = [
            &|b| b.asset_id = Hash32::from_bytes([0xA6; 32]),
            &|b| b.min_sell_price_bits = 1_099,
            &|b| b.max_buy_price_bits = 901,
            &|b| b.max_units_per_order = None,
            &|b| b.max_units_per_order = Some(51),
            &|b| b.max_units_per_day = 121,
            &|b| b.max_fee_bits_per_order = 1_001,
            &|b| b.max_fee_bits_per_day = 2_501,
            // The two prices swapped.
            &|b| {
                b.min_sell_price_bits = 900;
                b.max_buy_price_bits = 1_100;
            },
        ];
        for edit in edits {
            let mut b = band();
            edit(&mut b);
            let d = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &b, &salt);
            assert!(!seen.contains(&d));
            seen.push(d);
        }
        let other_proxy = crate::keys::pocket_keypair(&[3; 32]).public_key();
        for d in [
            trade_key_bind_digest(
                &crate::TEST_CHAIN,
                &Address::from_bytes([9; 32]),
                &proxy,
                &band(),
                &salt,
            ),
            trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &other_proxy, &band(), &salt),
            trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &band(), &[8u8; 16]),
        ] {
            assert!(!seen.contains(&d));
            seen.push(d);
        }
    }

    #[test]
    fn bind_signature_is_the_owners_and_covers_band_and_fee() {
        let owner_seed = [0x31; 32];
        let proxy = crate::keys::pocket_keypair(&[0x32; 32]).public_key();
        let fee = Amount::from_bits(500);
        let salt = [4u8; 16];
        let (owner, owner_pk, tx_id, sig) =
            sign_trade_key_bind(&crate::TEST_CHAIN, &owner_seed, &proxy, &band(), fee, salt)
                .unwrap();
        let ok = |b: &TradeKeyBand, f: Amount, id: &Hash32, s: &[u8]| {
            verify_trade_key_bind(
                &crate::TEST_CHAIN,
                &owner,
                &owner_pk,
                &proxy,
                b,
                f,
                &salt,
                id,
                s,
            )
        };
        assert_eq!(ok(&band(), fee, &tx_id, &sig), Ok(()));
        // A wider band under the same signature: the id no longer matches.
        let mut wide = band();
        wide.min_sell_price_bits = 1;
        wide.max_buy_price_bits = 1;
        assert_eq!(
            ok(&wide, fee, &tx_id, &sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // The wider band with its own correct id but the old signature.
        let wide_id = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &wide, &salt);
        assert_eq!(
            ok(&wide, fee, &wide_id, &sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // Another fee.
        assert_eq!(
            ok(&band(), Amount::from_bits(501), &tx_id, &sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // The proxy cannot bind itself: its own signature over the same message is not the owner's.
        let mut proxy_kp = crate::keys::pocket_keypair(&[0x32; 32]);
        let forged = crate::keys::sign_self_contained(
            &mut proxy_kp,
            restricted_key_signing_digest(&crate::TEST_CHAIN, &tx_id, fee).as_bytes(),
        );
        assert_eq!(
            ok(&band(), fee, &tx_id, &forged),
            Err(TradeKeyBindError::BadSignature)
        );
        assert_eq!(
            verify_trade_key_bind(
                &crate::TEST_CHAIN,
                &owner,
                &proxy,
                &proxy,
                &band(),
                fee,
                &salt,
                &tx_id,
                &forged
            ),
            Err(TradeKeyBindError::BadSignature)
        );
        // A signature over the bare id, without the fee, is not accepted.
        let mut owner_kp = crate::keys::pocket_keypair(&owner_seed);
        let bare = crate::keys::sign_self_contained(&mut owner_kp, tx_id.as_bytes());
        assert_eq!(
            ok(&band(), fee, &tx_id, &bare),
            Err(TradeKeyBindError::BadSignature)
        );
        // A first-form bind signature for the same key is not a banded bind.
        let v1 = restricted_key_bind_digest(
            &crate::TEST_CHAIN,
            &owner,
            &proxy,
            KEY_ROLE_TRADE_ONLY,
            &salt,
        );
        let v1_sig = crate::keys::sign_self_contained(
            &mut owner_kp,
            restricted_key_signing_digest(&crate::TEST_CHAIN, &v1, fee).as_bytes(),
        );
        assert_eq!(
            ok(&band(), fee, &tx_id, &v1_sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // A band the rules refuse is refused before anything is signed or verified.
        let mut inverted = band();
        inverted.max_buy_price_bits = 2_000;
        assert_eq!(
            sign_trade_key_bind(
                &crate::TEST_CHAIN,
                &owner_seed,
                &proxy,
                &inverted,
                fee,
                salt
            )
            .unwrap_err(),
            TradeKeyBandError::BuyAboveSell
        );
        assert_eq!(
            ok(&inverted, fee, &tx_id, &sig),
            Err(TradeKeyBindError::Band(TradeKeyBandError::BuyAboveSell))
        );
        // The owner's own key as the restricted key.
        let (o2, o2_pk, id2, sig2) = sign_trade_key_bind(
            &crate::TEST_CHAIN,
            &owner_seed,
            &owner_pk,
            &band(),
            fee,
            salt,
        )
        .unwrap();
        assert_eq!(
            verify_trade_key_bind(
                &crate::TEST_CHAIN,
                &o2,
                &o2_pk,
                &owner_pk,
                &band(),
                fee,
                &salt,
                &id2,
                &sig2
            ),
            Err(TradeKeyBindError::OwnKey)
        );
    }

    #[test]
    fn orders_outside_the_band_are_refused() {
        let b = band();
        let a = asset();
        assert_eq!(check_trade_key_order(&b, &a, true, 10, 1_100), Ok(()));
        assert_eq!(
            check_trade_key_order(&b, &a, true, 10, u64::MAX / 10),
            Ok(())
        );
        assert_eq!(check_trade_key_order(&b, &a, false, 10, 900), Ok(()));
        assert_eq!(check_trade_key_order(&b, &a, false, 10, 1), Ok(()));
        // One bit under the floor, one bit over the ceiling.
        assert_eq!(
            check_trade_key_order(&b, &a, true, 10, 1_099),
            Err(TradeKeyOrderError::SellBelowBand {
                price_bits: 1_099,
                min_sell_price_bits: 1_100
            })
        );
        assert_eq!(
            check_trade_key_order(&b, &a, false, 10, 901),
            Err(TradeKeyOrderError::BuyAboveBand {
                price_bits: 901,
                max_buy_price_bits: 900
            })
        );
        // A sell at the buy edge and a buy at the sell edge: the sides are not interchangeable.
        assert!(check_trade_key_order(&b, &a, true, 10, 900).is_err());
        assert!(check_trade_key_order(&b, &a, false, 10, 1_100).is_err());
        // The thief's own worthless token.
        assert_eq!(
            check_trade_key_order(&b, &Hash32::from_bytes([0xEE; 32]), false, 1, 1),
            Err(TradeKeyOrderError::WrongAsset)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, 0, 1_100),
            Err(TradeKeyOrderError::EmptyOrder)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, false, 10, 0),
            Err(TradeKeyOrderError::EmptyOrder)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, 51, 1_100),
            Err(TradeKeyOrderError::OrderTooLarge {
                units: 51,
                max_units_per_order: 50
            })
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, 3, u64::MAX / 2),
            Err(TradeKeyOrderError::QuoteOverflow)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, u64::MAX, u64::MAX),
            Err(TradeKeyOrderError::QuoteOverflow)
        );
        // A band with buying off refuses every buy, whatever the price.
        let mut sell_only = b;
        sell_only.max_buy_price_bits = 0;
        assert!(check_trade_key_order(&sell_only, &a, false, 1, 1).is_err());
        assert!(check_trade_key_order(&sell_only, &a, true, 1, 1_100).is_ok());
    }

    #[test]
    fn daily_caps_add_buys_and_sells_and_survive_overflow() {
        let b = band();
        let u = place(&b, &TradeKeyUsage::NONE, true, 50, 1_100, 1_000, T0).unwrap();
        assert_eq!(
            u,
            TradeKeyUsage {
                day: 20_000,
                units: 50,
                fee_bits: 1_000
            }
        );
        let u = place(&b, &u, false, 50, 900, 1_000, T0 + 60).unwrap();
        assert_eq!((u.units, u.fee_bits), (100, 2_000));
        // 20 units left: 21 is refused, on either side, and nothing is counted for it.
        for is_sell in [true, false] {
            let price = if is_sell { 1_100 } else { 900 };
            assert_eq!(
                place(&b, &u, is_sell, 21, price, 100, T0 + 120),
                Err(TradeKeyOrderError::DailyUnitsExceeded {
                    used: 100,
                    units: 21,
                    max_units_per_day: 120
                })
            );
        }
        // 500 bits of fees left: 501 is refused.
        assert_eq!(
            place(&b, &u, true, 1, 1_100, 501, T0 + 120),
            Err(TradeKeyOrderError::DailyFeesExceeded {
                used: 2_000,
                fee_bits: 501,
                max_fee_bits_per_day: 2_500
            })
        );
        let u = place(&b, &u, true, 20, 1_100, 500, T0 + 120).unwrap();
        assert_eq!((u.units, u.fee_bits), (120, 2_500));
        // Full: even one unit at no fee is refused until the next day.
        assert!(place(&b, &u, true, 1, 1_100, 0, T0 + 180).is_err());
        let last_second = 20_001 * DAY - 1;
        assert!(place(&b, &u, true, 1, 1_100, 0, last_second).is_err());
        let next = place(&b, &u, true, 1, 1_100, 7, 20_001 * DAY).unwrap();
        assert_eq!(
            next,
            TradeKeyUsage {
                day: 20_001,
                units: 1,
                fee_bits: 7
            }
        );
        // Time going backwards does not hand yesterday's allowance back.
        assert!(place(&b, &u, true, 1, 1_100, 0, 19_999 * DAY).is_err());
        assert!(place(&b, &u, true, 1, 1_100, 0, 0).is_err());
        let back = place(&b, &next, true, 1, 1_100, 0, 19_000 * DAY).unwrap();
        assert_eq!((back.day, back.units), (20_001, 2));

        // A fee above the per-order limit, such as the whole balance, is refused outright.
        assert_eq!(
            place(&b, &TradeKeyUsage::NONE, true, 1, 1_100, 1_001, T0),
            Err(TradeKeyOrderError::FeeTooHigh {
                fee_bits: 1_001,
                max_fee_bits_per_order: 1_000
            })
        );
        assert!(place(&b, &TradeKeyUsage::NONE, true, 1, 1_100, u64::MAX, T0).is_err());

        // Counters at the top of the range: adding must fail, not wrap to a small number.
        let mut huge = b;
        huge.max_units_per_order = None;
        huge.max_units_per_day = u64::MAX;
        huge.max_fee_bits_per_order = u64::MAX;
        huge.max_fee_bits_per_day = u64::MAX;
        let full = TradeKeyUsage {
            day: 20_000,
            units: u64::MAX - 1,
            fee_bits: u64::MAX - 1,
        };
        assert!(matches!(
            place(&huge, &full, false, 2, 1, 0, T0),
            Err(TradeKeyOrderError::DailyUnitsExceeded { .. })
        ));
        assert!(matches!(
            place(&huge, &full, false, 1, 1, 2, T0),
            Err(TradeKeyOrderError::DailyFeesExceeded { .. })
        ));
        assert_eq!(
            place(&huge, &full, false, 1, 1, 1, T0),
            Ok(TradeKeyUsage {
                day: 20_000,
                units: u64::MAX,
                fee_bits: u64::MAX
            })
        );
        // The per-order checks still come first under the caps.
        assert_eq!(
            place(&b, &TradeKeyUsage::NONE, true, 10, 1_099, 10, T0).unwrap_err(),
            TradeKeyOrderError::SellBelowBand {
                price_bits: 1_099,
                min_sell_price_bits: 1_100
            }
        );
    }

    /// A thief holds the key and is also the other side of every trade. They place whatever
    /// the band allows, for a day, at the worst prices for the owner. The owner's loss against
    /// the real price must stay inside the bound in the module text, and buying and selling in
    /// turn must never take XCR out.
    #[test]
    fn a_thief_trading_with_themselves_stays_inside_the_bound() {
        let b = band();
        for real_price in [1u128, 500, 900, 1_000, 1_100, 1_500, 100_000] {
            let mut usage = TradeKeyUsage::NONE;
            let mut xcr: i128 = 0;
            let mut tokens: i128 = 0;
            let mut fees: u128 = 0;
            let mut is_sell = true;
            // Alternate sides at the edges until the caps stop every order.
            loop {
                let price = if is_sell { 1_100 } else { 900 };
                let Ok(u) = place(&b, &usage, is_sell, 10, price, 100, T0) else {
                    break;
                };
                usage = u;
                fees += 100;
                if is_sell {
                    tokens -= 10;
                    xcr += 10 * 1_100;
                } else {
                    tokens += 10;
                    xcr -= 10 * 900;
                }
                is_sell = !is_sell;
            }
            assert_eq!(usage.units, 120);
            // The round trips left the owner with the same tokens and no less XCR.
            assert_eq!(tokens, 0);
            assert!(xcr >= 0);
            // Worst case for this price: every allowed unit on the losing side.
            let per_unit =
                (real_price.saturating_sub(1_100)).max(900u128.saturating_sub(real_price));
            let bound = 120 * per_unit + u128::from(b.max_fee_bits_per_day);
            let mut one_way = TradeKeyUsage::NONE;
            let losing_sell = real_price > 1_100;
            let mut loss: u128 = 0;
            let mut one_way_fees: u128 = 0;
            while let Ok(u) = place(
                &b,
                &one_way,
                losing_sell,
                10,
                if losing_sell { 1_100 } else { 900 },
                100,
                T0,
            ) {
                one_way = u;
                one_way_fees += 100;
                loss += 10 * per_unit;
            }
            assert!(loss + one_way_fees <= bound, "price {real_price}");
            assert!(fees <= u128::from(b.max_fee_bits_per_day));
            // Any price better for the thief than the edge is refused on both sides.
            assert!(place(&b, &TradeKeyUsage::NONE, true, 10, 1_099, 100, T0).is_err());
            assert!(place(&b, &TradeKeyUsage::NONE, false, 10, 901, 100, T0).is_err());
        }
        // The band the rule refuses is exactly the one that leaks on a round trip: buying at
        // 1_100 and selling back at 900 would move 200 bits a unit to the thief each time.
        let mut leaky = b;
        leaky.min_sell_price_bits = 900;
        leaky.max_buy_price_bits = 1_100;
        assert_eq!(leaky.validate(), Err(TradeKeyBandError::BuyAboveSell));
    }

    #[test]
    fn restricted_key_signatures_never_cross_roles_or_forms() {
        let owner = Address::from_bytes([1; 32]);
        let target = asset();
        let salt = [3u8; 16];
        let bind_id = Hash32::from_bytes([9; 32]);
        let use_trade = restricted_key_use_digest(
            &crate::TEST_CHAIN,
            &owner,
            &bind_id,
            KEY_ROLE_TRADE_ONLY,
            &target,
            1,
            10,
            1_100,
            &salt,
        );
        let use_poll = restricted_key_use_digest(
            &crate::TEST_CHAIN,
            &owner,
            &bind_id,
            KEY_ROLE_POLL_ONLY,
            &target,
            1,
            10,
            1_100,
            &salt,
        );
        assert_ne!(use_trade, use_poll);
        // The same order signed under another bind of the key is another id.
        let rebound = restricted_key_use_digest(
            &crate::TEST_CHAIN,
            &owner,
            &Hash32::from_bytes([8; 32]),
            KEY_ROLE_TRADE_ONLY,
            &target,
            1,
            10,
            1_100,
            &salt,
        );
        assert_ne!(use_trade, rebound);
        let proxy = crate::keys::pocket_keypair(&[2; 32]).public_key();
        let bind2 = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &band(), &salt);
        assert_ne!(bind2, use_trade);
        let fee = Amount::from_bits(500);
        assert_ne!(
            restricted_key_signing_digest(&crate::TEST_CHAIN, &bind2, fee),
            restricted_key_signing_digest(&crate::TEST_CHAIN, &use_trade, fee)
        );
        assert_ne!(
            restricted_key_signing_digest(&crate::TEST_CHAIN, &bind2, fee),
            bind2
        );
    }
}
