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

//! **Planning bundles in the wallet, before anything is signed.**
//!
//! A bundle is up to 16 steps (XCR payments, token sends, buys and sells) that all happen or
//! none do. [`BundleStep`] is what the apps let people build, with recipients still as typed
//! (`@maya`, `address:…`). [`check_bundle`] walks the steps in order with the worst case at every
//! step, catches a step that would run short, and gives the most XCR the bundle can take
//! (`max_xcr_debit`, signed into the bundle so the node enforces it). Buys and sells carry
//! their own price limits, from [`buy_price_limit`] and [`sell_price_limit`].
//!
//! Nothing here touches the network or changes a consensus format.

use xcr_types::{Address, Amount, Hash32, group_thousands};

use crate::payment_plans::{ask_cost, bid_fill, slip};
use crate::{BookLevel, BundleOp, LimitOrder};

/// Most steps one bundle can carry (the node refuses more).
pub const MAX_BUNDLE_STEPS: usize = 16;

/// One step of a bundle as the apps build it. Recipients are kept as typed (`@maya`,
/// `address:…`) and resolved to addresses only when the bundle is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleStep {
    PayXcr {
        to: String,
        amount: Amount,
    },
    SendToken {
        asset_id: Hash32,
        ticker: String,
        to: String,
        units: u64,
    },
    /// Buy exactly `units`, paying at most `max_price_bits` XCR bits per unit.
    Buy {
        asset_id: Hash32,
        ticker: String,
        units: u64,
        max_price_bits: u64,
    },
    /// Sell exactly `units`, accepting at least `min_price_bits` XCR bits per unit.
    Sell {
        asset_id: Hash32,
        ticker: String,
        units: u64,
        min_price_bits: u64,
    },
}

impl BundleStep {
    /// The recipient as typed, for steps that pay someone.
    pub fn recipient(&self) -> Option<&str> {
        match self {
            Self::PayXcr { to, .. } | Self::SendToken { to, .. } => Some(to),
            _ => None,
        }
    }

    /// The signed form, once the recipient (if any) is resolved to `to`.
    pub fn to_op(&self, to: Option<Address>) -> Option<BundleOp> {
        Some(match self {
            Self::PayXcr { amount, .. } => BundleOp::TransferXcr {
                to: to?,
                amount: *amount,
            },
            Self::SendToken {
                asset_id, units, ..
            } => BundleOp::TransferAsset {
                asset_id: *asset_id,
                to: to?,
                units: *units,
            },
            Self::Buy {
                asset_id,
                units,
                max_price_bits,
                ..
            } => BundleOp::BuyToken {
                asset_id: *asset_id,
                units: *units,
                max_price_bits: *max_price_bits,
            },
            Self::Sell {
                asset_id,
                units,
                min_price_bits,
                ..
            } => BundleOp::SellToken {
                asset_id: *asset_id,
                units: *units,
                min_price_bits: *min_price_bits,
            },
        })
    }

    /// One line for the review screen: "Pay 5.00 XCR to @maya", "Buy 10 USDX, paying at
    /// most 0.52 XCR each".
    pub fn describe(&self) -> String {
        let units = |u: u64, t: &str| format!("{} {t}", group_thousands(u));
        let xcr = |b: u64| Amount::from_bits(b).format_display();
        match self {
            Self::PayXcr { to, amount } => format!("Pay {} to {to}", amount.format_display()),
            Self::SendToken {
                ticker,
                to,
                units: u,
                ..
            } => format!("Send {} to {to}", units(*u, ticker)),
            Self::Buy {
                ticker,
                units: u,
                max_price_bits,
                ..
            } => format!(
                "Buy {}, paying at most {} each",
                units(*u, ticker),
                xcr(*max_price_bits)
            ),
            Self::Sell {
                ticker,
                units: u,
                min_price_bits,
                ..
            } => format!(
                "Sell {}, for at least {} each",
                units(*u, ticker),
                xcr(*min_price_bits)
            ),
        }
    }
}

/// Highest price to sign for buying `units` now: the dearest ask it needs, plus room.
/// `None` if the book can't fill it.
pub fn buy_price_limit(asks: &[BookLevel], units: u64, slippage_bps: u64) -> Option<u64> {
    let (_, worst) = ask_cost(asks, units)?;
    let room = (u128::from(worst) * slip(slippage_bps)).div_ceil(10_000);
    u64::try_from(u128::from(worst) + room).ok()
}

/// Lowest price to accept for selling `units` now: the lowest bid it needs, less room.
/// `None` if the book can't take it.
pub fn sell_price_limit(bids: &[BookLevel], units: u64, slippage_bps: u64) -> Option<u64> {
    let (_, worst) = bid_fill(bids, units)?;
    let room = (u128::from(worst) * slip(slippage_bps)) / 10_000;
    Some((u128::from(worst) - room).max(1) as u64)
}

/// Why a bundle can't be sent as built. `step` counts from 1, as the review lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleProblem {
    NoSteps,
    TooManySteps,
    /// A step with nothing in it (zero amount, units or price).
    EmptyStep {
        step: usize,
    },
    /// The step could run short of XCR, even counting what earlier steps bring in.
    ShortOfXcr {
        step: usize,
    },
    /// The step could run short of the token it sends or sells.
    ShortOfToken {
        step: usize,
        ticker: String,
    },
    /// The figures are too large to settle.
    TooLarge {
        step: usize,
    },
}

impl std::fmt::Display for BundleProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSteps => write!(f, "Add at least one step"),
            Self::TooManySteps => write!(f, "A bundle holds up to {MAX_BUNDLE_STEPS} steps"),
            Self::EmptyStep { step } => write!(f, "Step {step} has no amount"),
            Self::ShortOfXcr { step } => write!(f, "Not enough XCR for step {step}"),
            Self::ShortOfToken { step, ticker } => {
                write!(f, "Not enough {ticker} for step {step}")
            }
            Self::TooLarge { step } => write!(f, "Step {step} is too large"),
        }
    }
}

/// Walks `steps` in order with the worst case at each (buys at their price limit, sells at
/// theirs) against what you hold, and returns the most XCR the bundle can take from you,
/// fee included: the `max_xcr_debit` to sign.
///
/// `tokens` is what you hold of each token, `(asset_id, units)`.
pub fn check_bundle(
    steps: &[BundleStep],
    fee: Amount,
    spendable_xcr: Amount,
    tokens: &[(Hash32, u64)],
) -> Result<Amount, BundleProblem> {
    if steps.is_empty() {
        return Err(BundleProblem::NoSteps);
    }
    if steps.len() > MAX_BUNDLE_STEPS {
        return Err(BundleProblem::TooManySteps);
    }
    let mut held: std::collections::BTreeMap<Hash32, u64> = tokens.iter().copied().collect();
    // XCR in hand, worst case, as the steps run. The fee comes off first, as on the node.
    let mut xcr = u128::from(spendable_xcr.bits());
    let (mut out_bits, mut in_bits) = (u128::from(fee.bits()), 0u128);
    if xcr < out_bits {
        return Err(BundleProblem::ShortOfXcr { step: 1 });
    }
    xcr -= out_bits;
    for (i, s) in steps.iter().enumerate() {
        let step = i + 1;
        let mut spend_token = |asset_id: &Hash32, units: u64, ticker: &str| {
            let have = held.entry(*asset_id).or_default();
            if *have < units {
                return Err(BundleProblem::ShortOfToken {
                    step,
                    ticker: ticker.to_owned(),
                });
            }
            *have -= units;
            Ok(())
        };
        let (debit, credit) = match s {
            BundleStep::PayXcr { amount, .. } => {
                if amount.is_zero() {
                    return Err(BundleProblem::EmptyStep { step });
                }
                (u128::from(amount.bits()), 0)
            }
            BundleStep::SendToken {
                asset_id,
                ticker,
                units,
                ..
            } => {
                if *units == 0 {
                    return Err(BundleProblem::EmptyStep { step });
                }
                spend_token(asset_id, *units, ticker)?;
                (0, 0)
            }
            BundleStep::Buy {
                asset_id,
                units,
                max_price_bits,
                ..
            } => {
                if *units == 0 || *max_price_bits == 0 {
                    return Err(BundleProblem::EmptyStep { step });
                }
                let budget = LimitOrder::checked_quote_bits(*units, *max_price_bits)
                    .ok_or(BundleProblem::TooLarge { step })?;
                let have = held.entry(*asset_id).or_default();
                *have = have.saturating_add(*units);
                (u128::from(budget), 0)
            }
            BundleStep::Sell {
                asset_id,
                ticker,
                units,
                min_price_bits,
            } => {
                if *units == 0 || *min_price_bits == 0 {
                    return Err(BundleProblem::EmptyStep { step });
                }
                spend_token(asset_id, *units, ticker)?;
                let least = LimitOrder::checked_quote_bits(*units, *min_price_bits)
                    .ok_or(BundleProblem::TooLarge { step })?;
                (0, u128::from(least))
            }
        };
        if xcr < debit {
            return Err(BundleProblem::ShortOfXcr { step });
        }
        xcr = xcr - debit + credit;
        out_bits += debit;
        in_bits += credit;
    }
    let most = out_bits.saturating_sub(in_bits);
    u64::try_from(most)
        .map(Amount::from_bits)
        .map_err(|_| BundleProblem::TooLarge { step: steps.len() })
}

/// The kinds of step the apps offer when building a bundle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StepKind {
    #[default]
    PayXcr,
    SendToken,
    Buy,
    Sell,
}

impl StepKind {
    pub const ALL: [Self; 4] = [Self::PayXcr, Self::SendToken, Self::Buy, Self::Sell];

    pub fn label(self) -> &'static str {
        match self {
            Self::PayXcr => "Pay XCR",
            Self::SendToken => "Send a token",
            Self::Buy => "Buy a token",
            Self::Sell => "Sell a token",
        }
    }

    /// Whether this kind of step pays someone (and so needs a recipient).
    pub fn pays_someone(self) -> bool {
        matches!(self, Self::PayXcr | Self::SendToken)
    }
}

/// A token as a step-drafting form sees it: id, ticker, and its book (asks cheapest first,
/// bids highest first).
pub struct DraftToken<'a> {
    pub asset_id: Hash32,
    pub ticker: &'a str,
    pub asks: &'a [BookLevel],
    pub bids: &'a [BookLevel],
}

/// Turns what was typed into a step. Buys and sells get their price limit from the book now,
/// with `slippage_bps` of room, counting what `earlier` steps already buy or sell of the same
/// token (they run first and use up the best prices). The error is a short message for the
/// form's button.
pub fn draft_step(
    kind: StepKind,
    to: &str,
    amount: &str,
    token: Option<DraftToken<'_>>,
    earlier: &[BundleStep],
    slippage_bps: u64,
) -> Result<BundleStep, String> {
    let to = to.trim();
    if kind.pays_someone() {
        if to.is_empty() {
            return Err(String::from("Enter a recipient"));
        }
        let ok = matches!(
            crate::parse_recipient(to).map(|p| p.recipient),
            Ok(crate::Recipient::Pocket(_) | crate::Recipient::Handle(_))
        );
        if !ok {
            return Err(String::from("Use an @handle or address: address"));
        }
    }
    if kind == StepKind::PayXcr {
        let amount = crate::parse_decimal_xcr(amount.trim())
            .filter(|a| !a.is_zero())
            .ok_or_else(|| String::from("Enter an amount like 5 or 2.50"))?;
        return Ok(BundleStep::PayXcr {
            to: to.to_owned(),
            amount,
        });
    }
    let t = token.ok_or_else(|| String::from("Pick a token"))?;
    let units = amount
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|u| *u > 0)
        .ok_or_else(|| String::from("Enter whole units"))?;
    let before = |want_buy: bool| -> u64 {
        earlier
            .iter()
            .filter_map(|s| match s {
                BundleStep::Buy {
                    asset_id, units, ..
                } if want_buy && *asset_id == t.asset_id => Some(*units),
                BundleStep::Sell {
                    asset_id, units, ..
                } if !want_buy && *asset_id == t.asset_id => Some(*units),
                _ => None,
            })
            .fold(0u64, u64::saturating_add)
    };
    let ticker = t.ticker.to_owned();
    match kind {
        StepKind::SendToken => Ok(BundleStep::SendToken {
            asset_id: t.asset_id,
            ticker,
            to: to.to_owned(),
            units,
        }),
        StepKind::Buy => {
            let max_price_bits =
                buy_price_limit(t.asks, before(true).saturating_add(units), slippage_bps)
                    .ok_or_else(|| format!("Not enough {ticker} for sale on the order book"))?;
            Ok(BundleStep::Buy {
                asset_id: t.asset_id,
                ticker,
                units,
                max_price_bits,
            })
        }
        StepKind::Sell => {
            let min_price_bits =
                sell_price_limit(t.bids, before(false).saturating_add(units), slippage_bps)
                    .ok_or_else(|| format!("Not enough buyers for {ticker} on the order book"))?;
            Ok(BundleStep::Sell {
                asset_id: t.asset_id,
                ticker,
                units,
                min_price_bits,
            })
        }
        StepKind::PayXcr => unreachable!("handled above"),
    }
}

/// The review screen's lines for a bundle, the same in both apps: every step in order, then
/// the most XCR it can take (the app adds the network).
pub fn bundle_review_lines(steps: &[BundleStep], max_xcr_debit: Amount) -> Vec<(String, String)> {
    let mut lines: Vec<(String, String)> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("Step {}", i + 1), s.describe()))
        .collect();
    lines.push((
        String::from("Most XCR this can take"),
        format!("{} (fee included)", max_xcr_debit.format_display()),
    ));
    lines
}

/// The review's note about how a bundle settles, the same in both apps.
pub const BUNDLE_ALL_OR_NOTHING_NOTE: &str = "The steps run in this order, all in one go. If any step can't happen (a price past its limit, not enough of something), none of them happen and nothing is spent.";

#[cfg(test)]
mod tests {
    use super::*;

    fn lvl(price: u64, units: u64) -> BookLevel {
        BookLevel {
            price_bits_per_unit: price,
            remaining_units: units,
            escrowed_xcr_bits: price * units,
        }
    }

    fn aid(b: u8) -> Hash32 {
        Hash32([b; 32])
    }

    fn buy(units: u64, price: u64) -> BundleStep {
        BundleStep::Buy {
            asset_id: aid(1),
            ticker: "USDX".into(),
            units,
            max_price_bits: price,
        }
    }

    fn sell(units: u64, price: u64) -> BundleStep {
        BundleStep::Sell {
            asset_id: aid(1),
            ticker: "USDX".into(),
            units,
            min_price_bits: price,
        }
    }

    #[test]
    fn bundle_check_walks_steps_in_order_with_the_worst_case() {
        let fee = Amount::from_bits(10);
        let pay = |b: u64| BundleStep::PayXcr {
            to: "@maya".into(),
            amount: Amount::from_bits(b),
        };
        let send = |u: u64| BundleStep::SendToken {
            asset_id: aid(1),
            ticker: "USDX".into(),
            to: "@sam".into(),
            units: u,
        };
        // Sell 10 USDX for at least 100 each, then pay 900: the sale funds the payment.
        let steps = [sell(10, 100), pay(900)];
        assert_eq!(
            check_bundle(&steps, fee, Amount::from_bits(10), &[(aid(1), 10)]),
            Ok(Amount::ZERO),
            "net: 910 out, at least 1,000 in"
        );
        // The other way round, the payment comes first and runs short.
        let steps = [pay(900), sell(10, 100)];
        assert_eq!(
            check_bundle(&steps, fee, Amount::from_bits(10), &[(aid(1), 10)]),
            Err(BundleProblem::ShortOfXcr { step: 1 })
        );
        // Buy 5 at up to 100 each, then send them on: 500 + fee at most.
        let steps = [buy(5, 100), send(5)];
        assert_eq!(
            check_bundle(&steps, fee, Amount::from_bits(600), &[]),
            Ok(Amount::from_bits(510))
        );
        assert_eq!(
            check_bundle(&[send(1)], fee, Amount::from_bits(600), &[]),
            Err(BundleProblem::ShortOfToken {
                step: 1,
                ticker: "USDX".into()
            })
        );
        assert_eq!(
            check_bundle(&[pay(0)], fee, Amount::from_bits(600), &[]),
            Err(BundleProblem::EmptyStep { step: 1 })
        );
        assert_eq!(
            check_bundle(&[], fee, Amount::from_bits(600), &[]),
            Err(BundleProblem::NoSteps)
        );
        let many = vec![pay(1); MAX_BUNDLE_STEPS + 1];
        assert_eq!(
            check_bundle(&many, fee, Amount::from_bits(600), &[]),
            Err(BundleProblem::TooManySteps)
        );
    }

    #[test]
    fn drafting_checks_input_and_prices_against_the_book() {
        let asks = [lvl(100, 5), lvl(200, 5)];
        let bids = [lvl(90, 5)];
        let tok = || {
            Some(DraftToken {
                asset_id: aid(1),
                ticker: "USDX",
                asks: &asks,
                bids: &bids,
            })
        };
        assert_eq!(
            draft_step(StepKind::PayXcr, "@maya", "2.5", None, &[], 100),
            Ok(BundleStep::PayXcr {
                to: "@maya".into(),
                amount: Amount::from_bits(2_500_000)
            })
        );
        assert_eq!(
            draft_step(StepKind::PayXcr, "", "2.5", None, &[], 100),
            Err("Enter a recipient".into())
        );
        assert_eq!(
            draft_step(StepKind::SendToken, "@maya", "2.5", tok(), &[], 100),
            Err("Enter whole units".into())
        );
        // Buying 4 touches the 100 level; with 4 already bought earlier it reaches 200.
        assert_eq!(
            draft_step(StepKind::Buy, "", "4", tok(), &[], 100),
            Ok(buy(4, 101))
        );
        assert_eq!(
            draft_step(StepKind::Buy, "", "4", tok(), &[buy(4, 101)], 100),
            Ok(buy(4, 202))
        );
        assert!(draft_step(StepKind::Buy, "", "11", tok(), &[], 100).is_err());
        assert_eq!(
            draft_step(StepKind::Sell, "", "5", tok(), &[], 0),
            Ok(sell(5, 90))
        );
        assert!(draft_step(StepKind::Sell, "", "6", tok(), &[], 0).is_err());
    }

    #[test]
    fn review_lists_every_step_then_the_most_it_can_take() {
        let lines = bundle_review_lines(&[buy(4, 101), sell(2, 90)], Amount::from_bits(234));
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].0, "Step 1");
        assert!(lines[1].1.starts_with("Sell 2 USDX"));
        assert_eq!(lines[2].1, "0.000234 XCR (fee included)");
    }

    #[test]
    fn price_limits_add_room_beyond_the_levels_needed() {
        let asks = [lvl(100, 5), lvl(200, 5)];
        assert_eq!(buy_price_limit(&asks, 3, 100), Some(101));
        assert_eq!(buy_price_limit(&asks, 7, 100), Some(202));
        assert_eq!(buy_price_limit(&asks, 11, 100), None);
        let bids = [lvl(500, 5), lvl(400, 5)];
        assert_eq!(sell_price_limit(&bids, 7, 100), Some(396));
        assert_eq!(sell_price_limit(&bids, 11, 100), None);
    }

    #[test]
    fn steps_become_the_ops_the_node_signs() {
        let to = Address::from_bytes([7; 32]);
        let pay = BundleStep::PayXcr {
            to: "@maya".into(),
            amount: Amount::from_bits(5),
        };
        assert_eq!(
            pay.to_op(Some(to)),
            Some(BundleOp::TransferXcr {
                to,
                amount: Amount::from_bits(5)
            })
        );
        assert_eq!(pay.to_op(None), None, "a payment needs its recipient");
        assert_eq!(pay.recipient(), Some("@maya"));
        assert!(buy(2, 3).to_op(None).is_some());
        assert_eq!(
            buy(10, 520_000).describe(),
            "Buy 10 USDX, paying at most 0.52 XCR each"
        );
        assert_eq!(pay.describe(), "Pay 0.000005 XCR to @maya");
    }
}
