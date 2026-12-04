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

//! The shield's settings and its decision: which payments go at once and which wait.

use super::*;

/// The owner's shield settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldPolicy {
    pub enabled: bool,
    /// Payments of this much or more to a new recipient are shielded.
    pub threshold: Amount,
    /// How long a shielded send can be undone, in seconds.
    pub window_secs: u64,
}

impl Default for ShieldPolicy {
    /// Off, with the default amount and window ready for when it is turned on.
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: Amount::from_bits(DEFAULT_SHIELD_THRESHOLD_BITS),
            window_secs: DEFAULT_SHIELD_WINDOW_SECS,
        }
    }
}

impl ShieldPolicy {
    /// True if this policy shields everything `other` shields, for at least as long.
    pub fn at_least_as_strict_as(&self, other: &Self) -> bool {
        if !other.enabled {
            return true;
        }
        self.enabled && self.threshold <= other.threshold && self.window_secs >= other.window_secs
    }

    /// The policy that shields whatever either of the two shields.
    pub fn strictest(&self, other: &Self) -> Self {
        match (self.enabled, other.enabled) {
            (_, false) => *self,
            (false, true) => *other,
            (true, true) => Self {
                enabled: true,
                threshold: self.threshold.min(other.threshold),
                window_secs: self.window_secs.max(other.window_secs),
            },
        }
    }
}

/// The shortest and longest cancel window `network` accepts, in seconds.
pub fn network_window_limits(network: NetworkProfile) -> (u64, u64) {
    let rules = if network == NetworkProfile::LocalDevnet {
        CancelWindowRules::LOCAL
    } else {
        CancelWindowRules::PUBLIC
    };
    (rules.min_secs, rules.max_secs)
}

/// `window_secs` brought inside what `network` accepts.
pub fn clamp_window(window_secs: u64, network: NetworkProfile) -> u64 {
    let (min, max) = network_window_limits(network);
    window_secs.clamp(min, max)
}

/// Someone the wallet knows, and since when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownParty {
    /// The recipient in the form [`canonical_address`] gives.
    pub address: String,
    /// The name the owner gave, for a trusted recipient.
    pub name: Option<String>,
    /// When the wallet first paid them, or the owner added them.
    pub since_unix: u64,
}

impl KnownParty {
    /// True once they have been known for a whole window.
    pub fn seasoned(&self, window_secs: u64, now_unix: u64) -> bool {
        self.since_unix.saturating_add(window_secs) <= now_unix
    }
}

/// Why a payment may go out instantly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstantReason {
    ShieldOff,
    KnownRecipient,
    BelowThreshold,
}

/// Why a payment must go out as a cancellable send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldReason {
    /// The wallet has never paid this recipient and the owner hasn't marked them trusted.
    NewRecipient,
    /// The wallet first paid or trusted this recipient less than one window ago.
    RecentRecipient { since_unix: u64 },
    /// The recipient looks like `like`, someone the wallet knows, but isn't them.
    LookAlike { like: String, how: String },
    /// The payment names nobody: a link or code anyone holding it can collect.
    NoNamedRecipient,
}

impl ShieldReason {
    /// One sentence for the owner.
    pub fn explain(&self) -> String {
        match self {
            Self::NewRecipient => "you have never paid this recipient before".to_owned(),
            Self::RecentRecipient { .. } => {
                "you only started paying or trusting this recipient a short while ago".to_owned()
            }
            Self::LookAlike { like, how } => {
                format!("this recipient looks like {like} but isn't them ({how})")
            }
            Self::NoNamedRecipient => {
                "it names no recipient: anyone holding the link or code could collect it".to_owned()
            }
        }
    }
}

/// What the shield says about one payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldDecision {
    Instant(InstantReason),
    Shielded {
        window_secs: u64,
        reason: ShieldReason,
    },
}

impl ShieldDecision {
    pub fn is_shielded(&self) -> bool {
        matches!(self, Self::Shielded { .. })
    }
}

/// Decides how a payment of `amount` leaves the wallet under `policy`.
///
/// `to` holds every form the wallet has of the recipient (what the owner typed, the address it
/// resolved to); empty for a payment that names nobody. `known` is everyone the wallet has paid
/// or the owner trusts.
///
/// - A look-alike of anyone in `known` is shielded whatever the amount.
/// - Someone known for a whole window is paid instantly.
/// - Anyone else is shielded from `policy.threshold` up.
pub fn decide<S: AsRef<str>>(
    policy: &ShieldPolicy,
    to: &[S],
    amount: Amount,
    known: &[KnownParty],
    now_unix: u64,
) -> ShieldDecision {
    if !policy.enabled {
        return ShieldDecision::Instant(InstantReason::ShieldOff);
    }
    let shielded = |reason| ShieldDecision::Shielded {
        window_secs: policy.window_secs,
        reason,
    };
    let as_known: Vec<KnownRecipient> = known
        .iter()
        .map(|k| KnownRecipient {
            address: k.address.clone(),
            name: k.name.clone(),
            confirmed: false,
        })
        .collect();
    let mut recent: Option<u64> = None;
    let mut seasoned = false;
    for text in to {
        match check_recipient(text.as_ref(), &as_known) {
            RecipientCheck::LookAlike { like, how } => {
                return shielded(ShieldReason::LookAlike {
                    like: like.name.unwrap_or(like.address),
                    how,
                });
            }
            RecipientCheck::Known(_) => {
                let target = canonical_address(text.as_ref());
                for k in known
                    .iter()
                    .filter(|k| canonical_address(&k.address) == target)
                {
                    if k.seasoned(policy.window_secs, now_unix) {
                        seasoned = true;
                    } else {
                        recent = Some(recent.map_or(k.since_unix, |r| r.min(k.since_unix)));
                    }
                }
            }
            RecipientCheck::New => {}
        }
    }
    if seasoned {
        return ShieldDecision::Instant(InstantReason::KnownRecipient);
    }
    if amount < policy.threshold {
        return ShieldDecision::Instant(InstantReason::BelowThreshold);
    }
    shielded(match recent {
        Some(since_unix) => ShieldReason::RecentRecipient { since_unix },
        None if to.is_empty() => ShieldReason::NoNamedRecipient,
        None => ShieldReason::NewRecipient,
    })
}
