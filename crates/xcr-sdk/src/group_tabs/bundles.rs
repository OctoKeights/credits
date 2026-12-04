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

//! Turning a settlement into all-or-nothing payment Bundles.

use super::*;

/// One member's settlement payments as one all-or-nothing Bundle for that member to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementBundle {
    /// The member who signs and pays.
    pub payer: Address,
    /// 0 for the payer's first Bundle; higher only if they pay more than 16 people.
    pub part: u32,
    /// The payments, in ascending recipient order: 1 to 16 of them, all from `payer`.
    pub transfers: Vec<SettlementTransfer>,
}

impl SettlementBundle {
    /// The Bundle's steps: one `TransferXcr` per payment.
    pub fn ops(&self) -> Vec<BundleOp> {
        self.transfers
            .iter()
            .map(|t| BundleOp::TransferXcr {
                to: t.to,
                amount: t.amount,
            })
            .collect()
    }

    /// What the payments add up to, without the fee.
    pub fn total(&self) -> Result<Amount, TabError> {
        self.transfers.iter().try_fold(Amount::ZERO, |sum, t| {
            sum.checked_add(t.amount).ok_or(TabError::Overflow)
        })
    }

    /// The most the Bundle may take from the payer, fee included: the `max_xcr_debit` to sign.
    pub fn max_xcr_debit(&self, fee: Amount) -> Result<Amount, TabError> {
        self.total()?.checked_add(fee).ok_or(TabError::Overflow)
    }

    /// The Bundle's salt, from the group, the ledger state being settled
    /// ([`TabLedger::state_id`]), the payer and the part. The same settlement therefore always
    /// signs to the same Bundle id, and the node refuses an id it has already finalised: paying
    /// the same state twice by mistake fails instead of paying double.
    pub fn salt(&self, group_id: &Hash32, state_id: &Hash32) -> [u8; 16] {
        let h = domain_hash(
            BUNDLE_SALT_DOMAIN,
            &[
                group_id.as_bytes(),
                state_id.as_bytes(),
                self.payer.as_bytes(),
                &self.part.to_le_bytes(),
            ],
        );
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h.as_bytes()[..16]);
        salt
    }

    /// The terms [`sign`](Self::sign) signs with this fee and salt: what a settlement entry
    /// carries so the recipient can check the payment ([`Expense::check_settlement_bundle`]).
    pub fn terms(&self, fee: Amount, salt: [u8; 16]) -> Result<BundleTerms, TabError> {
        Ok(BundleTerms {
            ops_bytes: encode_bundle_ops(&self.ops()),
            max_xcr_debit: self.max_xcr_debit(fee)?,
            fee,
            salt,
        })
    }

    /// Signs the Bundle with the payer's wallet. Refused if `seed` is another member's.
    pub fn sign(
        &self,
        chain: &ChainDomain,
        seed: &[u8; 32],
        fee: Amount,
        salt: [u8; 16],
    ) -> Result<SignedBundle, TabError> {
        if pocket_keypair(seed).address() != self.payer {
            return Err(TabError::NotThePayer);
        }
        let max_xcr_debit = self.max_xcr_debit(fee)?;
        sign_bundle(chain, seed, &self.ops(), max_xcr_debit, fee, salt)
            .map_err(|_| TabError::BadTransfer)
    }
}

/// Groups settlement payments into Bundles: one per paying member, in ascending payer order,
/// with a member's payments in ascending recipient order and split into further Bundles of
/// [`MAX_BUNDLE_STEPS`] if there are more. Payments between the same two members are added
/// together. See the module docs for what this can and cannot make atomic.
pub fn settlement_bundles(
    transfers: &[SettlementTransfer],
) -> Result<Vec<SettlementBundle>, TabError> {
    let mut by_pair: BTreeMap<(Address, Address), Amount> = BTreeMap::new();
    for t in transfers {
        if t.amount.is_zero() || t.from == t.to {
            return Err(TabError::BadTransfer);
        }
        let sum = by_pair.entry((t.from, t.to)).or_insert(Amount::ZERO);
        *sum = sum.checked_add(t.amount).ok_or(TabError::Overflow)?;
    }
    let mut by_payer: BTreeMap<Address, Vec<SettlementTransfer>> = BTreeMap::new();
    for ((from, to), amount) in by_pair {
        by_payer
            .entry(from)
            .or_default()
            .push(SettlementTransfer { from, to, amount });
    }
    let mut bundles = Vec::new();
    for (payer, list) in by_payer {
        for (part, chunk) in list.chunks(MAX_BUNDLE_STEPS).enumerate() {
            let bundle = SettlementBundle {
                payer,
                part: u32::try_from(part).map_err(|_| TabError::Overflow)?,
                transfers: chunk.to_vec(),
            };
            bundle.total()?;
            bundles.push(bundle);
        }
    }
    Ok(bundles)
}
