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

//! Pay buttons: opening one and choosing what to pay.

use super::*;

/// A pay button the wallet opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedPayButton {
    pub button: PayButton,
    /// The website it came from, shown on the review screen; empty for pasted JSON or a link.
    pub from_host: String,
}

/// What paying one of a pay button's choices would do, read without the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayButtonChoice {
    pub label: String,
    pub href: String,
    pub recipient: xcr_sdk::Recipient,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
    /// The shop covers the fee (the link has `cover=`).
    pub covered_by: Option<String>,
}

/// Reads a pay button's choice. `Err` says what's wrong, in words for the screen.
pub fn read_pay_button_choice(
    action: &xcr_sdk::checkout::PayButtonAction,
) -> Result<PayButtonChoice, String> {
    let p = xcr_sdk::parse_recipient(&action.href).map_err(|e| e.to_string())?;
    let covered_by = read_covered_link(&action.href).ok().map(|c| c.cover_host);
    Ok(PayButtonChoice {
        label: action.label.clone(),
        href: action.href.clone(),
        recipient: p.recipient,
        amount: p.amount,
        memo: p.memo,
        covered_by,
    })
}

/// How long the wallet waits for a website's pay button.
pub(super) const PAY_BUTTON_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn open_pay_button(source: &str) -> Result<OpenedPayButton, String> {
    let s = source.trim();
    let not_one = || String::from("That isn't a pay button.");
    if s.starts_with('{') {
        return PayButton::parse_json(s)
            .map(|button| OpenedPayButton {
                button,
                from_host: String::new(),
            })
            .ok_or_else(not_one);
    }
    if s.starts_with("xcr:") {
        return PayButton::from_link(s)
            .map(|button| OpenedPayButton {
                button,
                from_host: String::new(),
            })
            .ok_or_else(not_one);
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        let host = s
            .split_once("://")
            .map_or(s, |(_, r)| r)
            .split('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let (status, body) =
            xcr_sdk::checkout::http_request("GET", s, None, PAY_BUTTON_HTTP_TIMEOUT)
                .map_err(|e| format!("Couldn't open the pay button: {e}"))?;
        if status != 200 {
            return Err(format!("The website answered {status}."));
        }
        return PayButton::parse_json(&body)
            .map(|button| OpenedPayButton {
                button,
                from_host: host,
            })
            .ok_or_else(not_one);
    }
    Err("Paste a pay button's web address, its code, or an xcr: payment link.".into())
}
