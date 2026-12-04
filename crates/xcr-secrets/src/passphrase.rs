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

//! A wallet passphrase that is wiped from memory when it is dropped.

use core::fmt;

/// A passphrase held only as long as it is needed. Its bytes, and any spare capacity of
/// its buffer, are overwritten on `Drop` with volatile writes ([`crate::wipe`]), it never
/// prints (`Debug` shows `<hidden>`), and it is handed to the code that needs it explicitly:
/// nothing keeps a process-wide copy.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingPassphrase(String);

impl ZeroizingPassphrase {
    /// Takes ownership of `text`, dropping one trailing line break (`\n` or `\r\n`) as typed at a
    /// terminal or piped from a file.
    pub fn new(mut text: String) -> Self {
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        Self(text)
    }

    /// The passphrase.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` if it is empty (no passphrase).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for ZeroizingPassphrase {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl fmt::Debug for ZeroizingPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingPassphrase(<hidden>)")
    }
}

impl Drop for ZeroizingPassphrase {
    fn drop(&mut self) {
        // `into_bytes` keeps the same allocation, so this overwrites the passphrase in place.
        let mut bytes = core::mem::take(&mut self.0).into_bytes();
        crate::wipe::wipe_vec(&mut bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailing_line_break_is_dropped_once_and_debug_hides_it() {
        assert_eq!(ZeroizingPassphrase::new("pw\n".into()).as_str(), "pw");
        assert_eq!(ZeroizingPassphrase::new("pw\r\n".into()).as_str(), "pw");
        assert_eq!(ZeroizingPassphrase::new("pw\n\n".into()).as_str(), "pw\n");
        assert_eq!(ZeroizingPassphrase::new(" pw ".into()).as_str(), " pw ");
        assert!(!format!("{:?}", ZeroizingPassphrase::from("secret")).contains("secret"));
    }
}
