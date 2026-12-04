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

//! The HTTPS fallback for a release binary that no peer serves: `curl` runs on a worker thread
//! and hands the bytes back over a channel, so the node's event loop, which also runs
//! consensus, never waits on a download. What comes back is checked against the signed
//! manifest (length, SHA-256, chunk root) like any swarm download before it is staged.

use std::ffi::OsString;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use super::*;

/// The longest one fallback download may take.
const HTTPS_FETCH_MAX_SECS: &str = "30";

/// Whether the node may fetch `url`: `https://` and nothing that isn't a plain URL character
/// (no spaces or control characters). The URL is passed to `curl` after `--`, so it is never
/// read as an option, and `curl` itself is limited to HTTPS for the request and any redirect.
pub(super) fn https_url_is_acceptable(url: &str) -> bool {
    url.len() > "https://".len()
        && url.starts_with("https://")
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// One fallback download running on its worker thread.
pub(super) struct HttpsFetch {
    result: Receiver<Result<Vec<u8>, String>>,
}

impl HttpsFetch {
    /// Starts fetching `url` (at most `max_bytes`) into `tmp` with `curl` (the program named by
    /// `curl`) on a new thread. Returns at once.
    pub(super) fn start(
        curl: OsString,
        url: String,
        tmp: PathBuf,
        max_bytes: u64,
    ) -> io::Result<Self> {
        let (tx, result) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("xcr-update-https".to_owned())
            .spawn(move || {
                let out = fetch(&curl, &url, &tmp, max_bytes);
                let _ = fs::remove_file(&tmp);
                let _ = tx.send(out);
            })?;
        Ok(Self { result })
    }

    /// The download's outcome once it has finished; `None` while it is still running. Never
    /// blocks.
    pub(super) fn poll(&self) -> Option<Result<Vec<u8>, String>> {
        match self.result.try_recv() {
            Ok(out) => Some(out),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("the download thread stopped".to_owned())),
        }
    }
}

fn fetch(curl: &OsString, url: &str, tmp: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let status = Command::new(curl)
        .args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--max-time",
            HTTPS_FETCH_MAX_SECS,
            "--max-filesize",
        ])
        .arg(max_bytes.to_string())
        .arg("-o")
        .arg(tmp)
        .arg("--")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("could not run curl: {e}"))?;
    if !status.success() {
        return Err(format!("curl failed: {status}"));
    }
    let bytes = fs::read(tmp).map_err(|e| format!("read download: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err("the download is larger than the signed binary".to_owned());
    }
    Ok(bytes)
}
