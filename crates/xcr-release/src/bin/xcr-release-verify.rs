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

//! `xcr-release-verify`: checks a signed release archive manifest (`XCR_ARCHIVES_V1`) and,
//! optionally, a downloaded archive against it, before an install script unpacks anything.
//!
//! ```text
//! xcr-release-verify <manifest> --target <target> [--channel <channel>] [--tag <tag>]
//!                    [--archive <file>] [--pubkey <64-hex> --authority <66-hex>]
//! xcr-release-verify --print-authority
//! ```
//!
//! The release authority compiled into this program is the official one
//! (`OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`). An install script passes the keys it pins itself with
//! `--pubkey` and `--authority`; both must be given, or neither.
//!
//! On success it prints `tag=`, `file=` and `sha256=` lines for the target's archive and exits 0.
//! A refused manifest or archive exits 1, a usage error 2. It is small on purpose: the install
//! scripts download it and check it against a SHA-256 they pin, so it has no other dependencies
//! than the crates that do the checking.

use std::process::ExitCode;

use xcr_codec::hex::hex_encode;
use xcr_release::{ArchiveExpectation, ReleaseArchiveManifest, ReleaseAuthority};

/// Bigger than any manifest a release will have (32 archives and a 6-of-n signature).
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

const USAGE: &str = "usage: xcr-release-verify <manifest> --target <target> [--channel <channel>] [--tag <tag>] [--archive <file>] [--pubkey <64-hex> --authority <66-hex>]\n       xcr-release-verify --print-authority";

struct Args {
    manifest: String,
    target: String,
    channel: Option<String>,
    tag: Option<String>,
    archive: Option<String>,
    pubkey: Option<String>,
    authority: Option<String>,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut manifest = None;
    let mut options: [(&str, Option<String>); 6] = [
        ("--target", None),
        ("--channel", None),
        ("--tag", None),
        ("--archive", None),
        ("--pubkey", None),
        ("--authority", None),
    ];
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--print-authority" => return Ok(None),
            "-h" | "--help" => return Err(String::new()),
            a if !a.starts_with('-') => {
                if manifest.replace(arg).is_some() {
                    return Err("give one manifest file".to_owned());
                }
            }
            a => {
                let Some((_, slot)) = options.iter_mut().find(|(name, _)| *name == a) else {
                    return Err(format!("unknown option `{a}`"));
                };
                if slot.is_some() {
                    return Err(format!("`{a}` given twice"));
                }
                *slot = Some(args.next().ok_or_else(|| format!("`{a}` needs a value"))?);
            }
        }
    }
    let [target, channel, tag, archive, pubkey, authority] = options.map(|(_, v)| v);
    Ok(Some(Args {
        manifest: manifest.ok_or("no manifest file given")?,
        target: target.ok_or("--target is required")?,
        channel,
        tag,
        archive,
        pubkey,
        authority,
    }))
}

fn authority(args: &Args) -> Result<ReleaseAuthority, String> {
    match (&args.pubkey, &args.authority) {
        (None, None) => Ok(ReleaseAuthority::official()),
        (Some(p), Some(a)) => ReleaseAuthority::from_hex(p, a).ok_or_else(|| {
            "--pubkey must be 64 hex and --authority 66 hex (04 or 05, then the key commitment)"
                .to_owned()
        }),
        _ => Err("give both --pubkey and --authority, or neither".to_owned()),
    }
}

fn read_manifest(path: &str) -> Result<ReleaseArchiveManifest, String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_MANIFEST_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| format!("can't read {path}: {e}"))?;
    if text.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "{path} is too big to be a release archive manifest"
        ));
    }
    ReleaseArchiveManifest::from_manifest_text(&text)
        .ok_or_else(|| format!("{path} is not a release archive manifest (XCR_ARCHIVES_V1)"))
}

fn run(args: &Args) -> Result<String, (u8, String)> {
    let authority = authority(args).map_err(|e| (2, e))?;
    let manifest = read_manifest(&args.manifest).map_err(|e| (1, e))?;
    let expect = ArchiveExpectation {
        target: &args.target,
        channel: args.channel.as_deref(),
        tag: args.tag.as_deref(),
    };
    let refused = |e: xcr_release::ArchiveCheckError| (1, format!("refused: {e}"));
    let archive = match &args.archive {
        None => manifest
            .check_listing(&authority, &expect)
            .map_err(refused)?,
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| (1, format!("can't read {path}: {e}")))?;
            manifest
                .check_archive(&authority, &expect, &bytes)
                .map_err(refused)?
        }
    };
    Ok(format!(
        "tag={}\nfile={}\nsha256={}\n",
        manifest.tag(),
        archive.file_name,
        hex_encode(&archive.sha256)
    ))
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(Some(args)) => args,
        Ok(None) => {
            let official = ReleaseAuthority::official();
            println!(
                "pubkey={}\nauthority={}",
                official.classical_pubkey_hex(),
                official.authority_key_hex()
            );
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            if !e.is_empty() {
                eprintln!("xcr-release-verify: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err((code, e)) => {
            eprintln!("xcr-release-verify: {e}");
            ExitCode::from(code)
        }
    }
}
