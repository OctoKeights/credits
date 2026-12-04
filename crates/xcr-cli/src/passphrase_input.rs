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

//! Where `xcr-cli` gets wallet passphrases: a no-echo prompt on the terminal, or standard input
//! with `--password-stdin`. A passphrase is never taken from the command line (where every user
//! of the machine can read it in the process list) or from the environment.
//!
//! With `--password-stdin`, standard input holds one passphrase per line, read in this order:
//! 1. the `--wallet` file's passphrase: used to open it, or to seal it when the command creates
//!    it (`init-wallet`, `recover`, ...);
//! 2. a new passphrase, for the commands that set one: `encrypt-wallet` on a wallet that already
//!    has a passphrase (on an unencrypted wallet the first line is the new one) and
//!    `move-wallet` (for the `--new-wallet` file);
//! 3. the recovery words, for `recover` and `century-recover`. Without `--password-stdin` they
//!    are typed at a hidden prompt; they are never taken from the command line.

use std::collections::VecDeque;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_cli::{PassphrasePrompt, WalletFile};
use xcr_sdk::ZeroizingPassphrase;

/// How this run gets passphrases.
#[derive(Clone)]
pub(crate) enum PassphraseInput {
    /// Ask on the terminal, without echo, when a passphrase is needed.
    Terminal,
    /// Lines read once from standard input (`--password-stdin`), handed out in order.
    Stdin(Arc<Mutex<VecDeque<ZeroizingPassphrase>>>),
}

impl PassphraseInput {
    /// `--password-stdin`: reads all of standard input now, one passphrase per line.
    pub(crate) fn from_stdin() -> io::Result<Self> {
        let mut lines = VecDeque::new();
        for line in io::stdin().lock().lines() {
            lines.push_back(ZeroizingPassphrase::new(line?));
        }
        if lines.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--password-stdin: standard input is empty",
            ));
        }
        Ok(Self::Stdin(Arc::new(Mutex::new(lines))))
    }

    /// The next passphrase line, or a terminal prompt showing `label`.
    pub(crate) fn next(&self, label: &str) -> io::Result<ZeroizingPassphrase> {
        match self {
            Self::Terminal => read_hidden(label),
            Self::Stdin(lines) => lines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("--password-stdin: no line left for {label}"),
                    )
                }),
        }
    }

    /// Recovery words (`recover`, `century-recover`): the next line with `--password-stdin`
    /// (after the wallet's passphrase), or typed at a hidden prompt. Never the command line.
    pub(crate) fn recovery_words(&self, label: &str) -> io::Result<ZeroizingPassphrase> {
        let words = self.next(label).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(
                io::ErrorKind::NotFound,
                "there is no terminal to type the recovery words at; pipe them in with --password-stdin (the wallet's passphrase on the first line, the words on the second)",
            ),
            _ => e,
        })?;
        if words.as_str().trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no recovery words were given",
            ));
        }
        Ok(words)
    }

    /// A new passphrase: the next line, or typed twice on the terminal.
    pub(crate) fn new_passphrase(&self, what: &str) -> io::Result<ZeroizingPassphrase> {
        let first = self.next(&format!("New passphrase for {what}: "))?;
        if matches!(self, Self::Terminal) {
            let again = read_hidden("Type it again: ")?;
            if again != first {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the two passphrases differ",
                ));
            }
        }
        if first.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the new passphrase is empty",
            ));
        }
        Ok(first)
    }

    /// The `--wallet` file. With `--password-stdin` its passphrase is the first line, taken now;
    /// on a terminal it is asked for the first time an encrypted file is opened.
    pub(crate) fn wallet(&self, path: PathBuf) -> io::Result<WalletFile> {
        match self {
            Self::Stdin(_) => {
                let pass = self.next("the wallet's passphrase")?;
                Ok(WalletFile::with_passphrase(path, pass))
            }
            Self::Terminal => Ok(WalletFile::asking(path, terminal_prompt())),
        }
    }

    /// Another wallet named on the command line (a sponsor's, an existing `--new-wallet`): its
    /// passphrase is the next line, or asked for on the terminal, when it is encrypted.
    pub(crate) fn other_wallet(&self, path: PathBuf) -> WalletFile {
        let input = self.clone();
        let prompt: PassphrasePrompt =
            Arc::new(move |p: &Path| input.next(&format!("Passphrase for {}: ", p.display())));
        WalletFile::asking(path, prompt)
    }
}

fn terminal_prompt() -> PassphrasePrompt {
    Arc::new(|path: &Path| read_hidden(&format!("Passphrase for {}: ", path.display())))
}

/// Shows `label` on the terminal and reads one line with echo off.
#[cfg(unix)]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::process::{Command, Stdio};
    let no_tty = |_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "the wallet is encrypted and there is no terminal to ask for its passphrase; pipe it in with --password-stdin",
        )
    };
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(no_tty)?;
    let stty = |arg: &str| {
        Command::new("stty")
            .arg(arg)
            .stdin(Stdio::from(tty.try_clone()?))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .and_then(|s| {
                s.success()
                    .then_some(())
                    .ok_or_else(|| io::Error::other("stty failed"))
            })
    };
    let mut out = tty.try_clone()?;
    out.write_all(label.as_bytes())?;
    out.flush()?;
    // Refuse to read with echo on: a passphrase must never show on the screen.
    stty("-echo")?;
    let mut line = String::new();
    let read = io::BufReader::new(tty.try_clone()?).read_line(&mut line);
    let restored = stty("echo");
    let _ = out.write_all(b"\n");
    read?;
    restored?;
    Ok(ZeroizingPassphrase::new(line))
}

/// Shows `label` and reads one line with PowerShell's hidden `Read-Host -AsSecureString`.
#[cfg(not(unix))]
fn read_hidden(label: &str) -> io::Result<ZeroizingPassphrase> {
    use std::process::{Command, Stdio};
    eprint!("{label}");
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$s = Read-Host -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))",
        ])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the wallet is encrypted and no hidden prompt is available; pipe the passphrase in with --password-stdin",
            )
        })?;
    eprintln!();
    if !out.status.success() {
        return Err(io::Error::other("the passphrase prompt failed"));
    }
    let mut bytes = out.stdout;
    let text = String::from_utf8(core::mem::take(&mut bytes))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "passphrase is not UTF-8"))?;
    Ok(ZeroizingPassphrase::new(text))
}
