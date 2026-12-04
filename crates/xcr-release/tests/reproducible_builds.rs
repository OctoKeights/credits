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

//! The keyholders' check that independent builders reproduced a release
//! (`contrib/repro/check-builds.sh`, `docs/REPRODUCIBLE_BUILDS.md`), run for real: three builders
//! with their own SSH keys sign a SHA256SUMS, and the check must pass only when enough listed
//! builders agree and every release file is the reproduced build. That two independent builds
//! give the same bytes in the first place is shown by `.github/workflows/reproducible.yml`,
//! which builds every release binary twice on separate machines.
//!
//! Needs `sh`, `tar`, `python3` and `ssh-keygen`, so it runs on Unix only.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;

const TAG: &str = "v9.9.9-testnet";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(cmd: &mut Command) -> (bool, String) {
    let out = cmd.output().expect("run");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn sha256_hex(data: &[u8]) -> String {
    xcr_codec::hex::hex_encode(&xcr_crypto::sha256(data))
}

/// A tiny PE32+ file as `contrib/repro` leaves a built `.exe`: zero checksum, no signature.
fn built_exe(fill: u8) -> Vec<u8> {
    let mut b = vec![fill; 0x400];
    b[..64].fill(0);
    b[..2].copy_from_slice(b"MZ");
    b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x200].fill(0);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let opt = 0x80 + 24;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    b
}

/// What Authenticode signing does to it.
fn signed(exe: &[u8]) -> Vec<u8> {
    let mut b = exe.to_vec();
    let opt = 0x80 + 24;
    b[opt + 64..opt + 68].copy_from_slice(&0xBEEFu32.to_le_bytes());
    let offset = b.len() as u32;
    b.extend_from_slice(&[0x5A; 999]);
    let entry = opt + 112 + 4 * 8;
    b[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
    b[entry + 4..entry + 8].copy_from_slice(&999u32.to_le_bytes());
    b
}

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Option<Self> {
        for tool in ["ssh-keygen", "python3", "tar"] {
            if Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .map(|o| !o.status.success())
                .unwrap_or(true)
            {
                eprintln!("skipped: {tool} is not installed");
                return None;
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "xcr-repro-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Some(Self { dir })
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.join(p)
    }

    fn write(&self, p: &str, data: &[u8]) {
        let p = self.path(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    /// The reproduced build and the release made from it, with the Windows files signed.
    fn release(&self) -> String {
        let node_x86 = b"node archive x86_64".to_vec();
        let node_arm = b"node archive aarch64".to_vec();
        let full = b"full linux archive".to_vec();
        let (node_exe, cli_exe) = (built_exe(1), built_exe(2));
        let sums = format!(
            "{}  credits-{TAG}-linux-x86_64.tar.gz\n{}  windows-x86_64/xcr-cli.exe\n{}  windows-x86_64/xcr-node.exe\n{}  xcr-node-linux-aarch64.tar.gz\n{}  xcr-node-linux-x86_64.tar.gz\n",
            sha256_hex(&full),
            sha256_hex(&cli_exe),
            sha256_hex(&node_exe),
            sha256_hex(&node_arm),
            sha256_hex(&node_x86),
        );
        self.write("release/xcr-node-linux-x86_64.tar.gz", &node_x86);
        self.write("release/xcr-node-linux-aarch64.tar.gz", &node_arm);
        self.write(&format!("release/credits-{TAG}-linux-x86_64.tar.gz"), &full);
        let win = format!("credits-{TAG}-windows-x86_64");
        self.write(&format!("pack/{win}/xcr-node.exe"), &signed(&node_exe));
        self.write(&format!("pack/{win}/xcr-cli.exe"), &signed(&cli_exe));
        let (ok, out) = run(Command::new("tar")
            .arg("-czf")
            .arg(self.path(&format!("release/{win}.tar.gz")))
            .arg("-C")
            .arg(self.path("pack"))
            .arg(&win));
        assert!(ok, "{out}");
        sums
    }

    /// `name` builds, signs `sums` with its own key, and is listed as a builder when `listed`.
    fn builder(&self, name: &str, sums: &str, listed: bool) {
        let key = self.path(&format!("keys/{name}"));
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        let (ok, out) = run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(&key));
        assert!(ok, "{out}");
        let rel = format!("att/{TAG}/{name}/SHA256SUMS");
        self.write(&rel, sums.as_bytes());
        let (ok, out) = run(Command::new("sh")
            .arg(root().join("contrib/repro/attest.sh"))
            .arg(self.path(&rel))
            .args(["--tag", TAG, "--name", name, "--key"])
            .arg(&key));
        assert!(ok, "{out}");
        if listed {
            let line = out
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with(&format!("{name} namespaces=\"xcr-build\"")))
                .expect("attest.sh prints the allowed_signers line")
                .to_owned();
            let signers = self.path("allowed_signers");
            let mut all = std::fs::read_to_string(&signers).unwrap_or_default();
            all.push_str(&line);
            all.push('\n');
            std::fs::write(signers, all).unwrap();
        }
    }

    fn check(&self, min: u32) -> (bool, String) {
        run(Command::new("sh")
            .arg(root().join("contrib/repro/check-builds.sh"))
            .arg(TAG)
            .arg("--min")
            .arg(min.to_string())
            .arg("--attestations")
            .arg(self.path("att"))
            .arg("--signers")
            .arg(self.path("allowed_signers"))
            .arg("--release-files")
            .arg(self.path("release")))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Proves CLAIM-REL-08.
#[test]
fn a_release_passes_only_when_three_listed_builders_reproduced_it() {
    let Some(f) = Fixture::new("pass") else {
        return;
    };
    let sums = f.release();
    f.builder("alice", &sums, true);
    f.builder("bob", &sums, true);
    // Not listed in allowed_signers: never counts, however good the build.
    f.builder("mallory", &sums, false);
    let (ok, out) = f.check(3);
    assert!(!ok, "two listed builders are not enough:\n{out}");
    assert!(out.contains("2 valid build(s)"), "{out}");

    f.builder("carol", &sums, true);
    let (ok, out) = f.check(3);
    assert!(ok, "{out}");
    assert!(out.contains("3 builders agree"), "{out}");
    // The Windows executables match once their signatures are removed.
    assert!(
        out.contains("xcr-node.exe = windows-x86_64/xcr-node.exe"),
        "{out}"
    );
}

/// Proves CLAIM-REL-08.
#[test]
fn builders_who_disagree_stop_the_release() {
    let Some(f) = Fixture::new("disagree") else {
        return;
    };
    let sums = f.release();
    f.builder("alice", &sums, true);
    f.builder("bob", &sums, true);
    f.builder("carol", &sums, true);
    let other = sums.replacen(&sums[..1], if &sums[..1] == "0" { "1" } else { "0" }, 1);
    f.builder("dave", &other, true);
    let (ok, out) = f.check(3);
    assert!(!ok, "{out}");
    assert!(out.contains("don't agree (dave)"), "{out}");
}

/// Proves CLAIM-REL-08.
#[test]
fn a_release_file_that_is_not_the_reproduced_build_is_refused() {
    let Some(f) = Fixture::new("tampered") else {
        return;
    };
    let sums = f.release();
    for name in ["alice", "bob", "carol"] {
        f.builder(name, &sums, true);
    }
    assert!(f.check(3).0);

    // A Windows executable changed anywhere but in its signature.
    let win = format!("credits-{TAG}-windows-x86_64");
    let mut exe = signed(&built_exe(1));
    exe[0x300] ^= 1;
    f.write(&format!("pack/{win}/xcr-node.exe"), &exe);
    let (ok, out) = run(Command::new("tar")
        .arg("-czf")
        .arg(f.path(&format!("release/{win}.tar.gz")))
        .arg("-C")
        .arg(f.path("pack"))
        .arg(&win));
    assert!(ok, "{out}");
    let (ok, out) = f.check(3);
    assert!(!ok, "{out}");
    assert!(
        out.contains("xcr-node.exe is not the reproduced build"),
        "{out}"
    );

    // A Linux archive that differs by one byte.
    f.write(&format!("pack/{win}/xcr-node.exe"), &signed(&built_exe(1)));
    run(Command::new("tar")
        .arg("-czf")
        .arg(f.path(&format!("release/{win}.tar.gz")))
        .arg("-C")
        .arg(f.path("pack"))
        .arg(&win));
    f.write(
        "release/xcr-node-linux-aarch64.tar.gz",
        b"node archive aarch65",
    );
    let (ok, out) = f.check(3);
    assert!(!ok, "{out}");
    assert!(
        out.contains("xcr-node-linux-aarch64.tar.gz is not the reproduced build"),
        "{out}"
    );
}

/// The keyholders' publishing script runs the check before it signs anything, and a Mainnet
/// release can't ask for fewer than three builders.
///
/// Proves CLAIM-REL-08.
#[test]
fn the_publishing_script_checks_the_builders_before_it_signs() {
    let script = std::fs::read_to_string(root().join("scripts/publish-node-release.sh")).unwrap();
    let check = script
        .find("contrib/repro/check-builds.sh\" \"$TAG\" --min \"$MIN_BUILDERS\" --release-files")
        .expect("publish-node-release.sh runs check-builds.sh on the release files");
    let sign = script
        .find("release-archives-sign --wallet")
        .expect("publish-node-release.sh signs with xcr-cli");
    assert!(check < sign, "the builders are checked before signing");
    assert!(script.contains("MIN_BUILDERS=3\n"));
    assert!(script.contains("if [ \"$CHANNEL\" = mainnet ] && [ \"$MIN_BUILDERS\" -lt 3 ]; then"));
    let checker = std::fs::read_to_string(root().join("contrib/repro/check-builds.sh")).unwrap();
    assert!(checker.contains("MIN=3;"));
}
