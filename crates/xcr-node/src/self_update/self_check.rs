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

//! The self-check a binary runs before it is trusted to replace the running one.

use super::*;

/// Fast `< 50 ms` cryptographic, PoNC, and ZK self-test executed by `xcr-node --self-check` inside
/// a staged binary *before* the live daemon ever swaps its own executable.
pub fn execute_local_self_check() -> Result<String, String> {
    // 1. Post-quantum Hybrid Schnorr25519 + ML-DSA-65 sign + verify self-test:
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let msg = b"xcr-node-preflight-self-check-v1";
    let sig = kp
        .sign_publishing_key_bundle(msg)
        .ok_or_else(|| "hybrid key bundle sign failed".to_owned())?;
    if !kp.public_key().verify(msg, &sig) {
        return Err("hybrid signature verification self-check failed".to_owned());
    }

    // 2. PoNC VM evaluation self-test:
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &Hash32([0x11; 32]),
        kp.address(),
        Some(kp.address()),
        Vec::new(),
        0,
        1,
        &PoncVmConfig::devnet_profile(),
    );
    if share.verified_weight == 0 {
        return Err("PoNC CPU share self-check produced zero weight".to_owned());
    }

    // 3. 672-byte Logarithmic Bulletproof range-proof + torsion-free check:
    let amt = Amount::from_credits(10).unwrap();
    let gamma = Scalar::hash_from_parts("XCR.SELF_CHECK.GAMMA", &[b"ok"]);
    let (comm, proof) = BulletproofRange64::prove(amt, gamma, 64, &[0x24; 32])
        .ok_or_else(|| "Bulletproof64 prove self-check failed".to_owned())?;
    if !proof.verify(&comm, 64) {
        return Err("Bulletproof64 verify self-check failed".to_owned());
    }

    Ok(format!(
        "SELF_CHECK_OK {} {}",
        xcr_types::FULL_VERSION,
        xcr_types::BUILD_NUMBER
    ))
}

/// Runs `<staged_bin> --self-check` in a child process and verifies `SELF_CHECK_OK` output,
/// catching OS/CPU/glibc mismatches or corrupted executables before swapping. Returns the
/// build number the binary reports, which the caller compares with the signed manifest's.
pub fn run_preflight_self_check(staged_bin: &Path) -> Result<u64, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staged_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod +x {} failed: {e}", staged_bin.display()))?;
    }
    let mut command = Command::new(staged_bin);
    super::trial::isolate(&mut command);
    let mut child = command
        .arg("--self-check")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning {} --self-check: {e}", staged_bin.display()))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "staged binary {} timed out (> 5s) during --self-check",
                        staged_bin.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "failed polling {} --self-check: {e}",
                    staged_bin.display()
                ));
            }
        }
    }
    let out = child.wait_with_output().map_err(|e| {
        format!(
            "failed reading {} --self-check output: {e}",
            staged_bin.display()
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "staged binary failed --self-check ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| l.starts_with("SELF_CHECK_OK "))
        .ok_or_else(|| format!("staged binary missing SELF_CHECK_OK banner: {stdout}"))?;
    line.split_whitespace()
        .nth(2)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("staged binary's SELF_CHECK_OK banner names no build: {line}"))
}
