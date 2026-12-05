//! Accept and refuse for the library half of `xcr-cli`.
//! No subprocess, no node socket, no home-directory wallet, no Bulletproof benchmark.

use std::net::SocketAddr;
use std::path::Path;

use xcr_crypto::SignatureScheme;

const SEED: [u8; 32] = [0x7A; 32];

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fail<T>(module: &str, decision: &str) -> Result<T, String> {
    Err(format!("{module} {decision}"))
}

fn row(module: &str, accept: &str, refuse: &str) -> String {
    format!("{module} accept={accept} refuse={refuse}")
}

fn skipped(module: &str, pure: &str) -> String {
    format!("{module} socket_not_started pure={pure}")
}

fn nowhere() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9))
}

fn hybrid_hex(tag: u8) -> String {
    format!(
        "{:02x}{}",
        SignatureScheme::HybridSchnorr25519MlDsa65 as u8,
        xcr_sdk::hex_encode(&[tag; 32])
    )
}

fn flip_last(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    if let Some(last) = chars.last_mut() {
        *last = if *last == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

/// Runs the library's parsers and the argument checks that return before a socket.
pub fn release_probe() -> Result<Vec<String>, String> {
    let path = std::env::temp_dir().join(format!("xcr-cli-release-probe-{}", std::process::id()));
    std::fs::create_dir_all(&path).map_err(|e| format!("release_probe temp_dir {e}"))?;
    let _scratch = Scratch(path.clone());
    let mut lines = Vec::new();
    lines.push(audit_bench()?);
    lines.push(node_update_cli(&path)?);
    lines.push(release_cli()?);
    lines.push(release_commands(&path)?);
    lines.push(amount()?);
    lines.push(address()?);
    let n = lines.len();
    lines.insert(
        0,
        format!("component xcr-cli boundary=accept_refuse modules={n}"),
    );
    Ok(lines)
}

fn audit_bench() -> Result<String, String> {
    if crate::audit_bench::run_adversarial_attack_suite(&[]).is_ok() {
        return fail("audit_bench", "refuse_empty_nodes");
    }
    if crate::audit_bench::run_tps_benchmark(&[], 0, 0).is_ok() {
        return fail("audit_bench", "refuse_zero_streams");
    }
    Ok(skipped(
        "audit_bench",
        "empty_nodes_refused",
    ))
}

fn node_update_cli(dir: &Path) -> Result<String, String> {
    let missing = dir.join("no-binary");
    if crate::node_update_cli::build_release_artifacts("not-a-platform", &missing, "").is_ok() {
        return fail("node_update_cli", "refuse_platform");
    }
    let bin = dir.join("probe-node.bin");
    std::fs::write(&bin, vec![0u8; 4096]).map_err(|e| format!("node_update_cli write {e}"))?;
    if crate::node_update_cli::build_release_artifacts("linux-x86_64", &bin, "").is_err() {
        return fail("node_update_cli", "accept_artifact");
    }
    if crate::node_update_cli::cli_release_document_seed("hello\n", nowhere()).is_ok() {
        return fail("node_update_cli", "refuse_document");
    }
    Ok(row(
        "node_update_cli",
        "linux_x86_64_4kib",
        "unknown_platform",
    ))
}

fn release_cli() -> Result<String, String> {
    if crate::release_cli::release_authority_from_args(None, None).is_err() {
        return fail("release_cli", "accept_official");
    }
    if crate::release_cli::release_authority_from_args(Some("aa"), None).is_ok() {
        return fail("release_cli", "refuse_one_key");
    }
    let members = format!("{},{}", hybrid_hex(1), hybrid_hex(2));
    if crate::release_cli::cli_release_policy(2, &members, None).is_err() {
        return fail("release_cli", "accept_policy");
    }
    if crate::release_cli::cli_release_policy(1, &members, None).is_ok() {
        return fail("release_cli", "refuse_threshold");
    }
    if crate::release_cli::custodian_member_list(
        crate::release_cli::CustodianKeyAction::Create,
        "",
        "zz",
        "",
    )
    .is_ok()
    {
        return fail("release_cli", "refuse_member_key");
    }
    Ok(row("release_cli", "official_and_2_of_2", "one_key_only"))
}

fn release_commands(dir: &Path) -> Result<String, String> {
    let wallet = xcr_wallet::WalletFile::new(dir.join("release-key.xcr"));
    let hex = crate::release_commands::cli_release_keygen(&wallet)
        .map_err(|e| format!("release_commands accept_keygen {e}"))?;
    if hex.len() != 64 || xcr_sdk::hex_decode(&hex).is_none() {
        return fail("release_commands", "accept_keygen");
    }
    let manifest = dir.join("not-a-manifest.txt");
    std::fs::write(&manifest, "not a manifest").map_err(|e| format!("release_commands write {e}"))?;
    if crate::release_commands::cli_release_verify_manifest(&manifest, None, None, None, None)
        .is_ok()
    {
        return fail("release_commands", "refuse_manifest");
    }
    Ok(row(
        "release_commands",
        "keygen_temp_wallet",
        "malformed_manifest",
    ))
}

fn amount() -> Result<String, String> {
    if xcr_sdk::parse_decimal_xcr("4.95").is_none() {
        return fail("amount", "accept_4.95");
    }
    if xcr_sdk::parse_decimal_xcr("nope").is_some() {
        return fail("amount", "refuse_nope");
    }
    Ok(row("amount", "4.95", "nope"))
}

fn address() -> Result<String, String> {
    let good = xcr_sdk::format_payable_address(&xcr_sdk::pocket_keypair(&SEED).address());
    if xcr_sdk::parse_payable_address(&good).is_none() || xcr_sdk::parse_recipient(&good).is_err() {
        return fail("address", "accept_payable");
    }
    let bad = flip_last(&good);
    if xcr_sdk::parse_payable_address(&bad).is_some() || xcr_sdk::parse_recipient(&bad).is_ok() {
        return fail("address", "refuse_bad_checksum");
    }
    Ok(row("address", "payable_address", "bad_checksum"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
