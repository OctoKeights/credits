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

//! What the operator chose: whether updates install themselves, and which keys a release must
//! be signed with.

use super::*;

/// Operator policy controlling when a verified release is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoUpdateMode {
    /// Verifies, caches, and re-seeds releases for the P2P swarm, but never replaces the local binary.
    Off,
    /// Downloads, Merkle/SHA-256 verifies, and runs `--self-check` into `<data_dir>/releases/`,
    /// leaving the final binary swap to the operator or external supervisor.
    StageOnly,
    /// Applies maintenance releases via Canary Waves, and applies protocol-upgrade releases once
    /// PoNC compute supermajority (`>= 85%`) locks in or `required_by_epoch` is set.
    LockedIn,
    /// Default for `xcr-node peer`: applies verified releases through deterministic `1% -> 10% -> 100%`
    /// Canary Health Waves with pre-flight `--self-check` and automatic `.prev` crash rollback.
    Canary,
    /// Applies verified releases immediately after `--self-check` with zero wave delay.
    Eager,
}

impl AutoUpdateMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::StageOnly => "stage",
            Self::LockedIn => "locked-in",
            Self::Canary => "canary",
            Self::Eager => "eager",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "0" | "manual" | "none" => Some(Self::Off),
            "stage" | "stage-only" | "download-only" => Some(Self::StageOnly),
            "locked-in" | "lockedin" | "consensus" => Some(Self::LockedIn),
            "canary" | "auto" | "on" | "true" | "1" => Some(Self::Canary),
            "eager" | "immediate" => Some(Self::Eager),
            _ => None,
        }
    }
}

/// Environment variable choosing the [`AutoUpdateMode`] when `--auto-update` isn't given.
pub const AUTO_UPDATE_ENV: &str = "XCR_AUTO_UPDATE";

/// Reads the mode an operator set in [`AUTO_UPDATE_ENV`]: `Ok(None)` if it is unset or empty.
///
/// A value that isn't a mode is an error, not a silent fall back to the default. The default
/// for `xcr-node peer` installs updates by itself, so an operator who meant to turn that off
/// and mistyped the value must be told, not updated anyway.
pub fn auto_update_mode_from_env_value(
    value: Option<&str>,
) -> Result<Option<AutoUpdateMode>, String> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(raw) => AutoUpdateMode::parse(raw).map(Some).ok_or_else(|| {
            format!("invalid {AUTO_UPDATE_ENV} '{raw}' (expected canary|eager|locked-in|stage|off)")
        }),
    }
}

pub(super) static AUTO_UPDATE_MODE_OVERRIDE: OnceLock<Mutex<Option<AutoUpdateMode>>> =
    OnceLock::new();
pub(super) static RELEASE_AUTHORITY_OVERRIDE: OnceLock<Mutex<Option<ReleaseAuthority>>> =
    OnceLock::new();

pub fn set_node_auto_update_mode(mode: AutoUpdateMode) {
    let cell = AUTO_UPDATE_MODE_OVERRIDE.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cell.lock() {
        *g = Some(mode);
    }
}

/// Active auto-update policy. Library callers (`MeshPeerConfig` in tests) default to `StageOnly`
/// so `cargo test` runners never overwrite their own test harness binary unless `Canary`/`Eager`
/// is explicitly enabled via `xcr-node peer` or `XCR_AUTO_UPDATE`.
pub fn current_node_auto_update_mode() -> AutoUpdateMode {
    if let Some(cell) = AUTO_UPDATE_MODE_OVERRIDE.get()
        && let Ok(g) = cell.lock()
        && let Some(m) = *g
    {
        return m;
    }
    if let Ok(raw) = env::var(AUTO_UPDATE_ENV)
        && let Some(m) = AutoUpdateMode::parse(&raw)
    {
        return m;
    }
    AutoUpdateMode::StageOnly
}

/// Environment variable naming the release authority of a private network:
/// `<64-hex classical key>:<66-hex quantum-safe key>`. Both halves are required.
pub const RELEASE_AUTHORITY_ENV: &str = "XCR_RELEASE_AUTHORITY";

/// Parses `<64-hex classical key>:<66-hex quantum-safe key>`.
pub fn parse_release_authority(text: &str) -> Option<ReleaseAuthority> {
    let (classical, quantum_safe) = text.trim().split_once(':')?;
    ReleaseAuthority::from_hex(classical, quantum_safe)
}

/// Replaces the release authority this process trusts (private networks and tests). `None`
/// restores the default.
pub fn set_node_release_authority_override(authority: Option<ReleaseAuthority>) {
    let cell = RELEASE_AUTHORITY_OVERRIDE.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cell.lock() {
        *g = authority;
    }
}

/// The release authority this node trusts: the one set with
/// [`set_node_release_authority_override`], else the one named in [`RELEASE_AUTHORITY_ENV`], else
/// the official one compiled into this build. Every form carries both the classical key and the
/// quantum-safe key, so there is no configuration in which a release is checked against a
/// classical key alone.
///
/// A [`RELEASE_AUTHORITY_ENV`] value that doesn't parse is an error, not a silent fall back to
/// the official keys: the operator asked for a different authority and must not get updates
/// from one they didn't choose.
pub fn active_release_authority() -> Result<ReleaseAuthority, String> {
    if let Some(cell) = RELEASE_AUTHORITY_OVERRIDE.get()
        && let Ok(g) = cell.lock()
        && let Some(authority) = *g
    {
        return Ok(authority);
    }
    match env::var(RELEASE_AUTHORITY_ENV) {
        Ok(text) => parse_release_authority(&text).ok_or_else(|| {
            format!(
                "{RELEASE_AUTHORITY_ENV} must be <64-hex classical key>:<66-hex quantum-safe key>"
            )
        }),
        Err(_) => Ok(ReleaseAuthority::official()),
    }
}
