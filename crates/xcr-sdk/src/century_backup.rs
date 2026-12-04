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

//! **Language-Neutral `GF(256)` Reed–Solomon `RS(44, 36)` Century Backup Codec** (`century_backup`).
//!
//! Designed for **50- to 1,000-year physical seed survival** on stamped steel, titanium, ceramic,
//! or archival paper across linguistic drift and physical corrosion (`docs/LONG_TERM_SUSTAINABILITY.md` §4):
//! - **Zero natural-language dependence:** Encodes any 32-byte master seed into **44 three-digit
//!   decimal groups (`000`–`255`)**, arranged in 11 blocks of 4 groups (`000-000-000-000`).
//! - **Systematic `RS(44, 36)` over `GF(2^8)` (`x^8 + x^4 + x^3 + x^2 + 1 = 0x11D`):**
//!   - Groups `0..32`: the 32 master-seed bytes.
//!   - Groups `32..36`: 4-byte domain-separated `SHA-256("XCR.CENTURY.BACKUP.V1", seed)` tag.
//!   - Groups `36..44`: 8 Reed–Solomon parity bytes (`d_min = 9`).
//! - **Self-healing error & erasure recovery (`2 * errors + erasures <= 8`):**
//!   - Automatically reconstructs up to **8 unreadable/corroded groups** marked `???`, OR
//!   - Automatically locates and corrects up to **4 silent transcription/corrosion errors**
//!     anywhere in the 44 groups without brute force, via exact Welch–Berlekamp decoding over `GF(256)`.

use core::fmt;
use core::hint::black_box;

use xcr_crypto::domain_hash;

use crate::keystore::ZeroizingSeed;

/// Total 3-digit groups (`000`–`255`) in a Century Backup plate (`36` data + `8` parity).
pub const CENTURY_BACKUP_TOTAL_GROUPS: usize = 44;
/// Systematic payload bytes (`32` seed bytes + `4` SHA-256 verification bytes).
pub const CENTURY_BACKUP_DATA_GROUPS: usize = 36;
/// Reed–Solomon `GF(256)` parity groups (`d_min = 9`).
pub const CENTURY_BACKUP_PARITY_GROUPS: usize = 8;
/// URI prefix for compact QR / digital archival transport.
pub const CENTURY_BACKUP_URI_PREFIX: &str = "xcrcentury1_";

const INTEGRITY_TAG_DOMAIN: &str = "XCR.CENTURY.BACKUP.V1";

/// Errors returned when decoding or recovering a Century Backup plate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CenturyBackupError {
    WrongGroupCount {
        expected: usize,
        actual: usize,
    },
    InvalidGroupToken {
        index: usize,
        token: String,
    },
    TooManyErasures {
        erasures: usize,
        max_supported: usize,
    },
    UncorrectableDamage,
    IntegrityCheckFailed,
}

impl fmt::Display for CenturyBackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongGroupCount { expected, actual } => {
                write!(f, "expected {expected} 3-digit groups, got {actual}")
            }
            Self::InvalidGroupToken { index, token } => {
                write!(
                    f,
                    "group #{} ('{token}') must be 000..255 or '???' for an unreadable slot",
                    index + 1
                )
            }
            Self::TooManyErasures {
                erasures,
                max_supported,
            } => write!(
                f,
                "{erasures} groups are unreadable (maximum recoverable erasures is {max_supported})"
            ),
            Self::UncorrectableDamage => f.write_str(
                "damage exceeds Reed-Solomon recovery bound (2 * errors + erasures <= 8)",
            ),
            Self::IntegrityCheckFailed => {
                f.write_str("recovered bytes failed 32-bit SHA-256 century integrity tag")
            }
        }
    }
}

impl std::error::Error for CenturyBackupError {}

#[inline]
fn zeroize_slice(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = a & 0x80;
        a <<= 1;
        let red = (hi >> 7).wrapping_neg();
        a ^= 0x1d & red;
        b >>= 1;
    }
    p
}

#[inline]
fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    // a^(254) == a^(-1) in GF(2^8)^*
    gf_pow(a, 254)
}

/// Evaluation coordinate `x_i = (i + 1) as u8` (`1..=44`, strictly distinct and non-zero in `GF(256)`).
#[inline]
const fn eval_point(index: usize) -> u8 {
    (index + 1) as u8
}

#[inline]
fn poly_eval(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

fn compute_seed_tag4(seed: &[u8; 32]) -> [u8; 4] {
    let digest = domain_hash(INTEGRITY_TAG_DOMAIN, &[seed]);
    [digest.0[0], digest.0[1], digest.0[2], digest.0[3]]
}

/// Interpolates the unique degree `< 36` polynomial passing through `(x_i, data[i])` for `i in 0..36`.
fn interpolate_data_polynomial(
    data: &[u8; CENTURY_BACKUP_DATA_GROUPS],
) -> [u8; CENTURY_BACKUP_DATA_GROUPS] {
    let mut coeffs = [0u8; CENTURY_BACKUP_DATA_GROUPS];
    let mut basis = [0u8; CENTURY_BACKUP_DATA_GROUPS];

    for (i, &yi) in data.iter().enumerate() {
        let xi = eval_point(i);
        if yi == 0 {
            continue;
        }
        basis.fill(0);
        basis[0] = 1;
        let mut deg = 0usize;
        let mut denom = 1u8;
        for j in 0..CENTURY_BACKUP_DATA_GROUPS {
            if i == j {
                continue;
            }
            let xj = eval_point(j);
            denom = gf_mul(denom, xi ^ xj);
            for d in (1..=deg + 1).rev() {
                basis[d] = basis[d - 1] ^ gf_mul(basis[d], xj);
            }
            basis[0] = gf_mul(basis[0], xj);
            deg += 1;
        }
        let scale = gf_mul(yi, gf_inv(denom));
        for d in 0..CENTURY_BACKUP_DATA_GROUPS {
            coeffs[d] ^= gf_mul(basis[d], scale);
        }
    }
    zeroize_slice(&mut basis);
    coeffs
}

/// Encodes a 32-byte master seed into 44 systematic `RS(44, 36)` bytes (`0..=255`).
pub fn encode_century_bytes(seed: &[u8; 32]) -> [u8; CENTURY_BACKUP_TOTAL_GROUPS] {
    let mut data = [0u8; CENTURY_BACKUP_DATA_GROUPS];
    data[..32].copy_from_slice(seed);
    data[32..36].copy_from_slice(&compute_seed_tag4(seed));

    let mut coeffs = interpolate_data_polynomial(&data);
    let mut out = [0u8; CENTURY_BACKUP_TOTAL_GROUPS];
    out[..CENTURY_BACKUP_DATA_GROUPS].copy_from_slice(&data);
    for (idx, slot) in out
        .iter_mut()
        .enumerate()
        .take(CENTURY_BACKUP_TOTAL_GROUPS)
        .skip(CENTURY_BACKUP_DATA_GROUPS)
    {
        *slot = poly_eval(&coeffs, eval_point(idx));
    }

    zeroize_slice(&mut data);
    zeroize_slice(&mut coeffs);
    out
}

/// Formats a 32-byte master seed as 11 four-group rows (`000-000-000-000`) suitable for engraving
/// on steel plates without relying on any natural language.
pub fn format_century_backup_plate(seed: &[u8; 32]) -> String {
    let mut codeword = encode_century_bytes(seed);
    let mut out = String::with_capacity(260);
    for (row_idx, chunk) in codeword.as_chunks::<4>().0.iter().enumerate() {
        if row_idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "{:03}-{:03}-{:03}-{:03}",
            chunk[0], chunk[1], chunk[2], chunk[3]
        ));
    }
    zeroize_slice(&mut codeword);
    out
}

/// Encodes a 32-byte master seed as a single-line `xcrcentury1_<000>-...` string.
pub fn encode_century_backup_uri(seed: &[u8; 32]) -> String {
    let mut codeword = encode_century_bytes(seed);
    let mut out = String::with_capacity(CENTURY_BACKUP_URI_PREFIX.len() + 44 * 4);
    out.push_str(CENTURY_BACKUP_URI_PREFIX);
    for (i, &b) in codeword.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        out.push_str(&format!("{b:03}"));
    }
    zeroize_slice(&mut codeword);
    out
}

fn parse_century_tokens(
    input: &str,
) -> Result<[Option<u8>; CENTURY_BACKUP_TOTAL_GROUPS], CenturyBackupError> {
    let body = input
        .trim()
        .strip_prefix(CENTURY_BACKUP_URI_PREFIX)
        .unwrap_or(input.trim());

    let tokens: Vec<&str> = body
        .split(|c: char| c.is_ascii_whitespace() || c == '-' || c == '_' || c == ',' || c == '|')
        .filter(|s| !s.is_empty())
        .collect();

    if tokens.len() != CENTURY_BACKUP_TOTAL_GROUPS {
        return Err(CenturyBackupError::WrongGroupCount {
            expected: CENTURY_BACKUP_TOTAL_GROUPS,
            actual: tokens.len(),
        });
    }

    let mut parsed = [None; CENTURY_BACKUP_TOTAL_GROUPS];
    for (i, &tok) in tokens.iter().enumerate() {
        if tok.chars().all(|c| c == '?' || c == '*') {
            parsed[i] = None;
            continue;
        }
        let val: u16 = tok
            .parse()
            .map_err(|_| CenturyBackupError::InvalidGroupToken {
                index: i,
                token: tok.to_owned(),
            })?;
        if val > 255 {
            return Err(CenturyBackupError::InvalidGroupToken {
                index: i,
                token: tok.to_owned(),
            });
        }
        parsed[i] = Some(val as u8);
    }
    Ok(parsed)
}

/// Solves an `m`x`n` (`m >= n`) linear system `A * sol = rhs` over `GF(256)` via Gauss-Jordan
/// elimination, returning `Some(sol)` iff `A` has full column rank `n` and the system is consistent.
fn solve_gf256_linear_system(mut mat: Vec<Vec<u8>>, n_vars: usize) -> Option<Vec<u8>> {
    let n_rows = mat.len();
    if n_rows < n_vars {
        return None;
    }
    for (pivot_row, col) in (0..n_vars).enumerate() {
        let found = (pivot_row..n_rows).find(|&r| mat[r][col] != 0)?;
        mat.swap(pivot_row, found);
        let inv_piv = gf_inv(mat[pivot_row][col]);
        for cell in mat[pivot_row].iter_mut().take(n_vars + 1).skip(col) {
            *cell = gf_mul(*cell, inv_piv);
        }
        let piv_tail: Vec<u8> = mat[pivot_row][col..=n_vars].to_vec();
        for (r, row) in mat.iter_mut().enumerate() {
            if r != pivot_row && row[col] != 0 {
                let factor = row[col];
                for (dst, &pv) in row[col..=n_vars].iter_mut().zip(piv_tail.iter()) {
                    *dst ^= gf_mul(factor, pv);
                }
            }
        }
    }
    // Consistency check on remaining overdetermined rows:
    for row in mat.iter().skip(n_vars) {
        if row[n_vars] != 0 {
            return None;
        }
    }
    let mut sol = vec![0u8; n_vars];
    for (i, slot) in sol.iter_mut().enumerate() {
        *slot = mat[i][n_vars];
    }
    for mut row in mat {
        zeroize_slice(&mut row);
    }
    Some(sol)
}

/// Divides `q(x)` (len `36 + t`) by monic `e(x)` (len `t + 1`, `e[t] == 1`), returning `Some(p)`
/// of length `36` iff the Euclidean remainder is identically zero.
fn exact_poly_div_monic(q: &[u8], e: &[u8]) -> Option<[u8; CENTURY_BACKUP_DATA_GROUPS]> {
    let t = e.len() - 1;
    debug_assert_eq!(q.len(), CENTURY_BACKUP_DATA_GROUPS + t);
    debug_assert_eq!(e[t], 1);

    let mut rem = q.to_vec();
    let mut quot = [0u8; CENTURY_BACKUP_DATA_GROUPS];
    for deg_p in (0..CENTURY_BACKUP_DATA_GROUPS).rev() {
        let lead = rem[deg_p + t];
        quot[deg_p] = lead;
        if lead != 0 {
            for j in 0..=t {
                rem[deg_p + j] ^= gf_mul(lead, e[j]);
            }
        }
    }
    let clean = rem.iter().take(t).all(|&b| b == 0);
    zeroize_slice(&mut rem);
    clean.then_some(quot)
}

/// Recovers a 32-byte [`ZeroizingSeed`] from a Century Backup plate or URI, automatically healing
/// up to 8 unreadable erasures (`???`), up to 4 silent group errors, or any combination satisfying
/// `2 * errors + erasures <= 8`.
pub fn recover_century_backup(input: &str) -> Result<ZeroizingSeed, CenturyBackupError> {
    let mut slots = parse_century_tokens(input)?;
    let mut readable: Vec<(u8, u8)> = Vec::with_capacity(CENTURY_BACKUP_TOTAL_GROUPS);
    for (idx, maybe_val) in slots.iter().enumerate() {
        if let Some(y) = *maybe_val {
            readable.push((eval_point(idx), y));
        }
    }
    for v in slots.iter_mut().flatten() {
        *v = 0;
    }

    let erasures = CENTURY_BACKUP_TOTAL_GROUPS - readable.len();
    if erasures > CENTURY_BACKUP_PARITY_GROUPS {
        return Err(CenturyBackupError::TooManyErasures {
            erasures,
            max_supported: CENTURY_BACKUP_PARITY_GROUPS,
        });
    }

    let max_errors = (readable.len() - CENTURY_BACKUP_DATA_GROUPS) / 2;
    for err_budget in 0..=max_errors {
        // Welch-Berlekamp unknowns: `q_0 .. q_{35 + t}` (`36 + t` vars) and `e_0 .. e_{t - 1}` (`t` vars),
        // with monic `e_t = 1`. Equation for each `(x, y)`:
        // sum_{v=0}^{35+t} q_v * x^v + sum_{u=0}^{t-1} e_u * (y * x^u) == y * x^t  (since -1 == +1 in GF(2^8)).
        let q_len = CENTURY_BACKUP_DATA_GROUPS + err_budget;
        let n_vars = q_len + err_budget;
        let mut mat = Vec::with_capacity(readable.len());
        for &(x, y) in &readable {
            let mut row = vec![0u8; n_vars + 1];
            let mut x_pow = 1u8;
            for slot in row.iter_mut().take(q_len) {
                *slot = x_pow;
                x_pow = gf_mul(x_pow, x);
            }
            let mut yx_pow = y;
            for u in 0..err_budget {
                row[q_len + u] = yx_pow;
                yx_pow = gf_mul(yx_pow, x);
            }
            row[n_vars] = yx_pow; // y * x^t
            mat.push(row);
        }

        let Some(mut sol) = solve_gf256_linear_system(mat, n_vars) else {
            continue;
        };
        let mut e_poly = vec![0u8; err_budget + 1];
        e_poly[..err_budget].copy_from_slice(&sol[q_len..]);
        e_poly[err_budget] = 1;

        let maybe_p = exact_poly_div_monic(&sol[..q_len], &e_poly);
        zeroize_slice(&mut sol);
        zeroize_slice(&mut e_poly);

        let Some(mut p_coeffs) = maybe_p else {
            continue;
        };

        // Verify actual Hamming distance against all readable points is `<= err_budget`:
        let mismatches = readable
            .iter()
            .filter(|&&(x, y)| poly_eval(&p_coeffs, x) != y)
            .count();
        if mismatches > err_budget {
            zeroize_slice(&mut p_coeffs);
            continue;
        }

        let mut data = [0u8; CENTURY_BACKUP_DATA_GROUPS];
        for (i, slot) in data.iter_mut().enumerate() {
            *slot = poly_eval(&p_coeffs, eval_point(i));
        }
        zeroize_slice(&mut p_coeffs);

        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(&data[..32]);
        let expected_tag = compute_seed_tag4(&seed_arr);
        let tag_ok = expected_tag == data[32..36];
        zeroize_slice(&mut data);

        if !tag_ok {
            zeroize_slice(&mut seed_arr);
            return Err(CenturyBackupError::IntegrityCheckFailed);
        }
        for (_, y) in &mut readable {
            *y = 0;
        }
        return Ok(ZeroizingSeed::new(seed_arr));
    }

    for (_, y) in &mut readable {
        *y = 0;
    }
    Err(CenturyBackupError::UncorrectableDamage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn century_backup_roundtrips_plate_and_uri() {
        let seed = [0x5au8; 32];
        let plate = format_century_backup_plate(&seed);
        assert_eq!(plate.lines().count(), 11);
        let recovered = recover_century_backup(&plate).expect("clean plate recovers");
        assert_eq!(recovered.as_bytes(), &seed);

        let uri = encode_century_backup_uri(&seed);
        assert!(uri.starts_with(CENTURY_BACKUP_URI_PREFIX));
        let recovered_uri = recover_century_backup(&uri).expect("URI recovers");
        assert_eq!(recovered_uri.as_bytes(), &seed);
    }

    #[test]
    fn heals_up_to_8_destroyed_erasure_groups() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let code = encode_century_bytes(&seed);
        // Destroy 8 scattered groups across seed, tag, and parity (`???`):
        let erased_indices = [0usize, 5, 11, 19, 27, 31, 34, 41];
        let damaged: String = code
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if erased_indices.contains(&i) {
                    "???".to_owned()
                } else {
                    format!("{b:03}")
                }
            })
            .collect::<Vec<_>>()
            .join("-");

        let recovered = recover_century_backup(&damaged).expect("8 erasures must self-heal");
        assert_eq!(recovered.as_bytes(), &seed);

        // A 9th erasure exceeds `d_min - 1 = 8` and must be refused cleanly:
        let over_erased: String = code
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if erased_indices.contains(&i) || i == 43 {
                    "???".to_owned()
                } else {
                    format!("{b:03}")
                }
            })
            .collect::<Vec<_>>()
            .join("-");
        assert!(matches!(
            recover_century_backup(&over_erased),
            Err(CenturyBackupError::TooManyErasures { erasures: 9, .. })
        ));
    }

    #[test]
    fn locates_and_heals_4_unknown_silent_corruptions_and_mixed_damage() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(91) ^ 0xc3;
        }
        let mut corrupted = encode_century_bytes(&seed);
        // Silently corrupt 4 arbitrary unmarked positions (seed, checksum tag, and parity!):
        corrupted[2] ^= 0xff;
        corrupted[14] ^= 0x73;
        corrupted[33] ^= 0xaa;
        corrupted[40] ^= 0x19;
        let text = corrupted
            .iter()
            .map(|b| format!("{b:03}"))
            .collect::<Vec<_>>()
            .join(" ");
        let recovered = recover_century_backup(&text).expect("4 silent errors must self-heal");
        assert_eq!(recovered.as_bytes(), &seed);

        // Mixed damage: 4 erasures (`???`) + 2 silent errors (`2*2 + 4 == 8`):
        let mut mixed = encode_century_bytes(&seed);
        mixed[7] ^= 0x55;
        mixed[28] ^= 0xfe;
        let mixed_text: String = mixed
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if matches!(i, 1 | 16 | 32 | 42) {
                    "???".to_owned()
                } else {
                    format!("{b:03}")
                }
            })
            .collect::<Vec<_>>()
            .join("-");
        let recovered_mixed =
            recover_century_backup(&mixed_text).expect("2 errors + 4 erasures must self-heal");
        assert_eq!(recovered_mixed.as_bytes(), &seed);

        // 5 silent errors exceed unique decoding radius (`2*5 = 10 > 8`) and must NEVER return a wrong seed:
        corrupted[22] ^= 0x42;
        let too_corrupt = corrupted
            .iter()
            .map(|b| format!("{b:03}"))
            .collect::<Vec<_>>()
            .join("-");
        assert!(recover_century_backup(&too_corrupt).is_err());
    }
}
