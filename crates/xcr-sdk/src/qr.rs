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

//! Zero-Dependency **ISO/IEC 18004 QR Code Encoder** (`Versions 1..=40`, Byte Mode, ECC Level `L`).
//!
//! Renders standards-compliant scannable QR codes (up to `2,953` bytes, enough for a full
//! `xcr:address/private:<hex>?chips=...&inv=...&memo=...` payment URI with a hybrid stealth address,
//! and `xcr://claim#...` bearer cash vouchers) as both **crisp SVG vector graphics** and **compact Unicode half-block
//! terminal strings (`▀▄█`)** in 100% safe `#![forbid(unsafe_code)]` `std` Rust.

use core::fmt;

/// Maximum byte payload encodable by Version 40-L in Byte Mode (`2,953` bytes).
pub const MAX_QR_PAYLOAD_BYTES: usize = 2_953;
/// Highest QR version this encoder produces.
pub const MAX_QR_VERSION: u8 = 40;

/// Errors returned when encoding an oversized QR payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QrError {
    PayloadTooLarge { len: usize, max: usize },
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { len, max } => {
                write!(f, "QR payload length {len} bytes exceeds {max}-byte limit")
            }
        }
    }
}

/// ISO/IEC 18004 Table 7 & Table 9 specification entry for Error Correction Level `L`.
#[derive(Clone, Copy)]
struct VersionSpec {
    version: u8,
    total_codewords: usize,
    ec_per_block: usize,
    blocks_g1: usize,
    data_cw_g1: usize,
    blocks_g2: usize,
    data_cw_g2: usize,
    align_coords: [usize; 7],
    align_count: usize,
}

impl VersionSpec {
    fn align_coords(&self) -> &[usize] {
        &self.align_coords[..self.align_count]
    }

    const fn total_data_codewords(&self) -> usize {
        self.blocks_g1 * self.data_cw_g1 + self.blocks_g2 * self.data_cw_g2
    }

    const fn byte_mode_capacity(&self) -> usize {
        let header_bits = if self.version <= 9 { 4 + 8 } else { 4 + 16 };
        (self.total_data_codewords() * 8 - header_bits) / 8
    }
}

/// ISO/IEC 18004 Table 9, error correction level `L`: EC codewords per block, versions 1..=40.
const EC_PER_BLOCK_L: [u8; 40] = [
    7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30,
    26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
];
/// ISO/IEC 18004 Table 9, error correction level `L`: number of EC blocks, versions 1..=40.
const NUM_BLOCKS_L: [u8; 40] = [
    1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14,
    15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
];

/// Modules available for data and EC codewords (including remainder bits) in `version`: the
/// symbol area minus finder, separator, timing, alignment, format and version patterns.
const fn raw_data_modules(version: usize) -> usize {
    let mut result = (16 * version + 128) * version + 64;
    if version >= 2 {
        let num_align = version / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if version >= 7 {
            result -= 36;
        }
    }
    result
}

/// ISO/IEC 18004 Annex E alignment pattern centre coordinates for `version`.
const fn alignment_positions(version: usize) -> ([usize; 7], usize) {
    let mut out = [0usize; 7];
    if version == 1 {
        return (out, 0);
    }
    let num_align = version / 7 + 2;
    let size = 17 + 4 * version;
    let step = if version == 32 {
        26
    } else {
        (version * 4 + num_align * 2 + 1) / (num_align * 2 - 2) * 2
    };
    out[0] = 6;
    let mut i = num_align - 1;
    let mut pos = size - 7;
    while i >= 1 {
        out[i] = pos;
        if i > 1 {
            pos -= step;
        }
        i -= 1;
    }
    (out, num_align)
}

const fn version_spec(version: usize) -> VersionSpec {
    let total_codewords = raw_data_modules(version) / 8;
    let ec_per_block = EC_PER_BLOCK_L[version - 1] as usize;
    let blocks = NUM_BLOCKS_L[version - 1] as usize;
    let long_blocks = total_codewords % blocks;
    let short_block_len = total_codewords / blocks;
    let (align_coords, align_count) = alignment_positions(version);
    VersionSpec {
        version: version as u8,
        total_codewords,
        ec_per_block,
        blocks_g1: blocks - long_blocks,
        data_cw_g1: short_block_len - ec_per_block,
        blocks_g2: long_blocks,
        data_cw_g2: if long_blocks > 0 {
            short_block_len + 1 - ec_per_block
        } else {
            0
        },
        align_coords,
        align_count,
    }
}

/// Every version 1..=40 at error correction level `L`, derived from the ISO/IEC 18004 tables.
const VERSION_SPECS_L: [VersionSpec; 40] = {
    let mut table = [version_spec(1); 40];
    let mut v = 2;
    while v <= 40 {
        table[v - 1] = version_spec(v);
        v += 1;
    }
    table
};

/// Encoded ISO/IEC 18004 QR Code matrix (`size x size` dark/light modules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    version: u8,
    size: usize,
    mask: u8,
    modules: Vec<bool>,
}

impl QrCode {
    /// Encodes arbitrary bytes (up to `2,953` bytes) into the smallest fitting ISO/IEC 18004 QR code.
    pub fn encode_bytes(data: &[u8]) -> Result<Self, QrError> {
        let spec = VERSION_SPECS_L
            .iter()
            .find(|s| data.len() <= s.byte_mode_capacity())
            .ok_or(QrError::PayloadTooLarge {
                len: data.len(),
                max: MAX_QR_PAYLOAD_BYTES,
            })?;

        let data_cw = build_byte_mode_data_codewords(data, spec);
        let all_cw = interleave_with_reed_solomon(&data_cw, spec);
        debug_assert_eq!(all_cw.len(), spec.total_codewords);

        let size = 17 + 4 * (spec.version as usize);
        let mut base_modules = vec![false; size * size];
        let mut is_function = vec![false; size * size];

        draw_function_patterns(spec, size, &mut base_modules, &mut is_function);
        draw_codewords(&all_cw, size, &mut base_modules, &is_function);

        let mut best_mask = 0u8;
        let mut best_penalty = u32::MAX;
        let mut best_modules = vec![false; size * size];
        let mut candidate = vec![false; size * size];

        for mask in 0..8u8 {
            candidate.copy_from_slice(&base_modules);
            apply_mask(mask, size, &mut candidate, &is_function);
            draw_format_bits(mask, size, &mut candidate);
            let pen = compute_penalty_score(size, &candidate);
            if mask == 0 || pen < best_penalty {
                best_penalty = pen;
                best_mask = mask;
                best_modules.copy_from_slice(&candidate);
            }
        }

        Ok(Self {
            version: spec.version,
            size,
            mask: best_mask,
            modules: best_modules,
        })
    }

    /// Encodes a UTF-8 string (such as an `xcr:` payment request or `xcr://claim#` voucher URI).
    pub fn encode_str(text: &str) -> Result<Self, QrError> {
        Self::encode_bytes(text.as_bytes())
    }

    #[inline]
    pub const fn version(&self) -> u8 {
        self.version
    }

    #[inline]
    pub const fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub const fn mask(&self) -> u8 {
        self.mask
    }

    #[inline]
    pub fn is_dark(&self, row: usize, col: usize) -> bool {
        row < self.size && col < self.size && self.modules[row * self.size + col]
    }

    /// Renders a self-contained, crisp SVG string with a 4-module ISO quiet zone.
    pub fn to_svg(&self, quiet_zone: usize) -> String {
        use std::fmt::Write as _;
        let total = self.size + 2 * quiet_zone;
        let mut svg = String::with_capacity(192 + self.size * self.size * 8);
        let _ = write!(
            svg,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><path d=""##
        );
        for r in 0..self.size {
            let row_offset = r * self.size;
            let y = r + quiet_zone;
            for c in 0..self.size {
                if self.modules[row_offset + c] {
                    let x = c + quiet_zone;
                    let _ = write!(svg, "M{x},{y}h1v1h-1z");
                }
            }
        }
        svg.push_str(r##"" fill="#0b1105"/></svg>"##);
        svg
    }

    /// Renders a compact, scannable terminal QR code using Unicode half-block characters (`▀▄█ `),
    /// packing two vertical QR rows per terminal line so aspect ratio stays 1:1 on monospace fonts.
    pub fn to_terminal_unicode(&self) -> String {
        let qz = 2isize;
        let n = self.size as isize;
        let cols = (self.size + 4) * 3 + 1;
        let rows = (self.size + 5) / 2;
        let mut out = String::with_capacity(rows * cols);
        let mut r = -qz;
        while r < n + qz {
            for c in (-qz)..(n + qz) {
                let top_dark =
                    r >= 0 && r < n && c >= 0 && c < n && self.is_dark(r as usize, c as usize);
                let bot_dark = (r + 1) >= 0
                    && (r + 1) < n
                    && c >= 0
                    && c < n
                    && self.is_dark((r + 1) as usize, c as usize);
                // Invert onto light background (`█` = light quiet zone, ` ` = dark module) so dark
                // terminal themes provide a bright white quiet-zone border for phone cameras!
                let ch = match (top_dark, bot_dark) {
                    (false, false) => '█',
                    (false, true) => '▀',
                    (true, false) => '▄',
                    (true, true) => ' ',
                };
                out.push(ch);
            }
            out.push('\n');
            r += 2;
        }
        out
    }
}

fn push_bits(buf: &mut Vec<bool>, val: u32, count: usize) {
    for i in (0..count).rev() {
        buf.push(((val >> i) & 1) != 0);
    }
}

fn build_byte_mode_data_codewords(data: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let cap_bits = spec.total_data_codewords() * 8;
    let mut bits = Vec::with_capacity(cap_bits);
    // Byte mode indicator `0100`:
    push_bits(&mut bits, 0b0100, 4);
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, data.len() as u32, count_bits);
    for &b in data {
        push_bits(&mut bits, b as u32, 8);
    }
    // Up to 4 zero terminator bits:
    let term = (cap_bits - bits.len()).min(4);
    bits.extend(std::iter::repeat_n(false, term));
    let rem_pad = (8 - (bits.len() % 8)) % 8;
    bits.extend(std::iter::repeat_n(false, rem_pad));
    let mut out = Vec::with_capacity(spec.total_data_codewords());
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | (bit as u8);
        }
        out.push(byte);
    }
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while out.len() < spec.total_data_codewords() {
        out.push(pad_bytes[pad_idx & 1]);
        pad_idx += 1;
    }
    out
}

/// Multiplies `a` and `b` in `GF(256)` modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    prod
}

/// Computes the monic Reed-Solomon generator polynomial coefficients `g[0..degree]`
/// (excluding the leading `1 * x^degree` term, ordered from `x^(degree-1)` down to `x^0`).
fn rs_divisor_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf256_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf256_mul(root, 0x02);
    }
    poly
}

fn rs_compute_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; divisor.len()];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        *rem.last_mut().unwrap() = 0;
        for (r, &d) in rem.iter_mut().zip(divisor.iter()) {
            *r ^= gf256_mul(d, factor);
        }
    }
    rem
}

fn interleave_with_reed_solomon(data_cw: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let divisor = rs_divisor_poly(spec.ec_per_block);
    let total_blocks = spec.blocks_g1 + spec.blocks_g2;
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);

    let mut offset = 0usize;
    for i in 0..total_blocks {
        let len = if i < spec.blocks_g1 {
            spec.data_cw_g1
        } else {
            spec.data_cw_g2
        };
        let slice = &data_cw[offset..offset + len];
        offset += len;
        ec_blocks.push(rs_compute_remainder(slice, &divisor));
        data_blocks.push(slice);
    }

    let max_data_len = spec.data_cw_g1.max(spec.data_cw_g2);
    let mut result = Vec::with_capacity(spec.total_codewords);
    for col in 0..max_data_len {
        for blk in &data_blocks {
            if col < blk.len() {
                result.push(blk[col]);
            }
        }
    }
    for col in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            result.push(ec[col]);
        }
    }
    result
}

fn set_func(
    row: usize,
    col: usize,
    dark: bool,
    size: usize,
    modules: &mut [bool],
    is_func: &mut [bool],
) {
    let idx = row * size + col;
    modules[idx] = dark;
    is_func[idx] = true;
}

fn draw_finder_with_sep(
    center_r: isize,
    center_c: isize,
    size: usize,
    modules: &mut [bool],
    is_func: &mut [bool],
) {
    for dr in -4..=4isize {
        for dc in -4..=4isize {
            let r = center_r + dr;
            let c = center_c + dc;
            if r >= 0 && r < size as isize && c >= 0 && c < size as isize {
                let dist = dr.unsigned_abs().max(dc.unsigned_abs());
                let dark = dist != 2 && dist != 4;
                set_func(r as usize, c as usize, dark, size, modules, is_func);
            }
        }
    }
}

fn draw_alignment_pattern(
    center_r: usize,
    center_c: usize,
    size: usize,
    modules: &mut [bool],
    is_func: &mut [bool],
) {
    for dr in -2..=2isize {
        for dc in -2..=2isize {
            let dist = dr.unsigned_abs().max(dc.unsigned_abs());
            let r = (center_r as isize + dr) as usize;
            let c = (center_c as isize + dc) as usize;
            set_func(r, c, dist != 1, size, modules, is_func);
        }
    }
}

/// Computes the 15-bit BCH `(15, 5)` Format Information word for EC Level `L` (`0b01`) and `mask`.
pub(crate) fn format_info_bits_level_l(mask: u8) -> u16 {
    let data = (0b01u16 << 3) | ((mask & 7) as u16);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if ((rem >> (i + 10)) & 1) != 0 {
            rem ^= 0x537u16 << i;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

/// Computes the 18-bit BCH `(18, 6)` Version Information word for `version >= 7`.
pub(crate) fn version_info_bits(version: u8) -> u32 {
    let data = version as u32;
    let mut rem = data << 12;
    for i in (0..6).rev() {
        if ((rem >> (i + 12)) & 1) != 0 {
            rem ^= 0x1F25u32 << i;
        }
    }
    (data << 12) | rem
}

fn draw_format_bits(mask: u8, size: usize, modules: &mut [bool]) {
    let bits = format_info_bits_level_l(mask);
    let bit = |idx: usize| -> bool { ((bits >> idx) & 1) != 0 };

    // Copy 1: around top-left finder (MSB = bit 14 at `(8, 0)`, LSB = bit 0 at `(0, 8)`):
    let tl_coords: [(usize, usize); 15] = [
        (0, 8),
        (1, 8),
        (2, 8),
        (3, 8),
        (4, 8),
        (5, 8),
        (7, 8),
        (8, 8),
        (8, 7),
        (8, 5),
        (8, 4),
        (8, 3),
        (8, 2),
        (8, 1),
        (8, 0),
    ];
    for (idx, &(r, c)) in tl_coords.iter().enumerate() {
        modules[r * size + c] = bit(idx);
    }

    // Copy 2: top-right (`bits 0..=7`) and bottom-left (`bits 8..=14`):
    for idx in 0..8 {
        let c = size - 1 - idx;
        modules[8 * size + c] = bit(idx);
    }
    for idx in 8..15 {
        let r = size - 15 + idx;
        modules[r * size + 8] = bit(idx);
    }
    // Always-dark module at `(size - 8, 8)`:
    modules[(size - 8) * size + 8] = true;
}

fn draw_function_patterns(
    spec: &VersionSpec,
    size: usize,
    modules: &mut [bool],
    is_func: &mut [bool],
) {
    // Timing patterns along row 6 and col 6:
    for i in 0..size {
        let dark = i.is_multiple_of(2);
        set_func(6, i, dark, size, modules, is_func);
        set_func(i, 6, dark, size, modules, is_func);
    }

    // Three 7x7 finder patterns + 1-module white separators:
    draw_finder_with_sep(3, 3, size, modules, is_func);
    draw_finder_with_sep(3, size as isize - 4, size, modules, is_func);
    draw_finder_with_sep(size as isize - 4, 3, size, modules, is_func);

    // Alignment patterns (excluding the 3 finder corners):
    let coords = spec.align_coords();
    let k = coords.len();
    for (ri, &r) in coords.iter().enumerate() {
        for (ci, &c) in coords.iter().enumerate() {
            let is_finder_corner =
                (ri == 0 && ci == 0) || (ri == 0 && ci + 1 == k) || (ri + 1 == k && ci == 0);
            if !is_finder_corner {
                draw_alignment_pattern(r, c, size, modules, is_func);
            }
        }
    }

    // Reserve Format Information + Dark Module positions:
    for i in 0..9 {
        if i != 6 {
            set_func(8, i, false, size, modules, is_func);
            set_func(i, 8, false, size, modules, is_func);
        }
    }
    for i in 0..8 {
        set_func(8, size - 1 - i, false, size, modules, is_func);
        set_func(size - 1 - i, 8, false, size, modules, is_func);
    }
    set_func(size - 8, 8, true, size, modules, is_func);

    // Version Information blocks for Version >= 7:
    if spec.version >= 7 {
        let vbits = version_info_bits(spec.version);
        for i in 0..18usize {
            let dark = ((vbits >> i) & 1) != 0;
            let a = i / 3;
            let b = (i % 3) + (size - 11);
            set_func(b, a, dark, size, modules, is_func);
            set_func(a, b, dark, size, modules, is_func);
        }
    }
}

fn draw_codewords(codewords: &[u8], size: usize, modules: &mut [bool], is_func: &[bool]) {
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = size as isize - 1;
    let mut upward = true;

    while right >= 1 {
        if right == 6 {
            right = 5; // Skip vertical timing column 6
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            for dx in 0..2isize {
                let c = (right - dx) as usize;
                let pos = r * size + c;
                if !is_func[pos] {
                    let dark = if bit_idx < total_bits {
                        ((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    modules[pos] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

#[inline]
fn mask_bit(mask: u8, r: usize, c: usize) -> bool {
    match mask {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => ((r / 2) + (c / 3)).is_multiple_of(2),
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        _ => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
    }
}

fn apply_mask(mask: u8, size: usize, modules: &mut [bool], is_func: &[bool]) {
    for r in 0..size {
        for c in 0..size {
            let idx = r * size + c;
            if !is_func[idx] && mask_bit(mask, r, c) {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn compute_penalty_score(size: usize, modules: &[bool]) -> u32 {
    let mut penalty = 0u32;

    // Rule 1: runs of >= 5 identical modules in rows and columns:
    for r in 0..size {
        let mut run_color = modules[r * size];
        let mut run_len = 1usize;
        for c in 1..size {
            let cur = modules[r * size + c];
            if cur == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len as u32 - 5);
                }
                run_color = cur;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len as u32 - 5);
        }
    }
    for c in 0..size {
        let mut run_color = modules[c];
        let mut run_len = 1usize;
        for r in 1..size {
            let cur = modules[r * size + c];
            if cur == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len as u32 - 5);
                }
                run_color = cur;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len as u32 - 5);
        }
    }

    // Rule 2: 2x2 solid-color blocks:
    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                penalty += 3;
            }
        }
    }

    // Rule 4: dark/light balance deviation from 50%:
    let dark_count = modules.iter().filter(|&&b| b).count() as u32;
    let total = (size * size) as u32;
    let k = (dark_count.abs_diff(total - dark_count) * 10) / total;
    penalty += k * 10;

    penalty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_18004_tables_and_bch_vectors_are_exact() {
        // Verify Version 7 BCH Annex D Table D.1 (`0x07C94`):
        assert_eq!(version_info_bits(7), 0x07C94);
        assert_eq!(version_info_bits(10), 0x0A4D3);

        // Verify every Version 1..=10 has exact `free_modules / 8 == total_codewords`:
        for spec in &VERSION_SPECS_L {
            let size = 17 + 4 * (spec.version as usize);
            let mut mods = vec![false; size * size];
            let mut is_func = vec![false; size * size];
            draw_function_patterns(spec, size, &mut mods, &mut is_func);
            let free_bits = is_func.iter().filter(|&&f| !f).count();
            assert_eq!(
                free_bits / 8,
                spec.total_codewords,
                "version {} free bits mismatch",
                spec.version
            );
        }
    }

    #[test]
    fn qr_roundtrip_unmasks_and_passes_reed_solomon_zero_syndrome() {
        let uri = "xcr:address/private:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef?chips=495&inv=POS-108&memo=Flat+White";
        let qr = QrCode::encode_str(uri).expect("fits in Version 8-10 QR");
        assert!(qr.version() >= 8 && qr.version() <= 10);

        // Reconstruct function mask, unmask `qr.modules`, extract codewords, and verify zero RS syndrome + payload!
        let spec = &VERSION_SPECS_L[qr.version() as usize - 1];
        let size = qr.size();
        let mut dummy = vec![false; size * size];
        let mut is_func = vec![false; size * size];
        draw_function_patterns(spec, size, &mut dummy, &mut is_func);

        let mut unmasked = qr.modules.clone();
        apply_mask(qr.mask(), size, &mut unmasked, &is_func);

        let mut extracted_bits = Vec::new();
        let mut right = size as isize - 1;
        let mut upward = true;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for step in 0..size {
                let r = if upward { size - 1 - step } else { step };
                for dx in 0..2isize {
                    let c = (right - dx) as usize;
                    if !is_func[r * size + c] {
                        extracted_bits.push(unmasked[r * size + c]);
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }
        let mut cw = Vec::with_capacity(spec.total_codewords);
        for chunk in extracted_bits
            .as_chunks::<8>()
            .0
            .iter()
            .take(spec.total_codewords)
        {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | (bit as u8);
            }
            cw.push(b);
        }
        // De-interleave first block and verify RS remainder == 0:
        let total_blocks = spec.blocks_g1 + spec.blocks_g2;
        let mut blk0 = Vec::new();
        for col in 0..spec.data_cw_g1 {
            blk0.push(cw[col * total_blocks]);
        }
        let ec_start = spec.total_data_codewords();
        for col in 0..spec.ec_per_block {
            blk0.push(cw[ec_start + col * total_blocks]);
        }
        // Evaluate polynomial at roots `2^0 .. 2^(ec_per_block - 1)`:
        let mut root = 1u8;
        for _ in 0..spec.ec_per_block {
            let mut eval = 0u8;
            for &coef in &blk0 {
                eval = gf256_mul(eval, root) ^ coef;
            }
            assert_eq!(eval, 0, "non-zero Reed-Solomon syndrome");
            root = gf256_mul(root, 0x02);
        }

        // Reassemble all data codewords and verify exact UTF-8 URI recovery:
        let max_d = spec.data_cw_g1.max(spec.data_cw_g2);
        let mut blocks_recovered: Vec<Vec<u8>> = (0..total_blocks).map(|_| Vec::new()).collect();
        let mut idx = 0usize;
        for col in 0..max_d {
            for (bi, bvec) in blocks_recovered.iter_mut().enumerate() {
                let limit = if bi < spec.blocks_g1 {
                    spec.data_cw_g1
                } else {
                    spec.data_cw_g2
                };
                if col < limit {
                    bvec.push(cw[idx]);
                    idx += 1;
                }
            }
        }
        let flat: Vec<u8> = blocks_recovered.into_iter().flatten().collect();
        let mut dbits = Vec::new();
        for b in flat {
            for shift in (0..8).rev() {
                dbits.push(((b >> shift) & 1) != 0);
            }
        }
        let count_bits = if spec.version <= 9 { 8 } else { 16 };
        let mut len = 0usize;
        for &bit in &dbits[4..4 + count_bits] {
            len = (len << 1) | (bit as usize);
        }
        assert_eq!(len, uri.len());
        let mut msg = Vec::with_capacity(len);
        for chunk in dbits[4 + count_bits..4 + count_bits + len * 8]
            .as_chunks::<8>()
            .0
        {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | (bit as u8);
            }
            msg.push(b);
        }
        assert_eq!(String::from_utf8(msg).unwrap(), uri);

        let svg = qr.to_svg(4);
        assert!(svg.starts_with("<svg ") && svg.contains("<path d=\"M"));
        let term = qr.to_terminal_unicode();
        assert!(term.contains('▀') || term.contains('▄'));
    }

    /// Decodes `qr` back to its payload the way a scanner would (rebuild the function pattern,
    /// unmask, read the zig-zag bit stream, de-interleave), asserting that **every** Reed-Solomon
    /// block has a zero syndrome.
    fn decode_payload(qr: &QrCode) -> Vec<u8> {
        let spec = &VERSION_SPECS_L[qr.version() as usize - 1];
        let size = qr.size();
        let mut dummy = vec![false; size * size];
        let mut is_func = vec![false; size * size];
        draw_function_patterns(spec, size, &mut dummy, &mut is_func);
        let mut unmasked = qr.modules.clone();
        apply_mask(qr.mask(), size, &mut unmasked, &is_func);

        let mut bits = Vec::new();
        let mut right = size as isize - 1;
        let mut upward = true;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for step in 0..size {
                let r = if upward { size - 1 - step } else { step };
                for dx in 0..2isize {
                    let c = (right - dx) as usize;
                    if !is_func[r * size + c] {
                        bits.push(unmasked[r * size + c]);
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }
        let cw: Vec<u8> = bits
            .as_chunks::<8>()
            .0
            .iter()
            .take(spec.total_codewords)
            .map(|ch| ch.iter().fold(0u8, |b, &bit| (b << 1) | bit as u8))
            .collect();
        assert_eq!(cw.len(), spec.total_codewords);

        let total_blocks = spec.blocks_g1 + spec.blocks_g2;
        let block_len = |b: usize| {
            if b < spec.blocks_g1 {
                spec.data_cw_g1
            } else {
                spec.data_cw_g2
            }
        };
        let mut data_blocks: Vec<Vec<u8>> = vec![Vec::new(); total_blocks];
        let mut idx = 0;
        for col in 0..spec.data_cw_g1.max(spec.data_cw_g2) {
            for (b, blk) in data_blocks.iter_mut().enumerate() {
                if col < block_len(b) {
                    blk.push(cw[idx]);
                    idx += 1;
                }
            }
        }
        assert_eq!(idx, spec.total_data_codewords());
        let mut ec_blocks: Vec<Vec<u8>> = vec![Vec::new(); total_blocks];
        for _ in 0..spec.ec_per_block {
            for blk in &mut ec_blocks {
                blk.push(cw[idx]);
                idx += 1;
            }
        }
        for (b, (data, ec)) in data_blocks.iter().zip(&ec_blocks).enumerate() {
            let mut root = 1u8;
            for _ in 0..spec.ec_per_block {
                let eval = data
                    .iter()
                    .chain(ec)
                    .fold(0u8, |acc, &coef| gf256_mul(acc, root) ^ coef);
                assert_eq!(
                    eval, 0,
                    "version {} block {b}: non-zero syndrome",
                    spec.version
                );
                root = gf256_mul(root, 0x02);
            }
        }

        let flat: Vec<bool> = data_blocks
            .concat()
            .iter()
            .flat_map(|b| (0..8).rev().map(move |s| (b >> s) & 1 == 1))
            .collect();
        assert_eq!(
            &flat[..4],
            &[false, true, false, false],
            "byte mode indicator"
        );
        let count_bits = if spec.version <= 9 { 8 } else { 16 };
        let len = flat[4..4 + count_bits]
            .iter()
            .fold(0usize, |n, &bit| (n << 1) | bit as usize);
        flat[4 + count_bits..4 + count_bits + len * 8]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|ch| ch.iter().fold(0u8, |b, &bit| (b << 1) | bit as u8))
            .collect()
    }

    #[test]
    fn computed_tables_match_iso_18004_and_the_original_v1_to_v10_table() {
        // (version, total codewords, EC per block, g1 blocks, g1 data, g2 blocks, g2 data, align):
        // the hand-written table this encoder shipped with before versions 11-40 were added.
        #[allow(clippy::type_complexity)]
        let original: [(u8, usize, usize, usize, usize, usize, usize, &[usize]); 10] = [
            (1, 26, 7, 1, 19, 0, 0, &[]),
            (2, 44, 10, 1, 34, 0, 0, &[6, 18]),
            (3, 70, 15, 1, 55, 0, 0, &[6, 22]),
            (4, 100, 20, 1, 80, 0, 0, &[6, 26]),
            (5, 134, 26, 1, 108, 0, 0, &[6, 30]),
            (6, 172, 18, 2, 68, 0, 0, &[6, 34]),
            (7, 196, 20, 2, 78, 0, 0, &[6, 22, 38]),
            (8, 242, 24, 2, 97, 0, 0, &[6, 24, 42]),
            (9, 292, 30, 2, 116, 0, 0, &[6, 26, 46]),
            (10, 346, 18, 2, 68, 2, 69, &[6, 28, 50]),
        ];
        for (v, total, ec, b1, d1, b2, d2, align) in original {
            let s = &VERSION_SPECS_L[v as usize - 1];
            assert_eq!(
                (
                    s.version,
                    s.total_codewords,
                    s.ec_per_block,
                    s.blocks_g1,
                    s.data_cw_g1
                ),
                (v, total, ec, b1, d1)
            );
            assert_eq!((s.blocks_g2, s.data_cw_g2), (b2, d2), "version {v}");
            assert_eq!(s.align_coords(), align, "version {v}");
        }

        // ISO/IEC 18004 Table 7: byte-mode capacity at level L.
        for (v, cap) in [
            (1, 17),
            (5, 106),
            (10, 271),
            (11, 321),
            (15, 520),
            (20, 858),
            (25, 1_273),
            (30, 1_732),
            (35, 2_303),
            (40, 2_953),
        ] {
            assert_eq!(
                VERSION_SPECS_L[v - 1].byte_mode_capacity(),
                cap,
                "version {v}"
            );
        }
        assert_eq!(
            VERSION_SPECS_L[39].byte_mode_capacity(),
            MAX_QR_PAYLOAD_BYTES
        );

        // ISO/IEC 18004 Annex E: alignment pattern positions.
        for (v, want) in [
            (14, &[6, 26, 46, 66][..]),
            (21, &[6, 28, 50, 72, 94][..]),
            // Version 23: jsQR 1.4.0 has 74 in place of 78 here and so can't read version 23
            // codes; ISO/IEC 18004 Annex E (and even spacing) give 78.
            (23, &[6, 30, 54, 78, 102][..]),
            (32, &[6, 34, 60, 86, 112, 138][..]),
            (36, &[6, 24, 50, 76, 102, 128, 154][..]),
            (40, &[6, 30, 58, 86, 114, 142, 170][..]),
        ] {
            assert_eq!(VERSION_SPECS_L[v - 1].align_coords(), want, "version {v}");
        }

        // ISO/IEC 18004 Annex D, Table D.1: version information words.
        for (v, word) in [(11, 0x0BBF6), (21, 0x15683), (32, 0x209D5), (40, 0x28C69)] {
            assert_eq!(version_info_bits(v), word, "version {v}");
        }

        // Every version's codewords exactly fill its free modules (remainder bits aside).
        for spec in &VERSION_SPECS_L {
            let size = 17 + 4 * (spec.version as usize);
            let mut mods = vec![false; size * size];
            let mut is_func = vec![false; size * size];
            draw_function_patterns(spec, size, &mut mods, &mut is_func);
            let free = is_func.iter().filter(|&&f| !f).count();
            assert_eq!(
                free,
                raw_data_modules(spec.version as usize),
                "version {}",
                spec.version
            );
            assert_eq!(free / 8, spec.total_codewords, "version {}", spec.version);
            assert_eq!(
                spec.blocks_g1 * (spec.data_cw_g1 + spec.ec_per_block)
                    + spec.blocks_g2 * (spec.data_cw_g2 + spec.ec_per_block),
                spec.total_codewords,
                "version {}",
                spec.version
            );
        }
    }

    #[test]
    fn every_version_round_trips_a_payload_filled_to_capacity() {
        for spec in &VERSION_SPECS_L {
            let cap = spec.byte_mode_capacity();
            let payload: Vec<u8> = (0..cap)
                .map(|i| (i * 31 + spec.version as usize) as u8)
                .collect();
            let qr = QrCode::encode_bytes(&payload).unwrap();
            assert_eq!(
                qr.version(),
                spec.version,
                "capacity {cap} should need this version"
            );
            assert_eq!(qr.size(), 17 + 4 * spec.version as usize);
            assert_eq!(decode_payload(&qr), payload, "version {}", spec.version);
        }
        assert_eq!(
            QrCode::encode_bytes(&vec![0u8; MAX_QR_PAYLOAD_BYTES + 1]),
            Err(QrError::PayloadTooLarge {
                len: MAX_QR_PAYLOAD_BYTES + 1,
                max: MAX_QR_PAYLOAD_BYTES
            })
        );
    }
}
