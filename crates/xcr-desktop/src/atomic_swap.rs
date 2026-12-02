//! The cross-chain swap panel. The swap logic itself (secrets, HTLCs, offers) is shared with
//! the mobile app in [`xcr_cli::swaps`]; this file draws it, plus the desktop-only Bitcoin
//! P2WSH builder and funding check.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Color32, RichText};
use xcr_crypto::sha256;
use xcr_sdk::{Bolt11Invoice, build_bitcoin_p2wsh_htlc, hex_decode_array, hex_encode};
use xcr_types::Hash32;

pub use xcr_cli::swaps::{EXTERNAL_RAILS, HtlcView};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::ThemePalette;

pub type Bolt11ParseCache = Option<(String, Result<(Bolt11Invoice, String), String>)>;

pub struct AtomicSwapUiState {
    pub rail_idx: usize,
    pub post_xcr_str: String,
    pub post_ext_amount_str: String,
    pub post_timelock_mins: u64,
    pub bolt11_input: String,
    pub bolt11_cache: Bolt11ParseCache,
    pub bolt11_recipient_str: String,
    pub bolt11_xcr_str: String,
    pub manual_claim_escrow_hex: String,
    pub manual_claim_preimage_hex: String,
    pub btc_claim_pub33_hex: String,
    pub btc_refund_pub33_hex: String,
    pub generated_btc_p2wsh_addr: String,
    pub generated_btc_script_hex: String,
}

impl Default for AtomicSwapUiState {
    fn default() -> Self {
        Self {
            rail_idx: 0,
            post_xcr_str: String::from("25.00"),
            post_ext_amount_str: String::from("0.0025"),
            post_timelock_mins: 120,
            bolt11_input: String::new(),
            bolt11_cache: None,
            bolt11_recipient_str: String::new(),
            bolt11_xcr_str: String::from("10.00"),
            manual_claim_escrow_hex: String::new(),
            manual_claim_preimage_hex: String::new(),
            btc_claim_pub33_hex: String::new(),
            btc_refund_pub33_hex: String::new(),
            generated_btc_p2wsh_addr: String::new(),
            generated_btc_script_hex: String::new(),
        }
    }
}

#[inline]
fn hex_encode_bytes(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

/// secp256k1 generator `G` (`privkey = 1`) x-coordinate (`79be667e...16f81798`).
const SECP256K1_G_X: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

/// secp256k1 `2*G` (`privkey = 2`) x-coordinate (`c6047f94...5c709ee5`).
const SECP256K1_TWO_G_X: [u8; 32] = [
    0xc6, 0x04, 0x7f, 0x94, 0x41, 0xed, 0x7d, 0x6d, 0x30, 0x45, 0x40, 0x6e, 0x95, 0xc0, 0x7c, 0xd8,
    0x5c, 0x77, 0x8e, 0x4b, 0x8c, 0xef, 0x3c, 0xa7, 0xab, 0xac, 0x09, 0xb9, 0x5c, 0x70, 0x9e, 0xe5,
];

/// secp256k1 field prime `p = 2^256 - 2^32 - 977`.
const SECP256K1_FIELD_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

/// Validates a 33-byte SEC1 compressed Bitcoin public key (`02`/`03` + 32-byte x-coordinate),
/// explicitly rejecting empty strings, uncompressed keys, out-of-field coordinates, and the
/// well-known insecure test points `G` (`privkey = 1`) and `2*G` (`privkey = 2`).
pub fn validate_btc_compressed_pubkey_hex(hex_str: &str) -> Result<[u8; 33], &'static str> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() {
        return Err("Enter a 33-byte compressed Bitcoin public key (66 hex characters)");
    }
    let Some(pk) = hex_decode_array::<33>(trimmed) else {
        return Err("Compressed Bitcoin public key must be exactly 66 hex characters (33 bytes)");
    };
    if pk[0] != 0x02 && pk[0] != 0x03 {
        return Err("Compressed Bitcoin public key must start with 02 or 03");
    }
    let x: [u8; 32] = pk[1..].try_into().expect("32-byte x-coordinate");
    if x == [0u8; 32] || x >= SECP256K1_FIELD_P {
        return Err("Compressed Bitcoin public key x-coordinate is out of secp256k1 field range");
    }
    if x == SECP256K1_G_X || x == SECP256K1_TWO_G_X {
        return Err(
            "Refusing insecure well-known test public key (G or 2*G) — enter your real Bitcoin public key",
        );
    }
    Ok(pk)
}

/// Stateless HTTPS Esplora UTXO check (`mempool.space`) for a generated Bitcoin `bc1q...` / `tb1q...`
/// SegWit `P2WSH` HTLC address (`CREATE_NO_WINDOW` — zero background daemon bloat).
pub fn probe_bitcoin_p2wsh_utxo(address: &str) -> Result<String, String> {
    let clean = address.trim();
    let api_url = if clean.starts_with("tb1q") {
        format!("https://mempool.space/testnet/api/address/{clean}/utxo")
    } else if clean.starts_with("bc1q") {
        format!("https://mempool.space/api/address/{clean}/utxo")
    } else {
        return Err(String::from(
            "Enter a valid bc1q... or tb1q... SegWit P2WSH address",
        ));
    };

    let mut cmd = Command::new("curl");
    cmd.args(["-fsSL", "--max-time", "8", &api_url]);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| format!("curl error: {e}"))?;
    if !out.status.success() {
        return Err(String::from("Esplora endpoint unreachable"));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    if body.trim() == "[]" {
        Ok(format!("0 funded UTXOs on {clean} (awaiting BTC deposit)"))
    } else {
        let count = body.matches("\"txid\"").count();
        Ok(format!("Detected {count} funded BTC UTXO(s) on {clean}!"))
    }
}

pub fn render_atomic_swap_subtab(ui: &mut egui::Ui, cx: &Cx, sw_ui: &mut AtomicSwapUiState) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    swap_steps(ui, cx);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_atomic_post_card(&mut cols[0], snap, sw_ui, cmd_tx, pal, now_unix);
            render_atomic_board_card(&mut cols[1], snap, sw_ui, cmd_tx, pal, now_unix);
        });
    } else {
        render_atomic_post_card(ui, snap, sw_ui, cmd_tx, pal, now_unix);
        render_atomic_board_card(ui, snap, sw_ui, cmd_tx, pal, now_unix);
    }

    let _ = sha256;
}

fn render_atomic_post_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    sw_ui: &mut AtomicSwapUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    now_unix: u64,
) {
    let sw = &snap.atomic_swaps;
    kit::card(
        ui,
        &kit::theme(pal),
        "Offer a swap with another coin",
        |ui| {
            ui.label(
            RichText::new(
                "Zero wrapped tokens or bridges. Persists a crash-safe SHA-256 HTLC secret on disk before broadcasting your signed `xcroffer1_` intent.",
            )
            .small()
            .color(pal.muted),
        );
            ui.add_space(6.0);

            let cur_rail = EXTERNAL_RAILS[sw_ui.rail_idx.min(EXTERNAL_RAILS.len() - 1)];
            egui::ComboBox::from_id_salt("atomic_rail_combo")
                .width(ui.available_width())
                .selected_text(format!("{} — {}", cur_rail.0, cur_rail.1))
                .show_ui(ui, |ui| {
                    for (idx, (code, desc)) in EXTERNAL_RAILS.iter().enumerate() {
                        ui.selectable_value(&mut sw_ui.rail_idx, idx, format!("{code} — {desc}"));
                    }
                });

            ui.add_space(4.0);
            ui.columns(2, |cols| {
                cols[0].label("XCR Size:");
                cols[0].add(
                    egui::TextEdit::singleline(&mut sw_ui.post_xcr_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[1].label(format!("For {} Amount:", cur_rail.0));
                cols[1].add(
                    egui::TextEdit::singleline(&mut sw_ui.post_ext_amount_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("HTLC Timelock:");
                ui.add(
                    egui::DragValue::new(&mut sw_ui.post_timelock_mins)
                        .range(15..=2_880)
                        .suffix(" mins"),
                );
            });
            ui.add_space(4.0);
            if ui
                .add_sized(
                    [ui.available_width(), 36.0],
                    egui::Button::new(
                        RichText::new("Publish Signed Offer")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn),
                )
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're posting a swap offer",
                        "Post offer",
                        UserCommand::PostCrossChainOffer {
                            counter_asset: cur_rail.0.to_owned(),
                            counter_amount: sw_ui.post_ext_amount_str.trim().to_owned(),
                            xcr_amount_str: sw_ui.post_xcr_str.clone(),
                            timelock_secs: sw_ui.post_timelock_mins * 60,
                        },
                    )
                    .hero(format!("{} XCR", sw_ui.post_xcr_str.trim()))
                    .line("You give", format!("{} XCR", sw_ui.post_xcr_str.trim()))
                    .line(
                        "You get",
                        format!("{} {}", sw_ui.post_ext_amount_str.trim(), cur_rail.0),
                    )
                    .line("Time limit", format!("{} min", sw_ui.post_timelock_mins))
                    .warn(
                        "Anyone can take this offer. Make sure the price is right before posting.",
                    ),
                );
            }

            ui.add_space(8.0);
            ui.separator();
            ui.label(
                RichText::new("Lightning BOLT-11 Submarine Swap (`lnbc...` <-> `XCR`)")
                    .strong()
                    .color(pal.gold),
            );
            ui.add(
                egui::TextEdit::singleline(&mut sw_ui.bolt11_input)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text(
                        "Paste lnbc... / lntb... invoice to verify & extract SHA-256 payment_hash",
                    )
                    .desired_width(ui.available_width() - 16.0),
            );
            let trimmed_bolt11 = sw_ui.bolt11_input.trim();
            if !trimmed_bolt11.is_empty() {
                if sw_ui
                    .bolt11_cache
                    .as_ref()
                    .is_none_or(|(cached_in, _)| cached_in != trimmed_bolt11)
                {
                    let parsed = Bolt11Invoice::parse(trimmed_bolt11)
                        .map(|inv| {
                            let short_hl = inv.payment_hash.to_hex()[..18].to_owned();
                            (inv, short_hl)
                        })
                        .map_err(|e| e.to_string());
                    sw_ui.bolt11_cache = Some((trimmed_bolt11.to_owned(), parsed));
                }
                let AtomicSwapUiState {
                    bolt11_cache,
                    bolt11_recipient_str,
                    bolt11_xcr_str,
                    ..
                } = sw_ui;
                if let Some((_, res)) = bolt11_cache.as_ref() {
                    match res {
                        Ok((inv, short_hl)) => {
                            let sats_txt = inv
                                .amount_msat
                                .map(|m| format!("{} sats", m / 1_000))
                                .unwrap_or_else(|| String::from("any-amount"));
                            ui.label(
                                RichText::new(format!(
                                    "Valid {} invoice ({sats_txt}) · hashlock: {short_hl}...",
                                    inv.network,
                                ))
                                .small()
                                .monospace()
                                .color(pal.green),
                            );
                            ui.columns(2, |cols| {
                                cols[0].label("Recipient:");
                                cols[0].add(
                                    egui::TextEdit::singleline(bolt11_recipient_str)
                                        .hint_text("@peer.xcr or xcr1_...")
                                        .desired_width(f32::INFINITY),
                                );
                                cols[1].label("XCR Amount:");
                                cols[1].add(
                                    egui::TextEdit::singleline(bolt11_xcr_str)
                                        .desired_width(f32::INFINITY),
                                );
                            });
                            ui.add_space(4.0);
                            if ui
                                .add_sized(
                                    [ui.available_width(), 34.0],
                                    egui::Button::new(
                                        RichText::new("Lock XCR to Invoice Hash")
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(pal.btn_green),
                                )
                                .clicked()
                            {
                                let cmd = UserCommand::LockCrossChainHtlc {
                                    recipient: bolt11_recipient_str.clone(),
                                    xcr_amount_str: bolt11_xcr_str.clone(),
                                    hashlock: inv.payment_hash,
                                    timelock_secs: inv.expiry_secs.max(1_800),
                                };
                                match xcr_sdk::parse_decimal_xcr(&bolt11_xcr_str.clone()).filter(|a| !a.is_zero()) {
                                Some(amt) => review::request(
                                    ui.ctx(),
                                    Review::new("You're locking XCR for a swap", format!("Lock {}", amt.format_display()), cmd)
                                        .hero(amt.format_display())
                                        .address("Paid to, once they reveal the secret", bolt11_recipient_str.clone())
                                        .line("If the swap doesn't finish", format!("Refund after {} min", inv.expiry_secs.max(1_800) / 60))
                                        .warn("Only lock after checking the other side of the trade. Locked XCR can't be spent until the swap completes or the refund time passes."),
                                ),
                                // Nothing can be locked; the backend reports the problem.
                                None => {
                                    let _ = cmd_tx.send(cmd);
                                }
                            }
                            }
                        }
                        Err(e) => {
                            ui.label(
                                RichText::new(format!("BOLT-11: {e}"))
                                    .small()
                                    .color(pal.red),
                            );
                        }
                    }
                }
            }

            ui.add_space(8.0);
            ui.separator();
            ui.label(
                RichText::new("Bitcoin SegWit v0 `P2WSH` HTLC Generator (`bc1q...`)").strong(),
            );
            if let Some(latest_sec) = sw.local_secrets.last() {
                ui.columns(2, |cols| {
                    cols[0].label("BTC Claim Pubkey (33B):");
                    cols[0].add(
                        egui::TextEdit::singleline(&mut sw_ui.btc_claim_pub33_hex)
                            .hint_text("02/03 + 64 hex chars")
                            .desired_width(f32::INFINITY),
                    );
                    cols[1].label("BTC Refund Pubkey (33B):");
                    cols[1].add(
                        egui::TextEdit::singleline(&mut sw_ui.btc_refund_pub33_hex)
                            .hint_text("02/03 + 64 hex chars")
                            .desired_width(f32::INFINITY),
                    );
                });
                let claim_res = validate_btc_compressed_pubkey_hex(&sw_ui.btc_claim_pub33_hex);
                let refund_res = validate_btc_compressed_pubkey_hex(&sw_ui.btc_refund_pub33_hex);
                if !sw_ui.btc_claim_pub33_hex.trim().is_empty()
                    && let Err(err) = claim_res
                {
                    ui.label(
                        RichText::new(format!("Claim key: {err}"))
                            .small()
                            .color(pal.red),
                    );
                } else if !sw_ui.btc_refund_pub33_hex.trim().is_empty()
                    && let Err(err) = refund_res
                {
                    ui.label(
                        RichText::new(format!("Refund key: {err}"))
                            .small()
                            .color(pal.red),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    let can_build = matches!((&claim_res, &refund_res), (Ok(c), Ok(r)) if c != r);
                    if ui
                        .add_enabled(can_build, egui::Button::new("Build BTC P2WSH"))
                        .clicked()
                        && let (Ok(c_pk), Ok(r_pk)) = (claim_res, refund_res)
                    {
                        let is_main = matches!(
                            snap.active_mode,
                            crate::backend::ActiveNetworkMode::MainnetLiveOrStandby
                        );
                        let lock_u32 = (now_unix.saturating_add(7_200)).min(u32::MAX as u64) as u32;
                        if let Ok((script, addr)) = build_bitcoin_p2wsh_htlc(
                            is_main,
                            &latest_sec.hashlock,
                            &c_pk,
                            &r_pk,
                            lock_u32,
                        ) {
                            sw_ui.generated_btc_p2wsh_addr = addr;
                            sw_ui.generated_btc_script_hex = hex_encode_bytes(&script);
                        }
                    }
                    if !sw_ui.generated_btc_p2wsh_addr.is_empty() {
                        if ui.button("Copy P2WSH").clicked() {
                            ui.ctx().copy_text(sw_ui.generated_btc_p2wsh_addr.clone());
                        }
                        if ui.button("Script").clicked() {
                            ui.ctx().copy_text(sw_ui.generated_btc_script_hex.clone());
                        }
                        if ui.button("Check BTC UTXO").clicked() {
                            let _ = cmd_tx.send(UserCommand::ProbeBitcoinP2wshAddress {
                                address: sw_ui.generated_btc_p2wsh_addr.clone(),
                            });
                        }
                    }
                });
                if !sw_ui.generated_btc_p2wsh_addr.is_empty() {
                    let addr = &sw_ui.generated_btc_p2wsh_addr;
                    let short_addr = if addr.len() > 34 {
                        format!("{}…{}", &addr[..18], &addr[addr.len() - 12..])
                    } else {
                        addr.clone()
                    };
                    ui.label(
                        RichText::new(format!("BTC HTLC: {short_addr}"))
                            .small()
                            .monospace()
                            .color(pal.gold),
                    );
                }
                if !sw.btc_address_probe_status.is_empty() {
                    ui.label(
                        RichText::new(&sw.btc_address_probe_status)
                            .small()
                            .color(pal.blue),
                    );
                }
            } else {
                ui.label(
                    RichText::new("Publish an offer first to generate a local SHA-256 hashlock.")
                        .small()
                        .color(pal.muted),
                );
            }
        },
    );
}

fn render_atomic_board_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    sw_ui: &mut AtomicSwapUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    now_unix: u64,
) {
    let sw = &snap.atomic_swaps;
    let title = format!(
        "Offers ({}) and swaps in progress ({})",
        sw.offers.len(),
        sw.htlcs.len()
    );
    kit::card(ui, &kit::theme(pal), &title, |ui| {
        if sw.offers.is_empty() {
            ui.label(
                RichText::new(
                    "No open cross-chain offers yet — publish the first BTC/USDT <-> XCR offer!",
                )
                .small()
                .color(pal.muted),
            );
        } else {
            for off in sw.offers.iter().take(5) {
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{}  <->  {} {}",
                            snap.display_amount(off.xcr_amount),
                            if snap.hide_figures {
                                "••••"
                            } else {
                                &off.counter_amount
                            },
                            off.counter_asset
                        ))
                        .strong()
                        .color(pal.gold),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Maker {} · {}…",
                                off.maker_address.short_hex(),
                                &off.hashlock.to_hex()[..12]
                            ))
                            .small()
                            .monospace()
                            .color(pal.muted),
                        );
                        if ui.button("URI").clicked() {
                            ui.ctx().copy_text(off.to_uri());
                        }
                        if off.maker_address != snap.pocket_address
                            && ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Match HTLC")
                                            .small()
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(pal.btn),
                                )
                                .clicked()
                        {
                            let cmd = UserCommand::LockCrossChainHtlc {
                                recipient: Hash32(off.maker_address.0).to_hex(),
                                xcr_amount_str: off.xcr_amount.to_decimal_string(),
                                hashlock: off.hashlock,
                                timelock_secs: off.timelock_secs.max(1_800),
                            };
                            match xcr_sdk::parse_decimal_xcr(&off.xcr_amount.to_decimal_string()).filter(|a| !a.is_zero()) {
                                Some(amt) => review::request(
                                    ui.ctx(),
                                    Review::new("You're locking XCR for a swap", format!("Lock {}", amt.format_display()), cmd)
                                        .hero(amt.format_display())
                                        .address("Paid to, once they reveal the secret", Hash32(off.maker_address.0).to_hex())
                                        .line("If the swap doesn't finish", format!("Refund after {} min", off.timelock_secs.max(1_800) / 60))
                                        .warn("Only lock after checking the other side of the trade. Locked XCR can't be spent until the swap completes or the refund time passes."),
                                ),
                                // Nothing can be locked; the backend reports the problem.
                                None => {
                                    let _ = cmd_tx.send(cmd);
                                }
                            }
                        }
                    });
                });
                ui.add_space(4.0);
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("My locked swaps:").strong());

        let my_htlcs: Vec<&HtlcView> = sw
            .htlcs
            .iter()
            .filter(|h| h.sender == snap.pocket_address || h.recipient == snap.pocket_address)
            .collect();
        if my_htlcs.is_empty() {
            ui.label(
                RichText::new("No active HTLC escrows for your address.")
                    .small()
                    .color(pal.muted),
            );
        } else {
            for h in my_htlcs.into_iter().take(5) {
                let status_badge = match h.status {
                    0 => {
                        let rem = h.expiry_unix.saturating_sub(now_unix);
                        if rem > 0 {
                            format!("Locked ({}m left)", rem / 60)
                        } else {
                            String::from("Expired (Refundable)")
                        }
                    }
                    1 => String::from("Claimed (Secret Revealed)"),
                    _ => String::from("Refunded"),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} · {}",
                            snap.display_amount(h.amount),
                            status_badge
                        ))
                        .small()
                        .strong(),
                    );
                    if let Some(pre) = h.revealed_preimage
                        && ui.button("Copy Preimage").clicked()
                    {
                        ui.ctx().copy_text(hex_encode_bytes(&pre));
                    }
                    if h.status == 0
                        && now_unix >= h.expiry_unix
                        && h.sender == snap.pocket_address
                        && ui.button("Refund XCR").clicked()
                    {
                        review::request(
                            ui.ctx(),
                            Review::new(
                                "You're taking back XCR from a swap that didn't finish",
                                format!("Refund {}", h.amount.format_display()),
                                UserCommand::RefundCrossChainHtlc {
                                    escrow_id: h.escrow_id,
                                },
                            )
                            .summary(format!(
                                "You take back the {} you locked for this swap.",
                                h.amount.format_display()
                            ))
                            .detail(
                                "The time limit has passed and the other side never claimed it.",
                            )
                            .hero(h.amount.format_display()),
                        );
                    }
                });
            }
        }

        ui.add_space(6.0);
        ui.label(
            RichText::new("Manual Preimage Claim (if secret learned on external chain):")
                .small()
                .color(pal.muted),
        );
        ui.columns(2, |cols| {
            cols[0].add(
                egui::TextEdit::singleline(&mut sw_ui.manual_claim_escrow_hex)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("64-hex Escrow ID")
                    .desired_width(f32::INFINITY),
            );
            cols[1].add(
                egui::TextEdit::singleline(&mut sw_ui.manual_claim_preimage_hex)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("64-hex Preimage")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.add_space(4.0);
        if ui
            .add_sized(
                [ui.available_width(), 30.0],
                egui::Button::new("Claim HTLC with Preimage"),
            )
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're claiming a swap",
                    "Claim",
                    UserCommand::ClaimCrossChainHtlc {
                        escrow_hex: sw_ui.manual_claim_escrow_hex.clone(),
                        preimage_hex: sw_ui.manual_claim_preimage_hex.clone(),
                    },
                )
                .summary("You claim the locked XCR with the secret from the other chain.")
                .line("Swap", sw_ui.manual_claim_escrow_hex.trim().to_owned())
                .warn("Claiming reveals the secret on Credits, so the other side can claim theirs too."),
            );
        }
    });
}

/// How a swap with another coin goes, step by step (§6 Steps).
fn swap_steps(ui: &mut egui::Ui, cx: &Cx) {
    use xcr_ui::Step;
    const STEPS: [Step<'static>; 4] = [
        Step {
            title: "Agree a swap",
            detail: "Take an offer, or post one: how much XCR for how much of the other coin.",
            actor: "You",
        },
        Step {
            title: "Both sides lock their coins",
            detail: "Each side locks its coins to the same secret, on its own chain.",
            actor: "Both sides",
        },
        Step {
            title: "Claim",
            detail: "Claiming one side reveals the secret, which lets the other side claim too.",
            actor: "You",
        },
        Step {
            title: "Or get your coins back",
            detail: "If the other side never locks, each side takes its coins back after the time limit.",
            actor: "The network",
        },
    ];
    let me = cx.snap.pocket_address;
    let in_progress = cx
        .snap
        .atomic_swaps
        .htlcs
        .iter()
        .any(|h| h.status == 0 && (h.sender == me || h.recipient == me));
    let th = cx.th;
    let (title, current) = if in_progress {
        ("Your swap", 2)
    } else {
        ("How a swap with another coin works", 0)
    };
    kit::card(ui, &th, title, |ui| {
        xcr_ui::Stepper::new(&STEPS, current).show(ui, &th);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::{generate_htlc_secret, verify_htlc_preimage};

    #[test]
    fn default_ui_state_starts_blank_and_validator_rejects_insecure_generator_keys() {
        let def = AtomicSwapUiState::default();
        assert!(def.btc_claim_pub33_hex.is_empty());
        assert!(def.btc_refund_pub33_hex.is_empty());

        // Empty, wrong length, and uncompressed prefix must be rejected:
        assert!(validate_btc_compressed_pubkey_hex("").is_err());
        assert!(validate_btc_compressed_pubkey_hex("   ").is_err());
        assert!(validate_btc_compressed_pubkey_hex("02abcd").is_err());
        assert!(
            validate_btc_compressed_pubkey_hex(
                "04f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
            )
            .is_err()
        );

        // Well-known test keys G (privkey=1) and 2*G (privkey=2) must be rejected in both parities:
        assert!(
            validate_btc_compressed_pubkey_hex(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
            )
            .is_err()
        );
        assert!(
            validate_btc_compressed_pubkey_hex(
                "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
            )
            .is_err()
        );

        // Valid compressed secp256k1 keys pass:
        let claim_pk = validate_btc_compressed_pubkey_hex(
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        )
        .expect("valid compressed pubkey");
        assert_eq!(claim_pk[0], 0x02);
    }

    #[test]
    fn bolt11_and_bitcoin_p2wsh_atomic_swap_primitives_interoperate() {
        let (preimage, hashlock) = generate_htlc_secret(&[0x55; 32]);
        assert!(verify_htlc_preimage(&preimage, &hashlock));

        let claim_pk = validate_btc_compressed_pubkey_hex(
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        )
        .unwrap();
        let refund_pk = validate_btc_compressed_pubkey_hex(
            "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
        )
        .unwrap();
        let (script, addr) =
            build_bitcoin_p2wsh_htlc(true, &hashlock, &claim_pk, &refund_pk, 1_800_000_000)
                .unwrap();
        assert!(addr.starts_with("bc1q"));
        assert!(script.len() > 100);

        let inv_str = Bolt11Invoice::encode_with_sig(
            "lnbc",
            Some(250_000),
            1_798_761_600,
            &hashlock,
            "Credits Atomic Swap",
            3_600,
            &[0x11; 65],
        )
        .unwrap();
        let parsed = Bolt11Invoice::parse(&inv_str).unwrap();
        assert_eq!(parsed.payment_hash, hashlock);
        assert!(parsed.verify_preimage(&preimage));
    }
}
