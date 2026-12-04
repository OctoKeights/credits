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

//! Stateless address cookies: a new peer must echo a cookie before the endpoint keeps any state for it.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::transport::{COOKIE_ROTATION_WINDOW, MAX_DATAGRAM_BYTES};

pub(crate) struct CookieSecrets {
    pub(super) current_secret: [u8; 32],
    pub(super) previous_secret: [u8; 32],
    pub(super) window_started: Instant,
}

/// Stateless HMAC/SHA-256 source-address cookie generator with automatic 60-second secret rotation.
///
/// Accepts cookies from both the active 60-second window and the immediately preceding 60-second
/// window so legitimate peers straddling a rotation boundary never fail return-routability checks.
pub struct StatelessCookieGuard {
    rotation_window: Duration,
    state: Mutex<CookieSecrets>,
}

impl Default for StatelessCookieGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl StatelessCookieGuard {
    pub fn new() -> Self {
        Self::with_rotation_window(COOKIE_ROTATION_WINDOW)
    }

    pub fn with_rotation_window(rotation_window: Duration) -> Self {
        let win = rotation_window.max(Duration::from_millis(1));
        Self {
            rotation_window: win,
            state: Mutex::new(CookieSecrets {
                current_secret: xcr_crypto::os_random_32(),
                previous_secret: xcr_crypto::os_random_32(),
                window_started: Instant::now(),
            }),
        }
    }

    /// Computes the current 8-byte return-routability cookie for `src`.
    pub fn cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        self.cookie_for_at(src, Instant::now())
    }

    /// Verifies `cookie` against `src` across the current and previous rotation windows.
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        self.verify_cookie_at(src, cookie, Instant::now())
    }

    pub(super) fn cookie_for_at(&self, src: SocketAddr, now: Instant) -> [u8; 8] {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        compute_addr_cookie(&guard.current_secret, src)
    }

    pub(super) fn verify_cookie_at(&self, src: SocketAddr, cookie: &[u8; 8], now: Instant) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        let cur = compute_addr_cookie(&guard.current_secret, src);
        let prev = compute_addr_cookie(&guard.previous_secret, src);
        xcr_crypto::ct_eq_slice(&cur, cookie) || xcr_crypto::ct_eq_slice(&prev, cookie)
    }

    fn maybe_rotate(state: &mut CookieSecrets, rotation_window: Duration, now: Instant) {
        let elapsed = now.saturating_duration_since(state.window_started);
        if elapsed < rotation_window {
            return;
        }
        if elapsed >= rotation_window.saturating_mul(2) {
            state.previous_secret = xcr_crypto::os_random_32();
            state.current_secret = xcr_crypto::os_random_32();
            state.window_started = now;
        } else {
            state.previous_secret = state.current_secret;
            state.current_secret = xcr_crypto::os_random_32();
            state.window_started += rotation_window;
        }
    }
}

pub(crate) fn compute_addr_cookie(secret: &[u8; 32], src: SocketAddr) -> [u8; 8] {
    let mut addr_buf = [0u8; 19];
    let addr_len = match src {
        SocketAddr::V4(v4) => {
            addr_buf[0] = 4;
            addr_buf[1..5].copy_from_slice(&v4.ip().octets());
            addr_buf[5..7].copy_from_slice(&v4.port().to_le_bytes());
            7
        }
        SocketAddr::V6(v6) => {
            addr_buf[0] = 6;
            addr_buf[1..17].copy_from_slice(&v6.ip().octets());
            addr_buf[17..19].copy_from_slice(&v6.port().to_le_bytes());
            19
        }
    };
    let digest = xcr_crypto::domain_hash(
        "XCR.NET.STATELESS_COOKIE.V1",
        &[secret, &addr_buf[..addr_len]],
    );
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.0[..8]);
    out
}

/// `XQC1`: a cookie request. Magic, the requester's own cookie for the responder (which the
/// reply echoes, so the requester can tell a genuine reply from a forged one without keeping
/// any state), then zeros up to exactly [`MAX_DATAGRAM_BYTES`]: a sender with a forged source
/// address makes the responder send far less than it sent itself.
pub(crate) const COOKIE_REQUEST_MAGIC: [u8; 4] = *b"XQC1";
/// `XQR1`: a cookie reply (magic, echo, cookie): 20 bytes. A responder sends it, keeping no
/// state, for a cookie request and for a full-size first fragment that came without a valid
/// cookie.
pub(crate) const COOKIE_REPLY_MAGIC: [u8; 4] = *b"XQR1";
pub(crate) const COOKIE_REPLY_LEN: usize = 4 + 8 + 8;

pub(crate) fn encode_cookie_request(requester_cookie: [u8; 8]) -> Vec<u8> {
    let mut out = vec![0u8; MAX_DATAGRAM_BYTES];
    out[..4].copy_from_slice(&COOKIE_REQUEST_MAGIC);
    out[4..12].copy_from_slice(&requester_cookie);
    out
}

/// The requester's cookie in a cookie request: exactly one full datagram, padded with zeros.
pub(crate) fn decode_cookie_request(datagram: &[u8]) -> Option<[u8; 8]> {
    if datagram.len() != MAX_DATAGRAM_BYTES
        || datagram[..4] != COOKIE_REQUEST_MAGIC
        || datagram[12..].iter().any(|&b| b != 0)
    {
        return None;
    }
    datagram[4..12].try_into().ok()
}

pub(crate) fn encode_cookie_reply(echo: [u8; 8], cookie: [u8; 8]) -> [u8; COOKIE_REPLY_LEN] {
    let mut out = [0u8; COOKIE_REPLY_LEN];
    out[..4].copy_from_slice(&COOKIE_REPLY_MAGIC);
    out[4..12].copy_from_slice(&echo);
    out[12..].copy_from_slice(&cookie);
    out
}

/// `(echo, cookie)` from a cookie reply.
pub(crate) fn decode_cookie_reply(datagram: &[u8]) -> Option<([u8; 8], [u8; 8])> {
    if datagram.len() != COOKIE_REPLY_LEN || datagram[..4] != COOKIE_REPLY_MAGIC {
        return None;
    }
    Some((
        datagram[4..12].try_into().ok()?,
        datagram[12..].try_into().ok()?,
    ))
}
