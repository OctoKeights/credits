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

//! Human-Readable **`@handle` Payment Resolution** (`.well-known/xcr-pay.json` + Local Address Book).
//!
//! Allows users and merchants to pay memorable identifiers like `cashier@127.0.0.1:8080`,
//! `coffee@merchant.lan`, or saved `@mom` nicknames instead of manually copying 140-character
//! `address/private:<hex>` strings, while still deriving a fresh unlinkable one-time stealth
//! output for every single transaction.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use xcr_crypto::StealthMetaAddress;

use crate::payment_uri::url_encode;

/// Local TSV address-book mapping `@alias` -> `address/private:...` Stealth Meta-Address URI.
#[derive(Clone, Debug, Default)]
pub struct LocalHandleBook {
    entries: BTreeMap<String, String>,
}

impl LocalHandleBook {
    pub fn load(path: &Path) -> Self {
        let mut entries = BTreeMap::new();
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((alias, uri)) = trimmed.split_once('\t')
                    && StealthMetaAddress::from_uri(uri.trim()).is_some()
                {
                    entries.insert(normalize_alias(alias), uri.trim().to_owned());
                }
            }
        }
        Self { entries }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut buf = String::new();
        for (alias, uri) in &self.entries {
            buf.push_str(alias);
            buf.push('\t');
            buf.push_str(uri);
            buf.push('\n');
        }
        xcr_durable_fs::replace_file_durably(path, buf.as_bytes())
    }

    pub fn upsert(&mut self, alias: &str, stealth_uri: &str) -> bool {
        if StealthMetaAddress::from_uri(stealth_uri.trim()).is_none() {
            return false;
        }
        self.entries
            .insert(normalize_alias(alias), stealth_uri.trim().to_owned());
        true
    }

    pub fn resolve(&self, alias: &str) -> Option<StealthMetaAddress> {
        let uri = self.entries.get(&normalize_alias(alias))?;
        StealthMetaAddress::from_uri(uri)
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }
}

fn normalize_alias(s: &str) -> String {
    s.trim().trim_start_matches('@').to_ascii_lowercase()
}

/// Splits the `host[:port]` of a domain handle, or refuses it.
///
/// The host is ASCII letters, digits, dots and hyphens, or an IPv6 address in square brackets.
/// The port, if any, is one to five ASCII digits naming a real port, and nothing may follow it.
/// The text after a colon used to be passed on unread, so `$pay.example.com:@evil.example` was
/// taken as a handle at `pay.example.com`; a handle is typed, pasted or scanned, so every byte of
/// it is checked here.
pub(crate) fn split_handle_authority(host_port: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        match after {
            "" => (host, None),
            _ => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        let (host, port) = match host_port.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        (host, port)
    };
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(p.parse::<u16>().ok().filter(|n| *n != 0)?)
        }
    };
    Some((host, port))
}

/// Resolves a domain handle (`user@host[:port]` or `$host[:port]`) over HTTP/1.1 via
/// `GET /.well-known/xcr-pay.json?user=<user>`, cryptographically verifying that the returned
/// `stealth_uri` contains a valid canonical Curve25519 `spend_pub` point.
pub fn resolve_remote_handle(handle: &str, timeout: Duration) -> io::Result<StealthMetaAddress> {
    let trimmed = handle.trim();
    let (user, host_port) = if let Some(rest) = trimmed.strip_prefix('$') {
        ("default", rest)
    } else if let Some((u, hp)) = trimmed.trim_start_matches('@').split_once('@') {
        if u.is_empty() || hp.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid user@domain handle",
            ));
        }
        (u, hp)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handle must be `user@domain[:port]` or `$domain[:port]`",
        ));
    };

    let Some((host_only, _port)) = split_handle_authority(host_port) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid handle host authority",
        ));
    };

    // Check whether the target is strictly loopback (`127.0.0.1` / `::1`) for local gateway use;
    // any non-loopback remote domain MUST resolve over TLS 1.2+ HTTPS (`:443` by default), never
    // plaintext HTTP `:80`, so LAN/ISP attackers cannot hijack `@handle` stealth destinations!
    let is_loopback_target = if host_port.contains(':') {
        host_port
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .is_some_and(|sa| sa.ip().to_canonical().is_loopback())
    } else {
        matches!(host_only, "localhost" | "127.0.0.1" | "::1")
    };

    let body = if is_loopback_target {
        let addr_spec = if host_port.contains(':') {
            host_port.to_owned()
        } else {
            format!("{host_port}:80")
        };
        let sock_addr: SocketAddr = addr_spec.to_socket_addrs()?.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "could not resolve handle host")
        })?;
        if !sock_addr.ip().to_canonical().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "plaintext HTTP handle resolution is restricted to loopback; remote handles require HTTPS",
            ));
        }
        let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        let req = format!(
            "GET /.well-known/xcr-pay.json?user={} HTTP/1.1\r\nHost: {host_only}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            url_encode(user)
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut raw = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        while raw.len() < 16_384 {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        let text = String::from_utf8_lossy(&raw);
        let (_, b) = text.split_once("\r\n\r\n").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP handle response")
        })?;
        b.to_owned()
    } else {
        if host_port.ends_with(":80") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "remote @handle resolution refuses plaintext port 80; use HTTPS",
            ));
        }
        let secs = timeout.as_secs().clamp(1, 15).to_string();
        let url = format!(
            "https://{host_port}/.well-known/xcr-pay.json?user={}",
            url_encode(user)
        );
        let out = Command::new("curl")
            .args([
                "--proto",
                "=https",
                "--tlsv1.2",
                "-fsSL",
                "--max-filesize",
                "16384",
                "--max-time",
                &secs,
                "-H",
                "Accept: application/json",
                &url,
            ])
            .output()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("HTTPS handle resolution failed (curl unavailable): {e}"),
                )
            })?;
        if !out.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("HTTPS handle lookup failed for {host_port}"),
            ));
        }
        String::from_utf8(out.stdout).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTPS handle response")
        })?
    };

    let uri = extract_json_string_field(&body, "stealth_uri").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing `stealth_uri` in .well-known/xcr-pay.json",
        )
    })?;
    StealthMetaAddress::from_uri(&uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Curve25519 StealthMetaAddress in .well-known/xcr-pay.json",
        )
    })
}

/// Formats the `.well-known/xcr-pay.json` payload served by `xcr-gateway` so any merchant
/// gateway automatically acts as a live resolvable `@handle` endpoint.
pub fn format_well_known_pay_json(
    handle_name: &str,
    stealth: &StealthMetaAddress,
    network: &str,
) -> String {
    format!(
        r#"{{"handle":"{}","network":"{}","stealth_uri":"{}"}}"#,
        escape_json(handle_name),
        escape_json(network),
        stealth.to_uri()
    )
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let after_key = &json[idx + needle.len()..];
    let colon = after_key.find(':')?;
    let rest = after_key[colon + 1..].trim_start();
    let inner = rest.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(inner[..end].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use xcr_crypto::StealthKeypair;

    #[test]
    fn remote_well_known_handle_and_local_book_resolve_cleanly() {
        let kp = StealthKeypair::from_seed(&[0x33; 32]);
        let meta = kp.meta_address();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let json_body = format_well_known_pay_json("coffee", &meta, "xcr-testnet-beta-2027");
        thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json_body.len(),
                    json_body
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let handle = format!("coffee@127.0.0.1:{port}");
        let resolved = resolve_remote_handle(&handle, Duration::from_secs(2)).unwrap();
        assert_eq!(resolved, meta);

        let mut book = LocalHandleBook::default();
        assert!(book.upsert("@CoffeeShop", &meta.to_uri()));
        assert_eq!(book.resolve("coffeeshop"), Some(meta));
    }
    #[test]
    fn a_handle_authority_is_read_to_its_last_byte() {
        assert_eq!(
            split_handle_authority("pay.example.com"),
            Some(("pay.example.com", None))
        );
        assert_eq!(
            split_handle_authority("127.0.0.1:8080"),
            Some(("127.0.0.1", Some(8080)))
        );
        assert_eq!(split_handle_authority("[::1]"), Some(("::1", None)));
        assert_eq!(
            split_handle_authority("[::1]:8080"),
            Some(("::1", Some(8080)))
        );
        for bad in [
            "",
            ":80",
            "pay.example.com:",
            "pay.example.com:@evil.example",
            "pay.example.com:80/x",
            "pay.example.com:80:80",
            "pay.example.com:0",
            "pay.example.com:65536",
            "pay.example.com:000080",
            "pay.example.com:8\n0",
            "pay.example.com:\u{0668}\u{0660}",
            "pay example.com",
            "::1",
            "[]",
            "[::1]x",
            "[::1]:",
            "[pay.example.com]:80",
        ] {
            assert_eq!(split_handle_authority(bad), None, "{bad:?}");
            assert!(
                resolve_remote_handle(&format!("maya@{bad}"), Duration::from_millis(50)).is_err(),
                "{bad:?}"
            );
        }
    }
}
