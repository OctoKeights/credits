//! The licences shown in Settings → Open-source licences: the app's own, those of every
//! third-party crate compiled into the iOS and Android builds, and those of the fonts `xcr-ui`
//! embeds.
//!
//! `assets/licences.txt` is generated, never edited by hand. `tests/licence_notices.rs` checks
//! it against the phone builds' dependency tree and regenerates it with
//! `XCR_UPDATE_LICENCES=1 cargo test -p xcr-mobile --test licence_notices`.

use std::sync::OnceLock;

/// Where the source code is published.
pub const SOURCE_URL: &str = "https://github.com/xcr-org/xcr-credits";

/// The licence of the official app-store builds (see `LICENSING.md`).
pub const APP_STORE_LICENCE: &str = include_str!("../assets/APACHE-2.0.txt");

const BUNDLED: &str = include_str!("../assets/licences.txt");

/// One third-party crate in the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub version: String,
    /// The crate's licence, as it declares it (an SPDX expression).
    pub licence: String,
    /// The licence or licences the app uses it under, one per `OR` choice.
    pub used_under: String,
    /// Indexes into [`Notices::texts`].
    pub texts: Vec<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notices {
    pub components: Vec<Component>,
    /// Licence texts, each stored once however many crates share it.
    pub texts: Vec<String>,
}

/// The notices bundled into this build.
pub fn bundled() -> &'static Notices {
    static NOTICES: OnceLock<Notices> = OnceLock::new();
    NOTICES.get_or_init(|| parse(BUNDLED).expect("bundled licences.txt is well formed"))
}

/// Parses the `licences.txt` format:
///
/// ```text
/// # comments, before the first record
/// @@ crate <name> <version> | <licence> | <used under> | <text ids>
/// @@ text <id>
/// <licence text, up to the next "@@ " line>
/// ```
pub fn parse(src: &str) -> Result<Notices, String> {
    let mut notices = Notices::default();
    let mut body: Option<Vec<&str>> = None;
    let finish = |body: &mut Option<Vec<&str>>, texts: &mut Vec<String>| {
        if let Some(lines) = body.take() {
            texts.push(lines.join("\n").trim_matches('\n').to_owned());
        }
    };
    for line in src.lines() {
        if let Some(rest) = line.strip_prefix("@@ crate ") {
            finish(&mut body, &mut notices.texts);
            let mut fields = rest.split(" | ");
            let (Some(id), Some(licence), Some(used_under), Some(ids), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                return Err(format!("bad crate line: {line}"));
            };
            let (name, version) = id
                .split_once(' ')
                .ok_or_else(|| format!("bad crate name and version: {line}"))?;
            let texts = ids
                .split_whitespace()
                .map(|n| n.parse().map_err(|_| format!("bad text id in: {line}")))
                .collect::<Result<Vec<usize>, _>>()?;
            notices.components.push(Component {
                name: name.to_owned(),
                version: version.to_owned(),
                licence: licence.to_owned(),
                used_under: used_under.to_owned(),
                texts,
            });
        } else if let Some(id) = line.strip_prefix("@@ text ") {
            finish(&mut body, &mut notices.texts);
            if id.trim().parse::<usize>() != Ok(notices.texts.len()) {
                return Err(format!("texts out of order at: {line}"));
            }
            body = Some(Vec::new());
        } else if let Some(lines) = body.as_mut() {
            lines.push(line);
        } else if !line.starts_with('#') && !line.trim().is_empty() {
            return Err(format!("unexpected line: {line}"));
        }
    }
    finish(&mut body, &mut notices.texts);
    for c in &notices.components {
        if c.texts.is_empty() || c.texts.iter().any(|&t| t >= notices.texts.len()) {
            return Err(format!(
                "{} {} has no valid licence text",
                c.name, c.version
            ));
        }
    }
    Ok(notices)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_records_and_shared_texts() {
        let n = parse(
            "# header\n\
             @@ crate a 1.0.0 | MIT OR Apache-2.0 | MIT | 0\n\
             @@ crate b 2.1.0 | (MIT OR Apache-2.0) AND ISC | MIT AND ISC | 0 1\n\
             @@ text 0\n\
             MIT text\n\
             \n\
             second paragraph\n\
             @@ text 1\n\
             ISC text\n",
        )
        .unwrap();
        assert_eq!(n.components.len(), 2);
        assert_eq!(n.components[1].name, "b");
        assert_eq!(n.components[1].version, "2.1.0");
        assert_eq!(n.components[1].texts, vec![0, 1]);
        assert_eq!(n.texts[0], "MIT text\n\nsecond paragraph");
        assert_eq!(n.texts[1], "ISC text");
    }

    #[test]
    fn rejects_dangling_text_ids() {
        assert!(parse("@@ crate a 1.0.0 | MIT | MIT | 3\n@@ text 0\nx\n").is_err());
        assert!(parse("@@ crate a 1.0.0 | MIT | MIT | \n@@ text 0\nx\n").is_err());
    }

    #[test]
    fn bundled_notices_are_complete() {
        let n = bundled();
        assert!(
            n.components.len() > 50,
            "only {} crates",
            n.components.len()
        );
        assert!(n.components.iter().any(|c| c.name == "egui"));
        for asset in xcr_ui::BUNDLED_ASSETS {
            assert!(
                n.components.iter().any(|c| c.name == asset.name),
                "{} is embedded but not listed",
                asset.name
            );
        }
        assert!(APP_STORE_LICENCE.contains("Apache License"));
        assert!(APP_STORE_LICENCE.contains("Sam Keightley"));
    }
}
