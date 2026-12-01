//! The sidebar's destinations (`docs/DESIGN.md` §7 and §9), one module each, plus first-run
//! setup and unlock. Screens draw with `xcr_ui` components and [`crate::kit`]; anything that
//! signs goes through [`crate::review`].

pub mod activity;
pub mod advanced;
pub mod grow;
pub mod home;
pub mod mining;
pub mod node;
pub mod onboarding;
pub mod ownership;
pub mod pay;
pub mod security;
pub mod settings;
pub mod together;
pub mod trade;

use xcr_types::Amount;
use xcr_ui::{ActivityKind, Icon, StatusChip};

use crate::backend::UiSnapshot;

/// An amount as a number and its unit, for stat tiles ("1,284.52", "XCR"), or dots while
/// balances are hidden.
pub fn number_and_unit(snap: &UiSnapshot, a: Amount) -> (String, &'static str) {
    if snap.hide_figures {
        return (String::from("••••"), "XCR");
    }
    let s = a.format_display();
    let n = s.strip_suffix(" XCR").unwrap_or(&s).to_owned();
    (n, "XCR")
}

/// One line of the activity feed, read from the backend's words: what kind of event, what it
/// says, the signed amount if it names one, and a chip when it isn't final.
pub struct EventLine {
    pub kind: ActivityKind,
    pub words: String,
    pub amount: String,
    /// What kind of event, in a word or two: the row's second line.
    pub what: &'static str,
    pub chip: Option<StatusChip>,
}

/// Reads an activity message ("Sent 5.00 XCR to @maya", "Earned / Received +0.40 XCR (Epoch
/// #12)") into an [`EventLine`]. Only the words change; nothing is made up.
pub fn event_line(raw: &str, hide: bool) -> EventLine {
    let text = crate::kit::clean(&crate::backend::mask_figures_in_line(raw, hide));
    let lower = text.to_lowercase();
    // The first amount in the message, with its sign if it has one.
    let mut amount = String::new();
    let mut words = text.clone();
    if let Some(i) = text.find(" XCR") {
        let head = &text[..i];
        let start = head
            .rfind(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | ',' | '+' | '-' | '•')))
            .map_or(0, |j| {
                j + head[j..].chars().next().map_or(1, char::len_utf8)
            });
        let figure = &text[start..i];
        // Lift the amount out of the words only where the sentence still reads without it:
        // right after the first word ("Sent 5.00 XCR to …") or at the end.
        let before = text[..start].trim_end();
        let after = text[i + 4..].trim_start();
        let liftable =
            !before.contains(' ') || after.is_empty() || after.starts_with(['(', '.', ',']);
        if figure.chars().any(|c| c.is_ascii_digit() || c == '•') {
            amount = format!("{figure} XCR");
        }
        if !liftable {
            // The words already say it; don't repeat it on the right.
            amount.clear();
        }
        if !amount.is_empty() {
            words = format!("{}{}", &text[..start], &text[i + 4..])
                .replace("  ", " ")
                .trim()
                .trim_end_matches([':', ',', '.'])
                .trim()
                .to_owned();
        }
    }
    let kind = if lower.contains("fail") || lower.contains("error") || lower.contains("couldn") {
        ActivityKind::Failed
    } else if lower.contains("swap") || lower.contains("traded") || lower.contains("order") {
        ActivityKind::Swapped
    } else if lower.contains("held") || lower.contains("vault") {
        ActivityKind::Held
    } else if lower.contains("earned") || lower.contains("received") || lower.contains("claimed") {
        ActivityKind::Received
    } else if lower.contains("sent") || lower.contains("paid") || lower.contains("burn") {
        ActivityKind::Sent
    } else {
        ActivityKind::Other(Icon::Info)
    };
    let signed = match kind {
        ActivityKind::Received if !amount.is_empty() && !amount.starts_with(['+', '-']) => {
            format!("+{amount}")
        }
        ActivityKind::Sent if !amount.is_empty() && !amount.starts_with(['+', '-']) => {
            format!("\u{2212}{amount}")
        }
        _ => amount.replacen('-', "\u{2212}", 1),
    };
    let chip = (lower.contains("pending") || lower.contains("queued")).then(StatusChip::pending);
    if words.is_empty() {
        words = text;
    }
    let what = match kind {
        ActivityKind::Failed => "Didn't go through",
        ActivityKind::Swapped => "Trade",
        ActivityKind::Held if lower.contains("vault") => "Safety Vault",
        ActivityKind::Held => "Held payment",
        ActivityKind::Received if lower.contains("earned") => "Earnings",
        ActivityKind::Received => "Payment in",
        ActivityKind::Sent => "Payment out",
        _ => "Update",
    };
    EventLine {
        kind,
        words,
        amount: signed,
        what,
        chip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_earning_reads_as_received_with_a_signed_amount() {
        let e = event_line("Earned / Received +0.40 XCR (2027-01-01 00:12 UTC)", false);
        assert!(matches!(e.kind, ActivityKind::Received));
        assert_eq!(e.amount, "+0.40 XCR");
        assert_eq!(e.words, "Earned / Received (2027-01-01 00:12 UTC)");
    }

    #[test]
    fn a_send_is_negative_and_hidden_figures_stay_hidden() {
        let e = event_line("Sent 5.00 XCR to @maya", false);
        assert!(matches!(e.kind, ActivityKind::Sent));
        assert_eq!(e.amount, "\u{2212}5.00 XCR");
        let h = event_line("Sent 5.00 XCR to @maya", true);
        assert!(!h.amount.contains('5'), "{}", h.amount);
    }

    #[test]
    fn a_message_without_an_amount_keeps_its_words() {
        let e = event_line("Wallet unlocked", false);
        assert_eq!(e.words, "Wallet unlocked");
        assert!(e.amount.is_empty());
    }
}
