//! Icons (`docs/DESIGN.md` §5): Phosphor, outline by default and filled for the selected tab.
//!
//! [`Icon`] is the set the apps use, named for what it means in Credits. Each has an accessible
//! [`Icon::label`]; icon-only controls must show it as a tooltip on desktop.

use egui::{Align2, Color32, FontFamily, FontId, Pos2, Response, RichText, Sense, Ui, Vec2};

/// Family name of the outline icons.
pub const FAMILY_ICONS: &str = "phosphor";
/// Family name of the filled icons.
pub const FAMILY_ICONS_FILL: &str = "phosphor-fill";

/// Outline or filled. Phosphor uses the same codepoint for both; the font differs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IconStyle {
    /// Everywhere by default.
    #[default]
    Regular,
    /// The selected tab, and status glyphs that need weight at small sizes.
    Fill,
}

impl IconStyle {
    pub fn family(self) -> FontFamily {
        FontFamily::Name(
            match self {
                Self::Regular => FAMILY_ICONS,
                Self::Fill => FAMILY_ICONS_FILL,
            }
            .into(),
        )
    }
}

macro_rules! icons {
    ($($(#[$doc:meta])* $variant:ident => $glyph:ident, $label:literal;)*) => {
        /// An icon from the Credits set.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Icon {
            $($(#[$doc])* $variant,)*
        }

        impl Icon {
            /// Every icon, for the gallery and for tests.
            pub const ALL: &[Icon] = &[$(Icon::$variant,)*];

            /// The Phosphor codepoint (the same in both styles).
            pub const fn glyph(self) -> &'static str {
                match self {
                    $(Icon::$variant => egui_phosphor::regular::$glyph,)*
                }
            }

            /// Accessible name and tooltip, in Credits' words.
            pub const fn label(self) -> &'static str {
                match self {
                    $(Icon::$variant => $label,)*
                }
            }
        }
    };
}

icons! {
    // Navigation: the five homes on phones, plus the desktop sidebar.
    Home => HOUSE, "Home";
    Pay => PAPER_PLANE_TILT, "Pay";
    Trade => CHART_LINE_UP, "Trade";
    Grow => PLANT, "Grow";
    You => USER_CIRCLE, "You";
    Activity => LIST, "Activity";
    Together => USERS, "Together";
    Ownership => SEAL_CHECK, "Ownership";
    Earn => CPU, "Mining and proving";
    Node => DESKTOP, "Node";
    Security => SHIELD_CHECK, "Security";
    Settings => GEAR, "Settings";
    Advanced => SLIDERS_HORIZONTAL, "Advanced";
    Family => USERS_THREE, "Family and recovery";
    Help => QUESTION, "Help";

    // Actions: one word per action, everywhere.
    Send => ARROW_UP_RIGHT, "Send";
    Receive => ARROW_DOWN_LEFT, "Receive";
    Swap => ARROWS_LEFT_RIGHT, "Swap";
    Scan => SCAN, "Scan";
    Request => HAND_COINS, "Request";
    Invest => TREND_UP, "Invest";
    QrCode => QR_CODE, "QR code";
    Copy => COPY, "Copy";
    Share => EXPORT, "Share";
    Search => MAGNIFYING_GLASS, "Search";
    Add => PLUS, "Add";
    Remove => MINUS, "Remove";
    Edit => PENCIL_SIMPLE, "Edit";
    Delete => TRASH, "Delete";
    Refresh => ARROWS_CLOCKWISE, "Refresh";
    Filter => FUNNEL, "Filter";
    More => DOTS_THREE, "More";
    Close => X, "Close";
    Back => CARET_LEFT, "Back";
    Forward => CARET_RIGHT, "Open";
    Expand => CARET_DOWN, "Show more";
    OpenExternal => ARROW_SQUARE_OUT, "Open in browser";
    Download => DOWNLOAD_SIMPLE, "Download";
    Upload => UPLOAD_SIMPLE, "Upload";
    Link => LINK, "Link";
    SignOut => SIGN_OUT, "Sign out";

    // Things and places.
    Wallet => WALLET, "Wallet";
    Vault => VAULT, "Safety Vault";
    Contacts => ADDRESS_BOOK, "Contacts";
    Bank => BANK, "Bank transfer";
    Cash => CURRENCY_DOLLAR, "Cash";
    Coins => COINS, "Coins";
    Receipt => RECEIPT, "Receipt";
    Merchant => STOREFRONT, "Merchant";
    Pledge => HAND_HEART, "Pledge";
    Poll => CHART_PIE_SLICE, "Poll";
    Deed => CERTIFICATE, "Deed";
    Bundle => PACKAGE, "Bundle";
    Report => CLIPBOARD_TEXT, "Report";
    Key => KEY, "Key";
    Phrase => BOOK_OPEN, "Recovery phrase";
    Calendar => CALENDAR, "Date";
    Network => GLOBE, "Network";
    Phone => DEVICE_MOBILE, "Phone";
    Notifications => BELL, "Notifications";
    Support => LIFEBUOY, "Support";

    // State: always next to a word.
    Check => CHECK, "Done";
    Confirmed => CHECK_CIRCLE, "Confirmed";
    Pending => CLOCK, "Pending";
    Timer => TIMER, "Expires";
    Held => PAUSE_CIRCLE, "Held";
    Warning => WARNING, "Check this";
    Alert => WARNING_CIRCLE, "Alert";
    Failed => X_CIRCLE, "Failed";
    Cancelled => PROHIBIT, "Cancelled";
    Info => INFO, "Info";
    Lock => LOCK, "Lock";
    Unlock => LOCK_OPEN, "Unlock";
    Show => EYE, "Show balance";
    Hide => EYE_SLASH, "Hide balance";
    Biometric => FINGERPRINT, "Biometric";
    Online => WIFI_HIGH, "Online";
    Offline => WIFI_SLASH, "Offline";
    Syncing => CIRCLE_NOTCH, "Syncing";
    Fast => LIGHTNING, "Fast";
    Waiting => HOURGLASS, "Waiting";
    Favourite => STAR, "Favourite";
    New => SPARKLE, "New";
    ArrowUp => ARROW_UP, "Up";
    ArrowDown => ARROW_DOWN, "Down";
    Undo => ARROW_U_UP_LEFT, "Undo";
}

impl Icon {
    /// The icon as text, for a label or a button. Add a colour with `.color()`.
    pub fn text(self, size: f32, style: IconStyle) -> RichText {
        RichText::new(self.glyph()).font(FontId::new(size, style.family()))
    }

    /// Paints the icon centred on `center`.
    pub fn paint(
        self,
        painter: &egui::Painter,
        center: Pos2,
        size: f32,
        color: Color32,
        style: IconStyle,
    ) {
        painter.text(
            center,
            Align2::CENTER_CENTER,
            self.glyph(),
            FontId::new(size, style.family()),
            color,
        );
    }

    /// The icon as a widget of `size` × `size`, labelled for screen readers.
    pub fn show(self, ui: &mut Ui, size: f32, color: Color32, style: IconStyle) -> Response {
        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
        self.paint(ui.painter(), rect.center(), size, color, style);
        let label = self.label();
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, label));
        resp
    }
}
