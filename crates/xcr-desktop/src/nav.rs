//! Where things live in Credits Desktop (`docs/DESIGN.md` §7 and §9): the sidebar's screens
//! and groups, each screen's sections, the names deep links use, and every destination and
//! action the command palette can jump to.

use xcr_ui::Icon;

/// A sidebar destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Screen {
    Home,
    Activity,
    Pay,
    Trade,
    Grow,
    Together,
    Ownership,
    Mining,
    Node,
    Security,
    Settings,
    Advanced,
}

impl Screen {
    /// Every screen, in sidebar order.
    pub const ALL: [Screen; 12] = [
        Screen::Home,
        Screen::Activity,
        Screen::Pay,
        Screen::Trade,
        Screen::Grow,
        Screen::Together,
        Screen::Ownership,
        Screen::Mining,
        Screen::Node,
        Screen::Security,
        Screen::Settings,
        Screen::Advanced,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Screen::Home => "Home",
            Screen::Activity => "Activity",
            Screen::Pay => "Pay",
            Screen::Trade => "Trade",
            Screen::Grow => "Grow",
            Screen::Together => "Together",
            Screen::Ownership => "Ownership",
            Screen::Mining => "Mining and proving",
            Screen::Node => "Node",
            Screen::Security => "Security and recovery",
            Screen::Settings => "Settings",
            Screen::Advanced => "Advanced",
        }
    }

    pub const fn icon(self) -> Icon {
        match self {
            Screen::Home => Icon::Home,
            Screen::Activity => Icon::Activity,
            Screen::Pay => Icon::Pay,
            Screen::Trade => Icon::Trade,
            Screen::Grow => Icon::Grow,
            Screen::Together => Icon::Together,
            Screen::Ownership => Icon::Ownership,
            Screen::Mining => Icon::Earn,
            Screen::Node => Icon::Node,
            Screen::Security => Icon::Security,
            Screen::Settings => Icon::Settings,
            Screen::Advanced => Icon::Advanced,
        }
    }

    /// One line under the screen title: what this screen is for.
    pub const fn blurb(self) -> &'static str {
        match self {
            Screen::Home => "Your money at a glance, and anything that needs you.",
            Screen::Activity => "Everything that came in and went out, newest first.",
            Screen::Pay => "Send, receive and request XCR, and the ways apps and shops can pay.",
            Screen::Trade => {
                "Swap tokens at the best price, place orders, trade other coins or buy for cash."
            }
            Screen::Grow => "Savings that take 24 hours to leave, and pools that earn from trades.",
            Screen::Together => {
                "Hold a payment for someone, pool money towards a goal, vote, or burn with a receipt."
            }
            Screen::Ownership => {
                "Deeds and endorsements you hold or gave, who may pay you, and proof this wallet is yours."
            }
            Screen::Mining => {
                "Your computer earns XCR every 60 seconds by helping run the network."
            }
            Screen::Node => "The network this app follows and how it's connected.",
            Screen::Security => {
                "Your recovery phrase, your password and a checkup of what's left to do."
            }
            Screen::Settings => "Appearance, privacy of figures, updates and licences.",
            Screen::Advanced => {
                "Private balance, auditor access and the details behind your wallet."
            }
        }
    }

    /// The name used by `--tab NAME` and `XCR_DESKTOP_TAB`.
    pub const fn link(self) -> &'static str {
        match self {
            Screen::Home => "home",
            Screen::Activity => "activity",
            Screen::Pay => "pay",
            Screen::Trade => "trade",
            Screen::Grow => "grow",
            Screen::Together => "together",
            Screen::Ownership => "ownership",
            Screen::Mining => "mining",
            Screen::Node => "node",
            Screen::Security => "security",
            Screen::Settings => "settings",
            Screen::Advanced => "advanced",
        }
    }
}

/// A sidebar group and its screens.
pub struct Group {
    pub title: &'static str,
    pub screens: &'static [Screen],
}

/// The sidebar, top to bottom (§9).
pub const GROUPS: [Group; 5] = [
    Group {
        title: "Overview",
        screens: &[Screen::Home, Screen::Activity],
    },
    Group {
        title: "Money",
        screens: &[Screen::Pay, Screen::Trade, Screen::Grow],
    },
    Group {
        title: "Community",
        screens: &[Screen::Together, Screen::Ownership],
    },
    Group {
        title: "Earn",
        screens: &[Screen::Mining, Screen::Node],
    },
    Group {
        title: "Account",
        screens: &[Screen::Security, Screen::Settings, Screen::Advanced],
    },
];

/// Pay's segments.
pub const PAY_SEGMENTS: [&str; 4] = ["Send", "Receive", "Request", "More"];
/// Trade's segments (§6).
pub const TRADE_SEGMENTS: [&str; 4] = ["Swap", "Orders", "Other coins", "Cash"];
/// Grow's segments.
pub const GROW_SEGMENTS: [&str; 2] = ["Safety Vault", "Pools"];

/// A place to go: a screen and, for screens with segments, which one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub screen: Screen,
    pub segment: Option<usize>,
}

impl Target {
    pub const fn screen(screen: Screen) -> Self {
        Self {
            screen,
            segment: None,
        }
    }

    pub const fn segment(screen: Screen, segment: usize) -> Self {
        Self {
            screen,
            segment: Some(segment),
        }
    }
}

/// Where a deep-link name (`--tab NAME`, `XCR_DESKTOP_TAB`) opens. The names of the earlier
/// tabs keep working: `wallet` opens Home (holdings live there now), `send` opens Pay,
/// `exchange` Trade and `vault` the Safety Vault.
pub fn from_link(name: &str) -> Option<Target> {
    let name = name.trim().to_ascii_lowercase();
    let t = match name.as_str() {
        "wallet" | "home" | "earnings" => Target::screen(Screen::Home),
        "send" => Target::segment(Screen::Pay, 0),
        "receive" => Target::segment(Screen::Pay, 1),
        "request" | "invoices" => Target::segment(Screen::Pay, 2),
        "exchange" | "swap" => Target::segment(Screen::Trade, 0),
        "orders" => Target::segment(Screen::Trade, 1),
        "coins" | "cross-chain" => Target::segment(Screen::Trade, 2),
        "cash" => Target::segment(Screen::Trade, 3),
        "vault" => Target::segment(Screen::Grow, 0),
        "pools" => Target::segment(Screen::Grow, 1),
        "recovery" => Target::screen(Screen::Security),
        other => {
            return Screen::ALL
                .into_iter()
                .find(|s| s.link() == other)
                .map(Target::screen);
        }
    };
    Some(t)
}

/// The screen to open at start: `--tab NAME` (or `--tab=NAME`) on the command line, else
/// `XCR_DESKTOP_TAB`, else Home.
pub fn initial_target(args: &[String], env: Option<&str>) -> Target {
    let mut it = args.iter();
    let mut from_args = None;
    while let Some(a) = it.next() {
        if let Some(v) = a.strip_prefix("--tab=") {
            from_args = Some(v.to_owned());
        } else if a == "--tab" {
            from_args = it.next().cloned();
        }
    }
    from_args
        .as_deref()
        .or(env)
        .and_then(from_link)
        .unwrap_or(Target::screen(Screen::Home))
}

/// Something the command palette can do besides opening a screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Go(Target),
    ToggleHideBalances,
    Lock,
    ToggleTheme,
    ToggleEarning,
    ToggleSidebar,
    CheckForUpdates,
}

/// A command palette entry: what it's called, other words people might type, an icon, and
/// its keyboard shortcut if it has one.
pub struct Command {
    pub title: &'static str,
    pub keywords: &'static str,
    pub icon: Icon,
    pub action: Action,
    pub shortcut: Option<&'static str>,
}

const fn go(title: &'static str, keywords: &'static str, icon: Icon, target: Target) -> Command {
    Command {
        title,
        keywords,
        icon,
        action: Action::Go(target),
        shortcut: None,
    }
}

const fn act(
    title: &'static str,
    keywords: &'static str,
    icon: Icon,
    action: Action,
    shortcut: Option<&'static str>,
) -> Command {
    Command {
        title,
        keywords,
        icon,
        action,
        shortcut,
    }
}

/// Actions and sections the palette offers on top of the screens themselves.
pub const COMMANDS: &[Command] = &[
    go(
        "Send XCR",
        "pay transfer money",
        Icon::Send,
        Target::segment(Screen::Pay, 0),
    ),
    go(
        "Send another token",
        "token usdx transfer convert",
        Icon::Coins,
        Target::segment(Screen::Pay, 0),
    ),
    go(
        "Send a drop",
        "gift link friends claim",
        Icon::Share,
        Target::segment(Screen::Pay, 0),
    ),
    go(
        "Pending payments",
        "cancel cancellable window not final",
        Icon::Pending,
        Target::segment(Screen::Pay, 0),
    ),
    go(
        "Receive XCR",
        "address qr code handle deposit",
        Icon::Receive,
        Target::segment(Screen::Pay, 1),
    ),
    go(
        "Claim a drop or held payment",
        "redeem gift code",
        Icon::Download,
        Target::segment(Screen::Pay, 1),
    ),
    go(
        "Claim an @handle",
        "username name register",
        Icon::Contacts,
        Target::segment(Screen::Pay, 1),
    ),
    go(
        "Request money with an invoice",
        "dollars euros invoice bill local currency",
        Icon::Request,
        Target::segment(Screen::Pay, 2),
    ),
    go(
        "Pay buttons",
        "website shop checkout merchant",
        Icon::Merchant,
        Target::segment(Screen::Pay, 2),
    ),
    go(
        "Pre-signed transfers",
        "lane offline sign ahead schedule",
        Icon::Pending,
        Target::segment(Screen::Pay, 3),
    ),
    go(
        "Limited keys",
        "app script spending limit key",
        Icon::Key,
        Target::segment(Screen::Pay, 3),
    ),
    go(
        "Covered fees",
        "pay someone's fee sponsor",
        Icon::Coins,
        Target::segment(Screen::Pay, 3),
    ),
    go(
        "Swap tokens",
        "exchange convert buy sell",
        Icon::Swap,
        Target::segment(Screen::Trade, 0),
    ),
    go(
        "Do several trades at once",
        "bundle all or nothing",
        Icon::Bundle,
        Target::segment(Screen::Trade, 0),
    ),
    go(
        "Place an order",
        "limit order book bid ask",
        Icon::Trade,
        Target::segment(Screen::Trade, 1),
    ),
    go(
        "Trade other coins",
        "bitcoin cross-chain atomic htlc",
        Icon::Link,
        Target::segment(Screen::Trade, 2),
    ),
    go(
        "Buy or sell for cash",
        "bank transfer p2p fiat",
        Icon::Bank,
        Target::segment(Screen::Trade, 3),
    ),
    go(
        "Move money into the Safety Vault",
        "savings protect vault deposit withdraw",
        Icon::Vault,
        Target::segment(Screen::Grow, 0),
    ),
    go(
        "Add to a pool",
        "liquidity pool earn fees",
        Icon::Invest,
        Target::segment(Screen::Grow, 1),
    ),
    go(
        "Hold a payment for someone",
        "held escrow claim",
        Icon::Held,
        Target::screen(Screen::Together),
    ),
    go(
        "Group pledges",
        "pool goal crowdfund",
        Icon::Pledge,
        Target::screen(Screen::Together),
    ),
    go(
        "Burn with a receipt",
        "burn destroy receipt",
        Icon::Receipt,
        Target::screen(Screen::Together),
    ),
    go(
        "Deeds and endorsements",
        "deed certificate endorse",
        Icon::Deed,
        Target::screen(Screen::Ownership),
    ),
    go(
        "Prove this wallet is yours",
        "exchange challenge proof ownership",
        Icon::Ownership,
        Target::screen(Screen::Ownership),
    ),
    go(
        "Who can pay you",
        "deposit filter block",
        Icon::Filter,
        Target::screen(Screen::Ownership),
    ),
    go(
        "Export for taxes",
        "tax csv records spreadsheet",
        Icon::Report,
        Target::screen(Screen::Activity),
    ),
    go(
        "Power and GPU",
        "cpu eco max gpu boost mining",
        Icon::Earn,
        Target::screen(Screen::Mining),
    ),
    go(
        "Switch network",
        "practice mainnet testnet",
        Icon::Network,
        Target::screen(Screen::Node),
    ),
    go(
        "Show recovery phrase",
        "words backup seed 24",
        Icon::Phrase,
        Target::screen(Screen::Security),
    ),
    go(
        "Private balance",
        "shield privacy hidden",
        Icon::Hide,
        Target::screen(Screen::Advanced),
    ),
    go(
        "Licences",
        "open source fonts icons",
        Icon::Info,
        Target::screen(Screen::Settings),
    ),
    act(
        "Hide or show balances",
        "privacy figures",
        Icon::Hide,
        Action::ToggleHideBalances,
        Some("Ctrl+Shift+H"),
    ),
    act(
        "Lock wallet",
        "password",
        Icon::Lock,
        Action::Lock,
        Some("Ctrl+L"),
    ),
    act(
        "Switch light or dark",
        "theme appearance dark mode",
        Icon::Settings,
        Action::ToggleTheme,
        None,
    ),
    act(
        "Pause or resume earning",
        "mining stop start",
        Icon::Earn,
        Action::ToggleEarning,
        None,
    ),
    act(
        "Collapse or expand the sidebar",
        "menu navigation",
        Icon::Advanced,
        Action::ToggleSidebar,
        Some("Ctrl+B"),
    ),
    act(
        "Check for updates",
        "update version",
        Icon::Refresh,
        Action::CheckForUpdates,
        None,
    ),
];

/// Ctrl+1 … Ctrl+9 open the first nine screens.
pub fn screen_shortcut(screen: Screen) -> Option<String> {
    let i = Screen::ALL.iter().position(|s| *s == screen)?;
    (i < 9).then(|| format!("Ctrl+{}", i + 1))
}

/// Whether every word of `query` appears in `text` (case-insensitive).
pub fn matches(query: &str, text: &str) -> bool {
    let text = text.to_lowercase();
    query
        .split_whitespace()
        .all(|w| text.contains(&w.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_earlier_tab_names_still_open_the_right_place() {
        for (name, screen) in [
            ("wallet", Screen::Home),
            ("send", Screen::Pay),
            ("exchange", Screen::Trade),
            ("vault", Screen::Grow),
            ("advanced", Screen::Advanced),
            ("together", Screen::Together),
        ] {
            assert_eq!(from_link(name).map(|t| t.screen), Some(screen), "{name}");
        }
    }

    #[test]
    fn every_screen_has_a_link_name_and_is_in_one_group() {
        for s in Screen::ALL {
            assert_eq!(from_link(s.link()).map(|t| t.screen), Some(s));
            let n = GROUPS.iter().filter(|g| g.screens.contains(&s)).count();
            assert_eq!(n, 1, "{s:?} is in {n} groups");
        }
    }

    #[test]
    fn the_command_line_wins_over_the_environment() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            initial_target(&args(&["--tab", "trade"]), Some("vault")).screen,
            Screen::Trade
        );
        assert_eq!(
            initial_target(&args(&["--tab=node"]), None).screen,
            Screen::Node
        );
        assert_eq!(initial_target(&[], Some("vault")).screen, Screen::Grow);
        assert_eq!(initial_target(&[], Some("nonsense")).screen, Screen::Home);
    }

    #[test]
    fn search_matches_every_word() {
        assert!(matches("send tok", "Send another token"));
        assert!(!matches("send vault", "Send another token"));
    }
}
