//! Builds xcr-credits.org (`web/org/`) from the project's Markdown documents and the
//! hand-written page bodies in `web/org/src/`.
//!
//! A single file with no dependencies beyond the Rust standard library and no network access, so
//! the site stays static and anyone with the workspace toolchain can rebuild it. From the
//! repository root:
//!
//! ```text
//! rustc --edition 2021 -O web/org/tools/build.rs --out-dir target/org-build
//! target/org-build/build            # regenerate web/org/**/index.html
//! target/org-build/build serve      # preview web/ at http://127.0.0.1:8080/org/
//! ```
//!
//! The generated HTML is committed. Rebuild whenever a source document changes.
//!
//! The Markdown reader covers what the project's documents use: headings, paragraphs, nested
//! lists (continuation lines indented to the item's text), task lists, tables with alignment,
//! fenced code, rules, emphasis, code spans, links, HTML comments (dropped) and TeX maths
//! (`$…$`, `$$…$$`), which becomes MathML so browsers render it natively.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const GITHUB_BLOB: &str = "https://github.com/xcr-org/xcr-credits/blob/main/";
const SITE_TITLE: &str = "Credits Project";

// ---------------------------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------------------------

/// One output page. `dir` is relative to `web/org/` ("" for the home page).
struct Page {
    dir: &'static str,
    title: &'static str,
    description: &'static str,
    /// Which header link is current.
    nav: &'static str,
    body: Body,
}

enum Body {
    /// A hand-written body in `web/org/src/`.
    Hand(&'static str),
    /// One or more Markdown documents (paths from the repository root), shown with the docs
    /// sidebar. `intro` is an optional hand-written block (in `web/org/src/`) shown first.
    /// `outro` is one shown last; its <h2> ids join the contents list.
    Doc { sources: &'static [&'static str], intro: Option<&'static str>, outro: Option<&'static str> },
}

const PAGES: &[Page] = &[
    Page {
        dir: "",
        title: "The Credits project",
        description: "Credits (XCR) is an open-source project building private, instant digital cash with a fair launch. Its principles, its documents and the road to mainnet on 1 January 2027.",
        nav: "home",
        body: Body::Hand("home.html"),
    },
    Page {
        dir: "whitepaper/",
        title: "Whitepaper",
        description: "The Credits (XCR) technical whitepaper: fair launch, sub-second finality, privacy by default and quantum resistance from launch.",
        nav: "whitepaper",
        body: Body::Doc { sources: &["docs/WHITEPAPER.md"], intro: None, outro: None },
    },
    Page {
        dir: "how-it-works/",
        title: "How it works",
        description: "How Credits earns new coins, makes payments final in one round trip, keeps payments private and resists quantum computers, in plain words.",
        nav: "how",
        body: Body::Hand("how-it-works.html"),
    },
    Page {
        dir: "how-it-works/consensus/",
        title: "Consensus specification",
        description: "The Credits consensus specification: Proof of Network Compute, the Epoch Share-DAG, committees and issuance.",
        nav: "how",
        body: Body::Doc { sources: &["docs/CONSENSUS_PONC.md"], intro: None, outro: None },
    },
    Page {
        dir: "how-it-works/quantum/",
        title: "Quantum readiness",
        description: "How quantum computing affects Credits, what was checked, the decisions made and the status of every work item.",
        nav: "how",
        body: Body::Doc { sources: &["docs/QUANTUM_READINESS.md"], intro: None, outro: None },
    },
    Page {
        dir: "how-it-works/privacy/",
        title: "Privacy specification",
        description: "How Credits keeps payments private, and how people can still show a shop or an auditor what it needs: stealth addresses, the private pool, proofs and receipts.",
        nav: "privacy",
        body: Body::Doc { sources: &["docs/ZK_COMPLIANCE.md"], intro: None, outro: None },
    },
    Page {
        dir: "safety/",
        title: "Safety",
        description: "How Credits protects your money in everyday situations: a stolen phone, a look-alike address, a payment you regret, being forced to unlock, a lost phone.",
        nav: "safety",
        body: Body::Hand("safety.html"),
    },
    Page {
        dir: "privacy/",
        title: "Privacy",
        description: "What other people can and can't see when you use Credits, with everyday examples, and how to show only what someone needs to see.",
        nav: "privacy",
        body: Body::Hand("privacy.html"),
    },
    Page {
        dir: "upgrades/",
        title: "Upgrades and governance",
        description: "How the rules of Credits change after launch, who decides, and which rules can never change.",
        nav: "upgrades",
        body: Body::Doc { sources: &["docs/UPGRADES.md"], intro: Some("upgrades-intro.html"), outro: None },
    },
    Page {
        dir: "roadmap/",
        title: "Roadmap and status",
        description: "What exists today, what lands before mainnet on 1 January 2027, and what follows.",
        nav: "roadmap",
        body: Body::Hand("roadmap.html"),
    },
    Page {
        dir: "security/",
        title: "Security",
        description: "How to report a vulnerability in Credits privately, and how Credits protects users' funds and the network.",
        nav: "security",
        body: Body::Doc { sources: &["docs/SECURITY.md"], intro: Some("security-intro.html"), outro: None },
    },
    Page {
        dir: "licence/",
        title: "Licence and trademark",
        description: "Credits is free software under AGPL-3.0-or-later, with two exceptions. How the Credits name and mark may be used.",
        nav: "licence",
        body: Body::Doc { sources: &["LICENSING.md", "TRADEMARK.md"], intro: None, outro: Some("licence-notices.html") },
    },
    Page {
        dir: "brand/",
        title: "Brand kit",
        description: "The Credits mark, colours, type and usage rules.",
        nav: "brand",
        body: Body::Hand("brand.html"),
    },
];

/// Header links: (key, label, dir).
const NAV: &[(&str, &str, &str)] = &[
    ("how", "How it works", "how-it-works/"),
    ("safety", "Safety", "safety/"),
    ("privacy", "Privacy", "privacy/"),
    ("upgrades", "Governance", "upgrades/"),
    ("roadmap", "Roadmap", "roadmap/"),
];

/// Repository documents that have a page on this site, and where.
fn doc_route(repo_path: &str) -> Option<&'static str> {
    Some(match repo_path {
        "docs/WHITEPAPER.md" => "whitepaper/",
        "docs/CONSENSUS_PONC.md" => "how-it-works/consensus/",
        "docs/QUANTUM_READINESS.md" => "how-it-works/quantum/",
        "docs/ZK_COMPLIANCE.md" => "how-it-works/privacy/",
        "docs/UPGRADES.md" => "upgrades/",
        "docs/SECURITY.md" => "security/",
        "LICENSING.md" => "licence/",
        "TRADEMARK.md" => "licence/#trademark",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------------

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = PathBuf::from(".");
    if !root.join("docs/WHITEPAPER.md").exists() || !root.join("web/org").exists() {
        eprintln!("Run this from the repository root (the folder with docs/ and web/).");
        std::process::exit(2);
    }
    if args.get(1).map(String::as_str) == Some("serve") {
        let port = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(8080u16);
        serve(&root.join("web"), port);
        return;
    }
    let icons = load_icons(&root.join("web/org/src/icons"));
    for page in PAGES {
        let html = render_page(&root, page, &icons);
        let out = root.join("web/org").join(page.dir).join("index.html");
        fs::create_dir_all(out.parent().unwrap()).expect("create output folder");
        fs::write(&out, html).expect("write page");
        println!("wrote {}", out.display());
    }
    // The brand kit offers the mark as downloads; keep the copies in step with assets/brand.
    for file in [
        "credits-mark.svg",
        "credits-mark-small.svg",
        "credit-symbol.svg",
        "png/credits-32.png",
        "png/credits-200.png",
        "png/credits-256.png",
        "png/credits-512.png",
        "png/credits-1024.png",
    ] {
        let bytes = fs::read(root.join("assets/brand").join(file)).expect("read brand file");
        let name = Path::new(file).file_name().unwrap();
        fs::write(root.join("web/org/brand").join(name), bytes).expect("copy brand file");
        println!("wrote web/org/brand/{}", name.to_string_lossy());
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

fn load_icons(dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for entry in fs::read_dir(dir).expect("read icons folder") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("svg") {
            let name = path.file_stem().unwrap().to_string_lossy().to_string();
            let svg = read(&path);
            // Strip any comment or XML prologue, keep the <svg> element on one line.
            let start = svg.find("<svg").expect("svg element");
            let svg = svg[start..].trim().replace('\n', "");
            let svg = svg.replacen("<svg", "<svg class=\"icon\" aria-hidden=\"true\" focusable=\"false\"", 1);
            map.insert(name, svg);
        }
    }
    map
}

/// Replaces `{{root}}` with the relative path to the site root and `{{icon:name}}` with the
/// inline icon.
fn expand(template: &str, root_rel: &str, icons: &HashMap<String, String>) -> String {
    let mut s = template.replace("{{root}}", root_rel);
    while let Some(start) = s.find("{{icon:") {
        let end = s[start..].find("}}").expect("unclosed icon placeholder") + start;
        let name = &s[start + 7..end];
        let svg = icons.get(name).unwrap_or_else(|| panic!("unknown icon {name}"));
        s.replace_range(start..end + 2, svg);
    }
    s
}

fn root_rel(dir: &str) -> String {
    let depth = dir.matches('/').count();
    if depth == 0 { "./".into() } else { "../".repeat(depth) }
}

// ---------------------------------------------------------------------------------------------
// Page shell
// ---------------------------------------------------------------------------------------------

fn render_page(root: &Path, page: &Page, icons: &HashMap<String, String>) -> String {
    let rr = root_rel(page.dir);
    let main = match &page.body {
        Body::Hand(file) => read(&root.join("web/org/src").join(file)),
        Body::Doc { sources, intro, outro } => {
            let intro = intro.map(|f| read(&root.join("web/org/src").join(f)));
            let outro = outro.map(|f| read(&root.join("web/org/src").join(f)));
            render_doc_page(root, page, sources, intro.as_deref(), outro.as_deref(), &rr)
        }
    };
    let full_title = if page.dir.is_empty() {
        format!("{SITE_TITLE}: private, instant digital cash")
    } else {
        format!("{} · {SITE_TITLE}", page.title)
    };
    let shell = read(&root.join("web/org/src/_shell.html"));
    let mut nav = String::new();
    for (key, label, dir) in NAV {
        let current = if *key == page.nav { " aria-current=\"page\"" } else { "" };
        nav.push_str(&format!("<a href=\"{{{{root}}}}{dir}\"{current}>{label}</a>\n"));
    }
    let html = shell
        .replace("{{title}}", &escape(&full_title))
        .replace("{{description}}", &escape(page.description))
        .replace("{{nav}}", &nav)
        .replace("{{main}}", &main);
    expand(&html, &rr, icons)
}

fn render_doc_page(root: &Path, page: &Page, sources: &[&str], intro: Option<&str>, outro: Option<&str>, rr: &str) -> String {
    let mut body = String::new();
    let mut toc: Vec<(String, String)> = Vec::new();
    let mut ids = Ids::default();
    for (i, src) in sources.iter().enumerate() {
        let md = read(&root.join(src));
        let ctx = Ctx { src, rr: rr.to_string() };
        let mut doc = Doc { ctx: &ctx, ids: &mut ids, headings: Vec::new(), shift: usize::from(i > 0) };
        let lines: Vec<&str> = md.lines().collect();
        let mut html = doc.blocks(&lines, false);
        // A hand-written intro goes after the document's title and summary, before its first
        // rule (or at the top when it has none).
        if let (0, Some(intro)) = (i, intro) {
            let at = html.find("<hr>").unwrap_or(0);
            html.insert_str(at, &format!("{intro}\n"));
        }
        // Later documents on one page sit one heading level down (one <h1> per page), and their
        // title gets a short id so it can be linked to (licence/#trademark).
        if i > 0 {
            if let Some(stem) = Path::new(src).file_stem() {
                let id = stem.to_string_lossy().to_lowercase();
                if let Some(pos) = html.find("<h2 id=\"") {
                    html.insert_str(pos + 3, " data-doc");
                    html.insert_str(pos, &format!("<span id=\"{id}\" class=\"anchor\"></span>\n"));
                }
            }
        }
        for (level, id, text) in doc.headings {
            if level == 2 {
                toc.push((id, text));
            }
        }
        body.push_str(&html);
        body.push_str(&format!(
            "<p class=\"source-note\">This page is generated from <a href=\"{GITHUB_BLOB}{src}\"><code>{src}</code></a> in the Credits repository, which is the source of truth.</p>\n"
        ));
    }
    if let Some(outro) = outro {
        body.push_str(outro);
        for part in outro.split("<h2 id=\"").skip(1) {
            let id = part.split('"').next().unwrap_or_default();
            let text = part.split_once('>').map(|(_, r)| r.split('<').next().unwrap_or_default()).unwrap_or_default();
            toc.push((id.to_string(), text.trim().to_string()));
        }
    }

    let mut nav = String::new();
    nav.push_str("<nav class=\"docs-nav\" aria-label=\"Project documents\">\n<details class=\"docs-toc\" data-open-wide>\n<summary>{{icon:list}}<span>Contents</span></summary>\n");
    nav.push_str("<h2 class=\"nav-title\">Documents</h2>\n");
    let docs_list: &[(&str, &str)] = &[
        ("whitepaper/", "Whitepaper"),
        ("how-it-works/", "How it works"),
        ("how-it-works/consensus/", "Consensus specification"),
        ("how-it-works/quantum/", "Quantum readiness"),
        ("safety/", "Safety"),
        ("privacy/", "Privacy"),
        ("how-it-works/privacy/", "Privacy specification"),
        ("upgrades/", "Upgrades and governance"),
        ("roadmap/", "Roadmap and status"),
        ("security/", "Security"),
        ("licence/", "Licence and trademark"),
        ("brand/", "Brand kit"),
    ];
    for (dir, label) in docs_list {
        let current = if *dir == page.dir { " aria-current=\"page\"" } else { "" };
        nav.push_str(&format!("<a href=\"{rr}{dir}\"{current}>{label}</a>\n"));
    }
    nav.push_str("<h2 class=\"nav-title\">On this page</h2>\n");
    for (id, text) in &toc {
        nav.push_str(&format!("<a href=\"#{id}\">{text}</a>\n"));
    }
    nav.push_str("</details>\n</nav>\n");

    format!(
        "<div class=\"container docs-layout\">\n{nav}<article class=\"prose doc\">\n{body}</article>\n</div>\n"
    )
}

// ---------------------------------------------------------------------------------------------
// Markdown: blocks
// ---------------------------------------------------------------------------------------------

struct Ctx<'a> {
    /// Repository path of the document, for resolving relative links.
    src: &'a str,
    /// Relative path from the page to the site root.
    rr: String,
}

#[derive(Default)]
struct Ids {
    used: HashMap<String, usize>,
}

impl Ids {
    fn unique(&mut self, base: &str) -> String {
        let n = self.used.entry(base.to_string()).or_insert(0);
        *n += 1;
        if *n == 1 { base.to_string() } else { format!("{base}-{}", *n - 1) }
    }
}

struct Doc<'a, 'b> {
    ctx: &'a Ctx<'a>,
    ids: &'b mut Ids,
    headings: Vec<(usize, String, String)>,
    /// Heading levels are pushed down by this much.
    shift: usize,
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// A list marker: returns (indent, ordered, number, content column, content).
fn list_marker(line: &str) -> Option<(usize, bool, u32, usize, &str)> {
    let ind = indent_of(line);
    let rest = &line[ind..];
    if let Some(r) = rest.strip_prefix("- ").or_else(|| rest.strip_prefix("* ")) {
        return Some((ind, false, 0, ind + 2, r));
    }
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if !digits.is_empty() && digits.len() < 4 {
        let after = &rest[digits.len()..];
        if let Some(r) = after.strip_prefix(". ") {
            return Some((ind, true, digits.parse().unwrap(), ind + digits.len() + 2, r));
        }
    }
    None
}

fn is_table_sep(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|') && t.contains('-') && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

fn is_hr(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 3 && (t.chars().all(|c| c == '-') || t.chars().all(|c| c == '*'))
}

fn starts_block(lines: &[&str], i: usize) -> bool {
    let l = lines[i];
    let t = l.trim_start();
    t.starts_with('#') && t.trim_start_matches('#').starts_with(' ')
        || t.starts_with("```")
        || t.starts_with("$$")
        || t.starts_with("<!--")
        || is_hr(l)
        || list_marker(l).is_some()
        || (t.starts_with('|') && i + 1 < lines.len() && is_table_sep(lines[i + 1]))
}

impl<'a, 'b> Doc<'a, 'b> {
    /// Renders a run of lines (already de-indented to this container) as HTML blocks.
    /// `tight` renders paragraphs without `<p>` (inside tight list items).
    fn blocks(&mut self, lines: &[&str], tight: bool) -> String {
        let mut out = String::new();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            let t = line.trim();
            if t.is_empty() {
                i += 1;
                continue;
            }
            // HTML comment (possibly several lines): dropped.
            if t.starts_with("<!--") {
                while i < lines.len() && !lines[i].contains("-->") {
                    i += 1;
                }
                i += 1;
                continue;
            }
            // Fenced code.
            if let Some(lang) = t.strip_prefix("```") {
                let mut code = String::new();
                i += 1;
                while i < lines.len() && !lines[i].trim_start().starts_with("```") {
                    code.push_str(lines[i]);
                    code.push('\n');
                    i += 1;
                }
                i += 1;
                let label = if lang.is_empty() { String::new() } else { format!(" data-lang=\"{}\"", escape(lang)) };
                out.push_str(&format!("<pre tabindex=\"0\"{label}><code>{}</code></pre>\n", escape(code.trim_end())));
                continue;
            }
            // Display maths.
            if t.starts_with("$$") {
                let mut tex = t.trim_start_matches("$$").to_string();
                if !(t.len() > 2 && t.ends_with("$$")) {
                    i += 1;
                    while i < lines.len() && !lines[i].contains("$$") {
                        tex.push(' ');
                        tex.push_str(lines[i].trim());
                        i += 1;
                    }
                    if i < lines.len() {
                        tex.push(' ');
                        tex.push_str(lines[i].trim());
                    }
                }
                let tex = tex.trim().trim_end_matches("$$").trim();
                out.push_str(&format!("<div class=\"math-block\">{}</div>\n", tex_to_mathml(tex, true)));
                i += 1;
                continue;
            }
            // Heading.
            if t.starts_with('#') {
                let hashes = t.chars().take_while(|&c| c == '#').count();
                if hashes <= 6 && t[hashes..].starts_with(' ') {
                    let level = (hashes + self.shift).min(6);
                    let text = t[hashes..].trim();
                    let html = inline(text, self.ctx);
                    let id = self.ids.unique(&slug(&strip_icons(text)));
                    let toc_text = strip_tags(&strip_icon_html(&html)).trim().to_string();
                    self.headings.push((level, id.clone(), toc_text));
                    out.push_str(&format!(
                        "<h{level} id=\"{id}\">{html} <a class=\"heading-anchor\" href=\"#{id}\" aria-label=\"Link to this section\">#</a></h{level}>\n"
                    ));
                    i += 1;
                    continue;
                }
            }
            if is_hr(line) {
                out.push_str("<hr>\n");
                i += 1;
                continue;
            }
            // Table.
            if t.starts_with('|') && i + 1 < lines.len() && is_table_sep(lines[i + 1]) {
                let head = split_row(lines[i]);
                let aligns: Vec<&str> = split_row(lines[i + 1])
                    .iter()
                    .map(|c| {
                        let c = c.trim();
                        match (c.starts_with(':'), c.ends_with(':')) {
                            (true, true) => "center",
                            (false, true) => "right",
                            _ => "",
                        }
                    })
                    .collect();
                let style = |j: usize| match aligns.get(j) {
                    Some(&"center") => " class=\"ta-center\"",
                    Some(&"right") => " class=\"ta-right\"",
                    _ => "",
                };
                let mut t_html = String::from("<div class=\"table-scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Table\">\n<table>\n<thead><tr>");
                for (j, c) in head.iter().enumerate() {
                    t_html.push_str(&format!("<th scope=\"col\"{}>{}</th>", style(j), inline(c.trim(), self.ctx)));
                }
                t_html.push_str("</tr></thead>\n<tbody>\n");
                i += 2;
                while i < lines.len() && lines[i].trim().starts_with('|') {
                    t_html.push_str("<tr>");
                    for (j, c) in split_row(lines[i]).iter().enumerate() {
                        t_html.push_str(&format!("<td{}>{}</td>", style(j), inline(c.trim(), self.ctx)));
                    }
                    t_html.push_str("</tr>\n");
                    i += 1;
                }
                t_html.push_str("</tbody>\n</table>\n</div>\n");
                out.push_str(&t_html);
                continue;
            }
            // List.
            if let Some((base_ind, ordered, start, _, _)) = list_marker(line) {
                let (html, next) = self.list(lines, i, base_ind, ordered, start);
                out.push_str(&html);
                i = next;
                continue;
            }
            // Paragraph: until a blank line or the start of another block.
            let mut para = vec![t];
            i += 1;
            while i < lines.len() && !lines[i].trim().is_empty() && !starts_block(lines, i) {
                para.push(lines[i].trim());
                i += 1;
            }
            let text = inline(&para.join(" "), self.ctx);
            if tight {
                out.push_str(&text);
                out.push('\n');
            } else {
                out.push_str(&format!("<p>{text}</p>\n"));
            }
        }
        out
    }

    /// Renders a list starting at `lines[i]`; returns the HTML and the index after it.
    fn list(&mut self, lines: &[&str], mut i: usize, base_ind: usize, ordered: bool, start: u32) -> (String, usize) {
        // Collect items: each is (content lines de-indented, had blank line inside).
        let mut items: Vec<(Vec<String>, bool, bool)> = Vec::new(); // lines, loose, task-state
        let mut loose_list = false;
        while i < lines.len() {
            let Some((ind, ord, _, col, content)) = list_marker(lines[i]) else { break };
            if ind != base_ind || ord != ordered {
                break;
            }
            let mut body: Vec<String> = vec![content.to_string()];
            let mut loose = false;
            i += 1;
            loop {
                if i >= lines.len() {
                    break;
                }
                let l = lines[i];
                if l.trim().is_empty() {
                    // A blank line continues the item only if the next non-blank line is
                    // indented to the item's content.
                    let mut j = i;
                    while j < lines.len() && lines[j].trim().is_empty() {
                        j += 1;
                    }
                    if j < lines.len() && indent_of(lines[j]) >= col {
                        loose = true;
                        body.push(String::new());
                        i += 1;
                        continue;
                    }
                    // A blank line between two items of the same list makes the list loose.
                    if j < lines.len() {
                        if let Some((ind2, ord2, ..)) = list_marker(lines[j]) {
                            if ind2 == base_ind && ord2 == ordered {
                                loose_list = true;
                            }
                        }
                    }
                    break;
                }
                if indent_of(l) >= col {
                    body.push(l[col..].to_string());
                    i += 1;
                    continue;
                }
                // A wrapped line indented less than the content but more than the marker, and
                // not itself a marker, is still a continuation.
                if indent_of(l) > base_ind && list_marker(l).is_none() {
                    body.push(l.trim_start().to_string());
                    i += 1;
                    continue;
                }
                break;
            }
            let mut task = false;
            if let Some(first) = body.first_mut() {
                if let Some(rest) = first.strip_prefix("[ ] ").or_else(|| first.strip_prefix("[x] ")) {
                    *first = rest.to_string();
                    task = true;
                }
            }
            items.push((body, loose, task));
            // Skip blank lines between items.
            while i < lines.len() && lines[i].trim().is_empty() {
                let mut j = i;
                while j < lines.len() && lines[j].trim().is_empty() {
                    j += 1;
                }
                match lines.get(j).and_then(|l| list_marker(l)) {
                    Some((ind2, ord2, ..)) if ind2 == base_ind && ord2 == ordered => i = j,
                    _ => break,
                }
            }
        }
        let tag = if ordered { "ol" } else { "ul" };
        let any_task = items.iter().any(|it| it.2);
        let mut attrs = String::new();
        if ordered && start != 1 {
            attrs.push_str(&format!(" start=\"{start}\""));
        }
        if any_task {
            attrs.push_str(" class=\"checklist\"");
        }
        let mut out = format!("<{tag}{attrs}>\n");
        for (body, loose, _task) in items {
            let refs: Vec<&str> = body.iter().map(String::as_str).collect();
            let inner = self.blocks(&refs, !(loose || loose_list));
            out.push_str(&format!("<li>{}</li>\n", inner.trim_end()));
        }
        out.push_str(&format!("</{tag}>\n"));
        (out, i)
    }
}

fn split_row(line: &str) -> Vec<String> {
    let t = line.trim();
    let t = t.strip_prefix('|').unwrap_or(t);
    let t = t.strip_suffix('|').unwrap_or(t);
    // Split on pipes that are not inside code spans or escaped.
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_code = false;
    let mut prev = ' ';
    for c in t.chars() {
        if c == '`' {
            in_code = !in_code;
        }
        if c == '|' && !in_code && prev != '\\' {
            cells.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        prev = c;
    }
    cells.push(cur);
    cells
}

// ---------------------------------------------------------------------------------------------
// Markdown: inline
// ---------------------------------------------------------------------------------------------

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

const STATUS_EMOJI: &[(&str, &str)] = &[
    ("\u{2705}", "<span class=\"status-icon success\">{{icon:check-circle}}</span>"),
    ("\u{274C}", "<span class=\"status-icon danger\">{{icon:x-circle}}</span>"),
    ("\u{26A0}\u{FE0F}", "<span class=\"status-icon warning\">{{icon:warning}}</span>"),
    ("\u{26A0}", "<span class=\"status-icon warning\">{{icon:warning}}</span>"),
    ("\u{23F3}", "<span class=\"status-icon muted\">{{icon:clock}}</span>"),
];

fn strip_icons(s: &str) -> String {
    let mut s = s.to_string();
    for (e, _) in STATUS_EMOJI {
        s = s.replace(e, "");
    }
    s
}

fn strip_icon_html(s: &str) -> String {
    let mut s = s.to_string();
    for (_, h) in STATUS_EMOJI {
        s = s.replace(h, "");
    }
    s
}

/// GitHub-style heading ids.
fn slug(text: &str) -> String {
    let plain = text.replace('`', "").replace("**", "");
    // Drop link targets: [text](url) -> text
    let mut s = String::new();
    let mut chars = plain.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ']' && chars.peek() == Some(&'(') {
            for d in chars.by_ref() {
                if d == ')' {
                    break;
                }
            }
            continue;
        }
        if c == '[' {
            continue;
        }
        s.push(c);
    }
    s.trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                Some(c)
            } else if c == ' ' {
                Some('-')
            } else {
                None
            }
        })
        .collect()
}

fn resolve_link(url: &str, ctx: &Ctx) -> String {
    if url.starts_with("http://") || url.starts_with("https://") || url.starts_with("mailto:") || url.starts_with('#') {
        return url.to_string();
    }
    let (path, frag) = match url.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (url, None),
    };
    // Resolve relative to the document's folder.
    let base: Vec<&str> = match ctx.src.rfind('/') {
        Some(p) => ctx.src[..p].split('/').collect(),
        None => Vec::new(),
    };
    let mut parts: Vec<&str> = base;
    for seg in path.split('/') {
        match seg {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let repo_path = parts.join("/");
    if let Some(route) = doc_route(&repo_path) {
        let mut u = format!("{}{}", ctx.rr, route);
        if let Some(f) = frag {
            if !u.contains('#') {
                u.push('#');
                u.push_str(f);
            }
        }
        return u;
    }
    let mut u = format!("{GITHUB_BLOB}{repo_path}");
    if let Some(f) = frag {
        u.push('#');
        u.push_str(f);
    }
    u
}

/// Renders inline Markdown. Code spans and maths are protected first, then the text is escaped
/// and links and emphasis are applied.
fn inline(text: &str, ctx: &Ctx) -> String {
    let mut slots: Vec<String> = Vec::new();
    let mut s = String::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let slot = |slots: &mut Vec<String>, html: String| -> String {
        slots.push(html);
        format!("\u{E000}{}\u{E001}", slots.len() - 1)
    };
    while i < chars.len() {
        let c = chars[i];
        if c == '`' {
            let ticks = chars[i..].iter().take_while(|&&c| c == '`').count();
            let fence: String = "`".repeat(ticks);
            let rest: String = chars[i + ticks..].iter().collect();
            if let Some(end) = rest.find(&fence) {
                let code: String = rest[..end].to_string();
                s.push_str(&slot(&mut slots, format!("<code>{}</code>", escape(code.trim()))));
                i += ticks + rest[..end].chars().count() + ticks;
                continue;
            }
        }
        if c == '$' && i + 1 < chars.len() && chars[i + 1] != ' ' && !chars[i + 1].is_ascii_digit() && chars[i + 1] != '$' {
            if let Some(off) = chars[i + 1..].iter().position(|&d| d == '$') {
                let end = i + 1 + off;
                let after_ok = chars.get(end + 1).map_or(true, |d| !d.is_ascii_digit());
                if chars[end - 1] != ' ' && after_ok {
                    let tex: String = chars[i + 1..end].iter().collect();
                    s.push_str(&slot(&mut slots, tex_to_mathml(&tex, false)));
                    i = end + 1;
                    continue;
                }
            }
        }
        if c == '\\' && i + 1 < chars.len() && "\\`*_[]()#|$<>".contains(chars[i + 1]) {
            s.push_str(&slot(&mut slots, escape(&chars[i + 1].to_string())));
            i += 2;
            continue;
        }
        s.push(c);
        i += 1;
    }
    let mut s = escape(&s);

    // Links: [text](url)
    let mut out = String::new();
    let mut rest = s.as_str();
    while let Some(open) = rest.find('[') {
        let Some(close_rel) = rest[open..].find("](") else { break };
        let close = open + close_rel;
        let Some(end_rel) = rest[close + 2..].find(')') else { break };
        let end = close + 2 + end_rel;
        let label = &rest[open + 1..close];
        let url = &rest[close + 2..end];
        if label.contains('[') || url.contains(' ') {
            out.push_str(&rest[..open + 1]);
            rest = &rest[open + 1..];
            continue;
        }
        out.push_str(&rest[..open]);
        let raw_url = url.replace("&amp;", "&");
        let href = resolve_link(&raw_url, ctx);
        out.push_str(&format!("<a href=\"{}\">{}</a>", escape(&href), label));
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    s = out;

    s = pair_replace(&s, "**", "<strong>", "</strong>");
    s = pair_replace_single_star(&s);

    for (e, h) in STATUS_EMOJI {
        s = s.replace(e, h);
    }

    // Restore protected spans.
    while let Some(start) = s.find('\u{E000}') {
        let end = s[start..].find('\u{E001}').unwrap() + start;
        let n: usize = s[start + 3..end].parse().unwrap();
        let html = slots[n].clone();
        s.replace_range(start..end + 3, &html);
    }
    s
}

fn pair_replace(s: &str, marker: &str, open: &str, close: &str) -> String {
    let parts: Vec<&str> = s.split(marker).collect();
    if parts.len() < 3 {
        return s.to_string();
    }
    let mut out = String::new();
    let pairs = (parts.len() - 1) / 2;
    for (k, p) in parts.iter().enumerate() {
        out.push_str(p);
        if k < parts.len() - 1 {
            if k < pairs * 2 {
                out.push_str(if k % 2 == 0 { open } else { close });
            } else {
                out.push_str(marker);
            }
        }
    }
    out
}

/// `*text*` → `<em>` when the stars hug the text (so `2 * 3` and `a*b` are left alone).
fn pair_replace_single_star(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] != ' ' && chars[i + 1] != '*'
            && (i == 0 || !chars[i - 1].is_alphanumeric())
        {
            if let Some(off) = chars[i + 1..].iter().position(|&c| c == '*') {
                let end = i + 1 + off;
                if chars[end - 1] != ' ' && chars.get(end + 1).map_or(true, |c| !c.is_alphanumeric()) {
                    out.push_str("<em>");
                    out.extend(&chars[i + 1..end]);
                    out.push_str("</em>");
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// TeX → MathML (the subset the documents use)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Cmd(String),
    Ch(char),
    Num(String),
    Open,
    Close,
    Sub,
    Sup,
}

fn tex_tokens(tex: &str) -> Vec<Tok> {
    let tex = tex.replace("{,}", ",");
    let chars: Vec<char> = tex.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                let mut name = String::new();
                i += 1;
                if i < chars.len() && !chars[i].is_ascii_alphabetic() {
                    name.push(chars[i]);
                    i += 1;
                } else {
                    while i < chars.len() && chars[i].is_ascii_alphabetic() {
                        name.push(chars[i]);
                        i += 1;
                    }
                }
                toks.push(Tok::Cmd(name));
                continue;
            }
            '{' => toks.push(Tok::Open),
            '}' => toks.push(Tok::Close),
            '_' => toks.push(Tok::Sub),
            '^' => toks.push(Tok::Sup),
            d if d.is_ascii_digit() => {
                let mut n = String::new();
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_ascii_digit()
                        || ((ch == ',' || ch == '.') && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() && !n.is_empty())
                    {
                        n.push(ch);
                        i += 1;
                    } else {
                        break;
                    }
                }
                toks.push(Tok::Num(n));
                continue;
            }
            _ => toks.push(Tok::Ch(c)),
        }
        i += 1;
    }
    toks
}

struct TexParser {
    toks: Vec<Tok>,
    pos: usize,
}

impl TexParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn seq(&mut self) -> String {
        let mut out = String::new();
        while let Some(t) = self.peek() {
            if *t == Tok::Close {
                break;
            }
            if let Some(atom) = self.scripted() {
                out.push_str(&atom);
            }
        }
        out
    }
    fn scripted(&mut self) -> Option<String> {
        let (base, is_sum) = self.atom()?;
        let mut sub = None;
        let mut sup = None;
        loop {
            match self.peek() {
                Some(Tok::Sub) => {
                    self.next();
                    sub = self.atom().map(|a| a.0);
                }
                Some(Tok::Sup) => {
                    self.next();
                    sup = self.atom().map(|a| a.0);
                }
                _ => break,
            }
        }
        let (s1, s2, s3) = if is_sum { ("munder", "mover", "munderover") } else { ("msub", "msup", "msubsup") };
        Some(match (sub, sup) {
            (None, None) => base,
            (Some(b), None) => format!("<{s1}>{base}{b}</{s1}>"),
            (None, Some(p)) => format!("<{s2}>{base}{p}</{s2}>"),
            (Some(b), Some(p)) => format!("<{s3}>{base}{b}{p}</{s3}>"),
        })
    }
    /// One atom; the flag says whether it is a large operator (Σ) whose limits go under it.
    fn atom(&mut self) -> Option<(String, bool)> {
        let t = self.next()?;
        Some(match t {
            Tok::Open => {
                let inner = self.seq();
                self.next(); // Close
                (format!("<mrow>{inner}</mrow>"), false)
            }
            Tok::Close => (String::new(), false),
            Tok::Num(n) => (format!("<mn>{n}</mn>"), false),
            Tok::Sub | Tok::Sup => (String::new(), false),
            Tok::Ch(c) if c.is_whitespace() => return self.atom().or(Some((String::new(), false))),
            Tok::Ch(c) if c.is_alphabetic() => (format!("<mi>{c}</mi>"), false),
            Tok::Ch('-') => ("<mo>\u{2212}</mo>".into(), false),
            Tok::Ch(c) => (format!("<mo>{}</mo>", escape(&c.to_string())), false),
            Tok::Cmd(name) => match name.as_str() {
                "text" | "mathrm" => {
                    let mut txt = String::new();
                    if self.peek() == Some(&Tok::Open) {
                        self.next();
                        while let Some(t) = self.next() {
                            match t {
                                Tok::Close => break,
                                Tok::Ch(c) => txt.push(c),
                                Tok::Num(n) => txt.push_str(&n),
                                Tok::Sub => txt.push('_'),
                                Tok::Sup => txt.push('^'),
                                _ => {}
                            }
                        }
                    }
                    (format!("<mtext>{}</mtext>", escape(&txt)), false)
                }
                "frac" => {
                    let a = self.atom().map(|a| a.0).unwrap_or_default();
                    let b = self.atom().map(|a| a.0).unwrap_or_default();
                    (format!("<mfrac>{a}{b}</mfrac>"), false)
                }
                "left" | "right" => {
                    let d = match self.next() {
                        Some(Tok::Ch(c)) => escape(&c.to_string()),
                        Some(Tok::Cmd(c)) => symbol(&c).unwrap_or("").to_string(),
                        _ => String::new(),
                    };
                    (format!("<mo stretchy=\"true\">{d}</mo>"), false)
                }
                "sum" => ("<mo>\u{2211}</mo>".into(), true),
                "min" | "max" | "log" => (format!("<mi>{name}</mi>"), false),
                "," | ";" | " " => ("<mspace width=\"0.2em\"></mspace>".into(), false),
                "gamma" => ("<mi>\u{3B3}</mi>".into(), false),
                other => match symbol(other) {
                    Some(sym) => (format!("<mo>{sym}</mo>"), false),
                    None => (format!("<mtext>\\{}</mtext>", escape(other)), false),
                },
            },
        })
    }
}

fn symbol(name: &str) -> Option<&'static str> {
    Some(match name {
        "cdot" => "\u{22C5}",
        "lfloor" => "\u{230A}",
        "rfloor" => "\u{230B}",
        "in" => "\u{2208}",
        "ge" | "geq" => "\u{2265}",
        "le" | "leq" => "\u{2264}",
        "times" => "\u{D7}",
        "{" => "{",
        "}" => "}",
        "ldots" => "\u{2026}",
        _ => return None,
    })
}

fn tex_to_mathml(tex: &str, block: bool) -> String {
    let mut p = TexParser { toks: tex_tokens(tex), pos: 0 };
    let mut body = String::new();
    while p.peek().is_some() {
        body.push_str(&p.seq());
        if p.peek() == Some(&Tok::Close) {
            p.next();
        }
    }
    let display = if block { " display=\"block\"" } else { "" };
    format!(
        "<math{display}><semantics><mrow>{body}</mrow><annotation encoding=\"application/x-tex\">{}</annotation></semantics></math>",
        escape(tex)
    )
}

// ---------------------------------------------------------------------------------------------
// Preview server (local only)
// ---------------------------------------------------------------------------------------------

fn serve(webroot: &Path, port: u16) {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1");
    println!("Serving {} at http://127.0.0.1:{port}/org/ (Ctrl+C to stop)", webroot.display());
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        if reader.read_line(&mut request).is_err() {
            continue;
        }
        // Drain headers.
        let mut line = String::new();
        while reader.read_line(&mut line).map(|n| n > 2).unwrap_or(false) {
            line.clear();
        }
        let path = request.split_whitespace().nth(1).unwrap_or("/");
        let path = path.split(['?', '#']).next().unwrap_or("/");
        let decoded = path.replace("%20", " ");
        if decoded.contains("..") {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            continue;
        }
        let mut file = webroot.join(decoded.trim_start_matches('/'));
        if file.is_dir() {
            if !decoded.ends_with('/') {
                let loc = format!("HTTP/1.1 301 Moved\r\nLocation: {decoded}/\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.write_all(loc.as_bytes());
                continue;
            }
            file = file.join("index.html");
        }
        match fs::read(&file) {
            Ok(body) => {
                let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
                let ctype = match ext {
                    "html" => "text/html; charset=utf-8",
                    "css" => "text/css; charset=utf-8",
                    "js" => "text/javascript; charset=utf-8",
                    "svg" => "image/svg+xml",
                    "woff2" => "font/woff2",
                    "png" => "image/png",
                    "json" => "application/json",
                    _ => "application/octet-stream",
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
            Err(_) => {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nNot found");
            }
        }
    }
}
