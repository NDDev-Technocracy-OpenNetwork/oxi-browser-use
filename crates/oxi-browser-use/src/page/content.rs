//! Pure-Rust semantic Markdown extraction, clean HTML serialization, and precision secret
//! scrubbing with full fidelity parity against `packages/executor/src/{content.ts,security.ts}`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use super::PageError;
use super::cdp_client::CdpClient;

/// Non-semantic tags skipped during DOM extraction, Markdown rendering, and clean HTML output.
const SKIP_TAGS: &[&str] = &[
    "script", "style", "noscript", "template", "svg", "canvas", "head", "meta", "link", "title",
    "object", "embed",
];

const CHROME_TAGS: &[&str] = &["nav", "header", "footer", "aside"];

const CHROME_ROLES: &[&str] = &[
    "navigation",
    "banner",
    "contentinfo",
    "complementary",
    "search",
];

const ARIA_TABLE_ROLES: &[&str] = &["grid", "table", "treegrid"];

const ARIA_CELL_ROLES: &[&str] = &["columnheader", "rowheader", "gridcell", "cell"];

const CLEAN_HTML_ALLOWED_ATTRS: &[&str] = &[
    "id",
    "role",
    "href",
    "src",
    "alt",
    "title",
    "type",
    "name",
    "placeholder",
    "disabled",
    "checked",
    "selected",
    "readonly",
    "required",
    "colspan",
    "rowspan",
    "lang",
    "dir",
    "data-testid",
    "data-test",
    "data-cy",
];

const VOID_HTML_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

const RAW_HTML_SKIP_TAGS: &[&str] = &["script", "style", "noscript", "template", "svg"];

const MAX_COLSPAN: usize = 32;

struct ScrubRules {
    pem: Option<Regex>,
    url_userinfo: Option<Regex>,
    auth_scheme: Option<Regex>,
    auth_header: Option<Regex>,
    auth_redacted_prefix: Option<Regex>,
    cookie_header: Option<Regex>,
    trailing_url: Option<Regex>,
    custom_x_header: Option<Regex>,
    query_param: Option<Regex>,
    key_value_secret: Option<Regex>,
    provider_token: Option<Regex>,
    jwt: Option<Regex>,
}

fn scrub_rules() -> &'static ScrubRules {
    static RULES: OnceLock<ScrubRules> = OnceLock::new();
    RULES.get_or_init(|| ScrubRules {
        pem: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
        )
        .ok(),
        url_userinfo: Regex::new(r#"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@"'<>]+@"#).ok(),
        auth_scheme: Regex::new(
            r"(?i)\b(Bearer|Basic|Digest|Negotiate)(\s+)[A-Za-z0-9._~+/-]+=*",
        )
        .ok(),
        auth_header: Regex::new(r"(?i)\b((?:proxy-)?authorization)(\s*[:=]\s*)([^\r\n]+)").ok(),
        auth_redacted_prefix: Regex::new(
            r"(?i)^(?:bearer|basic|digest|negotiate)\s+\[REDACTED\]",
        )
        .ok(),
        cookie_header: Regex::new(r"(?i)\b((?:set-)?cookie)(\s*[:=]\s*)([^\r\n]+)").ok(),
        trailing_url: Regex::new(r"(?i)\s+https?://").ok(),
        custom_x_header: Regex::new(
            r#"(?i)\b(x-[a-z0-9-]*(?:key|token|auth|secret)[a-z0-9-]*["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s\r\n"',;}]+)"#,
        )
        .ok(),
        query_param: Regex::new(
            r#"(?i)([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|key|secret|password|passwd|auth|session|sid|jwt|signature|sig|credential)=)[^&#\s"'<>]+"#,
        )
        .ok(),
        key_value_secret: Regex::new(
            r#"(?i)((?:(?:access|refresh|id|auth|bearer|session|csrf|api|client|oauth)[_-]token|(?:(?:[a-z0-9]+[_-])?(?:secret|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|credential|session[_-]?key|csrf|otp)))["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'&,;}]+)"#,
        )
        .ok(),
        provider_token: Regex::new(
            r"\b(?:sk[-_]|pk[-_]|gh[a-z]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza)[A-Za-z0-9_-]{8,}\b",
        )
        .ok(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?").ok(),
    })
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn split_trailing_url<'a>(rest: &'a str, trailing_url: Option<&Regex>) -> (&'a str, &'a str) {
    if let Some(re) = trailing_url
        && let Some(m) = re.find(rest)
    {
        return (&rest[..m.start()], &rest[m.start()..]);
    }
    (rest, "")
}

fn replace_key_value_secrets(input: &str, re: &Regex) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut pos = 0usize;
    let bytes = input.as_bytes();

    while pos < input.len() {
        let Some(caps) = re.captures_at(input, pos) else {
            break;
        };
        let Some(full) = caps.get(0) else {
            break;
        };
        if full.start() > 0 && is_ident_byte(bytes[full.start() - 1]) {
            let mut next = full.start() + 1;
            while next < input.len() && !input.is_char_boundary(next) {
                next += 1;
            }
            pos = next;
            continue;
        }
        let prefix = caps.get(1).map_or("", |m| m.as_str());
        out.push_str(&input[last..full.start()]);
        out.push_str(prefix);
        out.push_str("[REDACTED]");
        last = full.end();
        pos = full.end();
    }

    if last == 0 {
        return input.to_owned();
    }
    out.push_str(&input[last..]);
    out
}

/// Redact PEM private keys, credential headers, URL userinfo, auth scheme tokens, JWTs,
/// provider API keys, and sensitive query/JSON fields without truncating normal content or
/// mangling benign slugs, hashes, non-secret query parameters (`ok=1`), or metric keys
/// (`approxTokens`, `maxTokens`).
///
/// Compiled once via [`OnceLock`]; exact behavioral parity with
/// `packages/executor/src/security.ts::scrubSensitiveText` and
/// `tests/golden/policy-conformance.json`.
#[must_use]
pub fn scrub_sensitive_text(input: &str) -> String {
    let rules = scrub_rules();
    let mut scrubbed = input.to_owned();

    if let Some(re) = &rules.pem {
        scrubbed = re.replace_all(&scrubbed, "[REDACTED]").into_owned();
    }
    if let Some(re) = &rules.url_userinfo {
        scrubbed = re.replace_all(&scrubbed, "${1}[REDACTED]@").into_owned();
    }
    if let Some(re) = &rules.auth_scheme {
        scrubbed = re.replace_all(&scrubbed, "${1}${2}[REDACTED]").into_owned();
    }
    if let Some(re) = &rules.auth_header {
        let trailing_re = rules.trailing_url.as_ref();
        let redacted_prefix_re = rules.auth_redacted_prefix.as_ref();
        scrubbed = re
            .replace_all(&scrubbed, |caps: &Captures<'_>| {
                let whole = caps.get(0).map_or("", |m| m.as_str());
                let header_name = caps.get(1).map_or("", |m| m.as_str());
                let sep = caps.get(2).map_or("", |m| m.as_str());
                let rest = caps.get(3).map_or("", |m| m.as_str());
                if redacted_prefix_re.is_some_and(|pre| pre.is_match(rest)) {
                    return whole.to_owned();
                }
                let (value_part, trailing) = split_trailing_url(rest, trailing_re);
                if value_part.is_empty() {
                    return whole.to_owned();
                }
                format!("{header_name}{sep}[REDACTED]{trailing}")
            })
            .into_owned();
    }
    if let Some(re) = &rules.cookie_header {
        let trailing_re = rules.trailing_url.as_ref();
        scrubbed = re
            .replace_all(&scrubbed, |caps: &Captures<'_>| {
                let whole = caps.get(0).map_or("", |m| m.as_str());
                let header_name = caps.get(1).map_or("", |m| m.as_str());
                let sep = caps.get(2).map_or("", |m| m.as_str());
                let rest = caps.get(3).map_or("", |m| m.as_str());
                let (value_part, trailing) = split_trailing_url(rest, trailing_re);
                if value_part.is_empty() {
                    return whole.to_owned();
                }
                format!("{header_name}{sep}[REDACTED]{trailing}")
            })
            .into_owned();
    }
    if let Some(re) = &rules.custom_x_header {
        scrubbed = re.replace_all(&scrubbed, "${1}[REDACTED]").into_owned();
    }
    if let Some(re) = &rules.query_param {
        scrubbed = re.replace_all(&scrubbed, "${1}[REDACTED]").into_owned();
    }
    if let Some(re) = &rules.key_value_secret {
        scrubbed = replace_key_value_secrets(&scrubbed, re);
    }
    if let Some(re) = &rules.provider_token {
        scrubbed = re.replace_all(&scrubbed, "[REDACTED_TOKEN]").into_owned();
    }
    if let Some(re) = &rules.jwt {
        scrubbed = re.replace_all(&scrubbed, "[REDACTED_JWT]").into_owned();
    }

    scrubbed
}

/// Split an identifier (kebab-case, snake_case, camelCase, or whitespace-delimited) into
/// lowercase ASCII alphanumeric tokens for secret-input classification.
fn identifier_segments(raw: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in raw.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            segments.push(std::mem::take(&mut current));
        }
        prev_lower = ch.is_ascii_lowercase();
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

/// Return whether an element's attributes identify a password, OTP, or secret credential input
/// whose value must NEVER be read or filled via declarative page actions.
#[must_use]
pub fn is_secret_input_descriptor(
    tag_name: &str,
    input_type: Option<&str>,
    autocomplete: Option<&str>,
    name: Option<&str>,
    id: Option<&str>,
) -> bool {
    if input_type.is_some_and(|t| t.trim().eq_ignore_ascii_case("password")) {
        return true;
    }

    if let Some(ac) = autocomplete {
        for token in ac.split_whitespace() {
            let lower = token.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "current-password" | "new-password" | "one-time-code" | "cc-csc" | "password"
            ) {
                return true;
            }
            if identifier_segments(&lower).iter().any(|seg| {
                matches!(
                    seg.as_str(),
                    "password" | "passwd" | "passcode" | "passphrase" | "otp" | "totp" | "secret"
                )
            }) {
                return true;
            }
        }
    }

    let tag_lower = tag_name.trim().to_ascii_lowercase();
    if tag_lower == "input" || tag_lower == "textarea" {
        for attr in [name, id].into_iter().flatten() {
            if identifier_segments(attr).iter().any(|seg| {
                matches!(
                    seg.as_str(),
                    "password"
                        | "passwd"
                        | "passphrase"
                        | "passcode"
                        | "otp"
                        | "totp"
                        | "onetimecode"
                        | "secret"
                        | "apikey"
                        | "privatekey"
                        | "cvv"
                        | "cvc"
                )
            }) {
                return true;
            }
        }
    }

    false
}

/// Return whether a [`SemanticElementNode`] represents a password or secret input element.
#[must_use]
pub fn is_secret_semantic_element(node: &SemanticElementNode) -> bool {
    let get_ci = |key: &str| {
        node.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    };
    is_secret_input_descriptor(
        &node.tag,
        get_ci("type"),
        get_ci("autocomplete"),
        get_ci("name"),
        get_ci("id"),
    )
}

/// Serialized semantic DOM element node extracted from a page (piercing open Shadow DOM and
/// same-origin iframes while never reading password/secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticElementNode {
    /// Lowercase HTML tag name.
    pub tag: String,
    /// Element attributes (never includes `value` for password or secret inputs).
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
    /// Ordered child nodes.
    #[serde(default)]
    pub children: Vec<SemanticDomNode>,
    /// Whether this node originated inside an open Shadow DOM root.
    #[serde(default, alias = "fromShadowRoot")]
    pub from_shadow_root: bool,
    /// Checked state for checkbox/radio inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    /// Current form control value for non-secret inputs, textareas, and selects (always `None`
    /// for password/OTP/secret inputs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Tagged node in the serialized semantic DOM tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SemanticDomNode {
    /// Visible DOM text node.
    Text {
        /// Raw text content.
        text: String,
    },
    /// Visible DOM element node.
    Element(SemanticElementNode),
}

/// Options controlling semantic Markdown extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownExtractionOptions {
    /// Include navigation/header/footer/aside chrome (default `false`).
    #[serde(default)]
    pub include_chrome: bool,
    /// Prefer `<main>` / `<article>` / `[role="main"]` when present (default `true`).
    #[serde(default = "default_true")]
    pub main_content_only: bool,
    /// Base URL used to resolve relative links and image sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Optional CSS selector restricting extraction scope on live pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Optional maximum character cap (truncates on UTF-8 char boundaries with a marker).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chars: Option<usize>,
}

const fn default_true() -> bool {
    true
}

impl Default for MarkdownExtractionOptions {
    fn default() -> Self {
        Self {
            include_chrome: false,
            main_content_only: true,
            base_url: None,
            selector: None,
            max_chars: None,
        }
    }
}

/// Structural statistics collected during semantic Markdown rendering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownExtractionStats {
    /// Number of Markdown headings emitted (`h1`..`h6`).
    pub headings: usize,
    /// Number of GFM tables emitted (HTML tables + ARIA grids).
    pub tables: usize,
    /// Number of fenced code blocks emitted.
    pub code_blocks: usize,
    /// Number of resolved hyperlinks emitted.
    pub links: usize,
    /// Number of list items emitted.
    pub list_items: usize,
    /// Number of Shadow DOM subtrees/nodes pierced.
    pub shadow_roots_pierced: usize,
}

/// Rendered semantic Markdown result for a page or subtree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageMarkdownResult {
    /// Clean GitHub-Flavored Markdown output.
    pub markdown: String,
    /// Page title (empty when rendered offline without metadata).
    pub title: String,
    /// Scrubbed page URL (empty when rendered offline without metadata).
    pub url: String,
    /// Unicode scalar character count of `markdown`.
    pub char_count: usize,
    /// Approximate LLM token count (`ceil(char_count / 4)`).
    pub approx_tokens: usize,
    /// Whitespace-delimited word count of `markdown`.
    pub word_count: usize,
    /// Structural extraction statistics.
    pub stats: MarkdownExtractionStats,
}

/// Options controlling clean semantic HTML extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanHtmlOptions {
    /// Optional CSS selector restricting extraction scope on live pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Whether to pierce open Shadow DOM roots (default `true`).
    #[serde(default = "default_true")]
    pub pierce_shadow_dom: bool,
    /// Optional maximum character cap (truncates on UTF-8 char boundaries with an HTML comment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chars: Option<usize>,
}

impl Default for CleanHtmlOptions {
    fn default() -> Self {
        Self {
            selector: None,
            pierce_shadow_dom: true,
            max_chars: None,
        }
    }
}

/// Clean bloat-stripped semantic HTML output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanHtmlResult {
    /// Clean semantic HTML string.
    pub html: String,
    /// Page title (empty when rendered offline without metadata).
    pub title: String,
    /// Scrubbed page URL (empty when rendered offline without metadata).
    pub url: String,
    /// Unicode scalar character count of `html`.
    pub char_count: usize,
    /// Approximate LLM token count (`ceil(char_count / 4)`).
    pub approx_tokens: usize,
}

fn is_skip_tag(tag: &str) -> bool {
    SKIP_TAGS.contains(&tag)
}

fn is_hidden_semantic_node(node: &SemanticElementNode) -> bool {
    node.attrs.contains_key("hidden") || node.attrs.get("aria-hidden").is_some_and(|v| v == "true")
}

fn is_chrome_node(node: &SemanticElementNode) -> bool {
    if CHROME_TAGS.contains(&node.tag.as_str()) {
        return true;
    }
    if let Some(role) = node.attrs.get("role")
        && CHROME_ROLES.contains(&role.to_ascii_lowercase().as_str())
    {
        return true;
    }
    if let Some(label) = node.attrs.get("aria-label") {
        let lower = label.to_ascii_lowercase();
        if lower.contains("cookie") || lower.contains("consent") {
            return true;
        }
    }
    node.attrs.contains_key("data-cookie-banner")
}

fn is_open_dialog_portal(node: &SemanticElementNode) -> bool {
    if is_hidden_semantic_node(node) {
        return false;
    }
    if node.tag == "dialog" {
        return node.attrs.contains_key("open");
    }
    node.attrs
        .get("role")
        .is_some_and(|r| r.eq_ignore_ascii_case("dialog") || r.eq_ignore_ascii_case("alertdialog"))
}

fn collect_open_dialog_portals_outside<'a>(
    root: &'a SemanticElementNode,
    target_root: &'a SemanticElementNode,
    include_chrome: bool,
) -> Vec<&'a SemanticElementNode> {
    let mut portals = Vec::new();
    let root_ptr = std::ptr::from_ref(root);
    let target_ptr = std::ptr::from_ref(target_root);

    fn walk<'a>(
        node: &'a SemanticElementNode,
        root_ptr: *const SemanticElementNode,
        target_ptr: *const SemanticElementNode,
        include_chrome: bool,
        portals: &mut Vec<&'a SemanticElementNode>,
    ) {
        if std::ptr::eq(node, target_ptr) || is_skip_tag(&node.tag) || is_hidden_semantic_node(node)
        {
            return;
        }
        if !include_chrome && is_chrome_node(node) {
            return;
        }
        if !std::ptr::eq(node, root_ptr) && is_open_dialog_portal(node) {
            portals.push(node);
            return;
        }
        for child in &node.children {
            if let SemanticDomNode::Element(el) = child {
                walk(el, root_ptr, target_ptr, include_chrome, portals);
            }
        }
    }

    walk(root, root_ptr, target_ptr, include_chrome, &mut portals);
    portals
}

fn escape_html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_html_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn normalize_inline_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_ws = false;
    for ch in text.chars() {
        if ch == '\u{00a0}' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

fn collapse_double_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn trim_edge_newlines(input: &str) -> &str {
    input.trim_matches('\n')
}

fn normalize_markdown_lines(input: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut consecutive_blanks = 0usize;
    for raw_line in input.split('\n') {
        let trimmed_right = raw_line.trim_end();
        if trimmed_right.is_empty() {
            consecutive_blanks += 1;
            if consecutive_blanks <= 1 && !out.is_empty() {
                out.push("");
            }
        } else {
            consecutive_blanks = 0;
            out.push(trimmed_right);
        }
    }
    while out.last().is_some_and(|line| line.is_empty()) {
        out.pop();
    }
    out.join("\n").trim().to_owned()
}

fn resolve_href(raw_href: &str, base_url: Option<&str>) -> Option<String> {
    let trimmed = raw_href.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:")
    {
        return None;
    }
    let resolved = if let Some(base) = base_url.filter(|b| !b.is_empty()) {
        Url::parse(base)
            .and_then(|parsed_base| parsed_base.join(trimmed))
            .map_or_else(|_| trimmed.to_owned(), |u| u.to_string())
    } else {
        trimmed.to_owned()
    };
    Some(scrub_sensitive_text(&resolved))
}

fn extract_raw_text(node: &SemanticDomNode) -> String {
    match node {
        SemanticDomNode::Text { text } => text.clone(),
        SemanticDomNode::Element(el) => {
            if is_skip_tag(&el.tag) {
                return String::new();
            }
            let mut buf = String::new();
            for child in &el.children {
                buf.push_str(&extract_raw_text(child));
            }
            buf
        }
    }
}

fn detect_code_language(node: &SemanticElementNode) -> String {
    static LANG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = LANG_RE.get_or_init(|| Regex::new(r"(?:language-|lang-)([a-zA-Z0-9_+#.-]+)").ok());
    let mut joined = node.attrs.get("class").cloned().unwrap_or_default();
    if let Some(SemanticDomNode::Element(first)) = node.children.first()
        && first.tag == "code"
        && let Some(cls) = first.attrs.get("class")
    {
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(cls);
    }
    re.as_ref()
        .and_then(|r| r.captures(&joined))
        .and_then(|c| c.get(1))
        .map_or_else(String::new, |m| m.as_str().to_owned())
}

fn choose_code_fence(code: &str) -> String {
    let mut max_ticks = 2usize;
    let mut current_ticks = 0usize;
    for b in code.bytes() {
        if b == b'`' {
            current_ticks += 1;
            if current_ticks > max_ticks {
                max_ticks = current_ticks;
            }
        } else {
            current_ticks = 0;
        }
    }
    "`".repeat(max_ticks + 1)
}

fn find_primary_content_node(root: &SemanticElementNode) -> Option<&SemanticElementNode> {
    let mut article_fallback: Option<&SemanticElementNode> = None;
    let mut queue = VecDeque::new();
    queue.push_back(root);
    let root_ptr = std::ptr::from_ref(root);

    while let Some(current) = queue.pop_front() {
        if !std::ptr::eq(current, root_ptr) {
            let role_is_main = current
                .attrs
                .get("role")
                .is_some_and(|r| r.eq_ignore_ascii_case("main"));
            if current.tag == "main" || role_is_main {
                let raw = extract_raw_text(&SemanticDomNode::Element(current.clone()));
                if normalize_inline_whitespace(&raw).trim().chars().count() > 20 {
                    return Some(current);
                }
            }
            if article_fallback.is_none() && current.tag == "article" {
                let raw = extract_raw_text(&SemanticDomNode::Element(current.clone()));
                if normalize_inline_whitespace(&raw).trim().chars().count() > 40 {
                    article_fallback = Some(current);
                }
            }
        }
        for child in &current.children {
            if let SemanticDomNode::Element(el) = child
                && !is_skip_tag(&el.tag)
            {
                queue.push_back(el);
            }
        }
    }
    article_fallback
}

struct RenderContext<'a> {
    include_chrome: bool,
    base_url: Option<&'a str>,
    stats: MarkdownExtractionStats,
}

fn render_inline(nodes: &[SemanticDomNode], ctx: &mut RenderContext<'_>) -> String {
    let mut parts = Vec::new();
    for node in nodes {
        match node {
            SemanticDomNode::Text { text } => {
                parts.push(normalize_inline_whitespace(text));
            }
            SemanticDomNode::Element(el) => {
                if is_skip_tag(&el.tag) || is_hidden_semantic_node(el) {
                    continue;
                }
                if !ctx.include_chrome && is_chrome_node(el) {
                    continue;
                }
                if el.from_shadow_root {
                    ctx.stats.shadow_roots_pierced += 1;
                }

                match el.tag.as_str() {
                    "br" => parts.push("\n".to_owned()),
                    "strong" | "b" => {
                        let inner = render_inline(&el.children, ctx);
                        let trimmed = inner.trim();
                        if !trimmed.is_empty() {
                            parts.push(format!("**{trimmed}**"));
                        }
                    }
                    "em" | "i" => {
                        let inner = render_inline(&el.children, ctx);
                        let trimmed = inner.trim();
                        if !trimmed.is_empty() {
                            parts.push(format!("*{trimmed}*"));
                        }
                    }
                    "del" | "s" => {
                        let inner = render_inline(&el.children, ctx);
                        let trimmed = inner.trim();
                        if !trimmed.is_empty() {
                            parts.push(format!("~~{trimmed}~~"));
                        }
                    }
                    "code" => {
                        let raw = normalize_inline_whitespace(&extract_raw_text(node));
                        let trimmed = raw.trim();
                        if !trimmed.is_empty() {
                            if trimmed.contains('`') {
                                parts.push(format!("`` {trimmed} ``"));
                            } else {
                                parts.push(format!("`{trimmed}`"));
                            }
                        }
                    }
                    "a" => {
                        let text = render_inline(&el.children, ctx);
                        let trimmed = text.trim();
                        let href = el
                            .attrs
                            .get("href")
                            .and_then(|h| resolve_href(h, ctx.base_url));
                        if let Some(url) = href {
                            if !trimmed.is_empty() {
                                ctx.stats.links += 1;
                                if trimmed == url {
                                    parts.push(format!("<{url}>"));
                                } else {
                                    parts.push(format!("[{trimmed}]({url})"));
                                }
                            }
                        } else if !trimmed.is_empty() {
                            parts.push(trimmed.to_owned());
                        }
                    }
                    "img" => {
                        let alt = el.attrs.get("alt").map_or("", String::as_str).trim();
                        let src = el
                            .attrs
                            .get("src")
                            .and_then(|s| resolve_href(s, ctx.base_url));
                        if !alt.is_empty()
                            && let Some(url) = src
                        {
                            parts.push(format!("![{alt}]({url})"));
                        }
                    }
                    "input" => {
                        if is_secret_semantic_element(el) {
                            continue;
                        }
                        let ty = el
                            .attrs
                            .get("type")
                            .map(|t| t.to_ascii_lowercase())
                            .unwrap_or_else(|| "text".to_owned());
                        if ty == "checkbox" || ty == "radio" {
                            parts.push(if el.checked == Some(true) {
                                "[x] ".to_owned()
                            } else {
                                "[ ] ".to_owned()
                            });
                        } else if ty != "hidden"
                            && let Some(val) = el.value.as_deref()
                        {
                            let cleaned = normalize_inline_whitespace(val);
                            let trimmed = cleaned.trim();
                            if !trimmed.is_empty() {
                                parts.push(scrub_sensitive_text(trimmed));
                            }
                        }
                    }
                    "textarea" => {
                        if is_secret_semantic_element(el) {
                            continue;
                        }
                        if let Some(val) = el.value.as_deref() {
                            let cleaned = normalize_inline_whitespace(val);
                            let trimmed = cleaned.trim();
                            if !trimmed.is_empty() {
                                parts.push(scrub_sensitive_text(trimmed));
                            }
                        } else {
                            let inner = render_inline(&el.children, ctx);
                            if !inner.trim().is_empty() {
                                parts.push(scrub_sensitive_text(inner.trim()));
                            }
                        }
                    }
                    "select" => {
                        if let Some(val) = el.value.as_deref() {
                            let cleaned = normalize_inline_whitespace(val);
                            let trimmed = cleaned.trim();
                            if !trimmed.is_empty() {
                                parts.push(trimmed.to_owned());
                            }
                        } else {
                            let selected = el.children.iter().find_map(|child| {
                                if let SemanticDomNode::Element(opt) = child
                                    && opt.tag == "option"
                                    && opt.attrs.contains_key("selected")
                                {
                                    let text =
                                        normalize_inline_whitespace(&extract_raw_text(child));
                                    let trimmed = text.trim();
                                    if !trimmed.is_empty() {
                                        return Some(trimmed.to_owned());
                                    }
                                }
                                None
                            });
                            if let Some(sel_text) = selected {
                                parts.push(sel_text);
                            }
                        }
                    }
                    _ => {
                        parts.push(render_inline(&el.children, ctx));
                    }
                }
            }
        }
    }
    collapse_double_spaces(&parts.concat())
}

fn format_gfm_table(rows: &[Vec<String>]) -> String {
    let Some(first) = rows.first() else {
        return String::new();
    };
    let col_count = rows.iter().map(Vec::len).max().unwrap_or(0);
    if col_count == 0 {
        return String::new();
    }
    let pad_row = |cells: &[String]| -> String {
        let mut padded = Vec::with_capacity(col_count);
        for i in 0..col_count {
            padded.push(cells.get(i).map_or("", String::as_str));
        }
        format!("| {} |", padded.join(" | "))
    };
    let separator = format!(
        "| {} |",
        std::iter::repeat_n("---", col_count)
            .collect::<Vec<_>>()
            .join(" | ")
    );
    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(pad_row(first));
    lines.push(separator);
    for row in rows.iter().skip(1) {
        lines.push(pad_row(row));
    }
    lines.join("\n")
}

fn parse_colspan(node: &SemanticElementNode) -> usize {
    node.attrs
        .get("colspan")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .map_or(1, |n| n.min(MAX_COLSPAN))
}

fn render_table(table_node: &SemanticElementNode, ctx: &mut RenderContext<'_>) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();

    fn collect_rows(
        node: &SemanticElementNode,
        ctx: &mut RenderContext<'_>,
        rows: &mut Vec<Vec<String>>,
    ) {
        for child in &node.children {
            let SemanticDomNode::Element(el) = child else {
                continue;
            };
            if is_skip_tag(&el.tag) || is_hidden_semantic_node(el) {
                continue;
            }
            if matches!(el.tag.as_str(), "thead" | "tbody" | "tfoot") {
                collect_rows(el, ctx, rows);
            } else if el.tag == "tr" {
                let mut cells = Vec::new();
                for cell_node in &el.children {
                    if let SemanticDomNode::Element(cell) = cell_node
                        && !is_hidden_semantic_node(cell)
                        && matches!(cell.tag.as_str(), "th" | "td")
                    {
                        let cell_text = render_inline(&cell.children, ctx)
                            .replace('\n', " ")
                            .replace('|', "\\|")
                            .trim()
                            .to_owned();
                        let span = parse_colspan(cell);
                        cells.push(cell_text);
                        for _ in 1..span {
                            cells.push(String::new());
                        }
                    }
                }
                if !cells.is_empty() {
                    rows.push(cells);
                }
            }
        }
    }

    collect_rows(table_node, ctx, &mut rows);
    if rows.is_empty() {
        return String::new();
    }
    ctx.stats.tables += 1;
    format_gfm_table(&rows)
}

fn render_aria_grid_table(grid_node: &SemanticElementNode, ctx: &mut RenderContext<'_>) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();

    fn collect_cells(
        row_node: &SemanticElementNode,
        ctx: &mut RenderContext<'_>,
        out: &mut Vec<String>,
    ) {
        for child in &row_node.children {
            let SemanticDomNode::Element(el) = child else {
                continue;
            };
            if is_skip_tag(&el.tag) || is_hidden_semantic_node(el) {
                continue;
            }
            if !ctx.include_chrome && is_chrome_node(el) {
                continue;
            }
            let role = el.attrs.get("role").map(|r| r.to_ascii_lowercase());
            if role
                .as_deref()
                .is_some_and(|r| ARIA_CELL_ROLES.contains(&r))
            {
                let cell_text = render_inline(&el.children, ctx)
                    .replace('\n', " ")
                    .replace('|', "\\|")
                    .trim()
                    .to_owned();
                out.push(cell_text);
                continue;
            }
            if el.tag == "table"
                || role.as_deref() == Some("row")
                || role
                    .as_deref()
                    .is_some_and(|r| ARIA_TABLE_ROLES.contains(&r))
            {
                continue;
            }
            collect_cells(el, ctx, out);
        }
    }

    fn collect_rows(
        node: &SemanticElementNode,
        ctx: &mut RenderContext<'_>,
        rows: &mut Vec<Vec<String>>,
    ) {
        for child in &node.children {
            let SemanticDomNode::Element(el) = child else {
                continue;
            };
            if is_skip_tag(&el.tag) || is_hidden_semantic_node(el) {
                continue;
            }
            if !ctx.include_chrome && is_chrome_node(el) {
                continue;
            }
            let role = el.attrs.get("role").map(|r| r.to_ascii_lowercase());
            if role.as_deref() == Some("row") {
                let mut cells = Vec::new();
                collect_cells(el, ctx, &mut cells);
                if !cells.is_empty() {
                    rows.push(cells);
                }
                continue;
            }
            if el.tag == "table"
                || role
                    .as_deref()
                    .is_some_and(|r| ARIA_TABLE_ROLES.contains(&r))
            {
                continue;
            }
            collect_rows(el, ctx, rows);
        }
    }

    collect_rows(grid_node, ctx, &mut rows);
    if rows.is_empty() {
        return String::new();
    }
    ctx.stats.tables += 1;
    format_gfm_table(&rows)
}

fn render_list(
    list_node: &SemanticElementNode,
    ctx: &mut RenderContext<'_>,
    depth: usize,
) -> String {
    let ordered = list_node.tag == "ol";
    let mut lines = Vec::new();
    let mut item_index = 1usize;
    let indent = "  ".repeat(depth);

    for child in &list_node.children {
        let SemanticDomNode::Element(li) = child else {
            continue;
        };
        if li.tag != "li" || is_hidden_semantic_node(li) {
            continue;
        }
        ctx.stats.list_items += 1;
        let mut inline_parts = Vec::new();
        let mut nested_lists = Vec::new();

        for li_child in &li.children {
            if let SemanticDomNode::Element(sub) = li_child
                && matches!(sub.tag.as_str(), "ul" | "ol")
            {
                nested_lists.push(sub);
            } else {
                inline_parts.push(li_child.clone());
            }
        }

        let prefix = if ordered {
            format!("{item_index}. ")
        } else {
            "- ".to_owned()
        };
        item_index += 1;

        let text = render_inline(&inline_parts, ctx);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            lines.push(format!("{indent}{prefix}{trimmed}"));
        }
        for nested in nested_lists {
            let rendered = render_list(nested, ctx, depth + 1);
            if !rendered.is_empty() {
                lines.push(rendered);
            }
        }
    }
    lines.join("\n")
}

fn heading_level(tag: &str) -> Option<usize> {
    let bytes = tag.as_bytes();
    if bytes.len() == 2 && bytes[0] == b'h' && (b'1'..=b'6').contains(&bytes[1]) {
        Some(usize::from(bytes[1] - b'0'))
    } else {
        None
    }
}

fn render_blocks(nodes: &[SemanticDomNode], ctx: &mut RenderContext<'_>) -> String {
    let mut blocks = Vec::new();
    let mut pending_inline: Vec<SemanticDomNode> = Vec::new();

    let flush_inline = |pending: &mut Vec<SemanticDomNode>,
                        blocks: &mut Vec<String>,
                        ctx: &mut RenderContext<'_>| {
        if pending.is_empty() {
            return;
        }
        let text = render_inline(pending, ctx);
        pending.clear();
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            blocks.push(trimmed.to_owned());
        }
    };

    for node in nodes {
        match node {
            SemanticDomNode::Text { text } => {
                if !text.trim().is_empty() {
                    pending_inline.push(node.clone());
                }
            }
            SemanticDomNode::Element(el) => {
                if is_skip_tag(&el.tag) || is_hidden_semantic_node(el) {
                    continue;
                }
                if el.tag == "dialog" && !el.attrs.contains_key("open") {
                    continue;
                }
                if !ctx.include_chrome && is_chrome_node(el) {
                    continue;
                }
                if el.from_shadow_root {
                    ctx.stats.shadow_roots_pierced += 1;
                }

                let aria_role = el.attrs.get("role").map(|r| r.to_ascii_lowercase());
                if el.tag != "table"
                    && aria_role
                        .as_deref()
                        .is_some_and(|r| ARIA_TABLE_ROLES.contains(&r))
                {
                    flush_inline(&mut pending_inline, &mut blocks, ctx);
                    let rendered = render_aria_grid_table(el, ctx);
                    if !rendered.is_empty() {
                        blocks.push(rendered);
                        continue;
                    }
                }

                if let Some(level) = heading_level(&el.tag) {
                    flush_inline(&mut pending_inline, &mut blocks, ctx);
                    let text = render_inline(&el.children, ctx);
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        ctx.stats.headings += 1;
                        blocks.push(format!("{} {trimmed}", "#".repeat(level)));
                    }
                    continue;
                }

                match el.tag.as_str() {
                    "p" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let text = render_inline(&el.children, ctx);
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            blocks.push(trimmed.to_owned());
                        }
                    }
                    "hr" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        blocks.push("---".to_owned());
                    }
                    "pre" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let raw = extract_raw_text(node);
                        let trimmed = trim_edge_newlines(&raw);
                        if !trimmed.is_empty() {
                            ctx.stats.code_blocks += 1;
                            let lang = detect_code_language(el);
                            let fence = choose_code_fence(trimmed);
                            blocks.push(format!("{fence}{lang}\n{trimmed}\n{fence}"));
                        }
                    }
                    "blockquote" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let inner = render_blocks(&el.children, ctx);
                        let trimmed = inner.trim();
                        if !trimmed.is_empty() {
                            let quoted = trimmed
                                .split('\n')
                                .map(|line| {
                                    if line.is_empty() {
                                        ">".to_owned()
                                    } else {
                                        format!("> {line}")
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join("\n");
                            blocks.push(quoted);
                        }
                    }
                    "ul" | "ol" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let rendered = render_list(el, ctx, 0);
                        if !rendered.is_empty() {
                            blocks.push(rendered);
                        }
                    }
                    "table" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let mut rendered = render_table(el, ctx);
                        if rendered.is_empty()
                            && aria_role
                                .as_deref()
                                .is_some_and(|r| ARIA_TABLE_ROLES.contains(&r))
                        {
                            rendered = render_aria_grid_table(el, ctx);
                        }
                        if !rendered.is_empty() {
                            blocks.push(rendered);
                        }
                    }
                    "dl" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let mut dl_lines = Vec::new();
                        for item in &el.children {
                            if let SemanticDomNode::Element(item_el) = item {
                                if item_el.tag == "dt" {
                                    let term = render_inline(&item_el.children, ctx);
                                    let trimmed = term.trim();
                                    if !trimmed.is_empty() {
                                        dl_lines.push(format!("**{trimmed}**"));
                                    }
                                } else if item_el.tag == "dd" {
                                    let def = render_inline(&item_el.children, ctx);
                                    let trimmed = def.trim();
                                    if !trimmed.is_empty() {
                                        dl_lines.push(format!(": {trimmed}"));
                                    }
                                }
                            }
                        }
                        if !dl_lines.is_empty() {
                            blocks.push(dl_lines.join("\n"));
                        }
                    }
                    "iframe" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        if !el.children.is_empty() {
                            let inner = render_blocks(&el.children, ctx);
                            let trimmed = inner.trim();
                            if !trimmed.is_empty() {
                                let label = el
                                    .attrs
                                    .get("title")
                                    .or_else(|| el.attrs.get("name"))
                                    .or_else(|| el.attrs.get("src"))
                                    .map(|s| scrub_sensitive_text(s.trim()))
                                    .unwrap_or_default();
                                if label.is_empty() {
                                    blocks.push(format!("## Embedded Frame\n\n{trimmed}"));
                                } else {
                                    blocks.push(format!("## Embedded Frame: {label}\n\n{trimmed}"));
                                }
                            }
                        }
                    }
                    "div" | "section" | "article" | "main" | "body" | "form" | "fieldset"
                    | "figure" | "figcaption" | "details" | "summary" | "dialog" | "header"
                    | "footer" | "aside" | "nav" => {
                        flush_inline(&mut pending_inline, &mut blocks, ctx);
                        let inner = render_blocks(&el.children, ctx);
                        let trimmed = inner.trim();
                        if !trimmed.is_empty() {
                            blocks.push(trimmed.to_owned());
                        }
                    }
                    _ => {
                        let has_block_child = el.children.iter().any(|c| match c {
                            SemanticDomNode::Element(child_el) => {
                                matches!(
                                    child_el.tag.as_str(),
                                    "p" | "div" | "ul" | "ol" | "table" | "pre" | "blockquote"
                                ) || heading_level(&child_el.tag).is_some()
                                    || child_el.attrs.get("role").is_some_and(|r| {
                                        ARIA_TABLE_ROLES.contains(&r.to_ascii_lowercase().as_str())
                                    })
                                    || child_el.from_shadow_root
                            }
                            SemanticDomNode::Text { .. } => false,
                        });
                        if has_block_child || el.from_shadow_root {
                            flush_inline(&mut pending_inline, &mut blocks, ctx);
                            let inner = render_blocks(&el.children, ctx);
                            let trimmed = inner.trim();
                            if !trimmed.is_empty() {
                                blocks.push(trimmed.to_owned());
                            }
                        } else {
                            pending_inline.push(node.clone());
                        }
                    }
                }
            }
        }
    }

    flush_inline(&mut pending_inline, &mut blocks, ctx);
    blocks.join("\n\n")
}

fn truncate_chars_with_marker(input: &str, max_chars: usize, marker: &str) -> String {
    let char_len = input.chars().count();
    if char_len <= max_chars {
        return input.to_owned();
    }
    let marker_chars = marker.chars().count();
    let keep = max_chars.saturating_sub(marker_chars);
    let prefix: String = input.chars().take(keep).collect();
    format!("{prefix}{marker}")
}

/// Pure-Rust converter from a Shadow-pierced [`SemanticDomNode`] tree into clean GitHub-Flavored
/// Markdown.
///
/// Preserves GFM tables (including `colspan` and ARIA grids), nested lists, dynamically fenced
/// code blocks with language tags, headings, resolved links, non-secret form control state, and
/// full Unicode text (EN/RU/KK) while stripping hidden elements, script/style bloat, optional page
/// chrome, and password/secret input values.
#[must_use]
pub fn render_semantic_markdown(
    root: &SemanticDomNode,
    options: &MarkdownExtractionOptions,
) -> PageMarkdownResult {
    let fallback_el;
    let root_el = match root {
        SemanticDomNode::Element(el) => el,
        SemanticDomNode::Text { text } => {
            fallback_el = SemanticElementNode {
                tag: "body".to_owned(),
                attrs: BTreeMap::new(),
                children: vec![SemanticDomNode::Text { text: text.clone() }],
                from_shadow_root: false,
                checked: None,
                value: None,
            };
            &fallback_el
        }
    };

    let mut ctx = RenderContext {
        include_chrome: options.include_chrome,
        base_url: options.base_url.as_deref(),
        stats: MarkdownExtractionStats::default(),
    };

    let target_root = if options.main_content_only {
        find_primary_content_node(root_el).unwrap_or(root_el)
    } else {
        root_el
    };

    let mut sections = Vec::new();
    let main_md = normalize_markdown_lines(&render_blocks(&target_root.children, &mut ctx));
    if !main_md.is_empty() {
        sections.push(main_md);
    }

    if !std::ptr::eq(target_root, root_el) {
        let portals = collect_open_dialog_portals_outside(root_el, target_root, ctx.include_chrome);
        for portal in portals {
            let portal_md = normalize_markdown_lines(&render_blocks(
                &[SemanticDomNode::Element(portal.clone())],
                &mut ctx,
            ));
            if !portal_md.is_empty() {
                sections.push(portal_md);
            }
        }
    }

    let mut markdown = normalize_markdown_lines(&sections.join("\n\n"));
    if let Some(max_chars) = options.max_chars {
        markdown = truncate_chars_with_marker(&markdown, max_chars, "\n\n...[truncated]");
    }

    let char_count = markdown.chars().count();
    let word_count = markdown.split_whitespace().count();

    PageMarkdownResult {
        markdown,
        title: String::new(),
        url: String::new(),
        char_count,
        approx_tokens: char_count.div_ceil(4),
        word_count,
        stats: ctx.stats,
    }
}

fn render_clean_html_node(node: &SemanticDomNode, depth: usize) -> String {
    match node {
        SemanticDomNode::Text { text } => {
            let normalized = normalize_inline_whitespace(text);
            let trimmed = normalized.trim();
            if trimmed.is_empty() {
                String::new()
            } else {
                escape_html_text(trimmed)
            }
        }
        SemanticDomNode::Element(el) => {
            if is_skip_tag(&el.tag) || is_hidden_semantic_node(el) {
                return String::new();
            }
            let is_secret = is_secret_semantic_element(el);
            let mut kept_attrs = Vec::new();
            for (k, v) in &el.attrs {
                let lower = k.to_ascii_lowercase();
                if is_secret && lower == "value" {
                    continue;
                }
                if CLEAN_HTML_ALLOWED_ATTRS.contains(&lower.as_str()) || lower.starts_with("aria-")
                {
                    let safe_val = if matches!(lower.as_str(), "href" | "src") {
                        scrub_sensitive_text(v)
                    } else {
                        v.clone()
                    };
                    kept_attrs.push(format!("{lower}=\"{}\"", escape_html_attr(&safe_val)));
                }
            }
            let attr_suffix = if kept_attrs.is_empty() {
                String::new()
            } else {
                format!(" {}", kept_attrs.join(" "))
            };
            let indent = "  ".repeat(depth);

            if VOID_HTML_TAGS.contains(&el.tag.as_str()) {
                return format!("{indent}<{}{attr_suffix}>", el.tag);
            }

            let rendered_children: Vec<String> = el
                .children
                .iter()
                .map(|child| render_clean_html_node(child, depth + 1))
                .filter(|chunk| !chunk.is_empty())
                .collect();

            if rendered_children.is_empty() {
                if kept_attrs.is_empty() {
                    return String::new();
                }
                return format!("{indent}<{}{attr_suffix}></{}>", el.tag, el.tag);
            }

            if rendered_children.len() == 1
                && let Some(only) = rendered_children.first()
                && !only.contains('\n')
                && only.chars().count() < 90
            {
                return format!(
                    "{indent}<{}{attr_suffix}>{}</{}>",
                    el.tag,
                    only.trim(),
                    el.tag
                );
            }

            format!(
                "{indent}<{}{attr_suffix}>\n{}\n{indent}</{}>",
                el.tag,
                rendered_children.join("\n"),
                el.tag
            )
        }
    }
}

/// Pure-Rust serializer from a [`SemanticDomNode`] tree into clean, bloat-stripped semantic HTML.
#[must_use]
pub fn render_clean_html(root: &SemanticDomNode, options: &CleanHtmlOptions) -> CleanHtmlResult {
    let mut html = render_clean_html_node(root, 0).trim().to_owned();
    if let Some(max_chars) = options.max_chars {
        html = truncate_chars_with_marker(&html, max_chars, "\n<!-- truncated -->");
    }
    let char_count = html.chars().count();
    CleanHtmlResult {
        html,
        title: String::new(),
        url: String::new(),
        char_count,
        approx_tokens: char_count.div_ceil(4),
    }
}

fn parse_allowed_tag_attributes(raw_attrs: &str) -> String {
    let bytes = raw_attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'=' | b'/' | b'>')
        {
            i += 1;
        }
        let name = raw_attrs[name_start..i].to_ascii_lowercase();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut has_value = false;
        let mut value = "";
        if i < len && bytes[i] == b'=' {
            has_value = true;
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                value = &raw_attrs[val_start..i];
                if i < len {
                    i += 1;
                }
            } else {
                let val_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = &raw_attrs[val_start..i];
            }
        }
        if !name.is_empty()
            && (CLEAN_HTML_ALLOWED_ATTRS.contains(&name.as_str()) || name.starts_with("aria-"))
        {
            if has_value {
                out.push(format!("{name}=\"{}\"", escape_html_attr(value)));
            } else {
                out.push(name);
            }
        }
    }

    if out.is_empty() {
        String::new()
    } else {
        format!(" {}", out.join(" "))
    }
}

/// Single-pass linear HTML cleaner removing comments, non-semantic blocks (`script`, `style`,
/// `noscript`, `template`, `svg`), and non-allowlisted attributes without regex backtracking.
#[must_use]
pub fn clean_html_string(raw_html: &str) -> String {
    let mut chunks = Vec::new();
    let lower = raw_html.to_ascii_lowercase();
    let len = raw_html.len();
    let mut i = 0usize;

    while i < len {
        let Some(rel_lt) = raw_html[i..].find('<') else {
            chunks.push(raw_html[i..].to_owned());
            break;
        };
        let lt = i + rel_lt;
        if lt > i {
            chunks.push(raw_html[i..lt].to_owned());
        }

        if raw_html[lt..].starts_with("<!--") {
            if let Some(end_rel) = raw_html[lt + 4..].find("-->") {
                i = lt + 4 + end_rel + 3;
            } else {
                i = len;
            }
            continue;
        }
        if raw_html[lt..].starts_with("<!") || raw_html[lt..].starts_with("<?") {
            if let Some(gt_rel) = raw_html[lt + 2..].find('>') {
                i = lt + 2 + gt_rel + 1;
            } else {
                i = len;
            }
            continue;
        }

        let Some(gt_rel) = raw_html[lt + 1..].find('>') else {
            break;
        };
        let gt = lt + 1 + gt_rel;
        let inside = raw_html[lt + 1..gt].trim();
        let is_closing = inside.starts_with('/');
        let body = if is_closing {
            inside[1..].trim()
        } else {
            inside
        };
        let space_idx = body.find(|ch: char| ch.is_ascii_whitespace() || ch == '/');
        let tag_name = match space_idx {
            Some(idx) => body[..idx].to_ascii_lowercase(),
            None => body.to_ascii_lowercase(),
        };

        if !is_closing && RAW_HTML_SKIP_TAGS.contains(&tag_name.as_str()) {
            let close_marker = format!("</{tag_name}");
            if let Some(close_rel) = lower[gt + 1..].find(&close_marker) {
                let close_idx = gt + 1 + close_rel;
                if let Some(close_gt_rel) = raw_html[close_idx + close_marker.len()..].find('>') {
                    i = close_idx + close_marker.len() + close_gt_rel + 1;
                } else {
                    i = len;
                }
            } else {
                i = len;
            }
            continue;
        }

        let valid_tag = !tag_name.is_empty()
            && tag_name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            && tag_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if valid_tag {
            if is_closing {
                chunks.push(format!("</{tag_name}>"));
            } else {
                let self_closing = body.ends_with('/');
                let raw_attrs = match space_idx {
                    Some(idx) => {
                        let end = if self_closing {
                            body.len().saturating_sub(1)
                        } else {
                            body.len()
                        };
                        &body[idx..end]
                    }
                    None => "",
                };
                let safe_attrs = parse_allowed_tag_attributes(raw_attrs);
                let suffix = if self_closing { " /" } else { "" };
                chunks.push(format!("<{tag_name}{safe_attrs}{suffix}>"));
            }
        }
        i = gt + 1;
    }

    let joined = chunks.concat();
    let collapsed = collapse_double_spaces(&joined.replace('\t', " "));
    normalize_markdown_lines(&collapsed)
}

#[derive(Debug, Deserialize)]
struct CapturedBrowserDom {
    tree: SemanticDomNode,
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
}

/// Build the read-only in-page DOM serializer JavaScript IIFE evaluated via `Runtime.evaluate`.
///
/// Pierces open `shadowRoot`s (including `<slot>` projection) and same-origin
/// `iframe.contentDocument`s while strictly refusing to read `.value` or `getAttribute("value")`
/// from password, OTP, or secret inputs.
#[must_use]
pub(crate) fn build_dom_serializer_expression(
    selector: Option<&str>,
    pierce_shadow: bool,
) -> String {
    let selector_json = serde_json::to_string(&selector).unwrap_or_else(|_| "null".to_owned());
    let pierce_literal = if pierce_shadow { "true" } else { "false" };

    format!(
        r#"(function(selector, pierceShadow) {{
  const SKIP = new Set(["script","style","noscript","template","svg","canvas","head","meta","link","title","object","embed"]);
  const SECRET_AC = new Set(["current-password","new-password","one-time-code","cc-csc","password"]);
  const SECRET_SEG = new Set(["password","passwd","passphrase","passcode","otp","totp","onetimecode","secret","apikey","privatekey","cvv","cvc"]);
  function segments(raw) {{
    if (!raw) return [];
    return String(raw).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  }}
  function isSecretInput(el) {{
    const tag = el.tagName.toLowerCase();
    const ty = (el.getAttribute("type") || (el instanceof HTMLInputElement ? el.type : "") || "").trim().toLowerCase();
    if (ty === "password") return true;
    const ac = (el.getAttribute("autocomplete") || "").trim().toLowerCase();
    if (ac) {{
      for (const tok of ac.split(/\s+/)) {{
        if (SECRET_AC.has(tok)) return true;
        for (const seg of segments(tok)) {{
          if (SECRET_SEG.has(seg)) return true;
        }}
      }}
    }}
    if (tag === "input" || tag === "textarea") {{
      for (const attrVal of [el.getAttribute("name"), el.getAttribute("id")]) {{
        for (const seg of segments(attrVal)) {{
          if (SECRET_SEG.has(seg)) return true;
        }}
      }}
    }}
    return false;
  }}
  function serializeNode(node, fromShadow, depth) {{
    if (!node || depth > 40) return null;
    if (node.nodeType === 3) {{
      const text = node.textContent || "";
      return text.length === 0 ? null : {{ kind: "text", text }};
    }}
    if (node.nodeType !== 1) return null;
    const el = node;
    const tag = el.tagName.toLowerCase();
    if (SKIP.has(tag)) return null;
    if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") return null;
    const view = el.ownerDocument && el.ownerDocument.defaultView ? el.ownerDocument.defaultView : window;
    const cs = view.getComputedStyle(el);
    if (cs && (cs.display === "none" || cs.visibility === "hidden")) return null;

    if (pierceShadow && tag === "slot" && typeof el.assignedNodes === "function") {{
      const assigned = el.assignedNodes({{ flatten: true }});
      const projected = [];
      for (const item of assigned) {{
        const c = serializeNode(item, false, depth + 1);
        if (c !== null) projected.push(c);
      }}
      return {{ kind: "element", tag: "span", attrs: {{}}, children: projected, from_shadow_root: false }};
    }}

    const secret = isSecretInput(el);
    const attrs = {{}};
    for (const attr of Array.from(el.attributes || [])) {{
      if (secret && attr.name.toLowerCase() === "value") continue;
      attrs[attr.name] = attr.value;
    }}

    if (tag === "iframe") {{
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return null;
      const frameChildren = [];
      try {{
        const subDoc = el.contentDocument;
        const subRoot = subDoc ? (subDoc.body || subDoc.documentElement) : null;
        if (subRoot) {{
          const converted = serializeNode(subRoot, false, depth + 1);
          if (converted !== null) frameChildren.push(converted);
        }}
      }} catch (_err) {{
        // Cross-origin iframe; handled via attached OOPIF sessions when available.
      }}
      return {{ kind: "element", tag: "iframe", attrs, children: frameChildren, from_shadow_root: fromShadow }};
    }}

    const children = [];
    if (pierceShadow && el.shadowRoot) {{
      const shadowChildren = [];
      for (const child of Array.from(el.shadowRoot.childNodes)) {{
        const converted = serializeNode(child, true, depth + 1);
        if (converted !== null) shadowChildren.push(converted);
      }}
      children.push({{
        kind: "element",
        tag: "div",
        attrs: {{}},
        children: shadowChildren,
        from_shadow_root: true
      }});
    }} else {{
      for (const child of Array.from(el.childNodes)) {{
        const converted = serializeNode(child, false, depth + 1);
        if (converted !== null) children.push(converted);
      }}
    }}

    const out = {{ kind: "element", tag, attrs, children, from_shadow_root: fromShadow }};
    if (!secret) {{
      if (tag === "input") {{
        const ty = (el.type || "text").toLowerCase();
        if (ty === "checkbox" || ty === "radio") {{
          out.checked = Boolean(el.checked);
        }} else if (ty !== "password" && ty !== "hidden") {{
          out.value = String(el.value || "");
        }}
      }} else if (tag === "textarea") {{
        out.value = String(el.value || "");
      }} else if (tag === "select") {{
        const selected = Array.from(el.selectedOptions || []).map(o => (o.textContent || o.value || "").trim()).filter(Boolean);
        if (selected.length > 0) out.value = selected.join(", ");
      }}
    }}
    return out;
  }}

  const rootEl = selector !== null ? document.querySelector(selector) : (document.body || document.documentElement);
  const serialized = rootEl ? serializeNode(rootEl, false, 0) : null;
  const tree = serialized && serialized.kind === "element"
    ? serialized
    : {{ kind: "element", tag: "body", attrs: {{}}, children: [], from_shadow_root: false }};
  return {{ tree, title: document.title || "", url: window.location.href || "" }};
}})({selector_json}, {pierce_literal})"#
    )
}

async fn evaluate_semantic_dom_on_session(
    client: &CdpClient,
    session_id: Option<&str>,
    selector: Option<&str>,
    pierce_shadow: bool,
) -> Result<CapturedBrowserDom, PageError> {
    let expr = build_dom_serializer_expression(selector, pierce_shadow);
    let reply = client
        .send_on_session(
            session_id,
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "returnByValue": true,
                "awaitPromise": false,
            }),
        )
        .await?;

    if let Some(exc) = reply.get("exceptionDetails") {
        let msg = exc
            .pointer("/exception/description")
            .and_then(Value::as_str)
            .or_else(|| exc.get("text").and_then(Value::as_str))
            .unwrap_or("DOM extraction script raised an exception");
        return Err(PageError::ActionFailed(scrub_sensitive_text(msg)));
    }

    let val = reply
        .pointer("/result/value")
        .cloned()
        .ok_or_else(|| PageError::Protocol("Runtime.evaluate returned no DOM value".to_owned()))?;

    serde_json::from_value(val).map_err(|err| {
        PageError::Protocol(format!("failed to decode serialized semantic DOM: {err}"))
    })
}

/// Capture live semantic Markdown directly over a [`CdpClient`] connection.
///
/// Pierces open Shadow DOM, same-origin iframes, and attached OOPIF child sessions while never
/// reading password or secret input values.
pub async fn capture_page_markdown(
    client: &CdpClient,
    options: &MarkdownExtractionOptions,
) -> Result<PageMarkdownResult, PageError> {
    let default_sid = client.default_session_id();
    let captured = evaluate_semantic_dom_on_session(
        client,
        default_sid.as_deref(),
        options.selector.as_deref(),
        true,
    )
    .await?;

    let effective_base = options
        .base_url
        .clone()
        .or_else(|| (!captured.url.is_empty()).then(|| captured.url.clone()));

    let main_opts = MarkdownExtractionOptions {
        include_chrome: options.include_chrome,
        main_content_only: options.main_content_only,
        base_url: effective_base.clone(),
        selector: None,
        max_chars: None,
    };
    let main_rendered = render_semantic_markdown(&captured.tree, &main_opts);

    let mut sections = Vec::new();
    if !main_rendered.markdown.is_empty() {
        sections.push(main_rendered.markdown);
    }
    let mut stats = main_rendered.stats;

    if options.selector.is_none() {
        for child in client.child_iframe_sessions() {
            if let Ok(child_dom) =
                evaluate_semantic_dom_on_session(client, Some(&child.session_id), None, true).await
            {
                let child_base = if !child_dom.url.is_empty() && child_dom.url != "about:blank" {
                    Some(child_dom.url.clone())
                } else {
                    effective_base.clone()
                };
                let child_rendered = render_semantic_markdown(
                    &child_dom.tree,
                    &MarkdownExtractionOptions {
                        include_chrome: options.include_chrome,
                        main_content_only: false,
                        base_url: child_base,
                        selector: None,
                        max_chars: None,
                    },
                );
                if child_rendered.markdown.is_empty() {
                    continue;
                }
                stats.headings += child_rendered.stats.headings;
                stats.tables += child_rendered.stats.tables;
                stats.code_blocks += child_rendered.stats.code_blocks;
                stats.links += child_rendered.stats.links;
                stats.list_items += child_rendered.stats.list_items;
                stats.shadow_roots_pierced += child_rendered.stats.shadow_roots_pierced;

                let label = scrub_sensitive_text(if !child_dom.title.is_empty() {
                    &child_dom.title
                } else if !child.title.is_empty() {
                    &child.title
                } else if !child_dom.url.is_empty() {
                    &child_dom.url
                } else {
                    &child.url
                });
                if label.is_empty() {
                    sections.push(format!("## Embedded Frame\n\n{}", child_rendered.markdown));
                } else {
                    sections.push(format!(
                        "## Embedded Frame: {label}\n\n{}",
                        child_rendered.markdown
                    ));
                }
            }
        }
    }

    let mut markdown = normalize_markdown_lines(&sections.join("\n\n"));
    if let Some(max_chars) = options.max_chars {
        markdown = truncate_chars_with_marker(&markdown, max_chars, "\n\n...[truncated]");
    }
    let char_count = markdown.chars().count();
    let word_count = markdown.split_whitespace().count();

    Ok(PageMarkdownResult {
        markdown,
        title: scrub_sensitive_text(&captured.title),
        url: scrub_sensitive_text(&captured.url),
        char_count,
        approx_tokens: char_count.div_ceil(4),
        word_count,
        stats,
    })
}

/// Capture clean semantic HTML directly over a [`CdpClient`] connection.
pub async fn capture_clean_html(
    client: &CdpClient,
    options: &CleanHtmlOptions,
) -> Result<CleanHtmlResult, PageError> {
    let default_sid = client.default_session_id();
    let captured = evaluate_semantic_dom_on_session(
        client,
        default_sid.as_deref(),
        options.selector.as_deref(),
        options.pierce_shadow_dom,
    )
    .await?;

    let mut sections = Vec::new();
    let main_html = render_clean_html_node(&captured.tree, 0).trim().to_owned();
    if !main_html.is_empty() {
        sections.push(main_html);
    }

    if options.selector.is_none() {
        for child in client.child_iframe_sessions() {
            if let Ok(child_dom) = evaluate_semantic_dom_on_session(
                client,
                Some(&child.session_id),
                None,
                options.pierce_shadow_dom,
            )
            .await
            {
                let child_html = render_clean_html_node(&child_dom.tree, 1).trim().to_owned();
                if child_html.is_empty() {
                    continue;
                }
                let mut attrs = Vec::new();
                let title = if !child_dom.title.is_empty() {
                    &child_dom.title
                } else {
                    &child.title
                };
                if !title.is_empty() {
                    attrs.push(format!(
                        "title=\"{}\"",
                        escape_html_attr(&scrub_sensitive_text(title))
                    ));
                }
                let src = if !child_dom.url.is_empty() {
                    &child_dom.url
                } else {
                    &child.url
                };
                if !src.is_empty() {
                    attrs.push(format!(
                        "src=\"{}\"",
                        escape_html_attr(&scrub_sensitive_text(src))
                    ));
                }
                let attr_suffix = if attrs.is_empty() {
                    String::new()
                } else {
                    format!(" {}", attrs.join(" "))
                };
                sections.push(format!("<iframe{attr_suffix}>\n  {child_html}\n</iframe>"));
            }
        }
    }

    let mut html = sections.join("\n").trim().to_owned();
    if let Some(max_chars) = options.max_chars {
        html = truncate_chars_with_marker(&html, max_chars, "\n<!-- truncated -->");
    }
    let char_count = html.chars().count();

    Ok(CleanHtmlResult {
        html,
        title: scrub_sensitive_text(&captured.title),
        url: scrub_sensitive_text(&captured.url),
        char_count,
        approx_tokens: char_count.div_ceil(4),
    })
}
