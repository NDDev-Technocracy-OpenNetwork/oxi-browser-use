//! Canonical security policy tables, CDP allow/block lists, and pure matching helpers
//! shared as a single source of truth across the Rust host, MV3 extension, and Bun executor.
//!
//! This module performs zero I/O and installs no global tracing subscriber.

/// Verified ICANN ccTLD second-level registries where Chrome's site isolation separates sibling
/// third-level domains (e.g. `a.co.uk` and `b.co.uk`) into distinct sites.
///
/// Sorted lexicographically for binary search. Non-ICANN/private suffixes (such as `github.io`
/// or `eu.org`) and unregistered pairs (such as `com.ca`, `com.de`, `com.fr`) are deliberately
/// excluded so same-site checks fail closed whenever Chrome may render two hosts in one process.
pub const VERIFIED_CCTLD_REGISTRIES: &[&str] = &[
    "ac.cn",
    "ac.id",
    "ac.il",
    "ac.in",
    "ac.jp",
    "ac.kr",
    "ac.nz",
    "ac.th",
    "ac.uk",
    "ac.za",
    "ad.jp",
    "asn.au",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.th",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.co",
    "com.eg",
    "com.hk",
    "com.kz",
    "com.mx",
    "com.my",
    "com.ng",
    "com.pe",
    "com.ph",
    "com.pk",
    "com.pl",
    "com.sa",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.vn",
    "ed.jp",
    "edu.ar",
    "edu.au",
    "edu.br",
    "edu.cn",
    "edu.co",
    "edu.eg",
    "edu.hk",
    "edu.in",
    "edu.kz",
    "edu.mx",
    "edu.my",
    "edu.ng",
    "edu.pe",
    "edu.ph",
    "edu.pk",
    "edu.pl",
    "edu.sa",
    "edu.sg",
    "edu.tr",
    "edu.tw",
    "edu.ua",
    "edu.vn",
    "edu.za",
    "go.id",
    "go.jp",
    "go.kr",
    "go.th",
    "gob.ar",
    "gob.mx",
    "gob.pe",
    "gov.ar",
    "gov.au",
    "gov.br",
    "gov.cn",
    "gov.co",
    "gov.eg",
    "gov.hk",
    "gov.il",
    "gov.in",
    "gov.kz",
    "gov.my",
    "gov.ng",
    "gov.ph",
    "gov.pk",
    "gov.pl",
    "gov.sa",
    "gov.sg",
    "gov.tr",
    "gov.tw",
    "gov.ua",
    "gov.uk",
    "gov.vn",
    "gov.za",
    "govt.nz",
    "gr.jp",
    "id.au",
    "in.th",
    "lg.jp",
    "ltd.uk",
    "me.uk",
    "ne.jp",
    "ne.kr",
    "net.ar",
    "net.au",
    "net.br",
    "net.cn",
    "net.co",
    "net.eg",
    "net.hk",
    "net.il",
    "net.in",
    "net.kz",
    "net.mx",
    "net.my",
    "net.ng",
    "net.nz",
    "net.pe",
    "net.ph",
    "net.pk",
    "net.pl",
    "net.sa",
    "net.sg",
    "net.tr",
    "net.tw",
    "net.ua",
    "net.uk",
    "net.vn",
    "net.za",
    "nhs.uk",
    "or.id",
    "or.jp",
    "or.kr",
    "or.th",
    "org.ar",
    "org.au",
    "org.br",
    "org.cn",
    "org.co",
    "org.eg",
    "org.hk",
    "org.il",
    "org.in",
    "org.kz",
    "org.mx",
    "org.my",
    "org.ng",
    "org.nz",
    "org.pe",
    "org.ph",
    "org.pk",
    "org.pl",
    "org.sa",
    "org.sg",
    "org.tr",
    "org.tw",
    "org.ua",
    "org.uk",
    "org.vn",
    "org.za",
    "plc.uk",
    "police.uk",
    "web.id",
];

/// Shared hosting and private public suffixes refused as parent cookie domains in addition to
/// [`VERIFIED_CCTLD_REGISTRIES`].
///
/// Sorted lexicographically for binary search. Never used by [`site_of_domain`].
pub const SHARED_PUBLIC_SUFFIXES: &[&str] = &[
    "amazonaws.com",
    "appspot.com",
    "azurewebsites.net",
    "blogspot.com",
    "cloudfront.net",
    "eu.org",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "netlify.app",
    "onrender.com",
    "pages.dev",
    "s3.amazonaws.com",
    "vercel.app",
    "web.app",
    "wordpress.com",
    "workers.dev",
];

/// Restricted browser-internal and script schemes blocked from agent navigation and inspection.
pub const RESTRICTED_SCHEMES: &[&str] = &[
    "chrome-extension:",
    "chrome:",
    "chrome-search:",
    "chrome-untrusted:",
    "devtools:",
    "edge:",
    "brave:",
    "view-source:",
    "javascript:",
];

/// Schemes refused for task-scoped owner-tab and authorized-login origin/prefix selectors.
pub const OWNER_TAB_RESTRICTED_SCHEMES: &[&str] = &[
    "chrome-extension:",
    "chrome:",
    "chrome-search:",
    "chrome-untrusted:",
    "devtools:",
    "edge:",
    "brave:",
    "view-source:",
    "javascript:",
    "file:",
    "data:",
    "about:",
    "blob:",
    "filesystem:",
];

/// Browser-internal or new-tab URL prefixes that web pages cannot open via `window.open`.
pub const BROWSER_INTERNAL_URL_PREFIXES: &[&str] = &[
    "chrome://",
    "chrome-extension://",
    "chrome-search://",
    "chrome-untrusted://",
    "devtools://",
    "edge://",
    "brave://",
    "about:newtab",
];

/// Material-obligation and permission-elevation consent terms that must fail closed to owner
/// handoff (`material_consent_required`).
pub const MATERIAL_CONSENT_TERMS: &[&str] = &[
    "payment",
    "billing",
    "credit card",
    "debit card",
    "purchase",
    "buy now",
    "subscribe",
    "subscription",
    "fee",
    "charge",
    "invoice",
    "wire transfer",
    "bank transfer",
    "transfer funds",
    "delete account",
    "permanently delete",
    "erase",
    "irreversible",
    "admin access",
    "full access",
    "grant admin",
    "write access",
    "manage account",
    "authorize app",
    "grant permission",
    "new permission",
    "access your data",
    "terms of service",
    "terms and conditions",
    "privacy policy",
    "legal agreement",
    "accept terms",
    "agree to terms",
    "binding contract",
];

/// Case-insensitive substrings indicating secret or credential material in metadata fields.
pub const PURPOSE_SECRET_MARKERS: &[&str] = &[
    "bearer ",
    "authorization:",
    "password=",
    "password:",
    "cookie=",
    "cookie:",
    "-----begin ",
    "api_key=",
];

/// Lowercase token prefixes indicating API keys, personal access tokens, or JWTs.
pub const PURPOSE_SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "eyj",
];

/// CDP methods unconditionally blocked across both the host relay and the extension debugger.
pub const BLOCKED_METHODS: &[&str] = &[
    "Network.getAllCookies",
    "Network.clearBrowserCookies",
    "Network.clearBrowserCache",
    "Page.crash",
];

/// `Browser.*` CDP methods permitted to reach `chrome.debugger` in the extension.
pub const ALLOWED_BROWSER_METHODS: &[&str] = &["Browser.getVersion", "Browser.getWindowForTarget"];

/// `Browser.*` CDP methods permitted at the host relay (includes relay-emulated download policy).
pub const RELAY_ALLOWED_BROWSER_METHODS: &[&str] = &[
    "Browser.getVersion",
    "Browser.getWindowForTarget",
    "Browser.setDownloadBehavior",
];

/// `Storage.*` CDP methods permitted across both the host relay and the extension debugger.
///
/// Everything else in `Storage` reads cookies or mutates state shared with unowned tabs.
pub const ALLOWED_STORAGE_METHODS: &[&str] = &[
    "Storage.getStorageKey",
    "Storage.getStorageKeyForFrame",
    "Storage.getUsageAndQuota",
];

/// `Target.*` CDP methods permitted to reach `chrome.debugger` in the extension.
pub const ALLOWED_TARGET_METHODS: &[&str] = &[
    "Target.getTargetInfo",
    "Target.setAutoAttach",
    "Target.attachToTarget",
    "Target.detachFromTarget",
];

/// `Target.*` CDP methods permitted at the host relay (includes relay-emulated tab lifecycle).
pub const RELAY_ALLOWED_TARGET_METHODS: &[&str] = &[
    "Target.getTargetInfo",
    "Target.setAutoAttach",
    "Target.attachToTarget",
    "Target.attachToBrowserTarget",
    "Target.detachFromTarget",
    "Target.createTarget",
    "Target.closeTarget",
];

/// CDP methods that leave or stop a protected page without observing its contents.
pub const LEAVE_PAGE_METHODS: &[&str] = &["Page.navigate", "Page.stopLoading"];

/// Relay-side session housekeeping and teardown CDP methods allowed while a tab sits on a
/// protected page (the relay withholds all protected-page events and redacts `Target.getTargetInfo`).
pub const RELAY_PROTECTED_PAGE_HOUSEKEEPING_METHODS: &[&str] = &[
    "Page.close",
    "Page.enable",
    "Runtime.enable",
    "Runtime.disable",
    "Runtime.runIfWaitingForDebugger",
    "Fetch.disable",
    "Network.disable",
    "Target.setAutoAttach",
    "Target.getTargetInfo",
    "Target.closeTarget",
    "Target.detachFromTarget",
];

const MAX_WRAPPER_UNWRAP_DEPTH: usize = 8;

/// Strip ASCII control characters and spaces (`<= ' '`) and ASCII-lowercase `raw`.
///
/// Mirrors the URL space-compaction applied before scheme prefix matching so disguised
/// schemes such as `" ch\nrome://settings"` cannot evade detection.
#[must_use]
pub fn compact_lowercase(raw: &str) -> String {
    raw.chars()
        .filter(|ch| *ch > ' ')
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

/// Whether `raw_url` uses a restricted browser-internal or script scheme, directly or wrapped
/// inside `blob:` / `filesystem:` schemes, after space-compaction.
#[must_use]
pub fn is_restricted_url(raw_url: &str) -> bool {
    let compact = compact_lowercase(raw_url);
    let mut slice = compact.as_str();
    for _ in 0..=MAX_WRAPPER_UNWRAP_DEPTH {
        if RESTRICTED_SCHEMES
            .iter()
            .any(|scheme| slice.starts_with(scheme))
        {
            return true;
        }
        if let Some(inner) = slice
            .strip_prefix("blob:")
            .or_else(|| slice.strip_prefix("filesystem:"))
        {
            slice = inner;
            continue;
        }
        return false;
    }
    // Fail closed on pathologically nested blob:/filesystem: wrappers.
    true
}

/// Whether `raw` begins with a scheme forbidden in owner-tab or login origin/prefix selectors.
#[must_use]
pub fn is_owner_tab_restricted_scheme(raw: &str) -> bool {
    let compact = compact_lowercase(raw);
    OWNER_TAB_RESTRICTED_SCHEMES
        .iter()
        .any(|scheme| compact.starts_with(scheme))
}

/// Whether anyone can register names below `domain`.
///
/// Recognizes single-label TLDs, verified ccTLD registries, and shared hosting suffixes.
#[must_use]
pub fn is_public_suffix(domain: &str) -> bool {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    !normalized.contains('.')
        || VERIFIED_CCTLD_REGISTRIES
            .binary_search(&normalized.as_str())
            .is_ok()
        || SHARED_PUBLIC_SUFFIXES
            .binary_search(&normalized.as_str())
            .is_ok()
}

/// Registrable domain under [`VERIFIED_CCTLD_REGISTRIES`], or the two-label suffix when unknown.
#[must_use]
pub fn site_of_domain(domain: &str) -> Option<String> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    let suffix = if labels.len() >= 3 {
        let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if VERIFIED_CCTLD_REGISTRIES
            .binary_search(&last_two.as_str())
            .is_ok()
        {
            3
        } else {
            2
        }
    } else {
        labels.len()
    };
    Some(labels[labels.len() - suffix..].join("."))
}

/// Normalize free text into space-separated lowercase ASCII alphanumeric words.
///
/// Non-ASCII and punctuation characters act as word boundaries identically in Rust and
/// TypeScript so glued homoglyphs or zero-width separators cannot hide English consent terms.
#[must_use]
pub fn normalize_phrase_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Whether `text` contains any material-obligation or permission-elevation consent term.
#[must_use]
pub fn contains_material_consent_term(text: &str) -> bool {
    let normalized = normalize_phrase_text(text);
    if normalized.is_empty() {
        return false;
    }
    let padded = format!(" {normalized} ");
    MATERIAL_CONSENT_TERMS.iter().any(|term| {
        let needle = format!(" {term} ");
        let plural = format!(" {term}s ");
        padded.contains(&needle) || padded.contains(&plural)
    })
}

/// Whether `raw` contains obvious credential markers, token prefixes, or 32+ char opaque keys.
#[must_use]
pub fn contains_secret_pattern(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if PURPOSE_SECRET_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return true;
    }
    for token in lower.split(|ch: char| {
        ch.is_ascii_whitespace() || matches!(ch, '=' | ':' | ',' | ';' | '"' | '\'')
    }) {
        if PURPOSE_SECRET_PREFIXES
            .iter()
            .any(|prefix| token.starts_with(prefix))
        {
            return true;
        }
        if token.len() >= 32 && token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return true;
        }
    }
    false
}

/// Whether `method` is allowed by the host relay while a tab currently sits on a protected page.
#[must_use]
pub fn is_relay_protected_page_method(method: &str) -> bool {
    LEAVE_PAGE_METHODS.contains(&method)
        || RELAY_PROTECTED_PAGE_HOUSEKEEPING_METHODS.contains(&method)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_policy_table_invariants_hold() {
        assert_eq!(VERIFIED_CCTLD_REGISTRIES.len(), 165);
        assert_eq!(SHARED_PUBLIC_SUFFIXES.len(), 19);
        assert_eq!(RESTRICTED_SCHEMES.len(), 9);
        assert_eq!(OWNER_TAB_RESTRICTED_SCHEMES.len(), 14);
        assert_eq!(BROWSER_INTERNAL_URL_PREFIXES.len(), 8);
        assert_eq!(MATERIAL_CONSENT_TERMS.len(), 34);
        assert_eq!(PURPOSE_SECRET_MARKERS.len(), 8);
        assert_eq!(PURPOSE_SECRET_PREFIXES.len(), 11);

        for table in [VERIFIED_CCTLD_REGISTRIES, SHARED_PUBLIC_SUFFIXES] {
            for entry in table {
                assert!(!entry.is_empty());
                assert!(entry.is_ascii());
                assert_eq!(*entry, entry.to_ascii_lowercase());
            }
            assert!(table.windows(2).all(|pair| pair[0] < pair[1]));
        }
        assert!(
            SHARED_PUBLIC_SUFFIXES
                .iter()
                .all(|entry| VERIFIED_CCTLD_REGISTRIES.binary_search(entry).is_err())
        );
        for scheme in RESTRICTED_SCHEMES {
            assert!(OWNER_TAB_RESTRICTED_SCHEMES.contains(scheme));
        }
    }

    #[test]
    fn consent_normalization_uses_ascii_word_boundaries() {
        assert_eq!(normalize_phrase_text("Grant_Admin"), "grant admin");
        assert!(contains_material_consent_term("Confirm monthly fee"));
        assert!(contains_material_consent_term("Authorize additional fees"));
        assert!(contains_material_consent_term("оплатаpayment"));
        assert!(contains_material_consent_term("payment\u{00e9}"));
        assert!(contains_material_consent_term("fee\u{200b}"));
        assert!(!contains_material_consent_term("Confirm coffee feedback"));
        assert!(!contains_material_consent_term("caf\u{00e9}"));
    }

    #[test]
    fn restricted_url_compacts_spaces_and_unwraps_wrappers() {
        for blocked in [
            "chrome-extension://abc/popup.html",
            "chrome://settings",
            "chrome-search://local-ntp/local-ntp.html",
            " ch\nrome://settings",
            "VIEW-SOURCE:https://example.org/",
            "javascript:alert(1)",
            "blob:chrome-extension://abc/1",
            "filesystem:chrome://settings/tmp",
        ] {
            assert!(is_restricted_url(blocked), "{blocked}");
        }
        for allowed in [
            "https://example.org/chrome://settings",
            "about:blank",
            "blob:https://example.org/1",
            "filesystem:https://example.org/temporary/a.txt",
        ] {
            assert!(!is_restricted_url(allowed), "{allowed}");
        }
    }
}
