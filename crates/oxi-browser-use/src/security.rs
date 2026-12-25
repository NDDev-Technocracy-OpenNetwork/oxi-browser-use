//! Fail-closed CDP method filtering, protected-domain checks, and secret redaction.

use oxi_browser_use_contract::Refusal;
use serde_json::Value;
use url::{Host, Url};

/// Verified ICANN ccTLD second-level registries (sorted for binary search).
///
/// Kept strictly aligned with `VERIFIED_CCTLD_REGISTRIES` in `packages/extension/src/policy.ts`.
const VERIFIED_CCTLD_REGISTRIES: &[&str] = &[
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

/// Shared hosting and private public suffixes refused as parent cookie domains (sorted for
/// binary search).
///
/// Kept strictly aligned with `SHARED_PUBLIC_SUFFIXES` in `packages/extension/src/policy.ts`.
const SHARED_PUBLIC_SUFFIXES: &[&str] = &[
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

/// Determine whether a CDP method is unconditionally blocked by profile/credential invariants.
pub fn check_cdp_method_allowed(method: &str) -> Result<(), Refusal> {
    let Some((domain, command)) = method.split_once('.') else {
        return Err(blocked(method));
    };
    let allowed = match domain {
        "Browser" => matches!(
            command,
            "getVersion" | "getWindowForTarget" | "setDownloadBehavior"
        ),
        "Target" => matches!(
            command,
            "getTargetInfo"
                | "setAutoAttach"
                | "attachToTarget"
                // Answered by the relay with an emulated browser; never sent to the real one.
                | "attachToBrowserTarget"
                | "detachFromTarget"
                | "createTarget"
                | "closeTarget"
        ),
        "Network" => !matches!(
            command,
            "getAllCookies" | "clearBrowserCookies" | "clearBrowserCache"
        ),
        // Everything else reads cookies or changes state shared with tabs the agent does not own.
        "Storage" => matches!(
            command,
            "getStorageKey" | "getStorageKeyForFrame" | "getUsageAndQuota"
        ),
        _ => true,
    };
    if allowed {
        Ok(())
    } else {
        Err(blocked(method))
    }
}

/// Check a CDP method together with the parameters that could widen its scope.
///
/// `tab_url` is the main-frame URL of the addressed tab. Cookies can only be written or deleted
/// for the host of that page, so without a web page there is nothing to write.
pub fn check_cdp_command(
    method: &str,
    params: &Value,
    tab_url: Option<&str>,
    protected_domains: &[String],
) -> Result<(), Refusal> {
    check_cdp_method_allowed(method)?;
    let text = |key: &str| params.get(key).and_then(Value::as_str);
    match method {
        // Without `urls` the browser answers only for the tab itself.
        "Network.getCookies" if params.get("urls").is_some() => Err(blocked(method)),
        "Page.navigate" | "Target.createTarget" | "Network.loadNetworkResource" => {
            let url = text("url").ok_or_else(|| Refusal::InvalidConfiguration {
                detail: format!("{method} requires a url"),
            })?;
            check_navigation_url(url, protected_domains)
        }
        "Network.setCookie" | "Network.deleteCookies" => {
            check_cookie_scope(method, params, tab_url, protected_domains)
        }
        "Network.setCookies" => params
            .get("cookies")
            .and_then(Value::as_array)
            .ok_or_else(|| blocked(method))?
            .iter()
            .try_for_each(|cookie| check_cookie_scope(method, cookie, tab_url, protected_domains)),
        _ => Ok(()),
    }
}

fn check_cookie_scope(
    method: &str,
    cookie: &Value,
    tab_url: Option<&str>,
    protected_domains: &[String],
) -> Result<(), Refusal> {
    let (url, domain) = (cookie.get("url"), cookie.get("domain"));
    if let Some(url) = url.and_then(Value::as_str) {
        check_navigation_url(url, protected_domains)?;
    }
    if domain
        .and_then(Value::as_str)
        .is_some_and(|domain| is_protected_host(domain, protected_domains))
    {
        return Err(Refusal::ProtectedDomain);
    }
    let own = tab_url.and_then(web_host).is_some_and(|host| {
        let own_url = |url: &Value| url.as_str().and_then(web_host).as_ref() == Some(&host);
        let own_domain = |domain: &Value| {
            domain
                .as_str()
                .is_some_and(|domain| covers_host(domain, &host))
        };
        (url.is_some() || domain.is_some())
            && url.is_none_or(own_url)
            && domain.is_none_or(own_domain)
    });
    if own { Ok(()) } else { Err(blocked(method)) }
}

/// Host of a page that can have cookies.
fn web_host(raw_url: &str) -> Option<Host> {
    let url = Url::parse(raw_url).ok()?;
    matches!(url.scheme(), "http" | "https")
        .then(|| url.host().map(|host| host.to_owned()))
        .flatten()
}

/// Whether a cookie domain names the host itself or a parent that the host may set cookies for.
fn covers_host(domain: &str, host: &Host) -> bool {
    let domain = domain.to_ascii_lowercase();
    let domain = domain.strip_prefix('.').unwrap_or(&domain);
    if domain.is_empty() {
        return false;
    }
    if host.to_string() == domain {
        return true;
    }
    let Host::Domain(host) = host else {
        // An address has no parent domains.
        return false;
    };
    host.strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
        && !is_public_suffix(domain)
}

/// Whether anyone can register names below `domain`. The browser checks cookies against the
/// complete public suffix list; this recognizes single-label TLDs, verified ccTLD registries, and
/// common shared hosting suffixes without shipping the full list.
fn is_public_suffix(domain: &str) -> bool {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    !normalized.contains('.')
        || VERIFIED_CCTLD_REGISTRIES
            .binary_search(&normalized.as_str())
            .is_ok()
        || SHARED_PUBLIC_SUFFIXES
            .binary_search(&normalized.as_str())
            .is_ok()
}

fn blocked(method: &str) -> Refusal {
    Refusal::CookiePolicyBlocked {
        method: method.chars().take(128).collect(),
    }
}

fn is_protected_host(host: &str, protected_domains: &[String]) -> bool {
    let host = host.trim_matches('.').to_ascii_lowercase();
    protected_domains.iter().any(|entry| {
        let pattern = entry.trim().to_ascii_lowercase();
        let pattern = pattern.trim_start_matches("*.").trim_matches('.');
        !pattern.is_empty()
            && host
                .strip_suffix(pattern)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    })
}

/// Reject dangerous or extension-privileged navigation URLs and owner-protected domains.
pub fn check_navigation_url(raw_url: &str, protected_domains: &[String]) -> Result<(), Refusal> {
    let mut raw = raw_url.trim();
    // These schemes wrap another URL, whose own scheme and host decide.
    while let Some((scheme, inner)) = raw.split_once(':') {
        if !["blob", "view-source", "filesystem"]
            .iter()
            .any(|wrapper| scheme.eq_ignore_ascii_case(wrapper))
        {
            break;
        }
        raw = inner;
    }
    let parsed = Url::parse(raw).map_err(|_| Refusal::InvalidConfiguration {
        detail: "malformed navigation URL".to_owned(),
    })?;
    if matches!(
        parsed.scheme(),
        "chrome-extension" | "chrome" | "chrome-untrusted" | "devtools" | "edge" | "brave"
    ) {
        return Err(Refusal::ProtectedDomain);
    }
    match parsed.host_str() {
        Some(host) if is_protected_host(host, protected_domains) => Err(Refusal::ProtectedDomain),
        _ => Ok(()),
    }
}

/// Whether a live page must be hidden from the agent. Unparseable URLs are not page content.
#[must_use]
pub fn is_protected_page(url: &str, protected_domains: &[String]) -> bool {
    matches!(
        check_navigation_url(url, protected_domains),
        Err(Refusal::ProtectedDomain)
    )
}

/// Generate a cryptographically random 128-bit lowercase hex session token.
pub fn generate_session_token() -> Result<String, Refusal> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).map_err(|_| Refusal::InvalidConfiguration {
        detail: "OS random number generator unavailable".to_owned(),
    })?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn blocks_profile_wide_cookie_and_cache_methods() {
        assert!(check_cdp_method_allowed("Network.getAllCookies").is_err());
        assert!(check_cdp_method_allowed("Storage.getCookies").is_err());
        assert!(check_cdp_method_allowed("Storage.setCookies").is_err());
        assert!(check_cdp_method_allowed("Network.clearBrowserCookies").is_err());
        assert!(check_cdp_method_allowed("Network.clearBrowserCache").is_err());
        assert!(check_cdp_method_allowed("Browser.close").is_err());
        assert!(check_cdp_method_allowed("Page.navigate").is_ok());
        assert!(check_cdp_method_allowed("Browser.getVersion").is_ok());
        assert!(check_cdp_method_allowed("Target.sendMessageToTarget").is_err());
        assert!(check_cdp_method_allowed("Target.exposeDevToolsProtocol").is_err());
        assert!(check_cdp_method_allowed("Storage.clearDataForOrigin").is_err());
        assert!(check_cdp_method_allowed("not-a-method").is_err());
    }

    #[test]
    fn checks_command_parameters() {
        let protected = vec!["bank.example".to_owned()];
        let check = |method: &str, params: Value| {
            check_cdp_command(method, &params, Some("https://a.example/"), &protected)
        };
        assert!(check("Network.getCookies", json!({})).is_ok());
        assert!(check("Network.getCookies", json!({"urls": ["https://a.example"]})).is_err());
        assert!(check("Page.navigate", json!({"url": "https://a.example"})).is_ok());
        assert!(check("Page.navigate", json!({"url": "https://bank.example"})).is_err());
        assert!(check("Page.navigate", json!({})).is_err());
        assert!(check("Target.createTarget", json!({"url": "about:blank"})).is_ok());
        assert!(check("Network.setCookie", json!({"domain": ".bank.example"})).is_err());
        assert!(check("Network.setCookie", json!({"domain": "a.example"})).is_ok());
    }

    #[test]
    fn storage_allows_only_harmless_inspection() {
        for command in ["getStorageKey", "getStorageKeyForFrame", "getUsageAndQuota"] {
            assert!(check_cdp_method_allowed(&format!("Storage.{command}")).is_ok());
        }
        for command in [
            "clearCookies",
            "clearDataForOrigin",
            "clearDataForStorageKey",
            "clearSharedStorageEntries",
            "clearTrustTokens",
            "deleteSharedStorageEntry",
            "deleteStorageBucket",
            "getCookies",
            "getSharedStorageEntries",
            "getTrustTokens",
            "overrideQuotaForOrigin",
            "resetSharedStorageBudget",
            "runBounceTrackingMitigations",
            "setCookies",
            "setInterestGroupTracking",
            "setSharedStorageEntry",
            "setStorageBucketTracking",
            "trackCacheStorageForOrigin",
            "getstoragekey",
            "",
            "commandOfTheFuture",
        ] {
            assert_eq!(
                check_cdp_method_allowed(&format!("Storage.{command}")),
                Err(blocked(&format!("Storage.{command}"))),
                "{command}"
            );
        }
    }

    #[test]
    fn cookies_can_only_be_changed_for_the_page_of_the_tab() {
        let protected = vec!["bank.example".to_owned()];
        let tab = "https://app.shop.co.uk:8443/cart";
        let on = |tab_url: Option<&str>, cookie: &Value| {
            let single = ["Network.setCookie", "Network.deleteCookies"]
                .map(|method| check_cdp_command(method, cookie, tab_url, &protected).is_ok());
            let list = json!({"cookies": [{"url": tab}, cookie]});
            let listed = check_cdp_command("Network.setCookies", &list, tab_url, &protected);
            assert_eq!(single, [single[0]; 2], "{cookie}");
            if tab_url == Some(tab) {
                assert_eq!(listed.is_ok(), single[0], "{cookie}");
            }
            single[0]
        };
        for cookie in [
            json!({"url": "https://app.shop.co.uk/other"}),
            json!({"url": "http://APP.shop.co.uk/"}),
            json!({"domain": "app.shop.co.uk"}),
            json!({"domain": ".Shop.co.uk"}),
            json!({"url": tab, "domain": "shop.co.uk"}),
        ] {
            assert!(on(Some(tab), &cookie), "{cookie}");
            for elsewhere in [
                None,
                Some(""),
                Some("about:blank"),
                Some("data:text/html,x"),
            ] {
                assert!(!on(elsewhere, &cookie), "{cookie} on {elsewhere:?}");
            }
        }
        for cookie in [
            json!({}),
            json!({"url": "https://mail.example/"}),
            json!({"url": "https://shop.co.uk/"}),
            json!({"url": "https://evil-app.shop.co.uk/"}),
            json!({"url": "file://app.shop.co.uk/"}),
            json!({"url": "app.shop.co.uk"}),
            json!({"url": 1}),
            json!({"url": null, "domain": "shop.co.uk"}),
            json!({"url": tab, "domain": "mail.example"}),
            json!({"url": "https://mail.example/", "domain": "shop.co.uk"}),
            json!({"domain": "other.shop.co.uk"}),
            json!({"domain": "hop.co.uk"}),
            json!({"domain": "co.uk"}),
            json!({"domain": ".uk"}),
            json!({"domain": ""}),
            json!({"domain": "."}),
            json!({"domain": "..shop.co.uk"}),
            json!({"domain": ["shop.co.uk"]}),
            json!({"domain": ".bank.example"}),
        ] {
            assert!(!on(Some(tab), &cookie), "{cookie}");
        }
        for (page, domain, allowed) in [
            ("http://localhost:3000/", "localhost", true),
            ("http://127.0.0.1/", "127.0.0.1", true),
            ("http://127.0.0.1/", "0.0.1", false),
            ("http://[::1]/", "[::1]", true),
            ("https://bank.example/", "bank.example", false),
        ] {
            assert_eq!(
                on(Some(page), &json!({"domain": domain})),
                allowed,
                "{page}"
            );
        }
        for malformed in [json!({}), json!({"cookies": {}}), json!({"cookies": [1]})] {
            let refused =
                check_cdp_command("Network.setCookies", &malformed, Some(tab), &protected);
            assert!(refused.is_err(), "{malformed}");
        }
    }

    #[test]
    fn public_suffix_tables_are_sorted_unique_and_disjoint() {
        for table in [VERIFIED_CCTLD_REGISTRIES, SHARED_PUBLIC_SUFFIXES] {
            assert!(!table.is_empty());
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
    }

    #[test]
    fn cookie_domain_blocks_verified_cctld_and_shared_platform_suffixes() {
        let check_all = |page: &str, domain: &str| {
            let cookie = json!({"domain": domain});
            let single = ["Network.setCookie", "Network.deleteCookies"]
                .map(|method| check_cdp_command(method, &cookie, Some(page), &[]).is_ok());
            let list = json!({"cookies": [{"url": page}, cookie]});
            let listed = check_cdp_command("Network.setCookies", &list, Some(page), &[]).is_ok();
            assert_eq!(single, [single[0]; 2], "{page} -> {domain}");
            assert_eq!(listed, single[0], "{page} -> {domain}");
            single[0]
        };

        for (page, domain) in [
            ("https://x.ne.jp/", "ne.jp"),
            ("https://x.ne.jp/", ".ne.jp"),
            ("https://x.ne.jp./", "ne.jp."),
            ("https://x.or.jp/", "or.jp"),
            ("https://x.or.jp/", ".or.jp"),
            ("https://x.go.jp/", "go.jp"),
            ("https://x.ed.jp/", "ed.jp"),
            ("https://x.gr.jp/", "gr.jp"),
            ("https://x.lg.jp/", "lg.jp"),
            ("https://x.com.kz/", "com.kz"),
            ("https://x.org.kz/", "org.kz"),
            ("https://x.eu.org/", "eu.org"),
            ("https://x.github.io/", "github.io"),
            ("https://x.github.io/", ".github.io"),
            ("https://x.gitlab.io/", "gitlab.io"),
            ("https://x.pages.dev/", "pages.dev"),
            ("https://x.pages.dev/", ".pages.dev"),
            ("https://x.workers.dev/", "workers.dev"),
            ("https://x.vercel.app/", "vercel.app"),
            ("https://x.netlify.app/", "netlify.app"),
            ("https://x.herokuapp.com/", "herokuapp.com"),
            ("https://x.appspot.com/", "appspot.com"),
            ("https://x.cloudfront.net/", "cloudfront.net"),
            ("https://x.amazonaws.com/", "amazonaws.com"),
            ("https://bucket.s3.amazonaws.com/", "s3.amazonaws.com"),
            ("https://bucket.s3.amazonaws.com/", ".s3.amazonaws.com"),
            ("https://bucket.s3.amazonaws.com/", "amazonaws.com"),
            ("https://x.azurewebsites.net/", "azurewebsites.net"),
            ("https://x.web.app/", "web.app"),
            ("https://x.firebaseapp.com/", "firebaseapp.com"),
            ("https://x.fly.dev/", "fly.dev"),
            ("https://x.onrender.com/", "onrender.com"),
            ("https://x.blogspot.com/", "blogspot.com"),
            ("https://x.wordpress.com/", "wordpress.com"),
            ("https://app.uk./", "uk."),
        ] {
            assert!(!check_all(page, domain), "must block {page} -> {domain}");
        }

        for (page, domain) in [
            ("https://app.example.com/", "example.com"),
            ("https://app.example.com/", ".example.com"),
            ("https://app.com.ca/", "com.ca"),
            ("https://app.com.ca/", ".com.ca"),
            ("https://app.com.fr/", "com.fr"),
            ("https://sub.app.ne.jp/", "app.ne.jp"),
            ("https://sub.app.github.io/", "app.github.io"),
            (
                "https://bucket.s3.amazonaws.com/",
                "bucket.s3.amazonaws.com",
            ),
            (
                "https://sub.bucket.s3.amazonaws.com/",
                "bucket.s3.amazonaws.com",
            ),
        ] {
            assert!(check_all(page, domain), "must allow {page} -> {domain}");
        }
    }

    #[test]
    fn blocks_extension_urls_and_protected_domains() {
        let protected = vec!["bank.example".to_owned()];
        assert!(check_navigation_url("chrome-extension://abcdef/popup.html", &protected).is_err());
        assert!(check_navigation_url("https://bank.example/login", &protected).is_err());
        assert!(check_navigation_url("https://sub.bank.example/account", &protected).is_err());
        assert!(check_navigation_url("https://docs.example.org/", &protected).is_ok());
        assert!(check_navigation_url("https://bank.example./login", &protected).is_err());
        assert!(check_navigation_url("https://notbank.example/", &protected).is_ok());
        assert!(check_navigation_url("view-source:https://bank.example/", &protected).is_err());
        assert!(check_navigation_url("blob:https://bank.example/1", &protected).is_err());
        assert!(check_navigation_url("CHROME-EXTENSION://abcdef/", &[]).is_err());
    }

    #[test]
    fn generates_unique_32_char_hex_tokens() {
        let t1 = generate_session_token().expect("token 1");
        let t2 = generate_session_token().expect("token 2");
        assert_eq!(t1.len(), 32);
        assert_ne!(t1, t2);
    }
}
