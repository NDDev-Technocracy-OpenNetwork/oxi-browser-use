//! Fail-closed CDP method filtering, protected-domain checks, and secret redaction.

use oxi_browser_use_contract::Refusal;
use oxi_browser_use_contract::policy::{
    ALLOWED_STORAGE_METHODS, BLOCKED_METHODS, RELAY_ALLOWED_BROWSER_METHODS,
    RELAY_ALLOWED_TARGET_METHODS, is_public_suffix, is_relay_protected_page_method,
    is_restricted_url,
};
use serde_json::Value;
use url::{Host, Url};

const MAX_WRAPPER_UNWRAP_DEPTH: usize = 8;

/// Determine whether a CDP method is unconditionally blocked by profile/credential invariants.
pub fn check_cdp_method_allowed(method: &str) -> Result<(), Refusal> {
    let Some((domain, _command)) = method.split_once('.') else {
        return Err(blocked(method));
    };
    if BLOCKED_METHODS.contains(&method) {
        return Err(blocked(method));
    }
    let allowed = match domain {
        "Browser" => RELAY_ALLOWED_BROWSER_METHODS.contains(&method),
        "Target" => RELAY_ALLOWED_TARGET_METHODS.contains(&method),
        // Everything else reads cookies or changes state shared with tabs the agent does not own.
        "Storage" => ALLOWED_STORAGE_METHODS.contains(&method),
        _ => true,
    };
    if allowed {
        Ok(())
    } else {
        Err(blocked(method))
    }
}

/// Extract URL and domain strings named anywhere CDP commands accept them.
fn named_locations(params: &Value) -> (Vec<&str>, Vec<&str>) {
    let mut urls = Vec::new();
    let mut domains = Vec::new();
    if let Some(url) = params.get("url").and_then(Value::as_str) {
        urls.push(url);
    }
    if let Some(origin) = params.get("origin").and_then(Value::as_str) {
        urls.push(origin);
    }
    if let Some(list) = params.get("urls").and_then(Value::as_array) {
        for item in list {
            if let Some(url) = item.as_str() {
                urls.push(url);
            }
        }
    }
    if let Some(domain) = params.get("domain").and_then(Value::as_str) {
        domains.push(domain);
    }
    if let Some(cookies) = params.get("cookies").and_then(Value::as_array) {
        for cookie in cookies {
            if let Some(url) = cookie.get("url").and_then(Value::as_str) {
                urls.push(url);
            }
            if let Some(domain) = cookie.get("domain").and_then(Value::as_str) {
                domains.push(domain);
            }
        }
    }
    (urls, domains)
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
    if !is_relay_protected_page_method(method)
        && tab_url.is_some_and(|url| is_protected_page(url, protected_domains))
    {
        return Err(Refusal::ProtectedDomain);
    }
    let (urls, domains) = named_locations(params);
    for url in urls {
        if is_protected_page(url, protected_domains) {
            return Err(Refusal::ProtectedDomain);
        }
    }
    for domain in domains {
        if is_protected_host(domain, protected_domains) {
            return Err(Refusal::ProtectedDomain);
        }
    }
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

fn blocked(method: &str) -> Refusal {
    Refusal::CookiePolicyBlocked {
        method: method.chars().take(128).collect(),
    }
}

/// Normalize a domain entry (`example.com`, `*.example.com`, IDN, or URL) to a canonical
/// lowercase punycode hostname, matching `normalizeDomain` in `packages/extension/src/policy.ts`.
#[must_use]
pub fn normalize_domain(entry: &str) -> Option<String> {
    let mut host = entry.trim().to_lowercase();
    if host.contains("://") {
        host = Url::parse(&host)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_owned))
            .unwrap_or_default();
    }
    let trimmed = host
        .strip_prefix("*.")
        .or_else(|| host.strip_prefix('.'))
        .unwrap_or(&host)
        .trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.contains(['/', '?', '#', '@', '\\'])
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let parsed = Url::parse(&format!("https://{trimmed}/")).ok()?;
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
}

/// Whether `host` matches any entry in `protected_domains` (including subdomains, URLs, and IDNs).
#[must_use]
pub fn is_protected_host(host: &str, protected_domains: &[String]) -> bool {
    let raw = host.trim().trim_matches('.').to_lowercase();
    if raw.is_empty() {
        return false;
    }
    let normalized_host = Url::parse(&format!("https://{raw}/"))
        .ok()
        .and_then(|parsed| {
            parsed
                .host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        })
        .unwrap_or(raw);
    protected_domains.iter().any(|entry| {
        normalize_domain(entry).is_some_and(|pattern| {
            normalized_host
                .strip_suffix(pattern.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    })
}

/// Reject dangerous or extension-privileged navigation URLs and owner-protected domains.
pub fn check_navigation_url(raw_url: &str, protected_domains: &[String]) -> Result<(), Refusal> {
    if is_restricted_url(raw_url) {
        return Err(Refusal::ProtectedDomain);
    }
    let mut current = raw_url.trim().to_owned();
    // `blob:` and `filesystem:` wrap another URL, whose own scheme and host decide.
    let parsed = {
        let mut depth = 0usize;
        loop {
            let parsed = Url::parse(&current).map_err(|_| Refusal::InvalidConfiguration {
                detail: "malformed navigation URL".to_owned(),
            })?;
            if matches!(parsed.scheme(), "blob" | "filesystem") {
                depth += 1;
                if depth > MAX_WRAPPER_UNWRAP_DEPTH {
                    return Err(Refusal::InvalidConfiguration {
                        detail: "malformed navigation URL".to_owned(),
                    });
                }
                current = parsed.path().to_owned();
                continue;
            }
            break parsed;
        }
    };
    if is_restricted_url(parsed.as_str()) {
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
        use oxi_browser_use_contract::policy::{SHARED_PUBLIC_SUFFIXES, VERIFIED_CCTLD_REGISTRIES};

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

    #[test]
    fn golden_policy_conformance_vectors_match() {
        use crate::cdp_relay::urls_are_same_site;
        use crate::diagnostics::Redactor;
        use oxi_browser_use_contract::contains_material_consent_term;

        let raw = include_str!("../../../tests/golden/policy-conformance.json");
        let suite: Value = serde_json::from_str(raw).expect("parse golden policy conformance");

        // 1. Restricted URLs
        for case in suite["restricted_urls"]
            .as_array()
            .expect("restricted_urls array")
        {
            let url = case["url"].as_str().expect("url");
            let restricted = case["restricted"].as_bool().expect("restricted");
            assert_eq!(is_restricted_url(url), restricted, "restricted_url: {url}");
            assert_eq!(
                matches!(
                    check_navigation_url(url, &[]),
                    Err(Refusal::ProtectedDomain)
                ),
                restricted,
                "check_navigation_url: {url}"
            );
        }

        // 2. Protected domains (including URLs and IDN/punycode)
        for case in suite["protected_domains"]
            .as_array()
            .expect("protected_domains array")
        {
            let protected: Vec<String> = case["protected"]
                .as_array()
                .expect("protected array")
                .iter()
                .map(|v| v.as_str().expect("domain str").to_owned())
                .collect();
            let expected = case["expected"].as_bool().expect("expected");
            if let Some(host) = case.get("host").and_then(Value::as_str) {
                assert_eq!(
                    is_protected_host(host, &protected),
                    expected,
                    "host={host} protected={protected:?}"
                );
            }
            if let Some(url) = case.get("url").and_then(Value::as_str) {
                assert_eq!(
                    is_protected_page(url, &protected),
                    expected,
                    "url={url} protected={protected:?}"
                );
            }
        }

        // 3. Same-site parity
        for case in suite["same_site"].as_array().expect("same_site array") {
            let first = case["first"].as_str().expect("first");
            let second = case["second"].as_str().expect("second");
            let expected = case["expected"].as_bool().expect("expected");
            assert_eq!(
                urls_are_same_site(&format!("https://{first}/"), &format!("https://{second}/")),
                expected,
                "same_site: {first} vs {second}"
            );
        }

        // 4. Cookie parent-domain checks
        for case in suite["cookie_domain_checks"]
            .as_array()
            .expect("cookie_domain_checks array")
        {
            let page_url = case["page_url"].as_str().expect("page_url");
            let domain = case["domain"].as_str().expect("domain");
            let protected: Vec<String> = case["protected_domains"]
                .as_array()
                .expect("protected_domains")
                .iter()
                .map(|v| v.as_str().expect("domain").to_owned())
                .collect();
            let allowed = case["allowed"].as_bool().expect("allowed");
            for method in ["Network.setCookie", "Network.deleteCookies"] {
                assert_eq!(
                    check_cdp_command(
                        method,
                        &json!({"domain": domain}),
                        Some(page_url),
                        &protected
                    )
                    .is_ok(),
                    allowed,
                    "{method}: page={page_url} domain={domain}"
                );
            }
            assert_eq!(
                check_cdp_command(
                    "Network.setCookies",
                    &json!({"cookies": [{"domain": domain}]}),
                    Some(page_url),
                    &protected,
                )
                .is_ok(),
                allowed,
                "Network.setCookies: page={page_url} domain={domain}"
            );
        }

        // 5. CDP command checks
        for case in suite["cdp_commands"]
            .as_array()
            .expect("cdp_commands array")
        {
            let method = case["method"].as_str().expect("method");
            let params = &case["params"];
            let tab_url = case["tab_url"].as_str().expect("tab_url");
            let protected: Vec<String> = case["protected_domains"]
                .as_array()
                .expect("protected_domains")
                .iter()
                .map(|v| v.as_str().expect("domain").to_owned())
                .collect();
            let expected = case["expected"].as_str().expect("expected");
            let outcome = match check_cdp_command(method, params, Some(tab_url), &protected) {
                Ok(()) => "allow",
                Err(Refusal::ProtectedDomain) => "protected_domain",
                Err(Refusal::CookiePolicyBlocked { .. }) => "cookie_policy_blocked",
                Err(other) => panic!("unexpected refusal for {method} ({params}): {other}"),
            };
            assert_eq!(
                outcome, expected,
                "cdp={method} params={params} tab={tab_url}"
            );
        }

        // 6. Material consent term normalization parity
        for case in suite["material_consent_terms"]
            .as_array()
            .expect("material_consent_terms array")
        {
            let text = case["text"].as_str().expect("text");
            let expected = case["expected"].as_bool().expect("expected");
            assert_eq!(
                contains_material_consent_term(text),
                expected,
                "consent text={text:?}"
            );
        }

        // 7. Secret scrubbing parity (diagnostics Redactor)
        let redactor = Redactor::new().expect("redactor");
        for case in suite["secret_scrubbing"]
            .as_array()
            .expect("secret_scrubbing array")
        {
            let name = case["name"].as_str().expect("name");
            let input: String = case["input_parts"]
                .as_array()
                .expect("input_parts")
                .iter()
                .map(|part| part.as_str().expect("part"))
                .collect();
            let output = redactor.text(&input);
            for needle in case["must_not_contain"]
                .as_array()
                .expect("must_not_contain")
            {
                let needle = needle.as_str().expect("needle");
                assert!(
                    !output.contains(needle),
                    "redactor leaked {needle:?} in {name}: {output}"
                );
            }
            for expected in case["rust_must_contain"]
                .as_array()
                .expect("rust_must_contain")
            {
                let expected = expected.as_str().expect("expected");
                assert!(
                    output.contains(expected),
                    "redactor missing {expected:?} in {name}: {output}"
                );
            }
        }
    }
}
