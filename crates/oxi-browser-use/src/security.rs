//! Fail-closed CDP method filtering, protected-domain checks, and secret redaction.

use oxi_browser_use_contract::Refusal;
use serde_json::Value;
use url::{Host, Url};

/// Second-level labels under which country registries sell names, as in `example.co.uk`.
const REGISTRY_LABELS: [&str; 8] = ["ac", "co", "com", "edu", "gov", "mil", "net", "org"];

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
/// complete public suffix list; this recognizes the common shapes without shipping that list.
fn is_public_suffix(domain: &str) -> bool {
    match domain.split_once('.') {
        None => true,
        Some((second, top)) => top.len() == 2 && REGISTRY_LABELS.contains(&second),
    }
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
