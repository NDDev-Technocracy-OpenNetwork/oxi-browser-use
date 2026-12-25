//! Fail-closed CDP method filtering, protected-domain checks, and secret redaction.

use oxi_browser_use_contract::Refusal;
use serde_json::Value;
use url::Url;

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
        // Origin-wide clearing would destroy the state of tabs the agent does not own.
        "Storage" => !command.contains("Cookies") && !command.starts_with("clearDataFor"),
        _ => true,
    };
    if allowed {
        Ok(())
    } else {
        Err(blocked(method))
    }
}

/// Check a CDP method together with the parameters that could widen its scope.
pub fn check_cdp_command(
    method: &str,
    params: &Value,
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
            check_cookie_scope(params, protected_domains)
        }
        "Network.setCookies" => params
            .get("cookies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .try_for_each(|cookie| check_cookie_scope(cookie, protected_domains)),
        _ => Ok(()),
    }
}

fn check_cookie_scope(cookie: &Value, protected_domains: &[String]) -> Result<(), Refusal> {
    if let Some(url) = cookie.get("url").and_then(Value::as_str) {
        check_navigation_url(url, protected_domains)?;
    }
    match cookie.get("domain").and_then(Value::as_str) {
        Some(domain) if is_protected_host(domain, protected_domains) => {
            Err(Refusal::ProtectedDomain)
        }
        _ => Ok(()),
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
        let check = |method: &str, params: Value| check_cdp_command(method, &params, &protected);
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
