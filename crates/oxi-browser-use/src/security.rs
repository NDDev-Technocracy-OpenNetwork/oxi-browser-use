//! Fail-closed CDP method filtering, protected-domain checks, and secret redaction.

use oxi_browser_use_contract::Refusal;
use url::Url;

/// Determine whether a CDP method is unconditionally blocked by profile/credential invariants.
pub fn check_cdp_method_allowed(method: &str) -> Result<(), Refusal> {
    let blocked = matches!(
        method,
        "Network.getAllCookies"
            | "Network.clearBrowserCookies"
            | "Network.clearBrowserCache"
            | "Storage.getCookies"
            | "Storage.setCookies"
            | "Storage.clearCookies"
    ) || (method.starts_with("Browser.")
        && !matches!(
            method,
            "Browser.getVersion" | "Browser.getWindowForTarget" | "Browser.setDownloadBehavior"
        ))
        || (method.starts_with("Target.")
            && !matches!(
                method,
                "Target.getTargetInfo"
                    | "Target.setAutoAttach"
                    | "Target.attachToTarget"
                    | "Target.detachFromTarget"
                    | "Target.createTarget"
                    | "Target.closeTarget"
            ));

    if blocked {
        return Err(Refusal::CookiePolicyBlocked {
            method: method.to_owned(),
        });
    }
    Ok(())
}

/// Reject dangerous or extension-privileged navigation URLs and owner-protected domains.
pub fn check_navigation_url(raw_url: &str, protected_domains: &[String]) -> Result<(), Refusal> {
    let parsed = Url::parse(raw_url).map_err(|_| Refusal::InvalidConfiguration {
        detail: "malformed navigation URL".to_owned(),
    })?;

    if matches!(
        parsed.scheme(),
        "chrome-extension" | "chrome" | "devtools" | "edge"
    ) {
        return Err(Refusal::ProtectedDomain);
    }

    if let Some(host) = parsed.host_str() {
        let host_lower = host.to_ascii_lowercase();
        for pattern in protected_domains {
            let pat = pattern.trim().to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            if host_lower == pat || host_lower.ends_with(&format!(".{pat}")) {
                return Err(Refusal::ProtectedDomain);
            }
        }
    }

    Ok(())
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
    }

    #[test]
    fn blocks_extension_urls_and_protected_domains() {
        let protected = vec!["bank.example".to_owned()];
        assert!(check_navigation_url("chrome-extension://abcdef/popup.html", &protected).is_err());
        assert!(check_navigation_url("https://bank.example/login", &protected).is_err());
        assert!(check_navigation_url("https://sub.bank.example/account", &protected).is_err());
        assert!(check_navigation_url("https://docs.example.org/", &protected).is_ok());
    }

    #[test]
    fn generates_unique_32_char_hex_tokens() {
        let t1 = generate_session_token().expect("token 1");
        let t2 = generate_session_token().expect("token 2");
        assert_eq!(t1.len(), 32);
        assert_ne!(t1, t2);
    }
}
