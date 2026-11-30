// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

/// Primary and backup download URLs for one blocklist file.
#[derive(Debug, Clone)]
pub struct BlocklistUrl {
    pub primary: String,
    pub backup: String,
}

#[cfg(any(test, feature = "test-hooks"))]
static BASE_URL_OVERRIDE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn set_base_url_override(url: Option<String>) {
    *BASE_URL_OVERRIDE.lock().unwrap_or_else(|p| p.into_inner()) = url.and_then(|s| {
        let trimmed = s.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn validate_loopback_base_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("blocklist base URL cannot be empty".into());
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("blocklist base URL contains whitespace or control characters".into());
    }
    let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid blocklist base URL: {e}"))?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "blocklist base URL scheme must be http or https, got {scheme:?}"
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("blocklist base URL must not contain userinfo".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("blocklist base URL must not contain query or fragment".into());
    }
    if let Some(0) = url.port() {
        return Err("blocklist base URL port must be non-zero".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "blocklist base URL missing host".to_string())?;
    let is_loopback = if host.eq_ignore_ascii_case("localhost") {
        true
    } else if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        inner
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    } else {
        host.parse::<std::net::Ipv4Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    };
    if !is_loopback {
        return Err(format!(
            "blocklist base URL host must be loopback (localhost, 127.0.0.0/8, or [::1]), got {host:?}"
        ));
    }
    Ok(raw.trim_end_matches('/').to_string())
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn set_validated_base_url_override(raw: &str) -> Result<(), String> {
    let validated = validate_loopback_base_url(raw)?;
    set_base_url_override(Some(validated));
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn has_base_url_override() -> bool {
    BASE_URL_OVERRIDE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some()
}

impl BlocklistUrl {
    fn new(filename: &str) -> Self {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(base) = BASE_URL_OVERRIDE
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            let url = format!("{base}/{filename}");
            return Self {
                primary: url.clone(),
                backup: url,
            };
        }
        // Mutable Hagezi refs are deliberate because users expect lists to stay
        // fresh hourly. Stronger supply-chain control belongs in a curated
        // mirror or manifest, not in pinning stale commits here.
        Self {
            primary: format!(
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/{}",
                filename
            ),
            backup: format!(
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/{}",
                filename
            ),
        }
    }
}

pub fn hagezi_urls(category: &str, level: &str) -> Vec<BlocklistUrl> {
    match (category, level) {
        ("ads_tracking", "light") => vec![BlocklistUrl::new("light.txt")],
        ("ads_tracking", "normal") => vec![BlocklistUrl::new("multi.txt")],
        ("ads_tracking", "pro") => vec![BlocklistUrl::new("pro.txt")],
        ("ads_tracking", "proplus") => vec![BlocklistUrl::new("pro.plus.txt")],
        ("ads_tracking", "ultimate") => vec![BlocklistUrl::new("ultimate.txt")],

        ("malware_security", "light") => vec![BlocklistUrl::new("fake.txt")],
        ("malware_security", "normal") => vec![
            BlocklistUrl::new("fake.txt"),
            BlocklistUrl::new("tif.mini.txt"),
        ],
        ("malware_security", "pro") => vec![
            BlocklistUrl::new("fake.txt"),
            BlocklistUrl::new("tif.medium.txt"),
        ],
        ("malware_security", "ultimate") => vec![
            BlocklistUrl::new("fake.txt"),
            BlocklistUrl::new("tif-1.txt"),
            BlocklistUrl::new("tif-2.txt"),
        ],

        // Single-level category: "light" means enabled.
        ("adult", "light") => vec![BlocklistUrl::new("nsfw.txt")],

        ("gambling", "light") => vec![BlocklistUrl::new("gambling.mini.txt")],
        ("gambling", "normal") => vec![BlocklistUrl::new("gambling.medium.txt")],
        ("gambling", "pro") => vec![BlocklistUrl::new("gambling.txt")],

        // Single-level category: "light" means enabled.
        ("social", "light") => vec![BlocklistUrl::new("social.txt")],

        ("misc", "light") => vec![BlocklistUrl::new("popupads.txt")],
        ("misc", "normal") => vec![
            BlocklistUrl::new("popupads.txt"),
            BlocklistUrl::new("urlshortener.txt"),
        ],
        ("misc", "pro") => vec![
            BlocklistUrl::new("popupads.txt"),
            BlocklistUrl::new("urlshortener.txt"),
            BlocklistUrl::new("doh.txt"),
        ],

        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ads_tracking_pro_returns_one_url() {
        let urls = hagezi_urls("ads_tracking", "pro");
        assert_eq!(urls.len(), 1);
        assert!(urls[0].primary.contains("rpz/pro.txt"));
        assert!(urls[0].primary.contains("raw.githubusercontent.com"));
        assert!(urls[0].backup.contains("rpz/pro.txt"));
        assert!(urls[0].backup.contains("cdn.jsdelivr.net"));
    }

    #[test]
    fn malware_security_normal_returns_two_urls() {
        let urls = hagezi_urls("malware_security", "normal");
        assert_eq!(urls.len(), 2);
        assert!(urls[0].primary.contains("rpz/fake.txt"));
        assert!(urls[1].primary.contains("rpz/tif.mini.txt"));
    }

    #[test]
    fn malware_security_ultimate_uses_split_tif_generation() {
        let urls = hagezi_urls("malware_security", "ultimate");
        let primary: Vec<_> = urls.iter().map(|url| url.primary.as_str()).collect();
        let backup: Vec<_> = urls.iter().map(|url| url.backup.as_str()).collect();

        assert_eq!(urls.len(), 3);
        assert_eq!(
            primary,
            vec![
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/fake.txt",
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif-1.txt",
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif-2.txt",
            ]
        );
        assert_eq!(
            backup,
            vec![
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/fake.txt",
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/tif-1.txt",
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/tif-2.txt",
            ]
        );
        assert!(urls.iter().all(|url| !url.primary.ends_with("/tif.txt")));
    }

    #[test]
    fn unknown_category_returns_empty() {
        let urls = hagezi_urls("nope", "none");
        assert!(urls.is_empty());
    }
}
