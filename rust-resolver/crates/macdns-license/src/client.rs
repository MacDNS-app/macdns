// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Keygen HTTP transport abstraction, `reqwest` implementation, and request
//! builders matching `LicenseManager.swift`.

use rand::{rng, RngExt};
use serde_json::json;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Upper bound of Keygen validation nonces (IEEE-754 max safe integer).
pub const MAX_VALIDATION_NONCE: i64 = 9_007_199_254_740_991;

/// Maximum Keygen HTTP response body size accepted (512 KiB). Bounded well
/// under `license.json`'s 1 MiB limit so a base64-encoded receipt can never
/// produce an unreadable state file.
pub const MAX_KEYGEN_RESPONSE_BYTES: usize = 512 * 1024;

/// Boxed `Send` future returned by [`KeygenHttpTransport::send`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outgoing HTTP request targeting a Keygen endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenHttpRequest {
    pub method: String,
    /// Canonical URL (`https://{expected_host}/v1/accounts/{account_id}/...`),
    /// used both for signature verification and (with optional base override)
    /// for transport routing.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

/// Raw HTTP response returned by a [`KeygenHttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenHttpResponse {
    pub status_code: u16,
    /// Header names stored in lowercase ASCII for case-insensitive lookup.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl KeygenHttpResponse {
    /// Looks up a response header case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Pluggable HTTP transport for Keygen requests (real `reqwest` in production,
/// mock in unit tests).
pub trait KeygenHttpTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        request: KeygenHttpRequest,
    ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>>;
}

/// Resolved proxy route candidate in failover priority order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRoute {
    Direct,
    /// HTTP, HTTPS-tunnel, or SOCKS5h proxy URI (`http://...`, `socks5h://...`).
    Proxy(String),
}

/// Pluggable per-request system proxy resolver (live macOS `CFNetwork` settings,
/// exceptions list, SOCKS5, and PAC scripts in production; mock in unit tests).
///
/// Returning `Err` or an empty list means the configured system proxy policy
/// could not produce any usable route and the caller must fail closed instead
/// of falling back to `Direct`.
pub trait SystemProxyResolver: Send + Sync {
    fn resolve_routes<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Vec<ProxyRoute>, String>>;
}

/// Minimum per-candidate connect timeout when splitting a global request budget
/// across multiple failover proxy routes.
const MIN_FAILOVER_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);

/// Production HTTP transport backed by `reqwest` (rustls, HTTP/2, live macOS
/// system proxy, SOCKS5, & PAC resolution via [`SystemProxyResolver`], no
/// redirects, no automatic transport retries).
#[derive(Clone)]
pub struct ReqwestKeygenTransport {
    direct_client: reqwest::Client,
    proxied_client_cache: Arc<Mutex<Option<(String, reqwest::Client)>>>,
    proxy_resolver: Option<Arc<dyn SystemProxyResolver>>,
    request_timeout: Duration,
    base_url_override: Option<String>,
    expected_host: String,
}

impl std::fmt::Debug for ReqwestKeygenTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestKeygenTransport")
            .field("has_proxy_resolver", &self.proxy_resolver.is_some())
            .field("request_timeout", &self.request_timeout)
            .field("base_url_override", &self.base_url_override)
            .field("expected_host", &self.expected_host)
            .finish()
    }
}

impl ReqwestKeygenTransport {
    pub fn new(
        request_timeout: Duration,
        base_url_override: Option<String>,
        expected_host: impl Into<String>,
    ) -> Result<Self, String> {
        Self::with_proxy_resolver(request_timeout, base_url_override, expected_host, None)
    }

    pub fn with_proxy_resolver(
        request_timeout: Duration,
        base_url_override: Option<String>,
        expected_host: impl Into<String>,
        proxy_resolver: Option<Arc<dyn SystemProxyResolver>>,
    ) -> Result<Self, String> {
        let direct_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(request_timeout)
            .build()
            .map_err(|err| format!("Failed to initialize HTTP client: {}", err.without_url()))?;
        Ok(Self {
            direct_client,
            proxied_client_cache: Arc::new(Mutex::new(None)),
            proxy_resolver,
            request_timeout,
            base_url_override: base_url_override.filter(|s| !s.is_empty()),
            expected_host: expected_host.into(),
        })
    }

    fn build_client(
        &self,
        proxy_uri: Option<&str>,
        connect_timeout: Option<Duration>,
    ) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(self.request_timeout);
        if let Some(uri) = proxy_uri {
            let proxy = reqwest::Proxy::all(uri)
                .map_err(|_| "Invalid system proxy configuration".to_string())?;
            builder = builder.proxy(proxy);
        }
        if let Some(ct) = connect_timeout {
            builder = builder.connect_timeout(ct);
        }
        builder
            .build()
            .map_err(|err| format!("Failed to initialize HTTP client: {}", err.without_url()))
    }

    fn client_for_route(
        &self,
        route: &ProxyRoute,
        connect_timeout: Option<Duration>,
    ) -> Result<reqwest::Client, String> {
        match (route, connect_timeout) {
            (ProxyRoute::Direct, None) => Ok(self.direct_client.clone()),
            (ProxyRoute::Direct, Some(ct)) => self.build_client(None, Some(ct)),
            (ProxyRoute::Proxy(proxy_uri), None) => {
                {
                    let cache = self
                        .proxied_client_cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if let Some((cached_uri, cached_client)) = cache.as_ref() {
                        if cached_uri == proxy_uri {
                            return Ok(cached_client.clone());
                        }
                    }
                }
                let built = self.build_client(Some(proxy_uri), None)?;
                let mut cache = self
                    .proxied_client_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *cache = Some((proxy_uri.clone(), built.clone()));
                Ok(built)
            }
            (ProxyRoute::Proxy(proxy_uri), Some(ct)) => {
                self.build_client(Some(proxy_uri), Some(ct))
            }
        }
    }
}

/// Formats a `reqwest::Error` without embedding the request URL (which can
/// carry the hardware fingerprint and license ID in query parameters).
pub fn format_transport_error(err: reqwest::Error) -> String {
    if err.is_timeout() {
        return "Request timed out".to_string();
    }
    if err.is_connect() {
        return "Could not connect to license server".to_string();
    }
    err.without_url().to_string()
}

impl KeygenHttpTransport for ReqwestKeygenTransport {
    fn send<'a>(
        &'a self,
        request: KeygenHttpRequest,
    ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
        Box::pin(async move {
            let method = request
                .method
                .parse::<reqwest::Method>()
                .map_err(|err| format!("Invalid HTTP method {}: {err}", request.method))?;

            let (effective_url, attach_host_header) = match self.base_url_override.as_deref() {
                Some(override_base) => (
                    rewrite_url_with_override(&request.url, override_base)
                        .ok_or_else(|| "Cannot rewrite license API URL".to_string())?,
                    true,
                ),
                None => (request.url.clone(), false),
            };

            let deadline = Instant::now() + request.timeout;
            let routes = if macdns_config::address::is_loopback_url(&effective_url) {
                vec![ProxyRoute::Direct]
            } else if let Some(resolver) = &self.proxy_resolver {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("Request timed out".to_string());
                }
                match tokio::time::timeout(
                    remaining,
                    resolver.resolve_routes(&effective_url, remaining),
                )
                .await
                {
                    Ok(Ok(resolved)) if !resolved.is_empty() => resolved,
                    Ok(Ok(_)) => {
                        return Err("Configured system proxy cannot be used".to_string());
                    }
                    Ok(Err(message)) => return Err(message),
                    Err(_) => return Err("Request timed out".to_string()),
                }
            } else {
                vec![ProxyRoute::Direct]
            };

            let mut last_error: Option<String> = None;
            let total_routes = routes.len();

            for (idx, route) in routes.into_iter().enumerate() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("Request timed out".to_string());
                }

                // When multiple failover candidates exist (e.g. PAC returning
                // `PROXY a:8080; PROXY b:8080`), cap each non-final candidate's
                // connect phase so a blackholed proxy cannot consume the entire
                // request budget. `connect_timeout` only bounds TCP/proxy/TLS
                // setup, so a transmitted POST is never retried.
                let has_next = idx + 1 < total_routes;
                let connect_timeout = if has_next {
                    let remaining_candidates = (total_routes - idx) as u32;
                    Some(
                        (remaining / remaining_candidates)
                            .max(MIN_FAILOVER_CONNECT_TIMEOUT)
                            .min(remaining),
                    )
                } else {
                    None
                };

                let client = match self.client_for_route(&route, connect_timeout) {
                    Ok(c) => c,
                    Err(err) => {
                        last_error = Some(err);
                        continue;
                    }
                };

                let mut builder = client
                    .request(method.clone(), &effective_url)
                    .timeout(remaining);

                if attach_host_header {
                    builder = builder.header(reqwest::header::HOST, &self.expected_host);
                }
                for (name, value) in &request.headers {
                    builder = builder.header(name.as_str(), value.as_str());
                }
                if let Some(body) = request.body.as_ref() {
                    builder = builder.body(body.clone());
                }

                let mut response = match builder.send().await {
                    Ok(resp) => resp,
                    Err(err) => {
                        let can_failover = err.is_connect() && has_next;
                        let formatted = format_transport_error(err);
                        if can_failover {
                            last_error = Some(formatted);
                            continue;
                        }
                        return Err(formatted);
                    }
                };

                let status_code = response.status().as_u16();
                let mut headers = HashMap::new();
                for (name, value) in response.headers() {
                    if let Ok(text) = value.to_str() {
                        headers.insert(name.as_str().to_ascii_lowercase(), text.to_string());
                    }
                }
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(format_transport_error)? {
                    if body.len().saturating_add(chunk.len()) > MAX_KEYGEN_RESPONSE_BYTES {
                        return Err(format!(
                            "License server response exceeded {MAX_KEYGEN_RESPONSE_BYTES} bytes"
                        ));
                    }
                    body.extend_from_slice(&chunk);
                }

                return Ok(KeygenHttpResponse {
                    status_code,
                    headers,
                    body,
                });
            }

            Err(last_error.unwrap_or_else(|| "Could not connect to license server".to_string()))
        })
    }
}

/// Host metadata attached to Keygen trial creation and machine activation requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineHostMetadata {
    pub machine_name: String,
    pub username: String,
    pub hostname: String,
}

/// Configuration for building Keygen API requests.
#[derive(Debug, Clone)]
pub struct KeygenClientConfig {
    pub account_id: String,
    pub trial_policy_id: String,
    pub product_id: String,
    pub expected_host: String,
    pub request_timeout: Duration,
    pub machine_name: String,
    pub username: String,
    pub hostname: String,
}

impl KeygenClientConfig {
    pub fn base_url(&self) -> String {
        format!(
            "https://{}/v1/accounts/{}",
            self.expected_host, self.account_id
        )
    }

    pub fn validate_key_url(&self) -> String {
        format!("{}/licenses/actions/validate-key", self.base_url())
    }

    /// `POST /v1/accounts/{account}/licenses/actions/validate-key` for a paid key.
    pub fn build_validate_key_request(
        &self,
        key: &str,
        fingerprint: &str,
        nonce: i64,
    ) -> Result<KeygenHttpRequest, String> {
        let payload = json!({
            "meta": {
                "key": key,
                "nonce": nonce,
                "scope": {
                    "fingerprint": fingerprint,
                    "product": self.product_id,
                }
            }
        });
        let body =
            serde_json::to_vec(&payload).map_err(|_| "Failed to encode request".to_string())?;
        Ok(KeygenHttpRequest {
            method: "POST".to_string(),
            url: self.validate_key_url(),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "application/vnd.api+json".to_string(),
                ),
                ("Accept".to_string(), "application/vnd.api+json".to_string()),
            ],
            body: Some(body),
            timeout: self.request_timeout,
        })
    }

    /// `POST /v1/accounts/{account}/licenses/actions/validate-key` for a trial lookup.
    pub fn build_lookup_trial_request(
        &self,
        fingerprint: &str,
        nonce: i64,
    ) -> Result<KeygenHttpRequest, String> {
        let payload = json!({
            "meta": {
                "key": fingerprint,
                "nonce": nonce,
                "scope": {
                    "policy": self.trial_policy_id,
                }
            }
        });
        let body =
            serde_json::to_vec(&payload).map_err(|_| "Failed to encode request".to_string())?;
        Ok(KeygenHttpRequest {
            method: "POST".to_string(),
            url: self.validate_key_url(),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "application/vnd.api+json".to_string(),
                ),
                ("Accept".to_string(), "application/vnd.api+json".to_string()),
            ],
            body: Some(body),
            timeout: self.request_timeout,
        })
    }

    /// `POST /v1/accounts/{account}/machines`.
    pub fn build_activate_machine_request(
        &self,
        license_key: &str,
        license_id: &str,
        fingerprint: &str,
    ) -> Result<KeygenHttpRequest, String> {
        let metadata = MachineHostMetadata {
            machine_name: self.machine_name.clone(),
            username: self.username.clone(),
            hostname: self.hostname.clone(),
        };
        self.build_activate_machine_request_with_metadata(
            license_key,
            license_id,
            fingerprint,
            &metadata,
        )
    }

    /// `POST /v1/accounts/{account}/machines` with caller-supplied lazy host metadata.
    pub fn build_activate_machine_request_with_metadata(
        &self,
        license_key: &str,
        license_id: &str,
        fingerprint: &str,
        metadata: &MachineHostMetadata,
    ) -> Result<KeygenHttpRequest, String> {
        let payload = json!({
            "data": {
                "type": "machines",
                "attributes": {
                    "fingerprint": fingerprint,
                    "name": metadata.machine_name,
                    "metadata": {
                        "username": metadata.username,
                        "hostname": metadata.hostname,
                    }
                },
                "relationships": {
                    "license": {
                        "data": {
                            "type": "licenses",
                            "id": license_id,
                        }
                    }
                }
            }
        });
        let body =
            serde_json::to_vec(&payload).map_err(|_| "Failed to encode request".to_string())?;
        Ok(KeygenHttpRequest {
            method: "POST".to_string(),
            url: format!("{}/machines", self.base_url()),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "application/vnd.api+json".to_string(),
                ),
                ("Accept".to_string(), "application/vnd.api+json".to_string()),
                (
                    "Authorization".to_string(),
                    format!("License {license_key}"),
                ),
            ],
            body: Some(body),
            timeout: self.request_timeout,
        })
    }

    /// `GET /v1/accounts/{account}/machines?fingerprint=...&license=...`.
    pub fn build_find_existing_machine_request(
        &self,
        license_key: &str,
        license_id: &str,
        fingerprint: &str,
    ) -> KeygenHttpRequest {
        let encoded_fp = percent_encode_query_value(fingerprint);
        KeygenHttpRequest {
            method: "GET".to_string(),
            url: format!(
                "{}/machines?fingerprint={encoded_fp}&license={license_id}",
                self.base_url()
            ),
            headers: vec![
                ("Accept".to_string(), "application/vnd.api+json".to_string()),
                (
                    "Authorization".to_string(),
                    format!("License {license_key}"),
                ),
            ],
            body: None,
            timeout: self.request_timeout,
        }
    }

    /// `DELETE /v1/accounts/{account}/machines/{machineId}`.
    pub fn build_deactivate_machine_request(
        &self,
        license_key: &str,
        machine_id: &str,
    ) -> KeygenHttpRequest {
        KeygenHttpRequest {
            method: "DELETE".to_string(),
            url: format!("{}/machines/{machine_id}", self.base_url()),
            headers: vec![(
                "Authorization".to_string(),
                format!("License {license_key}"),
            )],
            body: None,
            timeout: self.request_timeout,
        }
    }

    /// `POST /v1/accounts/{account}/licenses` to create a trial license.
    pub fn build_register_trial_request(
        &self,
        trial_token: &str,
        fingerprint: &str,
    ) -> Result<KeygenHttpRequest, String> {
        let metadata = MachineHostMetadata {
            machine_name: self.machine_name.clone(),
            username: self.username.clone(),
            hostname: self.hostname.clone(),
        };
        self.build_register_trial_request_with_metadata(trial_token, fingerprint, &metadata)
    }

    /// `POST /v1/accounts/{account}/licenses` with caller-supplied lazy host metadata.
    pub fn build_register_trial_request_with_metadata(
        &self,
        trial_token: &str,
        fingerprint: &str,
        metadata: &MachineHostMetadata,
    ) -> Result<KeygenHttpRequest, String> {
        let payload = json!({
            "data": {
                "type": "licenses",
                "attributes": {
                    "key": fingerprint,
                    "metadata": {
                        "type": "trial",
                        "username": metadata.username,
                        "hostname": metadata.hostname,
                    }
                },
                "relationships": {
                    "policy": {
                        "data": {
                            "type": "policies",
                            "id": self.trial_policy_id,
                        }
                    }
                }
            }
        });
        let body =
            serde_json::to_vec(&payload).map_err(|_| "Failed to encode request".to_string())?;
        Ok(KeygenHttpRequest {
            method: "POST".to_string(),
            url: format!("{}/licenses", self.base_url()),
            headers: vec![
                (
                    "Content-Type".to_string(),
                    "application/vnd.api+json".to_string(),
                ),
                ("Accept".to_string(), "application/vnd.api+json".to_string()),
                ("Authorization".to_string(), format!("Bearer {trial_token}")),
            ],
            body: Some(body),
            timeout: self.request_timeout,
        })
    }
}

/// Generates a fresh positive validation nonce in `1..=9_007_199_254_740_991`.
pub fn make_nonce() -> i64 {
    rng().random_range(1_i64..=MAX_VALIDATION_NONCE)
}

/// Rewrites `https://api.keygen.sh/path?query` onto `override_base` (e.g.
/// `http://127.0.0.1:54321`), preserving path and query verbatim.
pub fn rewrite_url_with_override(canonical_url: &str, override_base: &str) -> Option<String> {
    let scheme_end = canonical_url.find("://")?;
    let after_scheme = &canonical_url[scheme_end + 3..];
    let path_start = after_scheme.find('/')?;
    let path_and_query = &after_scheme[path_start..];
    let trimmed_base = override_base.trim_end_matches('/');
    Some(format!("{trimmed_base}{path_and_query}"))
}

/// Percent-encodes a query parameter value using RFC 3986 unreserved characters.
pub fn percent_encode_query_value(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn sample_config() -> KeygenClientConfig {
        KeygenClientConfig {
            account_id: "acct-1".to_string(),
            trial_policy_id: "trial-pol".to_string(),
            product_id: "prod-1".to_string(),
            expected_host: "api.keygen.sh".to_string(),
            request_timeout: Duration::from_secs(10),
            machine_name: "Test Mac".to_string(),
            username: "tester".to_string(),
            hostname: "test.local".to_string(),
        }
    }

    #[test]
    fn rewrite_url_preserves_path_and_query() {
        assert_eq!(
            rewrite_url_with_override(
                "https://api.keygen.sh/v1/accounts/a/machines?fingerprint=abc&license=l1",
                "http://127.0.0.1:54321/"
            ),
            Some(
                "http://127.0.0.1:54321/v1/accounts/a/machines?fingerprint=abc&license=l1"
                    .to_string()
            )
        );
        assert_eq!(
            rewrite_url_with_override(
                "https://api.keygen.sh/v1/accounts/a/licenses/actions/validate-key",
                "http://127.0.0.1:54321"
            ),
            Some("http://127.0.0.1:54321/v1/accounts/a/licenses/actions/validate-key".to_string())
        );
    }

    #[test]
    fn percent_encodes_special_query_chars() {
        assert_eq!(percent_encode_query_value("abc-123_4.5~"), "abc-123_4.5~");
        assert_eq!(percent_encode_query_value("a+b/c=d&e"), "a%2Bb%2Fc%3Dd%26e");
    }

    #[test]
    fn validate_key_request_has_no_authorization_header() {
        let cfg = sample_config();
        let req = cfg
            .build_validate_key_request("KEY-1", "fp-1", 42)
            .expect("request");
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.url,
            "https://api.keygen.sh/v1/accounts/acct-1/licenses/actions/validate-key"
        );
        assert!(req
            .headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("authorization")));
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["meta"]["key"], "KEY-1");
        assert_eq!(body["meta"]["nonce"], 42);
        assert_eq!(body["meta"]["scope"]["fingerprint"], "fp-1");
        assert_eq!(body["meta"]["scope"]["product"], "prod-1");
    }

    #[test]
    fn activate_machine_and_register_trial_requests_match_keygen_schema() {
        let cfg = sample_config();
        let act = cfg
            .build_activate_machine_request("KEY-1", "lic-1", "fp-1")
            .expect("activate");
        assert_eq!(act.method, "POST");
        assert!(act
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "License KEY-1"));
        let act_body: Value = serde_json::from_slice(act.body.as_ref().unwrap()).unwrap();
        assert_eq!(act_body["data"]["attributes"]["fingerprint"], "fp-1");
        assert_eq!(act_body["data"]["attributes"]["name"], "Test Mac");
        assert_eq!(
            act_body["data"]["relationships"]["license"]["data"]["id"],
            "lic-1"
        );

        let trial = cfg
            .build_register_trial_request("tok-1", "fp-1")
            .expect("trial");
        assert_eq!(trial.method, "POST");
        assert!(trial
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer tok-1"));
        let trial_body: Value = serde_json::from_slice(trial.body.as_ref().unwrap()).unwrap();
        assert_eq!(trial_body["data"]["attributes"]["key"], "fp-1");
        assert_eq!(
            trial_body["data"]["relationships"]["policy"]["data"]["id"],
            "trial-pol"
        );
    }

    #[test]
    fn make_nonce_stays_in_safe_range() {
        for _ in 0..32 {
            let n = make_nonce();
            assert!((1..=MAX_VALIDATION_NONCE).contains(&n));
        }
    }

    #[tokio::test]
    async fn format_transport_error_omits_url_and_sensitive_query_params() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind unused port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let transport = ReqwestKeygenTransport::new(
            Duration::from_secs(2),
            Some(format!("http://127.0.0.1:{port}")),
            "api.keygen.sh",
        )
        .expect("transport");
        let req = KeygenHttpRequest {
            method: "GET".to_string(),
            url: "https://api.keygen.sh/v1/accounts/acct-1/machines?fingerprint=SECRET_FP_VAL&license=SECRET_LIC_VAL".to_string(),
            headers: Vec::new(),
            body: None,
            timeout: Duration::from_secs(2),
        };
        let err = transport
            .send(req)
            .await
            .expect_err("closed loopback port must fail");
        assert!(!err.contains("SECRET_FP_VAL"), "leaked fingerprint: {err}");
        assert!(!err.contains("SECRET_LIC_VAL"), "leaked license id: {err}");
        assert!(!err.contains("127.0.0.1"), "leaked loopback URL: {err}");
        assert!(!err.contains("http://"), "leaked scheme: {err}");
    }

    struct FnProxyResolver<F>(F);

    impl<F> SystemProxyResolver for FnProxyResolver<F>
    where
        F: Fn(&str) -> Result<Vec<ProxyRoute>, String> + Send + Sync,
    {
        fn resolve_routes<'a>(
            &'a self,
            url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Vec<ProxyRoute>, String>> {
            let routes = (self.0)(url);
            Box::pin(async move { routes })
        }
    }

    struct HangingProxyResolver;

    impl SystemProxyResolver for HangingProxyResolver {
        fn resolve_routes<'a>(
            &'a self,
            _url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Vec<ProxyRoute>, String>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(vec![ProxyRoute::Direct])
            })
        }
    }

    async fn spawn_mock_http_proxy(response_body: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let addr = listener.local_addr().expect("proxy addr");
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 2048];
            let _ = socket.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
        format!("http://{addr}")
    }

    async fn spawn_stalled_socks_proxy() -> String {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled proxy");
        let addr = listener.local_addr().expect("stalled addr");
        tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        format!("socks5h://{addr}")
    }

    #[tokio::test]
    async fn transport_follows_dynamic_proxy_changes_and_pac_failover() {
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dead");
        let dead_port = dead_listener.local_addr().expect("dead addr").port();
        drop(dead_listener);

        let proxy_a = spawn_mock_http_proxy("from-proxy-a").await;
        let proxy_b = spawn_mock_http_proxy("from-proxy-b").await;
        let call = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_c = Arc::clone(&call);
        let proxy_a_c = proxy_a.clone();
        let proxy_b_c = proxy_b.clone();

        let resolver: Arc<dyn SystemProxyResolver> = Arc::new(FnProxyResolver(move |_: &str| {
            let n = call_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                // First route dead, failover to proxy_a inside the same request.
                Ok(vec![
                    ProxyRoute::Proxy(format!("http://127.0.0.1:{dead_port}")),
                    ProxyRoute::Proxy(proxy_a_c.clone()),
                ])
            } else {
                // Second request dynamically sees proxy_b without rebuilding transport.
                Ok(vec![ProxyRoute::Proxy(proxy_b_c.clone())])
            }
        }));

        let transport = ReqwestKeygenTransport::with_proxy_resolver(
            Duration::from_secs(5),
            None,
            "keygen.example.test",
            Some(resolver),
        )
        .expect("transport");

        let make_req = || KeygenHttpRequest {
            method: "GET".to_string(),
            url: "http://keygen.example.test/v1/accounts/acct/licenses".to_string(),
            headers: Vec::new(),
            body: None,
            timeout: Duration::from_secs(5),
        };

        let first = transport
            .send(make_req())
            .await
            .expect("first via failover");
        assert_eq!(first.status_code, 200);
        assert_eq!(first.body, b"from-proxy-a");

        let second = transport
            .send(make_req())
            .await
            .expect("second via new proxy");
        assert_eq!(second.status_code, 200);
        assert_eq!(second.body, b"from-proxy-b");
    }

    #[tokio::test]
    async fn transport_fails_over_when_first_proxy_stalls_during_connect() {
        let stalled_proxy = spawn_stalled_socks_proxy().await;
        let healthy_proxy = spawn_mock_http_proxy("from-backup-proxy").await;

        let resolver: Arc<dyn SystemProxyResolver> = Arc::new(FnProxyResolver(move |_: &str| {
            Ok(vec![
                ProxyRoute::Proxy(stalled_proxy.clone()),
                ProxyRoute::Proxy(healthy_proxy.clone()),
            ])
        }));

        let transport = ReqwestKeygenTransport::with_proxy_resolver(
            Duration::from_secs(2),
            None,
            "keygen.example.test",
            Some(resolver),
        )
        .expect("transport");

        let started = Instant::now();
        let resp = transport
            .send(KeygenHttpRequest {
                method: "POST".to_string(),
                url: "http://keygen.example.test/v1/accounts/acct/licenses/actions/validate-key"
                    .to_string(),
                headers: Vec::new(),
                body: Some(b"{}".to_vec()),
                timeout: Duration::from_secs(2),
            })
            .await
            .expect("must fail over past stalled first proxy within global budget");
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, b"from-backup-proxy");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn transport_times_out_within_budget_when_proxy_resolver_hangs() {
        let transport = ReqwestKeygenTransport::with_proxy_resolver(
            Duration::from_millis(300),
            None,
            "keygen.example.test",
            Some(Arc::new(HangingProxyResolver)),
        )
        .expect("transport");

        let started = Instant::now();
        let err = transport
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "http://keygen.example.test/v1/accounts/acct/licenses".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::from_millis(300),
            })
            .await
            .expect_err("hanging proxy resolver must time out");
        assert_eq!(err, "Request timed out");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn transport_fails_closed_when_configured_proxy_is_unusable() {
        let resolver: Arc<dyn SystemProxyResolver> = Arc::new(FnProxyResolver(|_: &str| {
            Err("Configured system proxy cannot be used".to_string())
        }));
        let transport = ReqwestKeygenTransport::with_proxy_resolver(
            Duration::from_secs(2),
            None,
            "keygen.example.test",
            Some(resolver),
        )
        .expect("transport");

        let err = transport
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "http://keygen.example.test/v1/accounts/acct/licenses".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::from_secs(2),
            })
            .await
            .expect_err("unusable proxy policy must fail closed instead of falling back to Direct");
        assert_eq!(err, "Configured system proxy cannot be used");
    }

    #[tokio::test]
    async fn transport_bypasses_proxy_resolver_for_loopback_urls() {
        let invoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let invoked_c = Arc::clone(&invoked);
        let resolver: Arc<dyn SystemProxyResolver> = Arc::new(FnProxyResolver(move |_: &str| {
            invoked_c.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(vec![ProxyRoute::Proxy("http://127.0.0.1:1".to_string())])
        }));

        let server = spawn_mock_http_proxy("direct-loopback").await;
        let transport = ReqwestKeygenTransport::with_proxy_resolver(
            Duration::from_secs(2),
            Some(server),
            "api.keygen.sh",
            Some(resolver),
        )
        .expect("transport");

        let resp = transport
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "https://api.keygen.sh/v1/accounts/acct/licenses".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::from_secs(2),
            })
            .await
            .expect("loopback response");
        assert_eq!(resp.body, b"direct-loopback");
        assert!(!invoked.load(std::sync::atomic::Ordering::SeqCst));
    }
}
