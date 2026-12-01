// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Keygen HTTP transport abstraction, `reqwest` implementation, and request
//! builders matching `LicenseManager.swift`.

use rand::{rng, RngExt};
use serde_json::json;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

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

/// Pluggable HTTP transport for Keygen requests (platform `URLSession` bridge on
/// macOS, direct `reqwest` in pure-Rust fallback/tests, mock in unit tests).
pub trait KeygenHttpTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        request: KeygenHttpRequest,
    ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>>;
}

/// Direct HTTP transport backed by `reqwest` (rustls, HTTP/2, no proxy, no
/// redirects, no automatic transport retries). Used in pure-Rust tests and as
/// the non-callback fallback.
#[derive(Clone, Debug)]
pub struct ReqwestKeygenTransport {
    client: reqwest::Client,
    base_url_override: Option<String>,
    expected_host: String,
}

impl ReqwestKeygenTransport {
    pub fn new(
        request_timeout: Duration,
        base_url_override: Option<String>,
        expected_host: impl Into<String>,
    ) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(request_timeout)
            .build()
            .map_err(|err| format!("Failed to initialize HTTP client: {}", err.without_url()))?;
        Ok(Self {
            client,
            base_url_override: base_url_override.filter(|s| !s.is_empty()),
            expected_host: expected_host.into(),
        })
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

            let mut builder = self
                .client
                .request(method, &effective_url)
                .timeout(request.timeout);

            if attach_host_header {
                builder = builder.header(reqwest::header::HOST, &self.expected_host);
            }
            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            if let Some(body) = request.body {
                builder = builder.body(body);
            }

            let mut response = builder.send().await.map_err(format_transport_error)?;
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

            Ok(KeygenHttpResponse {
                status_code,
                headers,
                body,
            })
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
}
