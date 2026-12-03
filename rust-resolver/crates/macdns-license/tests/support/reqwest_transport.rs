// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use macdns_license::client::{
    rewrite_url_with_override, BoxFuture, KeygenHttpRequest, KeygenHttpResponse,
    KeygenHttpTransport, MAX_KEYGEN_RESPONSE_BYTES,
};
use std::collections::HashMap;
use std::time::Duration;

/// Direct HTTP transport backed by `reqwest` (rustls, HTTP/2, no proxy, no
/// redirects, no automatic transport retries) for the loopback tests. It
/// ignores the macOS proxy and PAC settings, so it never ships: production
/// passes the `URLSession` bridge from `macdns-resolver`.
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
fn format_transport_error(err: reqwest::Error) -> String {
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
