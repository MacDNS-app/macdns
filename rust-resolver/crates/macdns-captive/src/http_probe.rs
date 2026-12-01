// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! HTTP captive-portal probe client and pluggable transport abstraction.
//!
//! All policy decisions (target URL, debug override file, 64 KiB body cap,
//! UTF-8 boundary handling, and HTTP status/body classification) stay inside
//! this module. macOS production runs over the injected `URLSession` transport
//! (gaining native system proxy, PAC, WPAD, SOCKS, and Keychain/407 handling),
//! while Rust unit tests and loopback overrides use `ReqwestHttpProbeClient`.

use crate::connectivity::CaptiveHttpProbeEvidence;
use crate::http_parse::{classify_http_probe, TransportErrorKind, EXPECTED_SUCCESS_MARKER};
use futures::StreamExt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Apple's standard captive-portal detection endpoint.
pub const DEFAULT_APPLE_PROBE_URL: &str = "http://captive.apple.com/hotspot-detect.html";

/// Maximum HTTP response body bytes buffered when classifying a 200 OK probe.
pub const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;

const DEBUG_CAPTIVE_FILE: &str = "/tmp/macdns-captive";

/// Raw HTTP response produced by a [`CaptiveHttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptiveHttpRawResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub truncated_at_limit: bool,
}

/// Pluggable raw HTTP GET transport for captive-portal probing.
///
/// The transport must not follow HTTP redirects and must cap response bodies
/// at `max_body_bytes` (setting `truncated_at_limit = true` when truncated).
pub trait CaptiveHttpTransport: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
        max_body_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<CaptiveHttpRawResponse, TransportErrorKind>> + Send + 'a>>;
}

/// Classifies a raw HTTP probe response using `macdns-captive`'s canonical
/// rules, including safe truncation across trailing multibyte UTF-8 sequences.
pub fn classify_probe_response(
    status: u16,
    body: &[u8],
    truncated_at_limit: bool,
) -> CaptiveHttpProbeEvidence {
    if (300..=399).contains(&status) || status != 200 {
        return classify_http_probe(TransportErrorKind::None, Some(i64::from(status)), None);
    }

    if truncated_at_limit {
        let prefix = match std::str::from_utf8(body) {
            Ok(text) => text,
            Err(err) => {
                // Truncating at `MAX_PROBE_BODY_BYTES` can split a trailing
                // multibyte UTF-8 sequence (`error_len() == None`). Reject
                // genuine malformed UTF-8 earlier in the stream as inconclusive.
                if err.error_len().is_some() {
                    return CaptiveHttpProbeEvidence::Inconclusive;
                }
                std::str::from_utf8(&body[..err.valid_up_to()]).unwrap_or("")
            }
        };
        return if prefix.contains(EXPECTED_SUCCESS_MARKER) {
            CaptiveHttpProbeEvidence::Normal
        } else {
            CaptiveHttpProbeEvidence::Captive
        };
    }

    classify_http_probe(TransportErrorKind::None, Some(200), Some(body))
}

/// Captive HTTP probe client wired with a caller-supplied [`CaptiveHttpTransport`].
#[derive(Clone)]
pub struct TransportHttpProbeClient {
    transport: Arc<dyn CaptiveHttpTransport>,
    timeout: Duration,
    honor_debug_file: bool,
}

impl std::fmt::Debug for TransportHttpProbeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportHttpProbeClient")
            .field("timeout", &self.timeout)
            .field("honor_debug_file", &self.honor_debug_file)
            .finish()
    }
}

impl TransportHttpProbeClient {
    pub fn new(transport: Arc<dyn CaptiveHttpTransport>, timeout: Duration) -> Self {
        Self {
            transport,
            timeout,
            honor_debug_file: cfg!(debug_assertions),
        }
    }

    pub fn with_debug_file(mut self, honor: bool) -> Self {
        self.honor_debug_file = honor;
        self
    }

    pub async fn probe_url(&self, url: &str) -> CaptiveHttpProbeEvidence {
        if cfg!(debug_assertions)
            && self.honor_debug_file
            && std::path::Path::new(DEBUG_CAPTIVE_FILE).exists()
        {
            log::warn!("Simulating captive portal ({DEBUG_CAPTIVE_FILE} exists)");
            return CaptiveHttpProbeEvidence::Captive;
        }

        match self
            .transport
            .get(url, self.timeout, MAX_PROBE_BODY_BYTES)
            .await
        {
            Ok(resp) => classify_probe_response(resp.status, &resp.body, resp.truncated_at_limit),
            Err(kind) => classify_http_probe(kind, None, None),
        }
    }
}

/// Direct `reqwest` HTTP probe client used in pure-Rust unit tests and loopback
/// test hooks (no redirect following, no idle connection pooling, no proxy).
#[derive(Clone, Debug)]
pub struct ReqwestHttpProbeClient {
    client: reqwest::Client,
    honor_debug_file: bool,
}

impl ReqwestHttpProbeClient {
    pub fn new(timeout: Duration) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(timeout)
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            client,
            honor_debug_file: cfg!(debug_assertions),
        })
    }

    pub fn set_honor_debug_file(&mut self, honor: bool) {
        self.honor_debug_file = honor;
    }

    pub fn with_debug_file(mut self, honor: bool) -> Self {
        self.honor_debug_file = honor;
        self
    }

    pub async fn probe_url(&self, url: &str) -> CaptiveHttpProbeEvidence {
        if cfg!(debug_assertions)
            && self.honor_debug_file
            && std::path::Path::new(DEBUG_CAPTIVE_FILE).exists()
        {
            log::warn!("Simulating captive portal ({DEBUG_CAPTIVE_FILE} exists)");
            return CaptiveHttpProbeEvidence::Captive;
        }

        let response = match self.client.get(url).send().await {
            Ok(resp) => resp,
            Err(err) => {
                let kind = if err.is_redirect() {
                    TransportErrorKind::TooManyRedirects
                } else {
                    TransportErrorKind::Other
                };
                return classify_http_probe(kind, None, None);
            }
        };

        let status = response.status().as_u16();
        if (300..=399).contains(&status) || status != 200 {
            return classify_probe_response(status, &[], false);
        }

        let mut stream = response.bytes_stream();
        let mut body = Vec::new();
        let mut exceeded_limit = false;

        while let Some(chunk_result) = stream.next().await {
            let chunk = match chunk_result {
                Ok(bytes) => bytes,
                Err(err) => {
                    let kind = if err.is_redirect() {
                        TransportErrorKind::TooManyRedirects
                    } else {
                        TransportErrorKind::Other
                    };
                    return classify_http_probe(kind, None, None);
                }
            };

            let remaining = (MAX_PROBE_BODY_BYTES + 1).saturating_sub(body.len());
            if chunk.len() >= remaining {
                body.extend_from_slice(&chunk[..remaining]);
                if body.len() > MAX_PROBE_BODY_BYTES {
                    exceeded_limit = true;
                    break;
                }
            } else {
                body.extend_from_slice(&chunk);
            }
        }

        classify_probe_response(status, &body, exceeded_limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_one_shot_server(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");

        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 1024];
            let mut total = 0usize;
            while let Ok(n) = socket.read(&mut req_buf[total..]).await {
                if n == 0 {
                    break;
                }
                total += n;
                if req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") || total == req_buf.len() {
                    break;
                }
            }
            let _ = socket.write_all(&response).await;
            let _ = socket.flush().await;
            let _ = socket.shutdown().await;
        });

        format!("http://{addr}/hotspot-detect.html")
    }

    fn test_client(timeout: Duration) -> ReqwestHttpProbeClient {
        ReqwestHttpProbeClient::new(timeout)
            .expect("build reqwest client")
            .with_debug_file(false)
    }

    #[tokio::test]
    async fn probe_200_success_body_returns_normal() {
        let body = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let url = spawn_one_shot_server(resp.into_bytes()).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Normal
        );
    }

    #[tokio::test]
    async fn probe_200_portal_html_returns_captive() {
        let body = "<html><body>Sign in to Airport Wi-Fi</body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let url = spawn_one_shot_server(resp.into_bytes()).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Captive
        );
    }

    #[tokio::test]
    async fn probe_302_redirect_returns_captive() {
        let resp = b"HTTP/1.1 302 Found\r\nLocation: http://portal.local/login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let url = spawn_one_shot_server(resp.to_vec()).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Captive
        );
    }

    #[tokio::test]
    async fn probe_500_returns_inconclusive() {
        let resp =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let url = spawn_one_shot_server(resp.to_vec()).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Inconclusive
        );
    }

    #[tokio::test]
    async fn probe_oversized_body_without_marker_returns_captive() {
        let body = "x".repeat(MAX_PROBE_BODY_BYTES + 4096);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let url = spawn_one_shot_server(resp.into_bytes()).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Captive
        );
    }

    #[tokio::test]
    async fn probe_oversized_body_with_marker_in_prefix_returns_normal() {
        let mut body = String::from("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>");
        body.push_str(&"x".repeat(MAX_PROBE_BODY_BYTES + 4096));
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let url = spawn_one_shot_server(resp.into_bytes()).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Normal
        );
    }

    #[tokio::test]
    async fn probe_oversized_body_with_invalid_utf8_in_prefix_returns_inconclusive() {
        let mut body = b"<html>\xff\xfeinvalid".to_vec();
        body.resize(MAX_PROBE_BODY_BYTES + 4096, b'x');
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let url = spawn_one_shot_server(resp).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Inconclusive
        );
    }

    #[tokio::test]
    async fn probe_oversized_body_with_multibyte_utf8_split_at_limit_still_classifies() {
        // Place a 2-byte UTF-8 sequence ("é" = 0xC3 0xA9) straddling the exact
        // MAX_PROBE_BODY_BYTES boundary so the capped prefix ends with 0xC3.
        let mut body = vec![b'x'; MAX_PROBE_BODY_BYTES - 1];
        body.extend_from_slice("é".as_bytes());
        body.extend_from_slice(b"trailing");
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let url = spawn_one_shot_server(resp).await;
        let client = test_client(Duration::from_secs(2));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Captive
        );
    }

    #[tokio::test]
    async fn probe_timeout_returns_error() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");

        tokio::spawn(async move {
            let Ok((_socket, _)) = listener.accept().await else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let url = format!("http://{addr}/hotspot-detect.html");
        let client = test_client(Duration::from_millis(100));

        assert_eq!(
            client.probe_url(&url).await,
            CaptiveHttpProbeEvidence::Error
        );
    }

    struct StubTransport(Result<CaptiveHttpRawResponse, TransportErrorKind>);

    impl CaptiveHttpTransport for StubTransport {
        fn get<'a>(
            &'a self,
            _url: &'a str,
            _timeout: Duration,
            _max_body_bytes: usize,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<CaptiveHttpRawResponse, TransportErrorKind>> + Send + 'a,
            >,
        > {
            let res = self.0.clone();
            Box::pin(async move { res })
        }
    }

    #[tokio::test]
    async fn transport_probe_classifies_normal_captive_redirect_truncated_utf8_and_errors() {
        let normal = TransportHttpProbeClient::new(
            Arc::new(StubTransport(Ok(CaptiveHttpRawResponse {
                status: 200,
                body: b"<HTML><TITLE>Success</TITLE></HTML>".to_vec(),
                truncated_at_limit: false,
            }))),
            Duration::from_secs(2),
        )
        .with_debug_file(false);
        assert_eq!(
            normal.probe_url(DEFAULT_APPLE_PROBE_URL).await,
            CaptiveHttpProbeEvidence::Normal
        );

        let redirect = TransportHttpProbeClient::new(
            Arc::new(StubTransport(Ok(CaptiveHttpRawResponse {
                status: 302,
                body: Vec::new(),
                truncated_at_limit: false,
            }))),
            Duration::from_secs(2),
        )
        .with_debug_file(false);
        assert_eq!(
            redirect.probe_url(DEFAULT_APPLE_PROBE_URL).await,
            CaptiveHttpProbeEvidence::Captive
        );

        let mut split_utf8 = b"<HTML>Portal ".to_vec();
        split_utf8.push(0xC3); // Leading byte of 'é' split at cap boundary
        let truncated_portal = TransportHttpProbeClient::new(
            Arc::new(StubTransport(Ok(CaptiveHttpRawResponse {
                status: 200,
                body: split_utf8,
                truncated_at_limit: true,
            }))),
            Duration::from_secs(2),
        )
        .with_debug_file(false);
        assert_eq!(
            truncated_portal.probe_url(DEFAULT_APPLE_PROBE_URL).await,
            CaptiveHttpProbeEvidence::Captive
        );

        let malformed = TransportHttpProbeClient::new(
            Arc::new(StubTransport(Ok(CaptiveHttpRawResponse {
                status: 200,
                body: vec![0xFF, 0xFE, b'x'],
                truncated_at_limit: true,
            }))),
            Duration::from_secs(2),
        )
        .with_debug_file(false);
        assert_eq!(
            malformed.probe_url(DEFAULT_APPLE_PROBE_URL).await,
            CaptiveHttpProbeEvidence::Inconclusive
        );

        let net_err = TransportHttpProbeClient::new(
            Arc::new(StubTransport(Err(TransportErrorKind::Other))),
            Duration::from_secs(2),
        )
        .with_debug_file(false);
        assert_eq!(
            net_err.probe_url(DEFAULT_APPLE_PROBE_URL).await,
            CaptiveHttpProbeEvidence::Error
        );
    }
}
