// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! HTTP captive-portal probe client backed by `reqwest`.

use crate::connectivity::CaptiveHttpProbeEvidence;
use crate::http_parse::{classify_http_probe, TransportErrorKind, EXPECTED_SUCCESS_MARKER};
use futures::StreamExt;
use std::time::Duration;

/// Apple's standard captive-portal detection endpoint.
pub const DEFAULT_APPLE_PROBE_URL: &str = "http://captive.apple.com/hotspot-detect.html";

/// Maximum HTTP response body bytes buffered when classifying a 200 OK probe.
pub const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;

const DEBUG_CAPTIVE_FILE: &str = "/tmp/macdns-captive";

/// HTTP client for captive-portal probing.
///
/// Configured with no proxy, no redirect following, and no idle connection
/// pooling so each probe observes the current network path directly.
#[derive(Debug, Clone)]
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
            return classify_http_probe(TransportErrorKind::None, Some(i64::from(status)), None);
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

        if exceeded_limit {
            let prefix = match std::str::from_utf8(&body) {
                Ok(text) => text,
                Err(err) => {
                    // Truncating at `MAX_PROBE_BODY_BYTES + 1` can split a trailing
                    // multibyte UTF-8 sequence (error_len == None). Reject genuine
                    // malformed UTF-8 earlier in the stream as inconclusive.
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

        classify_http_probe(TransportErrorKind::None, Some(200), Some(&body))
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
}
