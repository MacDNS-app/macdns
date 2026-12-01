// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! HTTP captive-portal probe client backed by `reqwest`.

use crate::connectivity::CaptiveHttpProbeEvidence;
use crate::http_parse::{classify_http_probe, TransportErrorKind, EXPECTED_SUCCESS_MARKER};
use futures::StreamExt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Apple's standard captive-portal detection endpoint.
pub const DEFAULT_APPLE_PROBE_URL: &str = "http://captive.apple.com/hotspot-detect.html";

/// Maximum HTTP response body bytes buffered when classifying a 200 OK probe.
pub const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;

const DEBUG_CAPTIVE_FILE: &str = "/tmp/macdns-captive";

/// Resolved proxy route candidate in failover priority order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRoute {
    Direct,
    /// Proxy URL accepted by `reqwest::Proxy::all` (`http://`, `https://`,
    /// `socks5h://`, etc.).
    Proxy(String),
}

/// Pluggable per-probe system proxy resolver (live macOS `CFNetwork` settings,
/// exceptions list, SOCKS, and PAC scripts in production; mock in unit tests).
///
/// Returning `Err(...)` or `Ok(vec![])` fails closed without falling back to
/// a direct connection, so mandatory proxy policies are never bypassed.
pub trait SystemProxyResolver: Send + Sync {
    fn resolve_routes<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ProxyRoute>, String>> + Send + 'a>>;
}

fn candidate_connect_timeout(remaining: Duration, remaining_candidates: usize) -> Option<Duration> {
    if remaining_candidates <= 1 {
        return None;
    }
    let share = remaining / u32::try_from(remaining_candidates).unwrap_or(u32::MAX);
    Some(share.max(Duration::from_millis(250)).min(remaining))
}

/// HTTP client for captive-portal probing.
///
/// Configured with no redirect following, no idle connection pooling, and
/// live system-proxy resolution (matching `URLSession` on macOS) so networks
/// that reach Apple's endpoint only through a configured proxy still confirm
/// recovery once direct DoH succeeds.
#[derive(Clone)]
pub struct ReqwestHttpProbeClient {
    direct_client: reqwest::Client,
    proxied_client_cache: Arc<Mutex<Option<(String, reqwest::Client)>>>,
    proxy_resolver: Option<Arc<dyn SystemProxyResolver>>,
    timeout: Duration,
    honor_debug_file: bool,
}

impl std::fmt::Debug for ReqwestHttpProbeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestHttpProbeClient")
            .field("has_proxy_resolver", &self.proxy_resolver.is_some())
            .field("timeout", &self.timeout)
            .field("honor_debug_file", &self.honor_debug_file)
            .finish()
    }
}

impl ReqwestHttpProbeClient {
    pub fn new(timeout: Duration) -> Result<Self, String> {
        Self::with_proxy_resolver(timeout, None)
    }

    pub fn with_proxy_resolver(
        timeout: Duration,
        proxy_resolver: Option<Arc<dyn SystemProxyResolver>>,
    ) -> Result<Self, String> {
        let direct_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(timeout)
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            direct_client,
            proxied_client_cache: Arc::new(Mutex::new(None)),
            proxy_resolver,
            timeout,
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

    fn build_direct_client(
        &self,
        connect_timeout: Option<Duration>,
    ) -> Result<reqwest::Client, String> {
        let Some(ct) = connect_timeout else {
            return Ok(self.direct_client.clone());
        };
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(ct)
            .timeout(self.timeout)
            .build()
            .map_err(|err| err.to_string())
    }

    fn client_for_proxy(
        &self,
        proxy_uri: &str,
        connect_timeout: Option<Duration>,
    ) -> Result<reqwest::Client, String> {
        if connect_timeout.is_none() {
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
        let proxy = reqwest::Proxy::all(proxy_uri).map_err(|err| err.to_string())?;
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(self.timeout);
        if let Some(ct) = connect_timeout {
            builder = builder.connect_timeout(ct);
        }
        let built = builder.build().map_err(|err| err.to_string())?;
        if connect_timeout.is_none() {
            let mut cache = self
                .proxied_client_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *cache = Some((proxy_uri.to_string(), built.clone()));
        }
        Ok(built)
    }

    pub async fn probe_url(&self, url: &str) -> CaptiveHttpProbeEvidence {
        if cfg!(debug_assertions)
            && self.honor_debug_file
            && std::path::Path::new(DEBUG_CAPTIVE_FILE).exists()
        {
            log::warn!("Simulating captive portal ({DEBUG_CAPTIVE_FILE} exists)");
            return CaptiveHttpProbeEvidence::Captive;
        }

        let deadline = Instant::now() + self.timeout;
        let routes = if macdns_config::address::is_loopback_url(url) {
            vec![ProxyRoute::Direct]
        } else if let Some(resolver) = &self.proxy_resolver {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return CaptiveHttpProbeEvidence::Error;
            }
            match tokio::time::timeout(remaining, resolver.resolve_routes(url, remaining)).await {
                Ok(Ok(resolved)) if !resolved.is_empty() => resolved,
                Ok(Ok(_)) | Ok(Err(_)) | Err(_) => return CaptiveHttpProbeEvidence::Error,
            }
        } else {
            vec![ProxyRoute::Direct]
        };

        let mut response_opt = None;
        let total_routes = routes.len();
        for (idx, route) in routes.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return CaptiveHttpProbeEvidence::Error;
            }
            let per_candidate_connect = candidate_connect_timeout(remaining, total_routes - idx);
            let client = match route {
                ProxyRoute::Direct => match self.build_direct_client(per_candidate_connect) {
                    Ok(c) => c,
                    Err(_) => continue,
                },
                ProxyRoute::Proxy(ref proxy_uri) => {
                    match self.client_for_proxy(proxy_uri, per_candidate_connect) {
                        Ok(c) => c,
                        Err(_) => continue,
                    }
                }
            };
            match client.get(url).timeout(remaining).send().await {
                Ok(resp) => {
                    response_opt = Some(resp);
                    break;
                }
                Err(err) => {
                    if err.is_connect() && idx + 1 < total_routes {
                        continue;
                    }
                    let kind = if err.is_redirect() {
                        TransportErrorKind::TooManyRedirects
                    } else {
                        TransportErrorKind::Other
                    };
                    return classify_http_probe(kind, None, None);
                }
            }
        }

        let Some(response) = response_opt else {
            return CaptiveHttpProbeEvidence::Error;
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

    struct StaticProxyResolver(Result<Vec<ProxyRoute>, String>);

    impl SystemProxyResolver for StaticProxyResolver {
        fn resolve_routes<'a>(
            &'a self,
            _url: &'a str,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ProxyRoute>, String>> + Send + 'a>> {
            let routes = self.0.clone();
            Box::pin(async move { routes })
        }
    }

    struct HangingProxyResolver;

    impl SystemProxyResolver for HangingProxyResolver {
        fn resolve_routes<'a>(
            &'a self,
            _url: &'a str,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ProxyRoute>, String>> + Send + 'a>> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(vec![ProxyRoute::Direct])
            })
        }
    }

    #[tokio::test]
    async fn probe_uses_system_proxy_and_pac_failover_for_non_loopback_urls() {
        let stalled_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled proxy");
        let stalled_addr = stalled_listener.local_addr().expect("stalled addr");
        tokio::spawn(async move {
            if let Ok((_socket, _)) = stalled_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let body = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let proxy_url = spawn_one_shot_server(resp.into_bytes()).await;
        let proxy_origin = proxy_url
            .strip_suffix("/hotspot-detect.html")
            .expect("origin")
            .to_string();

        let resolver: Arc<dyn SystemProxyResolver> = Arc::new(StaticProxyResolver(Ok(vec![
            ProxyRoute::Proxy(format!("socks5h://{stalled_addr}")),
            ProxyRoute::Proxy(proxy_origin),
        ])));
        let client =
            ReqwestHttpProbeClient::with_proxy_resolver(Duration::from_secs(2), Some(resolver))
                .expect("build client")
                .with_debug_file(false);

        assert_eq!(
            client
                .probe_url("http://captive.example.test/hotspot-detect.html")
                .await,
            CaptiveHttpProbeEvidence::Normal
        );
    }

    #[tokio::test]
    async fn probe_fails_closed_when_proxy_resolver_errors_or_hangs() {
        let err_client = ReqwestHttpProbeClient::with_proxy_resolver(
            Duration::from_secs(1),
            Some(Arc::new(StaticProxyResolver(Err(
                "Configured system proxy cannot be used".to_string(),
            )))),
        )
        .expect("build client")
        .with_debug_file(false);
        assert_eq!(
            err_client
                .probe_url("http://captive.example.test/hotspot-detect.html")
                .await,
            CaptiveHttpProbeEvidence::Error
        );

        let hanging_client = ReqwestHttpProbeClient::with_proxy_resolver(
            Duration::from_millis(250),
            Some(Arc::new(HangingProxyResolver)),
        )
        .expect("build client")
        .with_debug_file(false);
        let started = Instant::now();
        assert_eq!(
            hanging_client
                .probe_url("http://captive.example.test/hotspot-detect.html")
                .await,
            CaptiveHttpProbeEvidence::Error
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
