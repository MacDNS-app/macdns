// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Thin C-ABI HTTP transport adapter used by `agent_ffi`.
//!
//! All business rules (URLs, payloads, headers, signature verification, budget,
//! retry loops, and captive-portal HTTP classification) stay in Rust. The host
//! registers a non-capturing C callback backed by macOS `URLSession`, which
//! provides native system proxy, PAC, WPAD, SOCKS, Keychain credentials, and
//! HTTP 407 challenge handling without re-implementing Apple's network stack in
//! Rust.
//!
//! Ownership contract: Rust passes a stack-owned reply sink into the callback.
//! The callback writes its JSON reply through `reply_sink` before returning,
//! and Rust copies the bytes immediately so no heap allocation crosses the FFI.

use macdns_agent::traits::{
    BoxFuture as AgentBoxFuture, UpdateHttpError, UpdateHttpResponse, UpdateHttpTransport,
};
#[cfg(test)]
use macdns_agent::update_checker::ReqwestUpdateHttpTransport;
use macdns_captive::http_parse::TransportErrorKind;
use macdns_captive::http_probe::{CaptiveHttpRawResponse, CaptiveHttpTransport};
use macdns_config::base64;
#[cfg(test)]
use macdns_license::client::ReqwestKeygenTransport;
use macdns_license::client::{
    rewrite_url_with_override, BoxFuture, KeygenHttpRequest, KeygenHttpResponse,
    KeygenHttpTransport, MAX_KEYGEN_RESPONSE_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::time::Duration;

/// Upper bound for a serialized JSON reply envelope (accommodates 512 KiB
/// base64-encoded body plus headers and metadata with headroom).
const MAX_TRANSPORT_REPLY_BYTES: usize = 1_500_000;

/// Rust-owned sink invoked synchronously by the host callback before returning.
pub type PlatformHttpReplySink =
    extern "C" fn(reply_ctx: *mut c_void, data_ptr: *const u8, data_len: usize);

/// Non-capturing C callback executing one raw HTTP request on a blocking worker
/// thread and reporting the JSON reply envelope through `reply_sink`.
pub type PlatformHttpTransportCallback = extern "C" fn(
    ctx: u64,
    req_ptr: *const u8,
    req_len: usize,
    reply_ctx: *mut c_void,
    reply_sink: PlatformHttpReplySink,
);

#[derive(Debug, Serialize)]
struct WireHttpRequest<'a> {
    method: &'a str,
    url: &'a str,
    headers: &'a [(String, String)],
    body_b64: Option<String>,
    timeout_secs: f64,
    max_body_bytes: usize,
    truncate_at_max_body: bool,
    follow_redirects: bool,
}

#[derive(Debug, Deserialize)]
struct WireHttpReply {
    ok: bool,
    #[serde(default)]
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body_b64: String,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    error_kind: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug)]
struct PlatformHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    truncated: bool,
}

#[derive(Debug)]
enum PlatformHttpError {
    Timeout,
    TooManyRedirects,
    BodyTooLarge,
    Cancelled,
    Network(String),
}

struct ReplySlot {
    bytes: Option<Vec<u8>>,
}

extern "C" fn reply_sink_trampoline(reply_ctx: *mut c_void, data_ptr: *const u8, data_len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_ctx.is_null()
            || data_ptr.is_null()
            || data_len == 0
            || data_len > MAX_TRANSPORT_REPLY_BYTES
        {
            return;
        }
        // SAFETY: `reply_ctx` points to a stack-owned `ReplySlot` alive for the
        // entire synchronous invocation of `PlatformHttpTransportCallback`, and
        // `data_ptr` is valid for reads of `data_len` bytes during this call.
        let slot = unsafe { &mut *(reply_ctx as *mut ReplySlot) };
        if slot.bytes.is_some() {
            return;
        }
        let slice = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
        slot.bytes = Some(slice.to_vec());
    }));
}

struct PlatformHttpRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    timeout: Duration,
    max_body_bytes: usize,
    truncate_at_max_body: bool,
    follow_redirects: bool,
}

async fn execute_platform_http(
    ctx: u64,
    cb: PlatformHttpTransportCallback,
    req: PlatformHttpRequest,
) -> Result<PlatformHttpResponse, PlatformHttpError> {
    if req.timeout.is_zero() {
        return Err(PlatformHttpError::Timeout);
    }
    let deadline = tokio::time::Instant::now() + req.timeout;
    let body_b64 = req.body.as_deref().map(base64::encode);
    let max_body_bytes = req.max_body_bytes;
    let truncate_at_max_body = req.truncate_at_max_body;
    let follow_redirects = req.follow_redirects;
    let method = req.method;
    let url = req.url;
    let headers = req.headers;

    let blocking = tokio::task::spawn_blocking(move || {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(PlatformHttpError::Timeout);
        }
        let wire_req = WireHttpRequest {
            method: &method,
            url: &url,
            headers: &headers,
            body_b64,
            timeout_secs: remaining.as_secs_f64(),
            max_body_bytes,
            truncate_at_max_body,
            follow_redirects,
        };
        let req_bytes = serde_json::to_vec(&wire_req).map_err(|_| {
            PlatformHttpError::Network("Failed to serialize HTTP request".to_string())
        })?;
        let mut slot = ReplySlot { bytes: None };
        let reply_ctx = (&mut slot as *mut ReplySlot).cast::<c_void>();
        cb(
            ctx,
            req_bytes.as_ptr(),
            req_bytes.len(),
            reply_ctx,
            reply_sink_trampoline,
        );
        Ok(slot.bytes)
    });

    let raw_reply = match tokio::time::timeout_at(deadline, blocking).await {
        Ok(Ok(Ok(Some(bytes)))) => bytes,
        Ok(Ok(Ok(None))) => {
            return Err(PlatformHttpError::Network(
                "HTTP transport returned no reply".to_string(),
            ));
        }
        Ok(Ok(Err(err))) => return Err(err),
        Ok(Err(_)) => {
            return Err(PlatformHttpError::Network(
                "HTTP transport worker failed".to_string(),
            ));
        }
        Err(_) => return Err(PlatformHttpError::Timeout),
    };

    let reply: WireHttpReply = serde_json::from_slice(&raw_reply)
        .map_err(|_| PlatformHttpError::Network("Malformed HTTP transport reply".to_string()))?;

    if !reply.ok {
        return Err(match reply.error_kind.as_deref() {
            Some("timeout") => PlatformHttpError::Timeout,
            Some("too_many_redirects") => PlatformHttpError::TooManyRedirects,
            Some("body_too_large") => PlatformHttpError::BodyTooLarge,
            Some("cancelled") => PlatformHttpError::Cancelled,
            _ => PlatformHttpError::Network(
                reply
                    .error
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Could not connect to server".to_string()),
            ),
        });
    }

    let decoded_body = base64::decode(&reply.body_b64).ok_or_else(|| {
        PlatformHttpError::Network("Invalid base64 response body from HTTP transport".to_string())
    })?;
    if decoded_body.len() > req.max_body_bytes {
        return Err(PlatformHttpError::BodyTooLarge);
    }

    let mut header_map = HashMap::with_capacity(reply.headers.len());
    for (name, value) in reply.headers {
        header_map.insert(name.to_ascii_lowercase(), value);
    }

    Ok(PlatformHttpResponse {
        status: reply.status,
        headers: header_map,
        body: decoded_body,
        truncated: reply.truncated,
    })
}

/// [`KeygenHttpTransport`] backed by the host's macOS `URLSession` callback.
pub struct FfiKeygenHttpTransport {
    ctx: u64,
    cb: PlatformHttpTransportCallback,
    base_url_override: Option<String>,
    expected_host: String,
}

impl FfiKeygenHttpTransport {
    pub fn new(
        ctx: u64,
        cb: PlatformHttpTransportCallback,
        base_url_override: Option<String>,
        expected_host: String,
    ) -> Self {
        Self {
            ctx,
            cb,
            base_url_override: base_url_override.filter(|s| !s.is_empty()),
            expected_host,
        }
    }
}

impl KeygenHttpTransport for FfiKeygenHttpTransport {
    fn send<'a>(
        &'a self,
        request: KeygenHttpRequest,
    ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
        Box::pin(async move {
            let (effective_url, mut headers) = match self.base_url_override.as_deref() {
                Some(override_base) => {
                    let rewritten = rewrite_url_with_override(&request.url, override_base)
                        .ok_or_else(|| "Cannot rewrite license API URL".to_string())?;
                    let mut hdrs = request.headers;
                    hdrs.push(("Host".to_string(), self.expected_host.clone()));
                    (rewritten, hdrs)
                }
                None => (request.url, request.headers),
            };
            // Ensure headers stay bounded and deterministic.
            headers.shrink_to_fit();

            match execute_platform_http(
                self.ctx,
                self.cb,
                PlatformHttpRequest {
                    method: request.method,
                    url: effective_url,
                    headers,
                    body: request.body,
                    timeout: request.timeout,
                    max_body_bytes: MAX_KEYGEN_RESPONSE_BYTES,
                    truncate_at_max_body: false,
                    follow_redirects: false,
                },
            )
            .await
            {
                Ok(resp) => Ok(KeygenHttpResponse {
                    status_code: resp.status,
                    headers: resp.headers,
                    body: resp.body,
                }),
                Err(PlatformHttpError::Timeout) => Err("Request timed out".to_string()),
                Err(PlatformHttpError::BodyTooLarge) => Err(format!(
                    "License server response exceeded {MAX_KEYGEN_RESPONSE_BYTES} bytes"
                )),
                Err(PlatformHttpError::Cancelled) => Err("Request cancelled".to_string()),
                Err(PlatformHttpError::TooManyRedirects) => {
                    Err("Unexpected HTTP redirect".to_string())
                }
                Err(PlatformHttpError::Network(msg)) => Err(msg),
            }
        })
    }
}

/// [`KeygenHttpTransport`] backed by a dynamically queried macOS `URLSession`
/// callback. Fails closed in production if no callback is registered so
/// requests never silently bypass system proxy/PAC/WPAD settings.
pub struct DynamicFfiKeygenHttpTransport {
    cb_provider: fn() -> Option<PlatformHttpTransportCallback>,
    base_url_override: Option<String>,
    expected_host: String,
    #[cfg(test)]
    fallback: Option<ReqwestKeygenTransport>,
}

impl DynamicFfiKeygenHttpTransport {
    pub fn new(
        cb_provider: fn() -> Option<PlatformHttpTransportCallback>,
        #[allow(unused_variables)] timeout: Duration,
        base_url_override: Option<String>,
        expected_host: String,
    ) -> Self {
        let base_url_override = base_url_override.filter(|s| !s.is_empty());
        #[cfg(test)]
        let fallback = match ReqwestKeygenTransport::new(
            timeout.max(Duration::from_millis(100)),
            base_url_override.clone(),
            expected_host.clone(),
        ) {
            Ok(client) => Some(client),
            Err(error) => {
                log::warn!("license reqwest fallback init failed: {error}");
                None
            }
        };
        Self {
            cb_provider,
            base_url_override,
            expected_host,
            #[cfg(test)]
            fallback,
        }
    }
}

impl KeygenHttpTransport for DynamicFfiKeygenHttpTransport {
    fn send<'a>(
        &'a self,
        request: KeygenHttpRequest,
    ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
        Box::pin(async move {
            if let Some(cb) = (self.cb_provider)() {
                let transport = FfiKeygenHttpTransport::new(
                    0,
                    cb,
                    self.base_url_override.clone(),
                    self.expected_host.clone(),
                );
                return transport.send(request).await;
            }
            #[cfg(test)]
            if let Some(fallback) = self.fallback.as_ref() {
                return fallback.send(request).await;
            }
            Err("No platform HTTP transport callback registered for license request".to_string())
        })
    }
}

/// [`CaptiveHttpTransport`] backed by the host's macOS `URLSession` callback.
pub struct FfiCaptiveHttpTransport {
    cb: PlatformHttpTransportCallback,
}

impl FfiCaptiveHttpTransport {
    pub fn new(cb: PlatformHttpTransportCallback) -> Self {
        Self { cb }
    }
}

impl CaptiveHttpTransport for FfiCaptiveHttpTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
        max_body_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<CaptiveHttpRawResponse, TransportErrorKind>> + Send + 'a>>
    {
        let url = url.to_string();
        let cb = self.cb;
        Box::pin(async move {
            match execute_platform_http(
                0,
                cb,
                PlatformHttpRequest {
                    method: "GET".to_string(),
                    url,
                    headers: Vec::new(),
                    body: None,
                    timeout,
                    max_body_bytes,
                    truncate_at_max_body: true,
                    follow_redirects: false,
                },
            )
            .await
            {
                Ok(resp) => Ok(CaptiveHttpRawResponse {
                    status: resp.status,
                    body: resp.body,
                    truncated_at_limit: resp.truncated,
                }),
                Err(PlatformHttpError::TooManyRedirects) => {
                    Err(TransportErrorKind::TooManyRedirects)
                }
                Err(_) => Err(TransportErrorKind::Other),
            }
        })
    }
}

/// Maximum accepted appcast response body size (512 KiB; fits comfortably
/// within `MAX_TRANSPORT_REPLY_BYTES` once base64-encoded).
const MAX_UPDATE_APPCAST_BYTES: usize = 512 * 1024;

/// [`UpdateHttpTransport`] backed by the host's macOS `URLSession` callback.
/// Fails closed in production if no callback is registered.
pub struct FfiUpdateHttpTransport {
    cb_provider: fn() -> Option<PlatformHttpTransportCallback>,
    #[cfg(test)]
    fallback: Option<ReqwestUpdateHttpTransport>,
}

impl FfiUpdateHttpTransport {
    pub fn new(cb_provider: fn() -> Option<PlatformHttpTransportCallback>) -> Self {
        #[cfg(test)]
        let fallback = match ReqwestUpdateHttpTransport::new() {
            Ok(client) => Some(client),
            Err(error) => {
                log::warn!("update checker reqwest fallback init failed: {error}");
                None
            }
        };
        Self {
            cb_provider,
            #[cfg(test)]
            fallback,
        }
    }
}

impl UpdateHttpTransport for FfiUpdateHttpTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> AgentBoxFuture<'a, Result<UpdateHttpResponse, UpdateHttpError>> {
        Box::pin(async move {
            if let Some(cb) = (self.cb_provider)() {
                return match execute_platform_http(
                    0,
                    cb,
                    PlatformHttpRequest {
                        method: "GET".to_string(),
                        url: url.to_string(),
                        headers: vec![
                            ("Cache-Control".to_string(), "no-cache".to_string()),
                            ("Pragma".to_string(), "no-cache".to_string()),
                        ],
                        body: None,
                        timeout,
                        max_body_bytes: MAX_UPDATE_APPCAST_BYTES,
                        truncate_at_max_body: false,
                        follow_redirects: true,
                    },
                )
                .await
                {
                    Ok(resp) => Ok(UpdateHttpResponse {
                        status_code: resp.status,
                        body: resp.body,
                    }),
                    Err(PlatformHttpError::Timeout) => Err(UpdateHttpError::Timeout),
                    Err(PlatformHttpError::BodyTooLarge) => Err(UpdateHttpError::Transport(
                        format!("Appcast response exceeded {MAX_UPDATE_APPCAST_BYTES} bytes"),
                    )),
                    Err(PlatformHttpError::Cancelled) => {
                        Err(UpdateHttpError::Transport("Request cancelled".to_string()))
                    }
                    Err(PlatformHttpError::TooManyRedirects) => Err(UpdateHttpError::Transport(
                        "Unexpected HTTP redirect".to_string(),
                    )),
                    Err(PlatformHttpError::Network(msg)) => Err(UpdateHttpError::Transport(msg)),
                };
            }

            #[cfg(test)]
            if let Some(fallback) = self.fallback.as_ref() {
                return fallback.get(url, timeout).await;
            }
            Err(UpdateHttpError::Transport(
                "No platform HTTP transport callback registered for update check".to_string(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    extern "C" fn ok_echo_cb(
        _ctx: u64,
        req_ptr: *const u8,
        req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: PlatformHttpReplySink,
    ) {
        let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
        let req: serde_json::Value = serde_json::from_slice(req_bytes).expect("valid req JSON");
        let reply = json!({
            "ok": true,
            "status": 200,
            "headers": [["X-Method", req["method"].as_str().unwrap_or("")], ["Keygen-Signature", "sig"]],
            "body_b64": base64::encode(b"hello-world"),
            "truncated": false
        })
        .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    extern "C" fn silent_cb(
        _ctx: u64,
        _req_ptr: *const u8,
        _req_len: usize,
        _reply_ctx: *mut c_void,
        _reply_sink: PlatformHttpReplySink,
    ) {
    }

    extern "C" fn timeout_err_cb(
        _ctx: u64,
        _req_ptr: *const u8,
        _req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: PlatformHttpReplySink,
    ) {
        let reply = json!({
            "ok": false,
            "error_kind": "timeout",
            "error": "Request timed out"
        })
        .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    extern "C" fn oversized_body_cb(
        _ctx: u64,
        _req_ptr: *const u8,
        _req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: PlatformHttpReplySink,
    ) {
        let reply = json!({
            "ok": true,
            "status": 200,
            "headers": [],
            "body_b64": base64::encode(&[b'a'; 64]),
            "truncated": false
        })
        .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    extern "C" fn slow_cb(
        _ctx: u64,
        _req_ptr: *const u8,
        _req_len: usize,
        _reply_ctx: *mut c_void,
        _reply_sink: PlatformHttpReplySink,
    ) {
        std::thread::sleep(Duration::from_millis(1200));
    }

    #[tokio::test]
    async fn ffi_keygen_transport_round_trips_status_headers_and_body() {
        let transport =
            FfiKeygenHttpTransport::new(7, ok_echo_cb, None, "api.keygen.sh".to_string());
        let resp = transport
            .send(KeygenHttpRequest {
                method: "POST".to_string(),
                url: "https://api.keygen.sh/v1/accounts/acct/licenses/actions/validate-key"
                    .to_string(),
                headers: vec![("Accept".to_string(), "application/vnd.api+json".to_string())],
                body: Some(b"{}".to_vec()),
                timeout: Duration::from_secs(2),
            })
            .await
            .expect("round-trip response");
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.header("x-method"), Some("POST"));
        assert_eq!(resp.header("keygen-signature"), Some("sig"));
        assert_eq!(resp.body, b"hello-world");
    }

    #[tokio::test]
    async fn ffi_transport_rejects_missing_reply_timeout_and_body_over_cap() {
        let silent = FfiKeygenHttpTransport::new(1, silent_cb, None, "api.keygen.sh".to_string());
        let err = silent
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "https://api.keygen.sh/v1/test".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::from_secs(1),
            })
            .await
            .expect_err("missing reply must fail");
        assert!(err.contains("no reply"), "{err}");

        let timed_out =
            FfiKeygenHttpTransport::new(1, timeout_err_cb, None, "api.keygen.sh".to_string());
        let err = timed_out
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "https://api.keygen.sh/v1/test".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::from_secs(1),
            })
            .await
            .expect_err("timeout must propagate");
        assert_eq!(err, "Request timed out");

        let captive_over = FfiCaptiveHttpTransport::new(oversized_body_cb);
        let res = captive_over
            .get(
                "http://captive.apple.com/hotspot-detect.html",
                Duration::from_secs(1),
                16,
            )
            .await;
        assert_eq!(res, Err(TransportErrorKind::Other));
    }

    #[tokio::test]
    async fn ffi_transport_enforces_strict_request_timeout_without_grace() {
        let transport = FfiKeygenHttpTransport::new(1, slow_cb, None, "api.keygen.sh".to_string());
        let started = std::time::Instant::now();
        let err = transport
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "https://api.keygen.sh/v1/test".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::from_millis(150),
            })
            .await
            .expect_err("slow host callback must time out strictly at request timeout");
        let elapsed = started.elapsed();
        assert_eq!(err, "Request timed out");
        assert!(
            elapsed < Duration::from_millis(600),
            "expected strict timeout without extra grace, elapsed={elapsed:?}"
        );

        let zero_err = transport
            .send(KeygenHttpRequest {
                method: "GET".to_string(),
                url: "https://api.keygen.sh/v1/test".to_string(),
                headers: Vec::new(),
                body: None,
                timeout: Duration::ZERO,
            })
            .await
            .expect_err("zero timeout must fail immediately");
        assert_eq!(zero_err, "Request timed out");
    }
}
