// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! C-ABI bridge for the `macdns_captive` policy and detector crate.
//!
//! Exports both the pure-JSON policy evaluator (`dns_captive_eval_json` /
//! `dns_captive_free_json`) and the persistent in-process captive portal
//! detector runtime (`dns_captive_*`). Every export catches panics and returns
//! a sentinel so unwinding never crosses the C boundary.

use crate::http_transport_ffi::{FfiCaptiveHttpTransport, PlatformHttpTransportCallback};
use macdns_captive::connectivity::{
    CaptiveConnectivityOutcome, CaptiveConnectivityPolicy, CaptiveHttpProbeEvidence,
    CaptivePortalStatus, DirectDoHProbeEvidence, NetworkDnsProbeEvidence,
    ResolverProbeAvailability,
};
use macdns_captive::detector::{
    CaptiveDetectorEvent, CaptiveDetectorHandle, CaptiveEventSink, CaptivePortalConfig,
    CaptiveProbeRuntime, CaptiveRecheckTrigger,
};
use macdns_captive::http_probe::{
    ReqwestHttpProbeClient, TransportHttpProbeClient, DEFAULT_APPLE_PROBE_URL,
};
use std::ffi::CString;
use std::future::Future;
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

/// Callback invoked by the captive detector on confirmed connectivity outcomes
/// and resolver preparation requests.
///
/// Arguments: `(event_kind, old_outcome, new_outcome, probe_generation, lifecycle_generation, diagnostics)`.
/// - `event_kind`: `1` = `OutcomeConfirmed`, `2` = `ResolverPreparationRequested`.
/// - `old_outcome` / `new_outcome`: `-1` = `None`, `0` = `Healthy`,
///   `1` = `Captive`, `2` = `CompatibilityRequired { portal_cleared: false }`,
///   `3` = `CompatibilityRequired { portal_cleared: true }`.
/// - `diagnostics`: bit-packed transition evidence for persisted `.notice` logging.
pub type CaptiveEventCallback = extern "C" fn(c_int, c_int, c_int, u64, u64, u64);

/// Callback invoked right before a network-DNS compatibility probe so the
/// platform shell can push the live DHCP DNS server list via
/// `dns_captive_set_dhcp_servers`.
pub type CaptiveDhcpRefreshCallback = extern "C" fn();

const MAX_DHCP_SERVERS: usize = 64;

const EVENT_KIND_OUTCOME_CONFIRMED: c_int = 1;
const EVENT_KIND_RESOLVER_PREP_REQUESTED: c_int = 2;

const OUTCOME_NONE: c_int = -1;
const OUTCOME_HEALTHY: c_int = 0;
const OUTCOME_CAPTIVE: c_int = 1;
const OUTCOME_COMPAT_NOT_CLEARED: c_int = 2;
const OUTCOME_COMPAT_CLEARED: c_int = 3;

/// Persistent lightweight Tokio runtime dedicated to captive portal detection.
/// Independent of `dns_init`/`dns_shutdown` so detection continues while the
/// resolver is stopped during approved full bypass.
static CAPTIVE_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static CAPTIVE_DETECTOR: OnceLock<CaptiveDetectorHandle> = OnceLock::new();
static CAPTIVE_EVENT_CALLBACK: Mutex<Option<CaptiveEventCallback>> = Mutex::new(None);
static CAPTIVE_DHCP_REFRESH_CALLBACK: Mutex<Option<CaptiveDhcpRefreshCallback>> = Mutex::new(None);
static CAPTIVE_HTTP_TRANSPORT_CALLBACK: Mutex<Option<PlatformHttpTransportCallback>> =
    Mutex::new(None);
static DHCP_SERVERS: OnceLock<RwLock<Vec<String>>> = OnceLock::new();

#[cfg(feature = "test-hooks")]
static TEST_PROBE_URL: OnceLock<RwLock<Option<String>>> = OnceLock::new();

pub(crate) fn captive_runtime() -> &'static tokio::runtime::Runtime {
    CAPTIVE_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("macdns-captive")
            .build()
            .expect("failed to build macdns-captive tokio runtime")
    })
}

pub(crate) fn current_http_transport_callback() -> Option<PlatformHttpTransportCallback> {
    *CAPTIVE_HTTP_TRANSPORT_CALLBACK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn captive_detector() -> &'static CaptiveDetectorHandle {
    CAPTIVE_DETECTOR.get_or_init(|| {
        let config = CaptivePortalConfig::default();
        let runtime = Arc::new(ResolverCaptiveRuntime::new(config.http_probe_timeout));
        let sink = Arc::new(FfiEventSink);
        CaptiveDetectorHandle::spawn(captive_runtime().handle(), config, runtime, sink)
    })
}

fn dhcp_servers_slot() -> &'static RwLock<Vec<String>> {
    DHCP_SERVERS.get_or_init(|| RwLock::new(Vec::new()))
}

fn current_dhcp_servers() -> Vec<String> {
    dhcp_servers_slot()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

fn clear_dhcp_servers() {
    dhcp_servers_slot()
        .write()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
}

#[cfg(feature = "test-hooks")]
fn test_probe_url_slot() -> &'static RwLock<Option<String>> {
    TEST_PROBE_URL.get_or_init(|| RwLock::new(None))
}

#[cfg(feature = "test-hooks")]
pub(crate) fn current_test_probe_url() -> Option<String> {
    test_probe_url_slot()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

fn encode_outcome(outcome: Option<CaptiveConnectivityOutcome>) -> c_int {
    match outcome {
        None => OUTCOME_NONE,
        Some(CaptiveConnectivityOutcome::Healthy) => OUTCOME_HEALTHY,
        Some(CaptiveConnectivityOutcome::Captive) => OUTCOME_CAPTIVE,
        Some(CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        }) => OUTCOME_COMPAT_NOT_CLEARED,
        Some(CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        }) => OUTCOME_COMPAT_CLEARED,
    }
}

fn encode_status(status: CaptivePortalStatus) -> c_int {
    match status {
        CaptivePortalStatus::Unknown => 0,
        CaptivePortalStatus::Normal => 1,
        CaptivePortalStatus::Captive => 2,
        CaptivePortalStatus::DnsIntercepted => 3,
    }
}

struct ResolverCaptiveRuntime {
    http_probe_timeout: Duration,
    http_client: Option<ReqwestHttpProbeClient>,
    #[cfg(feature = "test-hooks")]
    test_http_client: Option<ReqwestHttpProbeClient>,
}

impl ResolverCaptiveRuntime {
    fn new(http_probe_timeout: Duration) -> Self {
        let http_client = match ReqwestHttpProbeClient::new(http_probe_timeout) {
            Ok(client) => Some(client),
            Err(error) => {
                log::error!("captive HTTP probe client init failed: {}", error);
                None
            }
        };
        #[cfg(feature = "test-hooks")]
        let test_http_client = match ReqwestHttpProbeClient::new(http_probe_timeout) {
            Ok(mut client) => {
                client.set_honor_debug_file(false);
                Some(client)
            }
            Err(error) => {
                log::error!("captive test HTTP probe client init failed: {}", error);
                None
            }
        };
        Self {
            http_probe_timeout,
            http_client,
            #[cfg(feature = "test-hooks")]
            test_http_client,
        }
    }
}

impl CaptiveProbeRuntime for ResolverCaptiveRuntime {
    fn probe_http(&self) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>> {
        Box::pin(async move {
            #[cfg(feature = "test-hooks")]
            {
                if let Some(override_url) = current_test_probe_url() {
                    let Some(client) = self.test_http_client.as_ref() else {
                        return CaptiveHttpProbeEvidence::Error;
                    };
                    return client.probe_url(&override_url).await;
                }
            }
            let platform_cb = *CAPTIVE_HTTP_TRANSPORT_CALLBACK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(cb) = platform_cb {
                let client = TransportHttpProbeClient::new(
                    Arc::new(FfiCaptiveHttpTransport::new(cb)),
                    self.http_probe_timeout,
                );
                return client.probe_url(DEFAULT_APPLE_PROBE_URL).await;
            }
            let Some(client) = self.http_client.as_ref() else {
                return CaptiveHttpProbeEvidence::Error;
            };
            client.probe_url(DEFAULT_APPLE_PROBE_URL).await
        })
    }

    fn probe_resolver_and_network(
        &self,
        http: CaptiveHttpProbeEvidence,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = (
                        DirectDoHProbeEvidence,
                        NetworkDnsProbeEvidence,
                        ResolverProbeAvailability,
                    ),
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            let (still_running, warming_up, direct_doh_ok) =
                match tokio::task::spawn_blocking(crate::probe_direct_doh_in_process).await {
                    Ok(result) => result,
                    Err(error) => {
                        log::error!("captive direct DoH probe task failed: {}", error);
                        (false, false, false)
                    }
                };

            let (direct_doh, resolver) = if still_running {
                (
                    if direct_doh_ok {
                        DirectDoHProbeEvidence::Success
                    } else {
                        DirectDoHProbeEvidence::Failure
                    },
                    ResolverProbeAvailability::Available { warming_up },
                )
            } else {
                (
                    DirectDoHProbeEvidence::NotRun,
                    ResolverProbeAvailability::Unavailable,
                )
            };

            let network_dns =
                if CaptiveConnectivityPolicy::needs_network_dns_probe(http, direct_doh, resolver) {
                    let refresh_cb = *CAPTIVE_DHCP_REFRESH_CALLBACK
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if let Some(cb) = refresh_cb {
                        let _ = tokio::task::spawn_blocking(move || cb()).await;
                    }
                    let servers = current_dhcp_servers();
                    if servers.is_empty() {
                        NetworkDnsProbeEvidence::Unanswered
                    } else {
                        match tokio::task::spawn_blocking(move || {
                            crate::probe_network_dns_in_process(&servers)
                        })
                        .await
                        {
                            Ok(true) => NetworkDnsProbeEvidence::Answered,
                            Ok(false) => NetworkDnsProbeEvidence::Unanswered,
                            Err(error) => {
                                log::error!("captive network DNS probe task failed: {}", error);
                                NetworkDnsProbeEvidence::Unanswered
                            }
                        }
                    }
                } else {
                    NetworkDnsProbeEvidence::NotRun
                };

            (direct_doh, network_dns, resolver)
        })
    }
}

fn pack_diagnostics(diag: macdns_captive::detector::CaptiveTransitionDiagnostics) -> u64 {
    let http: u64 = match diag.http {
        CaptiveHttpProbeEvidence::Normal => 0,
        CaptiveHttpProbeEvidence::Captive => 1,
        CaptiveHttpProbeEvidence::Inconclusive => 2,
        CaptiveHttpProbeEvidence::Error => 3,
    };
    let direct_doh: u64 = match diag.direct_doh {
        DirectDoHProbeEvidence::NotRun => 0,
        DirectDoHProbeEvidence::Success => 1,
        DirectDoHProbeEvidence::Failure => 2,
    };
    let network_dns: u64 = match diag.network_dns {
        NetworkDnsProbeEvidence::NotRun => 0,
        NetworkDnsProbeEvidence::Answered => 1,
        NetworkDnsProbeEvidence::Unanswered => 2,
    };
    let warming: u64 = u64::from(diag.warming_up);
    let trigger: u64 = match diag.trigger {
        CaptiveRecheckTrigger::ServiceStart => 0,
        CaptiveRecheckTrigger::Wake => 1,
        CaptiveRecheckTrigger::NetworkConfiguration => 2,
    };
    let announcing: u64 = u64::from(diag.announcing_polling);
    let interval: u64 = u64::from(diag.polling_interval_secs);
    http | (direct_doh << 4)
        | (network_dns << 8)
        | (warming << 12)
        | (trigger << 13)
        | (announcing << 17)
        | (interval << 24)
}

struct FfiEventSink;

impl CaptiveEventSink for FfiEventSink {
    fn emit(&self, event: CaptiveDetectorEvent) {
        let cb = *CAPTIVE_EVENT_CALLBACK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(cb) = cb else {
            return;
        };
        match event {
            CaptiveDetectorEvent::OutcomeConfirmed {
                old_outcome,
                new_outcome,
                probe_generation,
                lifecycle_generation,
                diagnostics,
            } => {
                cb(
                    EVENT_KIND_OUTCOME_CONFIRMED,
                    encode_outcome(old_outcome),
                    encode_outcome(Some(new_outcome)),
                    probe_generation,
                    lifecycle_generation,
                    pack_diagnostics(diagnostics),
                );
            }
            CaptiveDetectorEvent::ResolverPreparationRequested {
                probe_generation,
                lifecycle_generation,
            } => {
                cb(
                    EVENT_KIND_RESOLVER_PREP_REQUESTED,
                    OUTCOME_NONE,
                    OUTCOME_NONE,
                    probe_generation,
                    lifecycle_generation,
                    0,
                );
            }
        }
    }
}

/// Evaluates one captive-portal policy op (`macdns_captive::abi`).
///
/// `meta_ptr` / `meta_len` carry the UTF-8 JSON `{"op": ...}` request object.
/// Answers `{"ok": true, "data": ...}` or, for an invalid request,
/// `{"ok": false, "error": {"code", "message"}}`. The caller owns the returned
/// string and must release it through `dns_captive_free_json`. NULL is
/// returned only on panic or when the serialized answer contains an interior
/// NUL byte.
///
/// # Safety
/// When `meta_ptr` is non-NULL and `meta_len > 0`, `meta_ptr` must be valid
/// for reads of `meta_len` bytes for the duration of the call. The bytes need
/// no NUL terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_captive_eval_json(
    meta_ptr: *const u8,
    meta_len: usize,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let input = if meta_ptr.is_null() {
            None
        } else if meta_len == 0 {
            Some(&[][..])
        } else {
            // SAFETY: caller contract guarantees `meta_ptr` is valid for reads
            // of `meta_len` bytes for the duration of this call.
            Some(unsafe { std::slice::from_raw_parts(meta_ptr, meta_len) })
        };
        let json = macdns_captive::abi::eval_json_bytes(input);
        CString::new(json)
            .map_err(|_| log::error!("dns_captive_eval_json: answer contains a NUL byte"))
            .ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_captive_eval_json: panic");
            std::ptr::null_mut()
        }
    }
}

/// Releases a string returned by `dns_captive_eval_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by
/// `dns_captive_eval_json` and not yet released. Passing any other value is
/// undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_captive_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees `ptr` came from `CString::into_raw`.
        drop(unsafe { CString::from_raw(ptr) });
    }))
    .map_err(|_| log::error!("dns_captive_free_json: panic"));
}

/// Registers or clears the C callback for captive detector events.
/// Returns `1` on success, `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_set_event_callback(cb: Option<CaptiveEventCallback>) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        *CAPTIVE_EVENT_CALLBACK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = cb;
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_set_event_callback: panic");
        0
    })
}

/// Registers or clears the C callback invoked to refresh DHCP DNS servers right
/// before a network-DNS compatibility probe. Returns `1` on success, `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_set_dhcp_refresh_callback(
    cb: Option<CaptiveDhcpRefreshCallback>,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        *CAPTIVE_DHCP_REFRESH_CALLBACK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = cb;
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_set_dhcp_refresh_callback: panic");
        0
    })
}

/// Registers or clears the platform HTTP transport callback (`URLSession` on
/// macOS) used for cleartext captive-portal probes. Returns `1` on success,
/// `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_set_http_transport_callback(
    cb: Option<PlatformHttpTransportCallback>,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        *CAPTIVE_HTTP_TRANSPORT_CALLBACK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = cb;
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_set_http_transport_callback: panic");
        0
    })
}

/// Replaces the DHCP DNS server list probed before compatibility forwarding.
/// `json_ptr` / `json_len` carry a UTF-8 JSON array of strings (at most 64
/// entries). Invalid or oversized input clears the prior network's servers and
/// returns `0`. Returns `1` on success, `0` on invalid input or panic.
///
/// # Safety
/// When `json_ptr` is non-NULL and `json_len > 0`, `json_ptr` must be valid
/// for reads of `json_len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn dns_captive_set_dhcp_servers(
    json_ptr: *const u8,
    json_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if json_ptr.is_null() || json_len == 0 {
            clear_dhcp_servers();
            log::warn!("dns_captive_set_dhcp_servers: empty or null JSON input");
            return 0;
        }
        // SAFETY: caller contract guarantees `json_ptr` is valid for reads of
        // `json_len` bytes for the duration of this call.
        let bytes = unsafe { std::slice::from_raw_parts(json_ptr, json_len) };
        let servers: Vec<String> = match serde_json::from_slice(bytes) {
            Ok(servers) => servers,
            Err(error) => {
                clear_dhcp_servers();
                log::warn!("dns_captive_set_dhcp_servers: invalid JSON: {}", error);
                return 0;
            }
        };
        if servers.len() > MAX_DHCP_SERVERS {
            clear_dhcp_servers();
            log::warn!(
                "dns_captive_set_dhcp_servers: count {} exceeds cap {}",
                servers.len(),
                MAX_DHCP_SERVERS
            );
            return 0;
        }
        *dhcp_servers_slot()
            .write()
            .unwrap_or_else(|p| p.into_inner()) = servers;
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_set_dhcp_servers: panic");
        0
    })
}

/// Synchronously invalidates captive detector state for a network transition,
/// clearing cached DHCP DNS servers, resetting status to `Unknown`, and
/// advancing `probe_generation`. Returns `1` on success, `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_invalidate_network() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        clear_dhcp_servers();
        captive_detector().invalidate_for_network_transition();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_invalidate_network: panic");
        0
    })
}

/// Synchronously supersedes any in-flight or scheduled captive probe and
/// advances `probe_generation` without wiping the last confirmed status.
/// Returns `1` on success, `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_supersede_pending_probes() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        captive_detector().supersede_pending_probes();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_supersede_pending_probes: panic");
        0
    })
}

/// Returns the detector's current probe generation counter so the host can
/// discard stale callbacks queued across an invalidation or recheck.
/// Returns `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_current_probe_generation() -> u64 {
    catch_unwind(AssertUnwindSafe(|| {
        captive_detector().current_probe_generation()
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_current_probe_generation: panic");
        0
    })
}

/// Returns the current captive portal status:
/// `0` = unknown, `1` = normal, `2` = captive, `3` = dns_intercepted, `-1` = panic.
#[no_mangle]
pub extern "C" fn dns_captive_get_status() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        encode_status(captive_detector().get_current_status())
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_get_status: panic");
        -1
    })
}

/// Triggers an immediate captive portal recheck.
/// `trigger`: `0` = serviceStart, `1` = wake, `2` = networkConfiguration.
/// Returns `1` on success, `0` on invalid trigger or panic.
#[no_mangle]
pub extern "C" fn dns_captive_force_recheck(trigger: c_int, lifecycle_generation: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(trigger) = CaptiveRecheckTrigger::from_code(trigger) else {
            log::warn!("dns_captive_force_recheck: invalid trigger code {trigger}");
            return 0;
        };
        captive_detector().force_recheck(trigger, lifecycle_generation);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_force_recheck: panic");
        0
    })
}

/// Schedules a bounded retry after a resolver preparation failure.
/// Returns `1` on success, `0` on panic.
#[no_mangle]
pub extern "C" fn dns_captive_schedule_prep_retry(
    lifecycle_generation: u64,
    failure_count: c_int,
    max_failures: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        captive_detector().schedule_retry_after_resolver_prep_failure(
            lifecycle_generation,
            failure_count,
            max_failures,
        );
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_captive_schedule_prep_retry: panic");
        0
    })
}

/// Overrides the HTTP probe URL used by the captive detector. Passing NULL
/// clears the override back to `DEFAULT_APPLE_PROBE_URL`. Returns `1` on
/// success, `0` on invalid input or panic.
///
/// # Safety
/// When non-NULL, `url_ptr` must be a valid, NUL-terminated UTF-8 C string for
/// the duration of this call.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn dns_test_captive_set_probe_url(url_ptr: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if url_ptr.is_null() {
            *test_probe_url_slot()
                .write()
                .unwrap_or_else(|p| p.into_inner()) = None;
            return 1;
        }
        // SAFETY: caller contract guarantees non-NULL `url_ptr` is a valid,
        // NUL-terminated C string for the duration of this call.
        let Ok(url) = unsafe { std::ffi::CStr::from_ptr(url_ptr) }.to_str() else {
            log::warn!("dns_test_captive_set_probe_url: invalid UTF-8 URL");
            return 0;
        };
        if url.is_empty() {
            log::warn!("dns_test_captive_set_probe_url: empty URL");
            return 0;
        }
        *test_probe_url_slot()
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(url.to_owned());
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_captive_set_probe_url: panic");
        0
    })
}

/// Overrides captive detector timing intervals in milliseconds for tests.
/// Passing all zeros resets to `CaptivePortalConfig::default()`. Returns `1`
/// on success, `0` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_captive_set_intervals_ms(
    det_ms: u64,
    retry_ms: u64,
    poll_ms: u64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let mut config = CaptivePortalConfig::default();
        if det_ms > 0 {
            config.determination_interval = Duration::from_millis(det_ms);
        }
        if retry_ms > 0 {
            config.error_retry_interval = Duration::from_millis(retry_ms);
        }
        if poll_ms > 0 {
            config.captive_polling_interval = Duration::from_millis(poll_ms);
        }
        captive_detector().set_config(config);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_captive_set_intervals_ms: panic");
        0
    })
}

/// Overrides the UDP/TCP port used by the network-DNS probe for hermetic
/// integration tests. Passing `0` resets to port 53. Returns `1` on success,
/// `0` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_captive_set_network_dns_probe_port(port: u16) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        crate::forward::set_test_probe_port(port);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_captive_set_network_dns_probe_port: panic");
        0
    })
}

/// Overrides the resolver warm-up window in milliseconds for hermetic captive
/// integration tests. Passing `u64::MAX` restores `RESOLVER_WARMUP_WINDOW`.
/// Returns `1` on success, `0` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_captive_set_warmup_ms(ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        crate::set_test_warmup_override_ms(ms);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_captive_set_warmup_ms: panic");
        0
    })
}

#[cfg(test)]
mod tests {
    use super::{
        current_dhcp_servers, dns_captive_eval_json, dns_captive_force_recheck,
        dns_captive_free_json, dns_captive_get_status, dns_captive_invalidate_network,
        dns_captive_set_dhcp_servers, dns_captive_set_event_callback, FfiEventSink,
        MAX_DHCP_SERVERS,
    };
    use macdns_captive::connectivity::CaptiveConnectivityOutcome;
    use macdns_captive::detector::{CaptiveDetectorEvent, CaptiveEventSink};
    use serde_json::{json, Value};
    use std::ffi::CStr;
    use std::os::raw::c_int;
    use std::sync::Mutex;

    type RecordedEvent = (c_int, c_int, c_int, u64, u64);

    static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());
    static RECORDED_EVENTS: Mutex<Vec<RecordedEvent>> = Mutex::new(Vec::new());

    extern "C" fn record_event(
        event_kind: c_int,
        old_outcome: c_int,
        new_outcome: c_int,
        probe_gen: u64,
        lifecycle_gen: u64,
        _diagnostics: u64,
    ) {
        RECORDED_EVENTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((
                event_kind,
                old_outcome,
                new_outcome,
                probe_gen,
                lifecycle_gen,
            ));
    }

    const DANGLING: *const u8 = std::ptr::NonNull::<u8>::dangling().as_ptr();

    fn call_raw(ptr: *const u8, len: usize) -> Option<Value> {
        // SAFETY: tests pass NULL, a live slice, or a zero-length pointer.
        let raw = unsafe { dns_captive_eval_json(ptr, len) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: non-NULL result is a NUL-terminated UTF-8 string owned by the export.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("answer is UTF-8")
            .to_owned();
        // SAFETY: `raw` came from `dns_captive_eval_json` and is freed once.
        unsafe { dns_captive_free_json(raw) };
        Some(serde_json::from_str(&text).expect("answer is JSON"))
    }

    fn call_bytes(bytes: &[u8]) -> Value {
        call_raw(bytes.as_ptr(), bytes.len()).expect("envelope, not NULL")
    }

    #[test]
    fn null_ptr_returns_null_input_error() {
        for len in [0, 4] {
            let answer = call_raw(std::ptr::null(), len).expect("envelope, not NULL");
            assert_eq!(answer["ok"], json!(false), "{answer}");
            assert_eq!(answer["error"]["code"], json!("null_input"), "{answer}");
        }
    }

    #[test]
    fn non_null_empty_bytes_returns_invalid_json_error() {
        let answer = call_raw(DANGLING, 0).expect("envelope, not NULL");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_json"), "{answer}");
    }

    #[test]
    fn invalid_utf8_returns_invalid_utf8_error() {
        let answer = call_bytes(b"{\"op\":\"\xff\"}");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_utf8"), "{answer}");
    }

    #[test]
    fn invalid_json_returns_invalid_json_error() {
        let answer = call_bytes(b"{not json");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_json"), "{answer}");
    }

    #[test]
    fn unknown_op_returns_unknown_op_error() {
        let answer = call_bytes(br#"{"op":"no_such_op"}"#);
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("unknown_op"), "{answer}");
    }

    #[test]
    fn valid_connectivity_decide_round_trips_through_ffi() {
        let meta = br#"{"op":"connectivity_decide","http":"normal","direct_doh":"not_run","network_dns":"not_run","resolver":"unavailable"}"#;
        let answer = call_bytes(meta);
        assert_eq!(
            answer,
            json!({
                "ok": true,
                "data": {
                    "decision": "prepare_resolver",
                    "outcome": null,
                    "portal_cleared": null,
                    "status": null
                }
            })
        );
    }

    #[test]
    fn free_accepts_null() {
        // SAFETY: NULL is documented as a no-op.
        unsafe { dns_captive_free_json(std::ptr::null_mut()) };
    }

    #[test]
    fn set_dhcp_servers_accepts_valid_json_and_rejects_invalid_or_oversized() {
        let _guard = FFI_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());

        let valid = br#"["192.168.1.1","10.0.0.1"]"#;
        // SAFETY: valid slice pointer and length.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(valid.as_ptr(), valid.len()) },
            1
        );
        assert_eq!(
            current_dhcp_servers(),
            vec!["192.168.1.1".to_string(), "10.0.0.1".to_string()]
        );

        // NULL pointer and zero-length input are rejected and clear prior servers.
        // SAFETY: NULL pointer is handled safely.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(std::ptr::null(), 0) },
            0
        );
        assert!(current_dhcp_servers().is_empty());

        // Re-populate before testing zero-length and malformed inputs.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(valid.as_ptr(), valid.len()) },
            1
        );
        // SAFETY: zero-length read is never dereferenced.
        assert_eq!(unsafe { dns_captive_set_dhcp_servers(DANGLING, 0) }, 0);
        assert!(current_dhcp_servers().is_empty());

        // Malformed JSON is rejected and clears prior servers.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(valid.as_ptr(), valid.len()) },
            1
        );
        let invalid = b"{not-an-array";
        // SAFETY: valid slice pointer and length.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(invalid.as_ptr(), invalid.len()) },
            0
        );
        assert!(current_dhcp_servers().is_empty());

        // More than MAX_DHCP_SERVERS entries is rejected and clears prior servers.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(valid.as_ptr(), valid.len()) },
            1
        );
        let oversized: Vec<String> = (0..=MAX_DHCP_SERVERS)
            .map(|i| format!("192.0.2.{}", i % 255))
            .collect();
        let oversized_json = serde_json::to_vec(&oversized).expect("serialize oversized");
        // SAFETY: valid slice pointer and length.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(oversized_json.as_ptr(), oversized_json.len()) },
            0
        );
        assert!(current_dhcp_servers().is_empty());

        // Network invalidation also clears cached DHCP servers.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(valid.as_ptr(), valid.len()) },
            1
        );
        assert_eq!(dns_captive_invalidate_network(), 1);
        assert!(current_dhcp_servers().is_empty());

        // Empty JSON array clears the list.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(valid.as_ptr(), valid.len()) },
            1
        );
        let empty = b"[]";
        // SAFETY: valid slice pointer and length.
        assert_eq!(
            unsafe { dns_captive_set_dhcp_servers(empty.as_ptr(), empty.len()) },
            1
        );
        assert!(current_dhcp_servers().is_empty());
    }

    #[test]
    fn force_recheck_rejects_invalid_trigger_codes() {
        let _guard = FFI_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(dns_captive_force_recheck(-1, 1), 0);
        assert_eq!(dns_captive_force_recheck(3, 1), 0);
        assert_eq!(dns_captive_force_recheck(99, 1), 0);
    }

    #[test]
    fn invalidate_network_resets_status_to_unknown() {
        let _guard = FFI_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(dns_captive_invalidate_network(), 1);
        assert_eq!(dns_captive_get_status(), 0);
    }

    #[test]
    fn set_event_callback_encodes_and_delivers_events() {
        let _guard = FFI_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        RECORDED_EVENTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();

        assert_eq!(dns_captive_set_event_callback(Some(record_event)), 1);

        let sample_diag = macdns_captive::detector::CaptiveTransitionDiagnostics {
            http: macdns_captive::connectivity::CaptiveHttpProbeEvidence::Normal,
            direct_doh: macdns_captive::connectivity::DirectDoHProbeEvidence::Success,
            network_dns: macdns_captive::connectivity::NetworkDnsProbeEvidence::NotRun,
            warming_up: false,
            trigger: macdns_captive::detector::CaptiveRecheckTrigger::ServiceStart,
            announcing_polling: false,
            polling_interval_secs: 10,
        };
        let sink = FfiEventSink;
        sink.emit(CaptiveDetectorEvent::OutcomeConfirmed {
            old_outcome: None,
            new_outcome: CaptiveConnectivityOutcome::Healthy,
            probe_generation: 7,
            lifecycle_generation: 2,
            diagnostics: sample_diag,
        });
        sink.emit(CaptiveDetectorEvent::OutcomeConfirmed {
            old_outcome: Some(CaptiveConnectivityOutcome::Captive),
            new_outcome: CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: false,
            },
            probe_generation: 8,
            lifecycle_generation: 3,
            diagnostics: sample_diag,
        });
        sink.emit(CaptiveDetectorEvent::OutcomeConfirmed {
            old_outcome: Some(CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: false,
            }),
            new_outcome: CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: true,
            },
            probe_generation: 9,
            lifecycle_generation: 3,
            diagnostics: sample_diag,
        });
        sink.emit(CaptiveDetectorEvent::ResolverPreparationRequested {
            probe_generation: 10,
            lifecycle_generation: 4,
        });

        assert_eq!(dns_captive_set_event_callback(None), 1);
        sink.emit(CaptiveDetectorEvent::ResolverPreparationRequested {
            probe_generation: 11,
            lifecycle_generation: 5,
        });

        let events = RECORDED_EVENTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        assert_eq!(
            events,
            vec![
                (1, -1, 0, 7, 2),
                (1, 1, 2, 8, 3),
                (1, 2, 3, 9, 3),
                (2, -1, -1, 10, 4),
            ]
        );
    }
}
