// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! C-ABI bridge for the `macdns_agent` policy and orchestration crate.
//!
//! Exports the stateless evaluator of the App's pure Agent decisions
//! (`dns_agent_eval_json`, answers released with `dns_agent_free_json`), the
//! platform HTTP transport hook
//! (`dns_agent_set_http_transport_callback`), and the persistent in-process
//! agent runtime (`dns_agent_create` / `dns_agent_destroy` /
//! `dns_agent_command_json`). Every export catches panics and returns a
//! sentinel so unwinding never crosses the C boundary.

use crate::http_transport_ffi::{
    DynamicFfiKeygenHttpTransport, FfiCaptiveHttpTransport, FfiUpdateHttpTransport,
    PlatformHttpTransportCallback,
};
use crate::lmdb::DomainName;
use macdns_agent::abi::{MAX_DOC_BYTES, MAX_DOC_DEPTH, MAX_META_BYTES, MAX_META_DEPTH};
use macdns_agent::blocklist_ops::{
    BlocklistSettings, BlocklistSettingsMutation, BlocklistSettingsStore,
    StateFileBlocklistSettingsStore,
};
use macdns_agent::captive_orch::{
    format_detector_polling_notice, format_detector_transition_notice,
};
use macdns_agent::engine::{AgentEngine, AgentEngineConfig, DEFAULT_RESOLVER_PORT};
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::network_state::NetworkValues;
use macdns_agent::proxy_control::ProxyControlDropReply;
use macdns_agent::traits::{
    AgentPlatformHost, AgentResolverBackend, AllowlistListError, AllowlistResolverBackend,
    BlocklistResolverBackend, CaptiveDetectorBackend, CaptivePortalStatus, CaptiveRecheckTrigger,
    DarwinNotificationKind, EphemeralRoute, NetworkProfileSnapshot, ProxyControlStateReport,
    ResolverLifecycleState, ResolverOptions, SessionBlocklistApplyResult,
    SessionBlocklistUpdateResult, SystemAgentClock,
};
#[cfg(any(test, feature = "test-hooks"))]
use macdns_agent::traits::{BoxFuture, LicenseAdmission};
use macdns_agent::update_checker::{UpdateInfo, APPCAST_FEED_URL};
use macdns_captive::connectivity::{
    CaptiveConnectivityPolicy, CaptiveHttpProbeEvidence, DirectDoHProbeEvidence,
    NetworkDnsProbeEvidence, ResolverProbeAvailability,
};
use macdns_captive::detector::{
    CaptiveDetectorEvent, CaptiveDetectorHandle, CaptiveEventSink, CaptivePortalConfig,
    CaptiveProbeRuntime,
};
#[cfg(test)]
use macdns_captive::http_probe::ReqwestHttpProbeClient;
use macdns_captive::http_probe::{TransportHttpProbeClient, DEFAULT_APPLE_PROBE_URL};
use macdns_config::blocklist::LastUpdatedPolicy;
use macdns_config::json_codec::{self, ParseError, RawJsonValue};
use macdns_license::budget as license_budget;
use macdns_license::client::KeygenHttpTransport;
use macdns_license::manager::{
    system_wall_clock_secs, LicenseEngineConfig, LicenseManager as RustLicenseManager,
};
use macdns_license::models::LicenseStatus;
use macdns_license::retry::LicenseRetryPolicy as RustLicenseRetryPolicy;
use macdns_license::verifier as license_verifier;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_void, CString};
use std::future::Future;
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::pin::Pin;
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

/// Upper bound for a serialized JSON reply envelope returned by the host callback.
const MAX_HOST_REPLY_BYTES: usize = 16 * 1024 * 1024;

/// Rust-owned sink invoked synchronously by [`AgentHostCallback`] before returning.
pub type AgentHostReplySink =
    extern "C" fn(reply_ctx: *mut c_void, data_ptr: *const u8, data_len: usize);

/// Non-capturing C callback executing one synchronous platform host operation
/// for `handle_id` and delivering a JSON reply through `reply_sink`.
pub type AgentHostCallback = extern "C" fn(
    handle_id: u64,
    req_ptr: *const u8,
    req_len: usize,
    reply_ctx: *mut c_void,
    reply_sink: AgentHostReplySink,
);

/// Persistent lightweight Tokio runtime dedicated to agent orchestration.
/// Independent of `dns_init_in_process`/`dns_shutdown` so update checks and stopped-state
/// blocklist/allowlist operations work across resolver restarts.
static AGENT_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static AGENT_HTTP_TRANSPORT_CALLBACK: Mutex<Option<PlatformHttpTransportCallback>> =
    Mutex::new(None);
static AGENT_HOST_CALLBACK: Mutex<Option<AgentHostCallback>> = Mutex::new(None);
static NEXT_AGENT_HANDLE: AtomicU64 = AtomicU64::new(1);
static AGENT_HANDLES: OnceLock<Mutex<HashMap<u64, Arc<AgentFfiHandle>>>> = OnceLock::new();

pub(crate) fn agent_runtime() -> &'static tokio::runtime::Runtime {
    AGENT_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("macdns-agent")
            .build()
            .expect("failed to build macdns-agent tokio runtime")
    })
}

fn agent_handles() -> &'static Mutex<HashMap<u64, Arc<AgentFfiHandle>>> {
    AGENT_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn current_http_transport_callback() -> Option<PlatformHttpTransportCallback> {
    *AGENT_HTTP_TRANSPORT_CALLBACK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn current_host_callback() -> Option<AgentHostCallback> {
    *AGENT_HOST_CALLBACK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

struct HostReplySlot {
    bytes: Option<Vec<u8>>,
}

extern "C" fn host_reply_sink_trampoline(
    reply_ctx: *mut c_void,
    data_ptr: *const u8,
    data_len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if reply_ctx.is_null()
            || data_ptr.is_null()
            || data_len == 0
            || data_len > MAX_HOST_REPLY_BYTES
        {
            return;
        }
        // SAFETY: `reply_ctx` points to a stack-owned `HostReplySlot` alive for
        // the synchronous duration of `AgentHostCallback`, and `data_ptr` is
        // valid for reads of `data_len` bytes during this call.
        let slot = unsafe { &mut *(reply_ctx as *mut HostReplySlot) };
        if slot.bytes.is_some() {
            return;
        }
        let slice = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
        slot.bytes = Some(slice.to_vec());
    }));
}

struct FfiAgentPlatformHost {
    handle_id: u64,
    current_version: String,
}

impl FfiAgentPlatformHost {
    fn new(handle_id: u64, current_version: String) -> Self {
        Self {
            handle_id,
            current_version,
        }
    }

    /// Runs one host operation. `None` when no host callback is registered or
    /// the host broke the contract by answering nothing or invalid JSON.
    fn call_host(&self, request: Value) -> Option<Value> {
        let cb = current_host_callback()?;
        let op = request["op"].as_str().unwrap_or_default().to_owned();
        let req_bytes = serde_json::to_vec(&request).ok()?;
        let mut slot = HostReplySlot { bytes: None };
        let reply_ctx = (&mut slot as *mut HostReplySlot).cast::<c_void>();
        cb(
            self.handle_id,
            req_bytes.as_ptr(),
            req_bytes.len(),
            reply_ctx,
            host_reply_sink_trampoline,
        );
        let Some(raw) = slot.bytes else {
            log::error!("agent host op {op} gave no reply");
            return None;
        };
        match serde_json::from_slice(&raw) {
            Ok(reply) => Some(reply),
            Err(error) => {
                log::error!("agent host op {op} replied with invalid JSON: {error}");
                None
            }
        }
    }
}

// Host reply parsing. Each reply key has one name and one JSON type. A missing
// or wrong-typed key is a contract violation: it is logged with the op and the
// key, and the field takes the safe default the engine already handles.

fn reply_bool(op: &str, reply: &Value, key: &str) -> Option<bool> {
    match reply.get(key) {
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => {
            log::error!("agent host op {op} reply key {key} is not a boolean");
            None
        }
        None => {
            log::error!("agent host op {op} reply is missing key {key}");
            None
        }
    }
}

/// A string or `null`. The outer `None` marks a contract violation.
fn reply_optional_string(op: &str, reply: &Value, key: &str) -> Option<Option<String>> {
    match reply.get(key) {
        Some(Value::String(value)) => Some(Some(value.clone())),
        Some(Value::Null) => Some(None),
        Some(_) => {
            log::error!("agent host op {op} reply key {key} is not a string or null");
            None
        }
        None => {
            log::error!("agent host op {op} reply is missing key {key}");
            None
        }
    }
}

fn reply_string(op: &str, reply: &Value, key: &str) -> Option<String> {
    match reply.get(key) {
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            log::error!("agent host op {op} reply key {key} is not a string");
            None
        }
        None => {
            log::error!("agent host op {op} reply is missing key {key}");
            None
        }
    }
}

fn parse_ensure_directories_reply(reply: &Value) -> Result<(), String> {
    const OP: &str = "ensure_directories_exist";
    if reply_bool(OP, reply, "ok") != Some(false) {
        return Ok(());
    }
    Err(reply_string(OP, reply, "error").unwrap_or_else(|| format!("{OP} failed")))
}

fn parse_started_reply(reply: &Value) -> bool {
    reply_bool("start_network_monitor", reply, "started").unwrap_or(false)
}

fn parse_proxy_control_state_report(reply: &Value) -> ProxyControlStateReport {
    const OP: &str = "proxy_control_state_report";
    ProxyControlStateReport {
        interception_state: reply_optional_string(OP, reply, "interception_state").flatten(),
        interception_reason: reply_optional_string(OP, reply, "interception_reason").flatten(),
        provider_version: reply_optional_string(OP, reply, "provider_version").flatten(),
    }
}

/// Each requested key the store holds maps to its dictionary, with `CFData`
/// as `{"$data": "<base64>"}`. A key the store does not hold is absent.
fn parse_network_values_reply(reply: &Value) -> NetworkValues {
    const OP: &str = "copy_network_values";
    let mut values = NetworkValues::default();
    let entries = match reply.get("values") {
        Some(Value::Object(entries)) => entries,
        Some(_) => {
            log::error!("agent host op {OP} reply key values is not an object");
            return values;
        }
        None => {
            log::error!("agent host op {OP} reply is missing key values");
            return values;
        }
    };
    for (key, entry) in entries {
        match entry {
            Value::Object(dictionary) => values.insert(key.clone(), dictionary.clone()),
            _ => log::error!("agent host op {OP} reply value of {key} is not a dictionary"),
        }
    }
    values
}

impl AgentPlatformHost for FfiAgentPlatformHost {
    fn ensure_directories_exist(&self) -> Result<(), String> {
        self.call_host(json!({ "op": "ensure_directories_exist" }))
            .map_or(Ok(()), |reply| parse_ensure_directories_reply(&reply))
    }

    fn start_network_monitor(&self, lifecycle_generation: u64) -> bool {
        self.call_host(json!({
            "op": "start_network_monitor",
            "lifecycle_generation": lifecycle_generation,
        }))
        .is_some_and(|reply| parse_started_reply(&reply))
    }

    fn stop_network_monitor(&self) {
        let _ = self.call_host(json!({ "op": "stop_network_monitor" }));
    }

    fn start_wake_monitor(&self, lifecycle_generation: u64) {
        let _ = self.call_host(json!({
            "op": "start_wake_monitor",
            "lifecycle_generation": lifecycle_generation,
        }));
    }

    fn stop_wake_monitor(&self) {
        let _ = self.call_host(json!({ "op": "stop_wake_monitor" }));
    }

    fn proxy_control_ensure_session(&self) {
        let _ = self.call_host(json!({ "op": "proxy_control_ensure_session" }));
    }

    fn proxy_control_disconnect(&self) {
        let _ = self.call_host(json!({ "op": "proxy_control_disconnect" }));
    }

    fn proxy_control_state_report(&self, timeout_ms: u64) -> ProxyControlStateReport {
        self.call_host(json!({
            "op": "proxy_control_state_report",
            "timeout_ms": timeout_ms,
        }))
        .map(|reply| parse_proxy_control_state_report(&reply))
        .unwrap_or_default()
    }

    fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
        let kind_str = match kind {
            DarwinNotificationKind::ProxyEnable => "proxy_enable",
            DarwinNotificationKind::ProxyDisable => "proxy_disable",
            DarwinNotificationKind::BypassEnable => "bypass_enable",
            DarwinNotificationKind::BypassDisable => "bypass_disable",
            DarwinNotificationKind::CaptivePortalDetected => "captive_portal_detected",
            DarwinNotificationKind::CaptivePortalResolved => "captive_portal_resolved",
            DarwinNotificationKind::LicenseStatusChanged => "license_status_changed",
            DarwinNotificationKind::UpdateAvailable => "update_available",
            DarwinNotificationKind::ProxyControlOutageChanged => "proxy_control_outage_changed",
        };
        let _ = self.call_host(json!({
            "op": "post_darwin_notification",
            "kind": kind_str,
        }));
    }

    fn copy_network_values(&self, keys: &[String]) -> NetworkValues {
        self.call_host(json!({ "op": "copy_network_values", "keys": keys }))
            .map(|reply| parse_network_values_reply(&reply))
            .unwrap_or_default()
    }

    fn interface_index(&self, name: &str) -> u32 {
        let Ok(name) = CString::new(name) else {
            return 0;
        };
        // SAFETY: `name` is a NUL-terminated string alive for the call.
        unsafe { libc::if_nametoindex(name.as_ptr()) }
    }

    fn emit_notice(&self, message: &str) {
        crate::log_hooks::emit_notice("macdns_agent", message);
    }

    fn current_bundle_version(&self) -> String {
        self.current_version.clone()
    }
}

/// In-memory license verdict installed by the `test_license_allowed` handle
/// config key, so hermetic tests start services without Keygen.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) struct InMemoryLicenseAdmission {
    allowed: bool,
    services_running: AtomicBool,
}

#[cfg(any(test, feature = "test-hooks"))]
impl InMemoryLicenseAdmission {
    pub(crate) fn new(allowed: bool) -> Self {
        Self {
            allowed,
            services_running: AtomicBool::new(false),
        }
    }

    /// Whether the engine last asked for periodic validation to run.
    #[cfg(test)]
    pub(crate) fn services_running(&self) -> bool {
        self.services_running.load(Ordering::SeqCst)
    }

    fn info_json(&self) -> String {
        let (status, description) = if self.allowed {
            ("valid", "Licensed")
        } else {
            ("expired", "License expired")
        };
        json!({
            "status": status,
            "statusDescription": description,
            "isServiceAllowed": self.allowed,
        })
        .to_string()
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl LicenseAdmission for InMemoryLicenseAdmission {
    fn initialize(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn cached_service_allowed(&self) -> bool {
        self.allowed
    }

    fn ensure_valid(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.allowed })
    }

    fn set_services_running(&self, running: bool) {
        self.services_running.store(running, Ordering::SeqCst);
    }

    fn reconcile_after_wake(&self) {}

    fn info_json(&self) -> BoxFuture<'_, String> {
        Box::pin(async move { InMemoryLicenseAdmission::info_json(self) })
    }

    fn validate_json(&self) -> BoxFuture<'_, String> {
        Box::pin(async move { InMemoryLicenseAdmission::info_json(self) })
    }

    fn activate_json<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, String> {
        Box::pin(async {
            json!({ "type": "error", "message": "License activation failed" }).to_string()
        })
    }

    fn shutdown(&self) {}
}

fn allocate_agent_handle() -> u64 {
    loop {
        let id = NEXT_AGENT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// In-process resolver backend calling `macdns-resolver`'s internal Rust
/// functions directly (never through `extern "C"` FFI exports).
pub(crate) struct ResolverBackendImpl {
    default_state_file: String,
    default_blocklists_dir: String,
    resolver_cache_file: Option<String>,
    query_history_db: Option<String>,
}

impl ResolverBackendImpl {
    pub(crate) fn new(
        default_state_file: String,
        default_blocklists_dir: String,
        resolver_cache_file: Option<String>,
        query_history_db: Option<String>,
    ) -> Self {
        Self {
            default_state_file,
            default_blocklists_dir,
            resolver_cache_file: resolver_cache_file.filter(|s| !s.is_empty()),
            query_history_db: query_history_db.filter(|s| !s.is_empty()),
        }
    }
}

impl BlocklistResolverBackend for ResolverBackendImpl {
    fn is_running(&self) -> bool {
        crate::is_ready_in_process()
    }

    fn lifecycle_state(&self) -> ResolverLifecycleState {
        match crate::lifecycle_snapshot() {
            crate::SessionLifecycleSnapshot::Stopped => ResolverLifecycleState::Stopped,
            crate::SessionLifecycleSnapshot::Initializing(_)
            | crate::SessionLifecycleSnapshot::Serving(_) => ResolverLifecycleState::Serving,
            crate::SessionLifecycleSnapshot::Draining(_) => ResolverLifecycleState::Draining,
        }
    }

    fn current_session_generation(&self) -> u64 {
        crate::current_session_generation_in_process()
    }

    fn configure_blocklist(
        &self,
        state_file: &str,
        blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult {
        let dir = blocklists_dir.unwrap_or(&self.default_blocklists_dir);
        match crate::blocklist_scheduler::configure_from_state(
            Path::new(state_file),
            Path::new(dir),
            expected_session,
        ) {
            crate::blocklist_scheduler::SessionBlocklistResult::Ok => {
                SessionBlocklistApplyResult::Applied
            }
            crate::blocklist_scheduler::SessionBlocklistResult::SessionRetired => {
                SessionBlocklistApplyResult::SessionRetired
            }
            crate::blocklist_scheduler::SessionBlocklistResult::Error(error) => {
                log::error!("agent blocklist configure_from_state failed: {error}");
                SessionBlocklistApplyResult::Failed
            }
        }
    }

    fn reload_blocklist(
        &self,
        state_file: Option<&str>,
        blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult {
        let state = state_file.unwrap_or(&self.default_state_file);
        let dir = blocklists_dir.unwrap_or(&self.default_blocklists_dir);
        match crate::blocklist_scheduler::reload_from_state(
            Path::new(state),
            Path::new(dir),
            expected_session,
        ) {
            crate::blocklist_scheduler::SessionBlocklistResult::Ok => {
                SessionBlocklistApplyResult::Applied
            }
            crate::blocklist_scheduler::SessionBlocklistResult::SessionRetired => {
                SessionBlocklistApplyResult::SessionRetired
            }
            crate::blocklist_scheduler::SessionBlocklistResult::Error(error) => {
                log::error!("agent blocklist reload_from_state failed: {error}");
                SessionBlocklistApplyResult::Failed
            }
        }
    }

    fn force_blocklist_update(&self, expected_session: u64) -> SessionBlocklistUpdateResult {
        match crate::blocklist_scheduler::force_update_for_session(expected_session) {
            Ok(crate::blocklist_scheduler::ForcedRefresh::Refreshed { changed: true }) => {
                SessionBlocklistUpdateResult::Changed
            }
            Ok(crate::blocklist_scheduler::ForcedRefresh::Refreshed { changed: false }) => {
                SessionBlocklistUpdateResult::Unchanged
            }
            Ok(crate::blocklist_scheduler::ForcedRefresh::LoadedStale) => {
                SessionBlocklistUpdateResult::LoadedStale
            }
            Ok(crate::blocklist_scheduler::ForcedRefresh::SessionRetired) => {
                SessionBlocklistUpdateResult::SessionRetired
            }
            Err(error) => {
                log::error!("agent blocklist force_update_for_session failed: {error}");
                SessionBlocklistUpdateResult::Failed
            }
        }
    }

    fn core_admission_session(&self, session: u64) -> Option<u64> {
        Some(session)
    }

    fn is_session_admitted(&self, expected_session: u64) -> bool {
        crate::session_admission(expected_session).is_some()
    }
}

impl AllowlistResolverBackend for ResolverBackendImpl {
    fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
        let db = match crate::blocklist::get_or_open_allowlist() {
            Ok(Some(db)) => db,
            Ok(None) => {
                log::warn!("agent allowlist list: path not configured");
                return Err(AllowlistListError::Backend(
                    "allowlist path not configured".to_string(),
                ));
            }
            Err(error) => {
                log::error!("agent allowlist list: {error}");
                return Err(AllowlistListError::Backend(error));
            }
        };
        db.list_domains().map_err(|error| {
            log::error!("agent allowlist list: {error}");
            AllowlistListError::Backend(error.to_string())
        })
    }

    fn replace_allowed_domains(&self, domains: &[String]) -> bool {
        let mut names = Vec::with_capacity(domains.len());
        for domain in domains {
            match DomainName::new(domain) {
                Ok(name) => names.push(name),
                Err(error) => {
                    log::warn!("agent allowlist replace: invalid domain {domain:?}: {error}");
                    return false;
                }
            }
        }
        match crate::blocklist::replace_allowlist_verified(&names) {
            Ok(()) => true,
            Err(error) => {
                log::error!("agent allowlist replace: {error}");
                false
            }
        }
    }

    fn sync_allowlist_from_state(&self, state_file: &str) -> bool {
        match crate::blocklist::sync_allowlist_from_state(Path::new(state_file)) {
            crate::blocklist::AllowlistSyncOutcome::Synced { .. } => true,
            crate::blocklist::AllowlistSyncOutcome::Refused(_) => false,
        }
    }
}

impl AgentResolverBackend for ResolverBackendImpl {
    fn start(&self, port: u16, options: &ResolverOptions) -> Result<(), String> {
        if !crate::dns_set_resolver_options_in_process(options) {
            return Err("resolver options rejected".to_owned());
        }
        if let Some(cache_path) = &self.resolver_cache_file {
            crate::dns_set_cache_path_in_process(Some(Path::new(cache_path)));
        }
        if crate::dns_init_in_process(port) {
            Ok(())
        } else {
            Err("dns_init returned 0".to_owned())
        }
    }

    fn stop(&self, force: bool, deadline_ms: Option<u64>) -> bool {
        let timeout_ms = deadline_ms.unwrap_or_else(crate::default_shutdown_deadline_ms);
        let raw = crate::dns_shutdown_with_timeout_in_process(force, timeout_ms);
        let stopped = self.is_stopped();
        let confirmed = (raw && stopped) || stopped;
        if !confirmed {
            log::error!(
                "resolver module still draining or running after shutdown request (state={:?})",
                self.lifecycle_state()
            );
        }
        confirmed
    }

    fn wait_until_stopped(&self, timeout_ms: u64) -> bool {
        if self.is_stopped() {
            return true;
        }
        let _ = crate::dns_wait_until_stopped_in_process(timeout_ms);
        self.is_stopped()
    }

    fn is_stopped(&self) -> bool {
        crate::lifecycle_snapshot() == crate::SessionLifecycleSnapshot::Stopped
    }

    fn can_apply_resolver_options(&self, options: &ResolverOptions) -> bool {
        crate::dns_can_apply_resolver_options_in_process(options)
    }

    fn update_resolver_options(&self, options: &ResolverOptions) -> bool {
        crate::dns_set_resolver_options_in_process(options)
    }

    fn apply_policy_snapshot(&self, snapshot: &[u8]) -> Result<(), String> {
        crate::dns_apply_policy_snapshot_in_process(snapshot)
    }

    fn disable_forwarding(&self) -> bool {
        crate::dns_disable_forwarding_in_process()
    }

    fn set_proxy_bypass_requested(&self, requested: bool) -> bool {
        crate::dns_set_proxy_bypass_requested_in_process(requested);
        true
    }

    fn start_blocklist_scheduler(&self, expected_session: u64) -> bool {
        crate::blocklist_scheduler::start_for_session(expected_session).is_ok()
    }

    fn configure_history(
        &self,
        enabled: bool,
        retention_days: u32,
        popular_count: u32,
        popular_days: u32,
    ) -> bool {
        if let Some(history_path) = &self.query_history_db {
            crate::dns_set_history_path_in_process(Path::new(history_path));
        }
        crate::dns_configure_history_in_process(
            enabled,
            retention_days,
            popular_count,
            popular_days,
        )
    }

    fn query_history(&self, query_json: &str) -> Result<String, String> {
        Ok(crate::dns_history_query_in_process(query_json))
    }

    fn clear_history(&self) -> bool {
        crate::dns_history_clear_in_process()
    }

    fn flush_cache(&self) -> bool {
        if let Some(cache_path) = &self.resolver_cache_file {
            crate::dns_set_cache_path_in_process(Some(Path::new(cache_path)));
        }
        crate::dns_flush_cache_in_process();
        true
    }

    fn start_maintenance_timer(&self) {
        crate::dns_start_maintenance_timer_in_process();
    }

    fn stop_maintenance_timer(&self) {
        crate::dns_stop_maintenance_timer_in_process();
    }

    fn set_allowlist_path(&self, path: &str) -> bool {
        crate::blocklist::set_allowlist_path(Path::new(path));
        true
    }

    fn apply_ephemeral_routes(&self, routes: &[EphemeralRoute]) -> bool {
        let records: Vec<crate::policy::EphemeralRouteRecord> = routes
            .iter()
            .filter_map(|route| {
                let forward_ip = route.servers.first()?.clone();
                Some(crate::policy::EphemeralRouteRecord {
                    domain: route.domain.clone(),
                    forward_ip,
                })
            })
            .collect();
        crate::dns_apply_ephemeral_routes_in_process(&records)
    }

    fn apply_network_snapshot(&self, profile: &NetworkProfileSnapshot) -> bool {
        crate::dns_apply_network_snapshot_in_process(Some(&network_snapshot_payload(profile)))
    }

    fn enable_forwarding(&self, servers: &[String]) -> bool {
        crate::dns_enable_forwarding_in_process(servers)
    }

    fn on_network_change(&self) {
        crate::dns_notify_network_change_in_process();
    }
}

/// The JSON `network_profile::NetworkSnapshot::from_json` reads.
fn network_snapshot_payload(profile: &NetworkProfileSnapshot) -> String {
    json!({
        "ipv4": profile.has_ipv4,
        "ipv6": profile.has_ipv6,
        "interface": profile.primary_interface.as_deref().unwrap_or(""),
        "interfaceIndex": profile.interface_index,
        "resolvers": profile.dns_servers,
    })
    .to_string()
}

/// Production captive probe runtime wired directly to `AgentPlatformHost`
/// and in-process resolver probes (no global `DHCP_SERVERS` round-trip).
struct AgentCaptiveProbeRuntime {
    host: Arc<dyn AgentPlatformHost>,
    http_probe_timeout: Duration,
    #[cfg(test)]
    http_client: Option<ReqwestHttpProbeClient>,
    #[cfg(test)]
    test_http_client: Option<ReqwestHttpProbeClient>,
}

impl AgentCaptiveProbeRuntime {
    fn new(host: Arc<dyn AgentPlatformHost>, http_probe_timeout: Duration) -> Self {
        #[cfg(test)]
        let http_client = match ReqwestHttpProbeClient::new(http_probe_timeout) {
            Ok(client) => Some(client),
            Err(error) => {
                log::error!("agent captive HTTP probe client init failed: {error}");
                None
            }
        };
        #[cfg(test)]
        let test_http_client = match ReqwestHttpProbeClient::new(http_probe_timeout) {
            Ok(client) => Some(client.with_debug_file(false)),
            Err(error) => {
                log::error!("agent captive test HTTP probe client init failed: {error}");
                None
            }
        };
        Self {
            host,
            http_probe_timeout,
            #[cfg(test)]
            http_client,
            #[cfg(test)]
            test_http_client,
        }
    }
}

impl CaptiveProbeRuntime for AgentCaptiveProbeRuntime {
    fn probe_http(&self) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>> {
        Box::pin(async move {
            #[cfg(test)]
            {
                if let Some(override_url) = crate::captive_ffi::current_test_probe_url() {
                    let Some(client) = self.test_http_client.as_ref() else {
                        return CaptiveHttpProbeEvidence::Error;
                    };
                    return client.probe_url(&override_url).await;
                }
            }
            let platform_cb = current_http_transport_callback();
            if let Some(cb) = platform_cb {
                let client = TransportHttpProbeClient::new(
                    Arc::new(FfiCaptiveHttpTransport::new(cb)),
                    self.http_probe_timeout,
                );
                return client.probe_url(DEFAULT_APPLE_PROBE_URL).await;
            }
            #[cfg(test)]
            if let Some(client) = self.http_client.as_ref() {
                return client.probe_url(DEFAULT_APPLE_PROBE_URL).await;
            }
            log::error!(
                "captive HTTP probe failed: no platform HTTP transport callback registered"
            );
            CaptiveHttpProbeEvidence::Error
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
                        log::error!("agent captive direct DoH probe task failed: {error}");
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
                    let host = Arc::clone(&self.host);
                    let servers =
                        match tokio::task::spawn_blocking(move || host.dhcp_dns_servers()).await {
                            Ok(servers) => servers,
                            Err(error) => {
                                log::error!("agent captive DHCP server fetch failed: {error}");
                                Vec::new()
                            }
                        };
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
                                log::error!("agent captive network DNS probe task failed: {error}");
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

/// Direct in-process event sink connecting `CaptiveDetectorHandle` to
/// `AgentEngine` without a Swift bounce.
pub(crate) struct AgentCaptiveEventSink {
    engine: Weak<AgentEngine>,
    detector: Weak<OnceLock<CaptiveDetectorHandle>>,
    delivery_lock: Arc<Mutex<()>>,
}

impl CaptiveEventSink for AgentCaptiveEventSink {
    fn emit(&self, event: CaptiveDetectorEvent) {
        let _delivery = self.delivery_lock.lock().unwrap_or_else(|p| p.into_inner());
        let (Some(engine), Some(detector_cell)) = (self.engine.upgrade(), self.detector.upgrade())
        else {
            return;
        };
        let Some(detector) = detector_cell.get() else {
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
                if detector.current_probe_generation() != probe_generation {
                    return;
                }
                let notice = format_detector_transition_notice(
                    old_outcome,
                    new_outcome,
                    probe_generation,
                    &diagnostics,
                );
                crate::log_hooks::emit_notice("macdns_captive", &notice);
                if diagnostics.announcing_polling {
                    let poll_notice =
                        format_detector_polling_notice(diagnostics.polling_interval_secs);
                    crate::log_hooks::emit_notice("macdns_captive", &poll_notice);
                }
                engine.on_captive_outcome_confirmed(old_outcome, new_outcome, lifecycle_generation);
            }
            CaptiveDetectorEvent::ResolverPreparationRequested {
                probe_generation,
                lifecycle_generation,
            } => {
                if detector.current_probe_generation() != probe_generation {
                    return;
                }
                engine.on_captive_resolver_prep_requested(probe_generation, lifecycle_generation);
            }
        }
    }
}

/// Production [`CaptiveDetectorBackend`] backed by a live
/// `macdns_captive::detector::CaptiveDetectorHandle`.
pub(crate) struct LiveCaptiveDetector {
    detector: Arc<OnceLock<CaptiveDetectorHandle>>,
    delivery_lock: Arc<Mutex<()>>,
}

impl CaptiveDetectorBackend for LiveCaptiveDetector {
    fn invalidate_for_network_transition(&self) {
        let _delivery = self.delivery_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(d) = self.detector.get() {
            d.invalidate_for_network_transition();
        }
    }

    fn supersede_pending_callbacks(&self) {
        let _delivery = self.delivery_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(d) = self.detector.get() {
            d.supersede_pending_probes();
        }
    }

    fn get_current_status(&self) -> CaptivePortalStatus {
        self.detector
            .get()
            .map(CaptiveDetectorHandle::get_current_status)
            .unwrap_or(CaptivePortalStatus::Unknown)
    }

    fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64) {
        let _delivery = self.delivery_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(d) = self.detector.get() {
            d.force_recheck(trigger, lifecycle_generation);
        }
    }

    fn schedule_retry_after_resolver_prep_failure(
        &self,
        lifecycle_generation: u64,
        failure_count: i32,
        max_failures: i32,
    ) {
        let _delivery = self.delivery_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(d) = self.detector.get() {
            d.schedule_retry_after_resolver_prep_failure(
                lifecycle_generation,
                failure_count,
                max_failures,
            );
        }
    }
}

impl Drop for LiveCaptiveDetector {
    fn drop(&mut self) {
        if let Some(d) = self.detector.get() {
            d.shutdown();
        }
    }
}

/// Constructs the production [`LiveCaptiveDetector`] and [`AgentCaptiveEventSink`]
/// backed by `probe_runtime` and wired to `engine`.
fn build_live_captive_detector_with_runtime(
    engine: &Arc<AgentEngine>,
    captive_cfg: CaptivePortalConfig,
    probe_runtime: Arc<dyn CaptiveProbeRuntime>,
) -> (
    Arc<LiveCaptiveDetector>,
    Arc<OnceLock<CaptiveDetectorHandle>>,
    Arc<AgentCaptiveEventSink>,
) {
    let detector_cell = Arc::new(OnceLock::new());
    let delivery_lock = Arc::new(Mutex::new(()));
    let sink = Arc::new(AgentCaptiveEventSink {
        engine: Arc::downgrade(engine),
        detector: Arc::downgrade(&detector_cell),
        delivery_lock: Arc::clone(&delivery_lock),
    });
    let detector_handle = CaptiveDetectorHandle::spawn(
        crate::captive_ffi::captive_runtime().handle(),
        captive_cfg,
        probe_runtime,
        Arc::clone(&sink) as Arc<dyn CaptiveEventSink>,
    );
    let _ = detector_cell.set(detector_handle);
    let detector_backend = Arc::new(LiveCaptiveDetector {
        detector: Arc::clone(&detector_cell),
        delivery_lock,
    });
    (detector_backend, detector_cell, sink)
}

/// Constructs the production [`LiveCaptiveDetector`], [`AgentCaptiveProbeRuntime`],
/// and [`AgentCaptiveEventSink`] wired to `engine` and `host`.
pub(crate) fn build_live_captive_detector(
    engine: &Arc<AgentEngine>,
    host: Arc<dyn AgentPlatformHost>,
    captive_cfg: CaptivePortalConfig,
) -> Arc<LiveCaptiveDetector> {
    let probe_runtime = Arc::new(AgentCaptiveProbeRuntime::new(
        host,
        captive_cfg.http_probe_timeout,
    ));
    let (detector_backend, _, _) =
        build_live_captive_detector_with_runtime(engine, captive_cfg, probe_runtime);
    detector_backend
}

/// Wraps `StateFileBlocklistSettingsStore` so session-bound mutations run under
/// `blocklist_scheduler::run_admitted_state_mutation` (`state.json.lock` ->
/// `commit_guard` -> `still_admitted_locked`), matching `dns_config_store_json`.
struct ResolverStateFileBlocklistSettingsStore {
    state_file: PathBuf,
    inner: StateFileBlocklistSettingsStore,
}

impl ResolverStateFileBlocklistSettingsStore {
    fn new(state_file: PathBuf, projection_file: PathBuf, blocklists_dir: String) -> Self {
        let inner = StateFileBlocklistSettingsStore::new(
            state_file.clone(),
            projection_file,
            blocklists_dir,
            Arc::new(SystemAgentClock),
        );
        Self { state_file, inner }
    }
}

impl BlocklistSettingsStore for ResolverStateFileBlocklistSettingsStore {
    fn state_file_path(&self) -> &str {
        self.inner.state_file_path()
    }

    fn settings(&self) -> BlocklistSettings {
        self.inner.settings()
    }

    fn bootstrap_settings(&self) -> bool {
        self.inner.bootstrap_settings()
    }

    fn mutate(
        &self,
        expected_session: Option<u64>,
        last_updated_policy: LastUpdatedPolicy,
        transform: &dyn Fn(&BlocklistSettings) -> Option<BlocklistSettings>,
    ) -> BlocklistSettingsMutation {
        match expected_session {
            Some(session) => {
                match crate::blocklist_scheduler::run_admitted_state_mutation(
                    &self.state_file,
                    session,
                    || self.inner.mutate(None, last_updated_policy, transform),
                ) {
                    crate::blocklist_scheduler::AdmittedMutation::Ran(outcome) => outcome,
                    crate::blocklist_scheduler::AdmittedMutation::SessionRetired => {
                        BlocklistSettingsMutation::SessionRetired
                    }
                    crate::blocklist_scheduler::AdmittedMutation::LockFailed(reason) => {
                        log::error!(
                            "Blocklist settings transaction refused: state lock failed: {reason}"
                        );
                        BlocklistSettingsMutation::NotWritten
                    }
                }
            }
            None => self.inner.mutate(None, last_updated_policy, transform),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AgentHandleConfig {
    #[serde(default)]
    state_file: String,
    #[serde(default)]
    projection_file: String,
    #[serde(default)]
    blocklists_dir: String,
    #[serde(default)]
    allowlist_db: Option<String>,
    #[serde(default)]
    resolver_cache_file: Option<String>,
    #[serde(default)]
    query_history_db: Option<String>,
    #[serde(default)]
    resolver_port: Option<u16>,
    #[serde(default)]
    maintenance_enabled: bool,
    #[serde(default)]
    update_checker_enabled: bool,
    #[serde(default)]
    arm_network_ready_timeout_fallback: bool,
    #[serde(default)]
    network_ready_initially_open: bool,
    #[serde(default)]
    license_file: Option<String>,
    #[serde(default)]
    keygen_trial_token: Option<String>,
    #[serde(default)]
    license_request_timeout_secs: Option<f64>,
    #[serde(default)]
    license_validation_wait_timeout_secs: Option<f64>,
    #[serde(default)]
    feed_url: Option<String>,
    #[serde(default)]
    current_version: Option<String>,
    /// Hermetic tests only: installs [`InMemoryLicenseAdmission`] with this
    /// verdict instead of the Keygen license manager.
    #[cfg(any(test, feature = "test-hooks"))]
    #[serde(default)]
    test_license_allowed: Option<bool>,
}

struct AgentFfiHandle {
    engine: Option<Arc<AgentEngine>>,
}

impl AgentFfiHandle {
    fn from_config(handle_id: u64, config: AgentHandleConfig) -> Self {
        if config.state_file.is_empty() || config.blocklists_dir.is_empty() {
            return Self { engine: None };
        }
        let current_version = config
            .current_version
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "0.0.0".to_owned());
        let resolver = Arc::new(ResolverBackendImpl::new(
            config.state_file.clone(),
            config.blocklists_dir.clone(),
            config.resolver_cache_file.clone(),
            config.query_history_db.clone(),
        ));
        let projection = if config.projection_file.is_empty() {
            Path::new(&config.state_file)
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("blocklist_settings.json")
        } else {
            PathBuf::from(&config.projection_file)
        };
        let store = Arc::new(ResolverStateFileBlocklistSettingsStore::new(
            PathBuf::from(&config.state_file),
            projection.clone(),
            config.blocklists_dir.clone(),
        ));
        let mut engine_cfg = AgentEngineConfig::new(
            PathBuf::from(&config.state_file),
            projection,
            config.blocklists_dir.clone(),
        );
        engine_cfg.allowlist_db_path = config.allowlist_db.filter(|s| !s.is_empty());
        engine_cfg.resolver_port = config.resolver_port.unwrap_or(DEFAULT_RESOLVER_PORT);
        engine_cfg.maintenance_enabled = config.maintenance_enabled;
        engine_cfg.update_checker_enabled = config.update_checker_enabled;
        engine_cfg.arm_network_ready_timeout_fallback = config.arm_network_ready_timeout_fallback;
        engine_cfg.appcast_feed_url = config
            .feed_url
            .unwrap_or_else(|| APPCAST_FEED_URL.to_owned());

        let gate = if config.network_ready_initially_open {
            NetworkReadyGate::already_ready()
        } else {
            NetworkReadyGate::new()
        };
        let host = Arc::new(FfiAgentPlatformHost::new(handle_id, current_version));
        let engine = Arc::new(
            AgentEngine::new(
                engine_cfg,
                Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
                Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
                Arc::new(SystemAgentClock),
                gate,
                Arc::new(FfiUpdateHttpTransport::new(current_http_transport_callback)),
                Some(agent_runtime().handle().clone()),
            )
            .with_blocklist_store(store as Arc<dyn BlocklistSettingsStore>),
        );
        engine.start_captive_worker();
        let detector = build_live_captive_detector(&engine, host, CaptivePortalConfig::default());
        engine.set_captive_detector(detector);

        let license_file = config.license_file.as_deref().filter(|s| !s.is_empty());
        #[cfg(any(test, feature = "test-hooks"))]
        let license_file = match config.test_license_allowed {
            Some(allowed) => {
                engine.set_license_admission(Arc::new(InMemoryLicenseAdmission::new(allowed)));
                None
            }
            None => license_file,
        };
        if let Some(license_path) = license_file {
            let request_timeout_secs = config
                .license_request_timeout_secs
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(license_budget::PER_REQUEST_SECS);
            let validation_wait_timeout_secs = config
                .license_validation_wait_timeout_secs
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(license_budget::OPERATION_SECS);
            let retry_defaults = RustLicenseRetryPolicy::default();
            let lic_cfg = LicenseEngineConfig {
                license_path: license_path.to_owned(),
                account_id: license_verifier::ACCOUNT_ID.to_owned(),
                trial_policy_id: license_verifier::TRIAL_POLICY_ID.to_owned(),
                product_id: license_verifier::PRODUCT_ID.to_owned(),
                public_key_hex: license_verifier::ACCOUNT_PUBLIC_KEY_HEX.to_owned(),
                expected_host: license_verifier::EXPECTED_HOST.to_owned(),
                base_url_override: None,
                request_timeout_secs,
                trial_token: config.keygen_trial_token.clone(),
                retry_base_delay_secs: retry_defaults.base_delay_secs,
                retry_multiplier: retry_defaults.multiplier,
                retry_max_delay_secs: retry_defaults.max_delay_secs,
                retry_max_attempts: None,
                validation_wait_timeout_secs,
                machine_name: String::new(),
                username: String::new(),
                hostname: String::new(),
            };
            let license_transport: Arc<dyn KeygenHttpTransport> =
                Arc::new(DynamicFfiKeygenHttpTransport::new(
                    current_http_transport_callback,
                    None,
                    license_verifier::EXPECTED_HOST.to_owned(),
                ));
            let weak_engine = Arc::downgrade(&engine);
            let on_status_change: Arc<dyn Fn(LicenseStatus, bool) + Send + Sync> =
                Arc::new(move |_status, allowed| {
                    if let Some(engine) = weak_engine.upgrade() {
                        engine.handle_license_status_change(allowed);
                    }
                });
            let license_rt = crate::license_ffi::license_runtime();
            let _lic_guard = license_rt.enter();
            let manager = RustLicenseManager::from_config_with_platform_hooks(
                lic_cfg,
                Arc::new(system_wall_clock_secs),
                Arc::new(crate::license_ffi::native_monotonic_secs),
                crate::license_ffi::native_fingerprint_provider(),
                Some(on_status_change),
                None,
                license_transport,
                crate::license_ffi::native_host_metadata_provider(),
            );
            engine.set_license_manager_with_runtime(manager, license_rt.handle().clone());
        }

        Self {
            engine: Some(engine),
        }
    }

    fn engine(&self) -> Result<&Arc<AgentEngine>, (&'static str, String)> {
        self.engine.as_ref().ok_or_else(|| {
            (
                "invalid_argument",
                "handle was created without state_file and blocklists_dir".to_string(),
            )
        })
    }
}

fn error_envelope(code: &str, message: impl Into<String>) -> String {
    json!({
        "ok": false,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
    .to_string()
}

fn ok_envelope(data: Value) -> String {
    json!({ "ok": true, "data": data }).to_string()
}

fn parse_validated_json(
    name: &str,
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<RawJsonValue, (&'static str, String)> {
    if bytes.len() > max_bytes {
        return Err((
            "payload_too_large",
            format!("{name} exceeds {max_bytes} bytes"),
        ));
    }
    if bytes.contains(&0) {
        return Err((
            "invalid_argument",
            format!("{name} contains a raw 0x00 byte"),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        (
            "invalid_utf8",
            format!("{name} is not UTF-8 at byte {}", err.valid_up_to()),
        )
    })?;
    json_codec::parse(text, max_depth).map_err(|err| match err {
        ParseError::DepthExceeded { .. } => (
            "depth_exceeded",
            format!("{name} nests deeper than {max_depth} levels"),
        ),
        ParseError::Invalid { offset } => (
            "invalid_json",
            format!("{name} is not valid JSON at byte {offset}"),
        ),
    })
}

fn encode_update_info(info: Option<UpdateInfo>) -> Value {
    match info {
        Some(info) => json!({
            "found": true,
            "current_version": info.current_version,
            "latest_version": info.latest_version,
            "is_update_available": info.is_update_available,
        }),
        None => json!({
            "found": false,
            "current_version": null,
            "latest_version": null,
            "is_update_available": false,
        }),
    }
}

fn execute_agent_command(
    handle_id: u64,
    cmd_bytes: Option<&[u8]>,
    doc_bytes: Option<&[u8]>,
) -> String {
    let Some(cmd_bytes) = cmd_bytes else {
        return error_envelope("null_input", "cmd is required");
    };
    let cmd_raw = match parse_validated_json("cmd", cmd_bytes, MAX_META_BYTES, MAX_META_DEPTH) {
        Ok(val) => val,
        Err((code, msg)) => return error_envelope(code, msg),
    };
    let Some(cmd_obj) = cmd_raw.as_object() else {
        return error_envelope("invalid_argument", "cmd must be a JSON object");
    };
    let Some(op) = cmd_obj.get("op").and_then(RawJsonValue::as_str) else {
        return error_envelope("invalid_argument", "cmd.op must be a string");
    };

    let handle = if handle_id == 0 {
        None
    } else {
        agent_handles()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&handle_id)
            .cloned()
    };
    let Some(handle) = handle else {
        return error_envelope(
            "invalid_argument",
            format!("unknown agent handle {handle_id}"),
        );
    };

    if op == "engine_read_full_config" {
        return match handle.engine() {
            Ok(engine) => {
                let wire_json = engine.read_full_config_wire_json();
                let mut out = String::with_capacity(19 + wire_json.len());
                out.push_str(r#"{"ok":true,"data":"#);
                out.push_str(&wire_json);
                out.push('}');
                out
            }
            Err((code, msg)) => error_envelope(code, msg),
        };
    }

    match dispatch_command(&handle, op, cmd_obj, doc_bytes) {
        Ok(data) => ok_envelope(data),
        Err((code, msg)) => error_envelope(code, msg),
    }
}

fn opt_bool(
    obj: &json_codec::JsonObject,
    key: &str,
) -> Result<Option<bool>, (&'static str, String)> {
    match obj.get(key) {
        None | Some(RawJsonValue::Null) => Ok(None),
        Some(RawJsonValue::Bool(v)) => Ok(Some(*v)),
        Some(_) => Err((
            "invalid_argument",
            format!("cmd.{key} must be a boolean or null"),
        )),
    }
}

fn opt_u64(obj: &json_codec::JsonObject, key: &str) -> Result<Option<u64>, (&'static str, String)> {
    match obj.get(key) {
        None | Some(RawJsonValue::Null) => Ok(None),
        Some(RawJsonValue::Number(num)) => num.as_str().parse::<u64>().map(Some).map_err(|_| {
            (
                "invalid_argument",
                format!("cmd.{key} must be an unsigned integer or null"),
            )
        }),
        Some(_) => Err((
            "invalid_argument",
            format!("cmd.{key} must be an unsigned integer or null"),
        )),
    }
}

fn required_u64(obj: &json_codec::JsonObject, key: &str) -> Result<u64, (&'static str, String)> {
    opt_u64(obj, key)?.ok_or_else(|| ("invalid_argument", format!("cmd.{key} is required")))
}

fn dispatch_command(
    handle: &AgentFfiHandle,
    op: &str,
    cmd_obj: &json_codec::JsonObject,
    doc_bytes: Option<&[u8]>,
) -> Result<Value, (&'static str, String)> {
    match op {
        "update_get_cached" => {
            let engine = handle.engine()?;
            Ok(encode_update_info(engine.get_cached_update_info()))
        }
        "blocklist_get_settings" => {
            let settings = handle.engine()?.blocklist().get_settings();
            serde_json::to_value(&settings).map_err(|err| {
                (
                    "invalid_argument",
                    format!("failed to serialize blocklist settings: {err}"),
                )
            })
        }
        "blocklist_save_settings" => {
            let engine = handle.engine()?;
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for blocklist_save_settings".to_string(),
                )
            })?;
            let _ = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let settings: BlocklistSettings = serde_json::from_slice(doc).map_err(|err| {
                (
                    "invalid_argument",
                    format!("invalid blocklist settings doc: {err}"),
                )
            })?;
            let saved =
                agent_runtime().block_on(engine.blocklist().update_settings(settings, true));
            Ok(json!({ "saved": saved }))
        }
        "blocklist_force_update" => {
            let engine = handle.engine()?;
            let refreshed = agent_runtime().block_on(engine.blocklist().force_update());
            Ok(json!({ "refreshed": refreshed }))
        }
        "engine_initialize_launch" => {
            let engine = handle.engine()?;
            engine.initialize_launch();
            Ok(json!({ "initialized": true }))
        }
        "engine_launch" => {
            let engine = handle.engine()?;
            let restored = agent_runtime().block_on(engine.launch());
            Ok(json!({ "restored": restored }))
        }
        "engine_start_services" => {
            let engine = handle.engine()?;
            let skip_license_check = opt_bool(cmd_obj, "skip_license_check")?.unwrap_or(false);
            let expected_lifecycle_generation = opt_u64(cmd_obj, "expected_lifecycle_generation")?;
            let expected_stop_generation = opt_u64(cmd_obj, "expected_stop_generation")?;
            let keep_proxy_bypass = opt_bool(cmd_obj, "keep_proxy_bypass")?.unwrap_or(false);
            let started = engine.start_services(
                skip_license_check,
                expected_lifecycle_generation,
                expected_stop_generation,
                keep_proxy_bypass,
            );
            Ok(json!({ "started": started }))
        }
        "engine_stop_services" => {
            let engine = handle.engine()?;
            let force = opt_bool(cmd_obj, "force")?.unwrap_or(false);
            let preserve_approved_captive_bypass =
                opt_bool(cmd_obj, "preserve_approved_captive_bypass")?.unwrap_or(false);
            let deadline = opt_u64(cmd_obj, "deadline_ms")?
                .map(|ms| Instant::now() + Duration::from_millis(ms));
            let is_internal_start_rollback =
                opt_bool(cmd_obj, "is_internal_start_rollback")?.unwrap_or(false);
            let stopped = engine.stop_all_services(
                force,
                preserve_approved_captive_bypass,
                deadline,
                is_internal_start_rollback,
            );
            Ok(json!({ "stopped": stopped }))
        }
        "engine_shutdown_services" => {
            let engine = handle.engine()?;
            let budget_ms = opt_u64(cmd_obj, "termination_budget_ms")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.termination_budget_ms is required".to_string(),
                )
            })?;
            let stopped = AgentEngine::shutdown_services_bounded(
                Arc::clone(engine),
                Duration::from_millis(budget_ms),
            );
            Ok(json!({ "stopped": stopped }))
        }
        "engine_license_ensure_valid" => {
            let engine = handle.engine()?;
            Ok(json!({ "allowed": engine.license_ensure_valid() }))
        }
        "engine_license_get_info" => {
            let engine = handle.engine()?;
            Ok(json!({ "info_json": engine.license_get_info_json() }))
        }
        "engine_license_activate" => {
            let engine = handle.engine()?;
            let license_key = match cmd_obj.get("license_key") {
                Some(RawJsonValue::String(s)) => s.as_str(),
                _ => {
                    return Err((
                        "invalid_argument",
                        "cmd.license_key must be a string".to_string(),
                    ));
                }
            };
            Ok(json!({ "result_json": engine.license_activate_json(license_key) }))
        }
        "engine_license_validate" => {
            let engine = handle.engine()?;
            Ok(json!({ "info_json": engine.license_validate_json() }))
        }
        "engine_get_runtime_state" => {
            let engine = handle.engine()?;
            let wire_json = engine.get_runtime_state().to_wire_json().map_err(|err| {
                (
                    "invalid_argument",
                    format!("failed to serialize runtime state: {err}"),
                )
            })?;
            Ok(json!({ "wire_json": wire_json }))
        }
        "engine_get_full_config" => {
            let engine = handle.engine()?;
            let config_json = engine.get_full_config_json();
            Ok(json!({ "config_json": config_json }))
        }
        "engine_save_full_config" => {
            let engine = handle.engine()?;
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for engine_save_full_config".to_string(),
                )
            })?;
            let wire_json = engine.save_full_config(doc).to_wire_json().map_err(|err| {
                (
                    "invalid_argument",
                    format!("failed to serialize save_full_config response: {err}"),
                )
            })?;
            Ok(json!({ "wire_json": wire_json }))
        }
        "engine_flush_cache" => {
            let engine = handle.engine()?;
            let flushed = engine.flush_cache();
            Ok(json!({ "flushed": flushed }))
        }
        "engine_query_history" => {
            let engine = handle.engine()?;
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for engine_query_history".to_string(),
                )
            })?;
            let query_str = std::str::from_utf8(doc).map_err(|_| {
                (
                    "invalid_utf8",
                    "doc for engine_query_history must be UTF-8".to_string(),
                )
            })?;
            match engine.query_history(query_str) {
                Ok(result_json) => Ok(json!({ "result_json": result_json })),
                Err(_) => Ok(json!({ "result_json": null })),
            }
        }
        "engine_clear_history" => {
            let engine = handle.engine()?;
            let cleared = engine.clear_history();
            Ok(json!({ "cleared": cleared }))
        }
        #[cfg(any(test, feature = "test-hooks"))]
        "engine_network_ready_mark" => {
            let engine = handle.engine()?;
            let reason = match cmd_obj.get("reason") {
                None | Some(RawJsonValue::Null) => "host_gate_opened",
                Some(RawJsonValue::String(s)) => s.as_str(),
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.reason must be a string or null".to_string(),
                    ));
                }
            };
            let released = engine.network_ready_gate().mark_ready(reason, None);
            Ok(json!({ "released": released }))
        }
        "engine_network_keys_changed" => {
            let engine = handle.engine()?;
            let changed_keys = match cmd_obj.get("changed_keys") {
                Some(RawJsonValue::Array(items)) => items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<String>>>(),
                _ => None,
            }
            .ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.changed_keys must be an array of strings".to_string(),
                )
            })?;
            let callback_lifecycle_generation = opt_u64(cmd_obj, "callback_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.callback_lifecycle_generation is required".to_string(),
                    )
                })?;
            engine.network_keys_changed(&changed_keys, callback_lifecycle_generation);
            Ok(json!({ "ok": true }))
        }
        "engine_proxy_control_begin" => {
            let engine = handle.engine()?;
            if cmd_obj.get("retry_generation").is_none() {
                return Err((
                    "invalid_argument",
                    "cmd.retry_generation is required (null for a fresh connect)".to_string(),
                ));
            }
            let retry_generation = opt_u64(cmd_obj, "retry_generation")?;
            Ok(json!({ "generation": engine.proxy_control_begin(retry_generation) }))
        }
        "engine_proxy_control_is_current" => {
            let engine = handle.engine()?;
            let generation = required_u64(cmd_obj, "generation")?;
            Ok(json!({ "current": engine.proxy_control_is_current(generation) }))
        }
        "engine_proxy_control_session_installed" => {
            handle.engine()?.proxy_control_session_installed();
            Ok(json!({}))
        }
        "engine_proxy_control_dropped" => {
            let engine = handle.engine()?;
            let generation = required_u64(cmd_obj, "generation")?;
            let had_connection = opt_bool(cmd_obj, "had_connection")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.had_connection is required".to_string(),
                )
            })?;
            Ok(
                match engine.proxy_control_dropped(generation, had_connection) {
                    ProxyControlDropReply::Ignore => {
                        json!({ "action": "ignore", "retry_generation": null, "retry_delay_ms": null })
                    }
                    ProxyControlDropReply::Stop => {
                        json!({ "action": "stop", "retry_generation": null, "retry_delay_ms": null })
                    }
                    ProxyControlDropReply::Retry {
                        generation,
                        delay_ms,
                    } => json!({
                        "action": "retry",
                        "retry_generation": generation,
                        "retry_delay_ms": delay_ms,
                    }),
                },
            )
        }
        "engine_system_did_wake" => {
            let engine = handle.engine()?;
            let callback_lifecycle_generation = opt_u64(cmd_obj, "callback_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.callback_lifecycle_generation is required".to_string(),
                    )
                })?;
            engine.system_did_wake(callback_lifecycle_generation);
            Ok(json!({ "ok": true }))
        }
        "engine_get_captive_status" => {
            let engine = handle.engine()?;
            let status = engine.get_captive_status();
            Ok(json!({ "status": status }))
        }
        "engine_approve_captive_bypass" => {
            let engine = handle.engine()?;
            let approved = engine.approve_captive_bypass();
            Ok(json!({ "approved": approved }))
        }
        _ => Err(("unknown_op", "cmd.op names no agent command".to_string())),
    }
}

/// Evaluates one pure Agent decision for the App (`macdns_agent::eval`),
/// without an agent handle.
///
/// `meta_ptr` / `meta_len` carry the UTF-8 JSON `{"op": ...}` request object.
/// Answers `{"ok": true, "data": ...}` or, for an invalid request,
/// `{"ok": false, "error": {"code", "message"}}`, as pinned by
/// `Tests/Fixtures/agent-abi/agent-eval.json`. The caller owns the returned
/// string and must release it through `dns_agent_free_json`. NULL is returned
/// only on panic or when the answer contains an interior NUL byte.
///
/// # Safety
/// When `meta_ptr` is non-NULL and `meta_len > 0`, it must be valid for reads
/// of `meta_len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn dns_agent_eval_json(meta_ptr: *const u8, meta_len: usize) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let meta = if meta_ptr.is_null() {
            None
        } else if meta_len == 0 {
            Some(&[][..])
        } else {
            // SAFETY: caller contract guarantees `meta_ptr` is valid for reads
            // of `meta_len` bytes for the duration of this call.
            Some(unsafe { std::slice::from_raw_parts(meta_ptr, meta_len) })
        };
        CString::new(macdns_agent::eval::eval_json_bytes(meta))
            .map_err(|_| log::error!("dns_agent_eval_json: answer contains a NUL byte"))
            .ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_agent_eval_json: panic");
            std::ptr::null_mut()
        }
    }
}

/// Releases a string returned by `dns_agent_command_json` or
/// `dns_agent_eval_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by
/// `dns_agent_command_json` or `dns_agent_eval_json` and not yet released.
/// Passing any other value is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_agent_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees `ptr` came from `CString::into_raw`.
        drop(unsafe { CString::from_raw(ptr) });
    }))
    .map_err(|_| log::error!("dns_agent_free_json: panic"));
}

/// Registers or clears the platform HTTP transport callback (`URLSession` on
/// macOS) used by `macdns_agent` update checks. Returns `1` on success, `0` on
/// panic.
#[no_mangle]
pub extern "C" fn dns_agent_set_http_transport_callback(
    cb: Option<PlatformHttpTransportCallback>,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        *AGENT_HTTP_TRANSPORT_CALLBACK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = cb;
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_agent_set_http_transport_callback: panic");
        0
    })
}

/// Registers or clears the platform host callback used by `macdns_agent::AgentEngine`
/// for OS-level macOS operations (network/wake monitors, network profile and
/// routes, proxy-control XPC and Darwin notifications). The request and reply
/// of every op are pinned by `Tests/Fixtures/agent-abi/agent-host-callback.json`.
/// Returns `1` on success, `0` on panic.
#[no_mangle]
pub extern "C" fn dns_agent_set_host_callback(cb: Option<AgentHostCallback>) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        *AGENT_HOST_CALLBACK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = cb;
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_agent_set_host_callback: panic");
        0
    })
}

/// Creates a new in-process agent orchestration handle backed by the persistent
/// `macdns-agent` Tokio runtime and direct in-process resolver calls.
///
/// `config_ptr` / `config_len` carry a UTF-8 JSON object with the optional
/// fields of `AgentHandleConfig`. A handle without `state_file` and
/// `blocklists_dir` has no engine and answers every command with
/// `invalid_argument`. Returns a non-zero opaque handle ID on success, or `0`
/// on invalid input or panic.
///
/// # Safety
/// When `config_ptr` is non-NULL and `config_len > 0`, `config_ptr` must be
/// valid for reads of `config_len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn dns_agent_create(config_ptr: *const u8, config_len: usize) -> u64 {
    catch_unwind(AssertUnwindSafe(|| -> u64 {
        if config_ptr.is_null() || config_len == 0 || config_len > MAX_META_BYTES {
            log::warn!("dns_agent_create: invalid config pointer or length");
            return 0;
        }
        // SAFETY: caller contract guarantees `config_ptr` is valid for reads
        // of `config_len` bytes for the duration of this call.
        let bytes = unsafe { std::slice::from_raw_parts(config_ptr, config_len) };
        if parse_validated_json("config", bytes, MAX_META_BYTES, MAX_META_DEPTH).is_err() {
            log::warn!("dns_agent_create: malformed config JSON");
            return 0;
        }
        let config: AgentHandleConfig = match serde_json::from_slice(bytes) {
            Ok(cfg) => cfg,
            Err(error) => {
                log::warn!("dns_agent_create: invalid config JSON: {error}");
                return 0;
            }
        };
        let _guard = agent_runtime().enter();
        let handle = allocate_agent_handle();
        let instance = Arc::new(AgentFfiHandle::from_config(handle, config));
        agent_handles()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(handle, instance);
        handle
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_agent_create: panic");
        0
    })
}

/// Destroys an agent handle previously created by `dns_agent_create`.
/// Returns `1` on success, `0` when the handle is unknown or on panic.
#[no_mangle]
pub extern "C" fn dns_agent_destroy(handle: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle == 0 {
            return 0;
        }
        let removed = agent_handles()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&handle);
        if let Some(removed) = removed {
            if let Some(engine) = &removed.engine {
                engine.cancel_scheduled_updates();
                engine.shutdown_license_manager();
            }
            1
        } else {
            0
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_agent_destroy: panic");
        0
    })
}

/// Executes one JSON command against an agent handle created by
/// `dns_agent_create`.
///
/// `cmd_ptr` / `cmd_len` carry the UTF-8 JSON `{"op": ...}` command object;
/// `doc_ptr` / `doc_len` carry an optional JSON payload document. Answers
/// `{"ok": true, "data": ...}` or `{"ok": false, "error": {"code", "message"}}`.
/// The caller owns the returned string and must release it through
/// `dns_agent_free_json`. NULL is returned only on panic or interior NUL.
///
/// # Safety
/// When any pointer is non-NULL and its length is `> 0`, it must be valid for
/// reads of that many bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn dns_agent_command_json(
    handle: u64,
    cmd_ptr: *const u8,
    cmd_len: usize,
    doc_ptr: *const u8,
    doc_len: usize,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let to_slice = |ptr: *const u8, len: usize| -> Option<&[u8]> {
            if ptr.is_null() {
                None
            } else if len == 0 {
                Some(&[][..])
            } else {
                // SAFETY: caller contract guarantees `ptr` is valid for reads
                // of `len` bytes for the duration of this call.
                Some(unsafe { std::slice::from_raw_parts(ptr, len) })
            }
        };
        let cmd = to_slice(cmd_ptr, cmd_len);
        let doc = to_slice(doc_ptr, doc_len);
        let json = execute_agent_command(handle, cmd, doc);
        CString::new(json)
            .map_err(|_| log::error!("dns_agent_command_json: answer contains a NUL byte"))
            .ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_agent_command_json: panic");
            std::ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_transport_ffi::PlatformHttpReplySink;
    use macdns_captive::connectivity::CaptiveConnectivityOutcome;
    use macdns_config::base64;
    use std::ffi::{c_void, CStr};
    use tempfile::TempDir;

    static HTTP_CB_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn cmd_call(handle: u64, cmd: &Value, doc: Option<&Value>) -> Value {
        let cmd_bytes = serde_json::to_vec(cmd).unwrap();
        let doc_bytes = doc.map(|v| serde_json::to_vec(v).unwrap());
        let (doc_ptr, doc_len) = doc_bytes
            .as_deref()
            .map_or((std::ptr::null(), 0), |b| (b.as_ptr(), b.len()));
        // SAFETY: test passes valid slice pointers and lengths.
        let raw = unsafe {
            dns_agent_command_json(
                handle,
                cmd_bytes.as_ptr(),
                cmd_bytes.len(),
                doc_ptr,
                doc_len,
            )
        };
        assert!(!raw.is_null());
        // SAFETY: `raw` came from `dns_agent_command_json` and is freed once below.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("UTF-8")
            .to_owned();
        unsafe { dns_agent_free_json(raw) };
        serde_json::from_str(&text).expect("valid JSON envelope")
    }

    fn create_handle(cfg: &Value) -> u64 {
        let bytes = serde_json::to_vec(cfg).unwrap();
        // SAFETY: `bytes` is valid for reads of `bytes.len()`.
        unsafe { dns_agent_create(bytes.as_ptr(), bytes.len()) }
    }

    extern "C" fn mock_appcast_cb(
        _ctx: u64,
        _req_ptr: *const u8,
        _req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: PlatformHttpReplySink,
    ) {
        let xml = b"<rss><channel><item><sparkle:shortVersionString>2.9.0</sparkle:shortVersionString></item></channel></rss>";
        let reply = json!({
            "ok": true,
            "status": 200,
            "headers": [["Content-Type", "application/xml"]],
            "body_b64": base64::encode(xml),
            "truncated": false
        })
        .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    #[test]
    fn create_destroy_and_unknown_handle_errors() {
        // SAFETY: null / empty config must return 0.
        assert_eq!(unsafe { dns_agent_create(std::ptr::null(), 0) }, 0);
        assert_eq!(dns_agent_destroy(0), 0);

        let handle = create_handle(&json!({}));
        assert_ne!(handle, 0);

        let unknown_op = cmd_call(handle, &json!({"op": "bogus"}), None);
        assert_eq!(unknown_op["ok"], json!(false));
        assert_eq!(unknown_op["error"]["code"], json!("unknown_op"));

        assert_eq!(dns_agent_destroy(handle), 1);
        assert_eq!(dns_agent_destroy(handle), 0);

        let after_destroy = cmd_call(handle, &json!({"op": "update_get_cached"}), None);
        assert_eq!(after_destroy["ok"], json!(false));
        assert_eq!(after_destroy["error"]["code"], json!("invalid_argument"));
    }

    #[test]
    fn update_get_cached_reports_the_scheduled_check_through_the_registered_transport() {
        let _guard = HTTP_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            dns_agent_set_http_transport_callback(Some(mock_appcast_cb)),
            1
        );
        let dir = TempDir::new().unwrap();
        let handle = create_handle(&json!({
            "state_file": dir.path().join("state.json").to_string_lossy(),
            "blocklists_dir": dir.path().join("blocklists").to_string_lossy(),
            "update_checker_enabled": true,
            "network_ready_initially_open": true,
            "feed_url": "https://example.test/appcast.xml",
            "current_version": "2.8.0",
        }));
        assert_ne!(handle, 0);

        let before = cmd_call(handle, &json!({"op": "update_get_cached"}), None);
        assert_eq!(before["ok"], json!(true));
        assert_eq!(before["data"]["found"], json!(false));

        let init = cmd_call(handle, &json!({"op": "engine_initialize_launch"}), None);
        assert_eq!(init["ok"], json!(true));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut cached = Value::Null;
        while Instant::now() < deadline {
            cached = cmd_call(handle, &json!({"op": "update_get_cached"}), None);
            if cached["data"]["found"] == json!(true) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(cached["ok"], json!(true));
        assert_eq!(cached["data"]["found"], json!(true));
        assert_eq!(cached["data"]["current_version"], json!("2.8.0"));
        assert_eq!(cached["data"]["latest_version"], json!("2.9.0"));
        assert_eq!(cached["data"]["is_update_available"], json!(true));

        assert_eq!(dns_agent_destroy(handle), 1);
        assert_eq!(dns_agent_set_http_transport_callback(None), 1);
    }

    #[test]
    fn blocklist_save_and_force_update_commands_answer_with_todays_reply_semantics() {
        let _state_guard = crate::state::test_lock();
        let _blocklist_guard = crate::blocklist::test_lock();
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let blocklists_dir = dir.path().join("blocklists");

        let handle = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "network_ready_initially_open": true,
        }));
        assert_ne!(handle, 0);
        let init = cmd_call(handle, &json!({"op": "engine_initialize_launch"}), None);
        assert_eq!(init["ok"], json!(true));

        let initial = cmd_call(handle, &json!({"op": "blocklist_get_settings"}), None);
        assert_eq!(initial["ok"], json!(true));
        assert_eq!(initial["data"]["enabled"], json!(true));

        // The doc is the settings JSON as the App sends it over XPC.
        let mut next = initial["data"].clone();
        next["enabled"] = json!(false);
        let saved = cmd_call(
            handle,
            &json!({"op": "blocklist_save_settings"}),
            Some(&next),
        );
        assert_eq!(saved["ok"], json!(true));
        assert_eq!(saved["data"], json!({ "saved": true }));
        let after = cmd_call(handle, &json!({"op": "blocklist_get_settings"}), None);
        assert_eq!(after["data"]["enabled"], json!(false));

        let invalid = cmd_call(
            handle,
            &json!({"op": "blocklist_save_settings"}),
            Some(&json!({"enabled": "yes"})),
        );
        assert_eq!(invalid["ok"], json!(false));
        assert_eq!(invalid["error"]["code"], json!("invalid_argument"));
        let missing = cmd_call(handle, &json!({"op": "blocklist_save_settings"}), None);
        assert_eq!(missing["ok"], json!(false));
        assert_eq!(missing["error"]["code"], json!("null_input"));
        let unchanged = cmd_call(handle, &json!({"op": "blocklist_get_settings"}), None);
        assert_eq!(unchanged["data"]["enabled"], json!(false));

        // Rust reads the session itself. With blocklists off nothing refreshes.
        let forced = cmd_call(handle, &json!({"op": "blocklist_force_update"}), None);
        assert_eq!(forced["ok"], json!(true));
        assert_eq!(forced["data"], json!({ "refreshed": false }));

        assert_eq!(dns_agent_destroy(handle), 1);
    }

    #[test]
    fn blocklist_bootstrap_reports_false_on_io_failure() {
        let dir = TempDir::new().unwrap();
        let missing_parent = dir.path().join("nonexistent-dir");
        let store = ResolverStateFileBlocklistSettingsStore::new(
            missing_parent.join("state.json"),
            missing_parent.join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
        );
        assert!(!store.bootstrap_settings());
    }

    static ALLOWLIST_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn engine_launch_syncs_the_state_allowlist_into_lmdb_and_restores_nothing_when_disabled() {
        let _allowlist_guard = ALLOWLIST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let blocklists_dir = dir.path().join("blocklists");
        let allowlist_db = blocklists_dir.join("allowlist.mdb");
        std::fs::create_dir_all(&blocklists_dir).unwrap();
        std::fs::write(
            &state_file,
            r#"{"schemaVersion":1,"isEnabled":false,"allowlist":[
                {"id":"550e8400-e29b-41d4-a716-446655440000","domain":"b.example","enabled":true},
                {"id":"550e8400-e29b-41d4-a716-446655440001","domain":"off.example","enabled":false},
                {"id":"550e8400-e29b-41d4-a716-446655440002","domain":"a.example","enabled":true}
            ]}"#,
        )
        .unwrap();

        let handle = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "allowlist_db": allowlist_db.to_string_lossy(),
            "test_license_allowed": true,
        }));
        assert_ne!(handle, 0);
        let init = cmd_call(handle, &json!({"op": "engine_initialize_launch"}), None);
        assert_eq!(init["ok"], json!(true));

        let db = crate::blocklist::get_or_open_allowlist().unwrap().unwrap();
        crate::blocklist::replace_allowlist_verified(&[DomainName::new("stale.example").unwrap()])
            .unwrap();
        assert_eq!(db.list_domains().unwrap(), vec!["stale.example"]);

        let launched = cmd_call(handle, &json!({"op": "engine_launch"}), None);
        assert_eq!(launched["ok"], json!(true));
        assert_eq!(launched["data"], json!({ "restored": false }));

        let mut listed = db.list_domains().unwrap();
        listed.sort();
        assert_eq!(listed, vec!["a.example", "b.example"]);

        assert_eq!(dns_agent_destroy(handle), 1);
    }

    #[test]
    fn retired_engine_ops_are_unknown() {
        let dir = TempDir::new().unwrap();
        let handle = create_handle(&json!({
            "state_file": dir.path().join("state.json").to_string_lossy(),
            "blocklists_dir": dir.path().join("blocklists").to_string_lossy(),
        }));
        assert_ne!(handle, 0);
        for op in [
            "update_check_once",
            "blocklist_bootstrap",
            "blocklist_update_settings",
            "blocklist_stage_settings",
            "blocklist_finish_settings_refresh",
            "blocklist_rollback",
            "allowlist_sync_boot",
            "allowlist_sync_strict",
            "allowlist_classify",
            "engine_begin_restore",
            "engine_finish_restore",
            "engine_abort_restore",
            "engine_restore_services",
            "engine_license_status_changed",
            "engine_license_initialize",
            "engine_license_cached_service_allowed",
            "engine_license_set_services_running",
            "engine_license_reconcile_after_wake",
            "engine_is_network_ready_current",
            "engine_lifecycle_snapshot",
            "engine_captive_outcome_confirmed",
            "engine_captive_resolver_prep_requested",
            "engine_captive_bridge_update",
            "engine_network_status_changed",
            "engine_network_config_changed",
        ] {
            let reply = cmd_call(handle, &json!({ "op": op }), None);
            assert_eq!(reply["error"]["code"], json!("unknown_op"), "{op}");
        }
        assert_eq!(dns_agent_destroy(handle), 1);
    }

    #[test]
    fn emit_notice_dispatches_level_five() {
        let lines = crate::log_hooks::capture_logs(|| {
            crate::log_hooks::emit_notice("macdns_agent::test", "notice line");
        });
        assert!(
            lines
                .iter()
                .any(|(level, msg)| *level == 5 && msg == "notice line"),
            "expected level 5 notice line, got: {lines:?}"
        );
    }

    static HOST_CB_TEST_LOCK: Mutex<()> = Mutex::new(());

    extern "C" fn mock_host_cb(
        _handle_id: u64,
        req_ptr: *const u8,
        req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: AgentHostReplySink,
    ) {
        let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
        let req: Value = serde_json::from_slice(req_bytes).expect("valid host req JSON");
        let reply = match req["op"].as_str() {
            Some("ensure_directories_exist") => json!({ "ok": true }),
            Some("proxy_control_state_report") => json!({
                "interception_state": "intercepting",
                "interception_reason": null,
                "provider_version": "1.0.0",
            }),
            Some("copy_network_values") => json!({ "values": {
                "State:/Network/Global/IPv4": {
                    "PrimaryInterface": "en0",
                    "PrimaryService": "wifi",
                    "Router": "192.168.1.1",
                },
            }}),
            _ => json!({}),
        }
        .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    #[test]
    fn engine_commands_round_trip_with_host_callback() {
        let _host_guard = HOST_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _allowlist_guard = ALLOWLIST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let _state_guard = crate::state::test_lock();
        let _blocklist_guard = crate::blocklist::test_lock();
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let blocklists_dir = dir.path().join("blocklists");
        let allowlist_db = blocklists_dir.join("allowlist.mdb");
        let cache_file = dir.path().join("resolver-cache.bin");
        let history_db = dir.path().join("query-history.sqlite");
        std::fs::create_dir_all(&blocklists_dir).unwrap();
        std::fs::write(&cache_file, b"stale dump").unwrap();

        assert_eq!(dns_agent_set_host_callback(Some(mock_host_cb)), 1);
        let handle = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "allowlist_db": allowlist_db.to_string_lossy(),
            "resolver_cache_file": cache_file.to_string_lossy(),
            "query_history_db": history_db.to_string_lossy(),
            "network_ready_initially_open": false,
            "test_license_allowed": true,
        }));
        assert_ne!(handle, 0);

        let init = cmd_call(handle, &json!({"op": "engine_initialize_launch"}), None);
        assert_eq!(init["ok"], json!(true));
        assert!(state_file.exists());

        let read = cmd_call(handle, &json!({"op": "engine_read_full_config"}), None);
        assert_eq!(read["ok"], json!(true));
        assert_eq!(read["data"]["status"], json!("loaded"));

        let runtime = cmd_call(handle, &json!({"op": "engine_get_runtime_state"}), None);
        assert_eq!(runtime["ok"], json!(true));
        let rt_wire: Value =
            serde_json::from_str(runtime["data"]["wire_json"].as_str().unwrap()).unwrap();
        assert_eq!(rt_wire["proxyInterceptionState"], json!("intercepting"));
        assert_eq!(rt_wire["proxyControlUnreachable"], json!(false));

        let flushed = cmd_call(handle, &json!({"op": "engine_flush_cache"}), None);
        assert_eq!(flushed["ok"], json!(true));
        assert_eq!(flushed["data"]["flushed"], json!(true));
        assert!(
            !cache_file.exists(),
            "flush before first start must delete persisted cache dump"
        );

        let marked = cmd_call(
            handle,
            &json!({"op": "engine_network_ready_mark", "reason": "test"}),
            None,
        );
        assert_eq!(marked["ok"], json!(true));
        assert_eq!(marked["data"]["released"], json!(true));

        // The live detector has not probed yet.
        let status = cmd_call(handle, &json!({"op": "engine_get_captive_status"}), None);
        assert_eq!(status["ok"], json!(true));
        assert_eq!(status["data"]["status"], json!("unknown|normal"));
        // Approval binds to the network identity the host reports.
        let approved = cmd_call(
            handle,
            &json!({"op": "engine_approve_captive_bypass"}),
            None,
        );
        assert_eq!(approved["ok"], json!(true));
        assert_eq!(approved["data"]["approved"], json!(true));

        // The wake command validates its arguments and dispatches cleanly.
        let woke = cmd_call(
            handle,
            &json!({
                "op": "engine_system_did_wake",
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(woke["ok"], json!(true));
        let missing_generation = cmd_call(handle, &json!({"op": "engine_system_did_wake"}), None);
        assert_eq!(
            missing_generation["error"]["code"],
            json!("invalid_argument")
        );

        assert_eq!(dns_agent_destroy(handle), 1);
        assert_eq!(dns_agent_set_host_callback(None), 1);
    }

    #[test]
    fn engine_gate_defaults_closed_when_network_ready_initially_open_omitted() {
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let blocklists_dir = dir.path().join("blocklists");
        std::fs::write(&state_file, r#"{"schemaVersion":1,"isEnabled":true}"#).unwrap();

        let handle = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
        }));
        assert_ne!(handle, 0);

        // Omitting `network_ready_initially_open` must default to closed (fail-closed),
        // so the first `engine_network_ready_mark` actually releases the gate (`released: true`).
        let marked = cmd_call(
            handle,
            &json!({"op": "engine_network_ready_mark", "reason": "test"}),
            None,
        );
        assert_eq!(marked["ok"], json!(true));
        assert_eq!(marked["data"]["released"], json!(true));

        // Second mark is idempotent (`released: false`).
        let second = cmd_call(
            handle,
            &json!({"op": "engine_network_ready_mark", "reason": "test-repeat"}),
            None,
        );
        assert_eq!(second["ok"], json!(true));
        assert_eq!(second["data"]["released"], json!(false));

        assert_eq!(dns_agent_destroy(handle), 1);
    }

    #[test]
    fn live_captive_detector_serializes_recheck_and_prep_retry_with_delivery_lock() {
        use std::sync::atomic::AtomicBool;
        let delivery_lock = Arc::new(Mutex::new(()));
        let detector = Arc::new(LiveCaptiveDetector {
            detector: Arc::new(OnceLock::new()),
            delivery_lock: Arc::clone(&delivery_lock),
        });

        // Hold delivery_lock on this thread; `force_recheck` must wait until released.
        let guard = delivery_lock.lock().unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        let finished_clone = Arc::clone(&finished);
        let det_clone = Arc::clone(&detector);
        let t1 = std::thread::spawn(move || {
            det_clone.force_recheck(CaptiveRecheckTrigger::Wake, 1);
            finished_clone.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            !finished.load(Ordering::SeqCst),
            "force_recheck must wait on delivery_lock"
        );
        drop(guard);
        t1.join().unwrap();
        assert!(finished.load(Ordering::SeqCst));

        // Same for `schedule_retry_after_resolver_prep_failure`.
        let guard = delivery_lock.lock().unwrap();
        let finished2 = Arc::new(AtomicBool::new(false));
        let finished2_clone = Arc::clone(&finished2);
        let det_clone2 = Arc::clone(&detector);
        let t2 = std::thread::spawn(move || {
            det_clone2.schedule_retry_after_resolver_prep_failure(1, 1, 5);
            finished2_clone.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            !finished2.load(Ordering::SeqCst),
            "schedule_retry_after_resolver_prep_failure must wait on delivery_lock"
        );
        drop(guard);
        t2.join().unwrap();
        assert!(finished2.load(Ordering::SeqCst));
    }

    extern "C" fn offline_http_cb(
        _ctx: u64,
        _req_ptr: *const u8,
        _req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: PlatformHttpReplySink,
    ) {
        let reply = json!({
            "ok": false,
            "error_kind": "network",
            "error": "offline in test"
        })
        .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    #[test]
    fn engine_license_commands_fail_closed_without_license_file_and_work_with_manager() {
        let _http_guard = HTTP_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            dns_agent_set_http_transport_callback(Some(offline_http_cb)),
            1
        );

        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let blocklists_dir = dir.path().join("blocklists");
        let license_file = dir.path().join("license.json");

        // 1. Without a license file every command fails closed.
        let no_lic = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
        }));
        assert_ne!(no_lic, 0);

        let ensured = cmd_call(no_lic, &json!({"op": "engine_license_ensure_valid"}), None);
        assert_eq!(ensured["ok"], json!(true));
        assert_eq!(ensured["data"]["allowed"], json!(false));

        let info_env = cmd_call(no_lic, &json!({"op": "engine_license_get_info"}), None);
        assert_eq!(info_env["ok"], json!(true));
        let info: Value =
            serde_json::from_str(info_env["data"]["info_json"].as_str().unwrap()).unwrap();
        assert_eq!(info["status"], json!("unknown"));
        assert_eq!(info["isServiceAllowed"], json!(false));

        let act_env = cmd_call(
            no_lic,
            &json!({"op": "engine_license_activate", "license_key": "KEY-1"}),
            None,
        );
        assert_eq!(act_env["ok"], json!(true));
        let act: Value =
            serde_json::from_str(act_env["data"]["result_json"].as_str().unwrap()).unwrap();
        assert_eq!(act["type"], json!("error"));

        let missing_key = cmd_call(no_lic, &json!({"op": "engine_license_activate"}), None);
        assert_eq!(missing_key["ok"], json!(false));
        assert_eq!(missing_key["error"]["code"], json!("invalid_argument"));

        let val_env = cmd_call(no_lic, &json!({"op": "engine_license_validate"}), None);
        assert_eq!(val_env["ok"], json!(true));
        let val: Value =
            serde_json::from_str(val_env["data"]["info_json"].as_str().unwrap()).unwrap();
        assert_eq!(val["status"], json!("unknown"));
        assert_eq!(val["isServiceAllowed"], json!(false));

        assert_eq!(dns_agent_destroy(no_lic), 1);

        // 2. A license file attaches an in-process LicenseManager using the
        // registered HTTP transport callback (offline_http_cb here).
        let with_lic = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "license_file": license_file.to_string_lossy(),
            "keygen_trial_token": "test-token",
            "license_request_timeout_secs": 1.0,
            "license_validation_wait_timeout_secs": 2.0,
        }));
        assert_ne!(with_lic, 0);

        let act_env = cmd_call(
            with_lic,
            &json!({"op": "engine_license_activate", "license_key": "KEY-OFFLINE"}),
            None,
        );
        assert_eq!(act_env["ok"], json!(true));
        let act: Value =
            serde_json::from_str(act_env["data"]["result_json"].as_str().unwrap()).unwrap();
        assert_eq!(act["type"], json!("networkError"));

        let val_env = cmd_call(with_lic, &json!({"op": "engine_license_validate"}), None);
        assert_eq!(val_env["ok"], json!(true));
        let val: Value =
            serde_json::from_str(val_env["data"]["info_json"].as_str().unwrap()).unwrap();
        assert_eq!(val["status"], json!("unknown"));
        assert_eq!(val["isServiceAllowed"], json!(false));

        assert_eq!(dns_agent_destroy(with_lic), 1);
        assert_eq!(dns_agent_set_http_transport_callback(None), 1);
    }

    #[test]
    fn test_license_allowed_key_installs_an_in_memory_verdict() {
        let dir = TempDir::new().unwrap();
        for allowed in [true, false] {
            let handle = create_handle(&json!({
                "state_file": dir.path().join("state.json").to_string_lossy(),
                "blocklists_dir": dir.path().join("blocklists").to_string_lossy(),
                "license_file": dir.path().join("license.json").to_string_lossy(),
                "test_license_allowed": allowed,
            }));
            assert_ne!(handle, 0);

            let ensured = cmd_call(handle, &json!({"op": "engine_license_ensure_valid"}), None);
            assert_eq!(ensured["data"]["allowed"], json!(allowed));
            let info_env = cmd_call(handle, &json!({"op": "engine_license_get_info"}), None);
            let info: Value =
                serde_json::from_str(info_env["data"]["info_json"].as_str().unwrap()).unwrap();
            assert_eq!(info["isServiceAllowed"], json!(allowed));
            assert_eq!(
                info["status"],
                json!(if allowed { "valid" } else { "expired" })
            );
            assert!(
                !dir.path().join("license.json").exists(),
                "the in-memory verdict must replace the Keygen manager"
            );

            assert_eq!(dns_agent_destroy(handle), 1);
        }
    }

    // ---- Host callback contract: Tests/Fixtures/agent-abi/agent-host-callback.json ----

    fn host_callback_fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../../Tests/Fixtures/agent-abi/agent-host-callback.json"
        ))
        .expect("agent-host-callback.json is valid JSON")
    }

    static CONTRACT_REQUESTS: Mutex<Vec<Value>> = Mutex::new(Vec::new());
    static CONTRACT_REPLY: Mutex<Option<Value>> = Mutex::new(None);

    extern "C" fn contract_host_cb(
        _handle_id: u64,
        req_ptr: *const u8,
        req_len: usize,
        reply_ctx: *mut c_void,
        reply_sink: AgentHostReplySink,
    ) {
        let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
        let req: Value = serde_json::from_slice(req_bytes).expect("valid host req JSON");
        CONTRACT_REQUESTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);
        let reply = CONTRACT_REPLY
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .unwrap_or_else(|| json!({}))
            .to_string();
        reply_sink(reply_ctx, reply.as_ptr(), reply.len());
    }

    /// Runs `host` with `reply` installed and returns every request it sent.
    fn with_contract_reply<T>(reply: &Value, run: impl FnOnce() -> T) -> (T, Vec<Value>) {
        *CONTRACT_REPLY.lock().unwrap_or_else(|p| p.into_inner()) = Some(reply.clone());
        CONTRACT_REQUESTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        let out = run();
        let requests =
            std::mem::take(&mut *CONTRACT_REQUESTS.lock().unwrap_or_else(|p| p.into_inner()));
        (out, requests)
    }

    fn darwin_wire_names(host: &FfiAgentPlatformHost) -> Vec<(DarwinNotificationKind, String)> {
        DarwinNotificationKind::ALL
            .into_iter()
            .map(|kind| {
                let ((), requests) =
                    with_contract_reply(&json!({}), || host.post_darwin_notification(kind));
                let wire = requests[0]["kind"].as_str().expect("kind is a string");
                (kind, wire.to_owned())
            })
            .collect()
    }

    fn project_ensure(result: Result<(), String>) -> Value {
        match result {
            Ok(()) => json!({ "ok": true }),
            Err(error) => json!({ "ok": false, "error": error }),
        }
    }

    fn project_report(report: &ProxyControlStateReport) -> Value {
        json!({
            "interception_state": report.interception_state,
            "interception_reason": report.interception_reason,
            "provider_version": report.provider_version,
        })
    }

    fn project_values(values: &NetworkValues) -> Value {
        Value::Object(
            values
                .iter()
                .map(|(key, dictionary)| (key.clone(), Value::Object(dictionary.clone())))
                .collect(),
        )
    }

    /// What the pure parser makes of `reply`, in the fixture's `expected` form.
    fn parse_projection(op: &str, reply: &Value) -> Value {
        match op {
            "ensure_directories_exist" => project_ensure(parse_ensure_directories_reply(reply)),
            "start_network_monitor" => json!(parse_started_reply(reply)),
            "proxy_control_state_report" => {
                project_report(&parse_proxy_control_state_report(reply))
            }
            "copy_network_values" => project_values(&parse_network_values_reply(reply)),
            other => panic!("{other} has no reply to parse"),
        }
    }

    /// Calls the `AgentPlatformHost` method behind `request` the way the engine does.
    fn invoke_host_op(
        host: &FfiAgentPlatformHost,
        request: &Value,
        kinds: &[(DarwinNotificationKind, String)],
    ) -> Value {
        let generation = || request["lifecycle_generation"].as_u64().unwrap();
        match request["op"].as_str().unwrap() {
            "ensure_directories_exist" => project_ensure(host.ensure_directories_exist()),
            "start_network_monitor" => json!(host.start_network_monitor(generation())),
            "stop_network_monitor" => {
                host.stop_network_monitor();
                Value::Null
            }
            "start_wake_monitor" => {
                host.start_wake_monitor(generation());
                Value::Null
            }
            "stop_wake_monitor" => {
                host.stop_wake_monitor();
                Value::Null
            }
            "proxy_control_ensure_session" => {
                host.proxy_control_ensure_session();
                Value::Null
            }
            "proxy_control_disconnect" => {
                host.proxy_control_disconnect();
                Value::Null
            }
            "proxy_control_state_report" => project_report(
                &host.proxy_control_state_report(request["timeout_ms"].as_u64().unwrap()),
            ),
            "post_darwin_notification" => {
                let wire = request["kind"].as_str().unwrap();
                let (kind, _) = kinds
                    .iter()
                    .find(|(_, name)| name == wire)
                    .unwrap_or_else(|| panic!("no DarwinNotificationKind posts {wire}"));
                host.post_darwin_notification(*kind);
                Value::Null
            }
            "copy_network_values" => {
                let keys: Vec<String> = request["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|key| key.as_str().unwrap().to_owned())
                    .collect();
                project_values(&host.copy_network_values(&keys))
            }
            other => panic!("fixture names unknown host op {other}"),
        }
    }

    /// The parse of a reply whose `key` is missing or wrong-typed.
    fn safe_default(op: &str, expected: &Value, key: &str) -> Value {
        match op {
            "ensure_directories_exist" if key == "ok" => json!({ "ok": true }),
            "ensure_directories_exist" => {
                json!({ "ok": false, "error": "ensure_directories_exist failed" })
            }
            "start_network_monitor" => json!(false),
            "copy_network_values" => json!({}),
            "proxy_control_state_report" => {
                let mut fallback = expected.clone();
                fallback[key] = Value::Null;
                fallback
            }
            other => panic!("{other} has no reply keys"),
        }
    }

    fn wrong_type(value: &Value) -> Value {
        match value {
            Value::String(_) | Value::Null => json!(1),
            _ => json!("wrong"),
        }
    }

    fn assert_logged_error(lines: &[(i32, String)], op: &str, key: &str) {
        assert!(
            lines
                .iter()
                .any(|(level, msg)| *level == 0 && msg.contains(op) && msg.contains(key)),
            "expected an error naming {op} and {key}, got {lines:?}"
        );
    }

    #[test]
    fn host_callback_requests_and_parses_match_the_contract_fixture() {
        let _host_guard = HOST_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(dns_agent_set_host_callback(Some(contract_host_cb)), 1);
        let host = FfiAgentPlatformHost::new(7, "2.8.0".to_owned());
        let kinds = darwin_wire_names(&host);
        let fixture = host_callback_fixture();

        let mut covered = std::collections::BTreeSet::new();
        for case in fixture["cases"].as_array().unwrap() {
            let op = case["op"].as_str().unwrap();
            covered.insert(op.to_owned());
            assert_eq!(case["request"]["op"], json!(op));
            let (parsed, requests) = with_contract_reply(&case["reply"], || {
                invoke_host_op(&host, &case["request"], &kinds)
            });
            assert_eq!(requests, vec![case["request"].clone()], "{op} request");
            assert_eq!(parsed, case["expected"], "{op} parse of {}", case["reply"]);
            if !case["expected"].is_null() {
                assert_eq!(
                    parse_projection(op, &case["reply"]),
                    case["expected"],
                    "{op}"
                );
            }
        }
        let sent: std::collections::BTreeSet<String> = [
            "ensure_directories_exist",
            "start_network_monitor",
            "stop_network_monitor",
            "start_wake_monitor",
            "stop_wake_monitor",
            "proxy_control_ensure_session",
            "proxy_control_disconnect",
            "proxy_control_state_report",
            "post_darwin_notification",
            "copy_network_values",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(covered, sent, "every host op Rust sends has a fixture case");

        assert_eq!(dns_agent_set_host_callback(None), 1);
    }

    #[test]
    fn host_callback_missing_or_wrong_typed_reply_keys_log_and_take_the_safe_default() {
        let fixture = host_callback_fixture();
        for case in fixture["cases"].as_array().unwrap() {
            let op = case["op"].as_str().unwrap();
            let expected = &case["expected"];
            if expected.is_null() {
                continue;
            }
            for (key, value) in case["reply"].as_object().unwrap() {
                let fallback = safe_default(op, expected, key);

                let mut dropped = case["reply"].clone();
                dropped.as_object_mut().unwrap().remove(key);
                let mut parsed = Value::Null;
                let lines = crate::log_hooks::capture_logs(|| {
                    parsed = parse_projection(op, &dropped);
                });
                assert_eq!(parsed, fallback, "{op} without {key}");
                assert_logged_error(&lines, op, key);

                let mut mistyped = case["reply"].clone();
                mistyped[key] = wrong_type(value);
                let lines = crate::log_hooks::capture_logs(|| {
                    parsed = parse_projection(op, &mistyped);
                });
                assert_eq!(parsed, fallback, "{op} with a wrong-typed {key}");
                assert_logged_error(&lines, op, key);
            }
        }

        // An entry that is not a dictionary is dropped on its own.
        let reply = json!({ "values": {
            "State:/Network/Global/IPv4": { "PrimaryInterface": "en0" },
            "State:/Network/Global/DNS": ["10.0.0.1"],
        }});
        let mut parsed = Value::Null;
        let lines = crate::log_hooks::capture_logs(|| {
            parsed = parse_projection("copy_network_values", &reply);
        });
        assert_eq!(
            parsed,
            json!({ "State:/Network/Global/IPv4": { "PrimaryInterface": "en0" } })
        );
        assert_logged_error(&lines, "copy_network_values", "State:/Network/Global/DNS");
    }

    /// The shell answers only `copy_network_values`: every network fact the
    /// engine asks the host for is derived in Rust from the copied dictionaries.
    #[test]
    fn every_network_fact_is_read_through_copy_network_values() {
        let _host_guard = HOST_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(dns_agent_set_host_callback(Some(contract_host_cb)), 1);
        let host = FfiAgentPlatformHost::new(7, "2.8.0".to_owned());
        let reply = json!({ "values": {
            "State:/Network/Global/IPv4": {
                "PrimaryInterface": "lo0",
                "PrimaryService": "wifi",
                "Router": "192.168.1.1",
            },
            "State:/Network/Global/DNS": {
                "ServerAddresses": ["192.168.1.1"],
                "SearchDomains": ["corp.example"],
            },
            "State:/Network/Service/wifi/DNS": { "ServerAddresses": ["192.168.1.1"] },
        }});

        let (facts, requests) = with_contract_reply(&reply, || {
            (
                host.is_network_connected(),
                host.current_network_identity(),
                host.dhcp_dns_servers(),
                host.current_ephemeral_routes(),
                host.current_network_profile(),
            )
        });

        let (connected, identity, dhcp, routes, profile) = facts;
        assert!(connected);
        assert!(identity.is_some());
        assert_eq!(dhcp, vec!["192.168.1.1".to_owned()]);
        assert_eq!(
            routes,
            vec![EphemeralRoute {
                domain: "corp.example".to_owned(),
                servers: vec!["192.168.1.1".to_owned()],
            }]
        );
        assert_eq!(profile.primary_interface.as_deref(), Some("lo0"));
        assert!(profile.interface_index > 0);
        assert!(!requests.is_empty());
        for request in &requests {
            assert_eq!(request["op"], json!("copy_network_values"), "{request}");
        }

        assert_eq!(dns_agent_set_host_callback(None), 1);
    }

    #[test]
    fn interface_index_names_a_real_interface_and_zero_otherwise() {
        let host = FfiAgentPlatformHost::new(7, "2.8.0".to_owned());
        assert!(host.interface_index("lo0") > 0);
        assert_eq!(host.interface_index("macdns-no-such-if"), 0);
        assert_eq!(host.interface_index("lo\u{0}0"), 0);
        assert_eq!(host.interface_index(""), 0);
    }

    #[test]
    fn engine_network_keys_changed_validates_its_arguments() {
        let _host_guard = HOST_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists");
        std::fs::create_dir_all(&blocklists_dir).unwrap();
        assert_eq!(dns_agent_set_host_callback(Some(mock_host_cb)), 1);
        let handle = create_handle(&json!({
            "state_file": dir.path().join("state.json").to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "network_ready_initially_open": false,
            "test_license_allowed": true,
        }));
        assert_ne!(handle, 0);

        let accepted = cmd_call(
            handle,
            &json!({
                "op": "engine_network_keys_changed",
                "changed_keys": ["State:/Network/Global/IPv4"],
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(accepted, json!({"ok": true, "data": {"ok": true}}));
        for bad in [
            json!({"op": "engine_network_keys_changed", "callback_lifecycle_generation": 0}),
            json!({"op": "engine_network_keys_changed", "changed_keys": "State:/Network/Global/IPv4", "callback_lifecycle_generation": 0}),
            json!({"op": "engine_network_keys_changed", "changed_keys": [1], "callback_lifecycle_generation": 0}),
            json!({"op": "engine_network_keys_changed", "changed_keys": []}),
        ] {
            let reply = cmd_call(handle, &bad, None);
            assert_eq!(reply["error"]["code"], json!("invalid_argument"), "{bad}");
        }

        assert_eq!(dns_agent_destroy(handle), 1);
        assert_eq!(dns_agent_set_host_callback(None), 1);
    }

    #[test]
    fn engine_proxy_control_commands_carry_the_link_decisions() {
        let _host_guard = HOST_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists");
        std::fs::create_dir_all(&blocklists_dir).unwrap();
        assert_eq!(dns_agent_set_host_callback(Some(mock_host_cb)), 1);
        let handle = create_handle(&json!({
            "state_file": dir.path().join("state.json").to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "network_ready_initially_open": false,
            "test_license_allowed": true,
        }));
        assert_ne!(handle, 0);
        let call = |cmd: Value| cmd_call(handle, &cmd, None);

        let begun = call(json!({"op": "engine_proxy_control_begin", "retry_generation": null}));
        let generation = begun["data"]["generation"].as_u64().expect("{begun}");
        assert_eq!(
            call(json!({"op": "engine_proxy_control_is_current", "generation": generation})),
            json!({"ok": true, "data": {"current": true}})
        );
        // The resolver is stopped, so a drop retires the link.
        assert_eq!(
            call(json!({
                "op": "engine_proxy_control_dropped",
                "generation": generation,
                "had_connection": true,
            })),
            json!({"ok": true, "data": {"action": "stop", "retry_generation": null, "retry_delay_ms": null}})
        );
        assert_eq!(
            call(
                json!({"op": "engine_proxy_control_dropped", "generation": generation, "had_connection": true})
            ),
            json!({"ok": true, "data": {"action": "ignore", "retry_generation": null, "retry_delay_ms": null}})
        );
        assert_eq!(
            call(json!({"op": "engine_proxy_control_begin", "retry_generation": generation})),
            json!({"ok": true, "data": {"generation": null}})
        );
        assert_eq!(
            call(json!({"op": "engine_proxy_control_session_installed"})),
            json!({"ok": true, "data": {}})
        );

        for bad in [
            json!({"op": "engine_proxy_control_begin"}),
            json!({"op": "engine_proxy_control_is_current"}),
            json!({"op": "engine_proxy_control_dropped", "generation": 1}),
            json!({"op": "engine_proxy_control_dropped", "had_connection": true}),
        ] {
            assert_eq!(
                call(bad.clone())["error"]["code"],
                json!("invalid_argument"),
                "{bad}"
            );
        }

        assert_eq!(dns_agent_destroy(handle), 1);
        assert_eq!(dns_agent_set_host_callback(None), 1);
    }

    fn eval_call(meta: Option<&[u8]>) -> Value {
        let (ptr, len) = meta.map_or((std::ptr::null(), 0), |m| (m.as_ptr(), m.len()));
        // SAFETY: `ptr` is NULL or valid for `len` bytes during the call.
        let raw = unsafe { dns_agent_eval_json(ptr, len) };
        assert!(!raw.is_null());
        // SAFETY: `raw` came from `dns_agent_eval_json` and is freed once below.
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { dns_agent_free_json(raw) };
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn dns_agent_eval_json_answers_the_agent_eval_contract_without_a_handle() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../Tests/Fixtures/agent-abi/agent-eval.json"
        ))
        .unwrap();
        for vector in fixture["vectors"].as_array().unwrap() {
            let meta = vector["meta"].to_string();
            assert_eq!(
                eval_call(Some(meta.as_bytes())),
                json!({"ok": true, "data": vector["baseline"]}),
                "{}",
                vector["name"]
            );
        }
        assert_eq!(eval_call(None)["error"]["code"], json!("null_input"));
        let dangling = std::ptr::NonNull::<u8>::dangling().as_ptr();
        // SAFETY: a zero length never reads through the pointer.
        let raw = unsafe { dns_agent_eval_json(dangling, 0) };
        let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { dns_agent_free_json(raw) };
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap()["error"]["code"],
            json!("invalid_json")
        );
        assert_eq!(
            eval_call(Some(br#"{"op":"engine_get_runtime_state"}"#))["error"]["code"],
            json!("unknown_op")
        );
    }

    #[test]
    fn the_network_profile_payload_is_what_the_resolver_reads() {
        let profile = NetworkProfileSnapshot {
            primary_interface: Some("en0".to_owned()),
            interface_index: 11,
            dns_servers: vec!["172.20.10.1".to_owned(), "fe80::1".to_owned()],
            has_ipv4: true,
            has_ipv6: true,
        };
        let snapshot =
            crate::network_profile::NetworkSnapshot::from_json(&network_snapshot_payload(&profile))
                .expect("the resolver accepts the payload");
        assert!(snapshot.ipv4 && snapshot.ipv6);
        assert_eq!(snapshot.interface, "en0");
        assert_eq!(snapshot.resolvers.len(), 2);
        assert!(snapshot
            .resolvers
            .iter()
            .any(|addr| matches!(addr, std::net::SocketAddr::V6(v6) if v6.scope_id() == 11)));

        let disconnected = crate::network_profile::NetworkSnapshot::from_json(
            &network_snapshot_payload(&NetworkProfileSnapshot::default()),
        )
        .expect("a disconnected profile is accepted");
        assert!(!disconnected.ipv4 && !disconnected.ipv6);
        assert!(disconnected.resolvers.is_empty());
    }

    #[test]
    fn darwin_notification_kinds_match_the_contract_fixture() {
        let _host_guard = HOST_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(dns_agent_set_host_callback(Some(contract_host_cb)), 1);
        let host = FfiAgentPlatformHost::new(7, "2.8.0".to_owned());
        let posted: Vec<String> = darwin_wire_names(&host)
            .into_iter()
            .map(|(_, wire)| wire)
            .collect();
        assert_eq!(dns_agent_set_host_callback(None), 1);

        let listed: Vec<String> = host_callback_fixture()["darwin_notification_kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(posted, listed);
        let unique: std::collections::BTreeSet<&String> = posted.iter().collect();
        assert_eq!(unique.len(), posted.len(), "wire names are unique");
    }

    #[test]
    fn detector_wiring_uses_direct_provider_probe_without_shelling_out() {
        let agent_ffi_full = include_str!("agent_ffi.rs");
        let agent_ffi_prod = agent_ffi_full
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or(agent_ffi_full);
        let captive_ffi_full = include_str!("captive_ffi.rs");
        let captive_ffi_prod = captive_ffi_full
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or(captive_ffi_full);
        let detector_full = include_str!("../../macdns-captive/src/detector.rs");
        let detector_prod = detector_full
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(detector_full);

        assert!(agent_ffi_prod.contains("probe_direct_doh_in_process"));
        assert!(agent_ffi_prod.contains("CaptiveConnectivityPolicy::needs_network_dns_probe"));
        assert!(agent_ffi_prod.contains("probe_network_dns_in_process"));
        assert!(agent_ffi_prod.contains("host.dhcp_dns_servers()"));

        let forbidden_exact = [concat!("Process", "()"), concat!("Command", "::new")];
        let forbidden_ci = [
            concat!("/usr/bin/", "dig"),
            concat!("@127.", "0.0.1"),
            concat!("stale ", "from"),
        ];
        for (name, contents) in [
            ("agent_ffi.rs", agent_ffi_prod),
            ("captive_ffi.rs", captive_ffi_prod),
            ("detector.rs", detector_prod),
        ] {
            for needle in forbidden_exact {
                assert!(
                    !contents.contains(needle),
                    "{name} must not derive health from {needle}"
                );
            }
            let lower = contents.to_ascii_lowercase();
            for needle in forbidden_ci {
                assert!(
                    !lower.contains(needle),
                    "{name} must not derive health from {needle}"
                );
            }
        }
    }

    #[test]
    fn agent_ffi_detector_transition_emits_notice_with_network_dns_evidence() {
        use macdns_captive::detector::CaptiveTransitionDiagnostics;
        use std::ffi::CStr;
        use std::os::raw::c_char;

        static CAPTURED: Mutex<Vec<(i32, String, String)>> = Mutex::new(Vec::new());
        extern "C" fn capture_notice(level: i32, target: *const c_char, message: *const c_char) {
            let target = unsafe { CStr::from_ptr(target) }
                .to_string_lossy()
                .into_owned();
            let message = unsafe { CStr::from_ptr(message) }
                .to_string_lossy()
                .into_owned();
            CAPTURED
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((level, target, message));
        }

        struct NoopRuntime;
        impl CaptiveProbeRuntime for NoopRuntime {
            fn probe_http(
                &self,
            ) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>> {
                Box::pin(async { CaptiveHttpProbeEvidence::Normal })
            }
            fn probe_resolver_and_network(
                &self,
                _http: CaptiveHttpProbeEvidence,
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
                Box::pin(async {
                    (
                        DirectDoHProbeEvidence::Success,
                        NetworkDnsProbeEvidence::NotRun,
                        ResolverProbeAvailability::Available { warming_up: false },
                    )
                })
            }
        }
        struct NoopSink;
        impl CaptiveEventSink for NoopSink {
            fn emit(&self, _event: CaptiveDetectorEvent) {}
        }

        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let blocklists_dir = dir.path().join("blocklists");
        std::fs::create_dir_all(&blocklists_dir).unwrap();
        let resolver = Arc::new(ResolverBackendImpl::new(
            state_file.to_string_lossy().into_owned(),
            blocklists_dir.to_string_lossy().into_owned(),
            None,
            None,
        ));
        let host = Arc::new(FfiAgentPlatformHost::new(0, "0.0.0".to_owned()));
        let cfg = AgentEngineConfig::new(
            state_file.clone(),
            dir.path().join("blocklist_settings.json"),
            blocklists_dir.to_string_lossy(),
        );
        let engine = Arc::new(AgentEngine::new(
            cfg,
            resolver,
            host,
            Arc::new(SystemAgentClock),
            NetworkReadyGate::new(),
            Arc::new(FfiUpdateHttpTransport::new(current_http_transport_callback)),
            Some(agent_runtime().handle().clone()),
        ));

        let detector_cell = Arc::new(OnceLock::new());
        let detector_handle = CaptiveDetectorHandle::spawn(
            crate::captive_ffi::captive_runtime().handle(),
            CaptivePortalConfig::default(),
            Arc::new(NoopRuntime),
            Arc::new(NoopSink),
        );
        let probe_gen = detector_handle.current_probe_generation();
        let _ = detector_cell.set(detector_handle);

        let sink = AgentCaptiveEventSink {
            engine: Arc::downgrade(&engine),
            detector: Arc::downgrade(&detector_cell),
            delivery_lock: Arc::new(Mutex::new(())),
        };

        let _log_guard = crate::log_hooks::install_test_log_callback(capture_notice);
        CAPTURED.lock().unwrap_or_else(|p| p.into_inner()).clear();

        sink.emit(CaptiveDetectorEvent::OutcomeConfirmed {
            old_outcome: None,
            new_outcome: CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: false,
            },
            probe_generation: probe_gen,
            lifecycle_generation: 7,
            diagnostics: CaptiveTransitionDiagnostics {
                http: CaptiveHttpProbeEvidence::Normal,
                direct_doh: DirectDoHProbeEvidence::Failure,
                network_dns: NetworkDnsProbeEvidence::Answered,
                warming_up: false,
                trigger: CaptiveRecheckTrigger::ServiceStart,
                announcing_polling: true,
                polling_interval_secs: 10,
            },
        });

        let captured = CAPTURED.lock().unwrap_or_else(|p| p.into_inner()).clone();
        assert!(
            captured.iter().any(|(level, target, msg)| *level == 5
                && target == "macdns_captive"
                && msg.contains("Captive connectivity transition http=")
                && msg.contains("network-dns=answered")),
            "expected level-5 macdns_captive notice with network-dns evidence, got: {captured:?}"
        );
        assert!(
            captured.iter().any(|(level, target, msg)| *level == 5
                && target == "macdns_captive"
                && msg.contains("Captive portal detected, polling every")),
            "expected level-5 macdns_captive polling notice, got: {captured:?}"
        );

        // Source-level persistence checks matching NetworkTransitionLogPersistenceTests.
        let agent_ffi_src = include_str!("agent_ffi.rs");
        assert!(agent_ffi_src.contains("format_detector_transition_notice("));
        assert!(agent_ffi_src.contains("format_detector_polling_notice("));
        assert!(
            agent_ffi_src.contains("crate::log_hooks::emit_notice(\"macdns_captive\", &notice)")
        );
        assert!(agent_ffi_src
            .contains("crate::log_hooks::emit_notice(\"macdns_captive\", &poll_notice)"));

        let captive_orch_src = include_str!("../../macdns-agent/src/captive_orch.rs");
        let transition_line = captive_orch_src
            .lines()
            .find(|line| line.contains("Captive connectivity transition http="))
            .expect("captive_orch.rs must format detector transitions");
        assert!(
            transition_line.contains("network-dns={network_dns}"),
            "transition notice must include network-dns={{network_dns}}: {transition_line}"
        );
    }

    #[test]
    fn captive_event_sink_drops_stale_healthy_after_invalidation_and_blocks_invalidation_during_delivery(
    ) {
        use crate::resolver_agent_e2e_tests::helpers::{
            allocate_free_loopback_port, HoldableBlocklistServer, IsolatedPaths, LoopbackDohServer,
            ResolverE2eGuard, TestPlatformHost,
        };
        use macdns_captive::detector::CaptiveTransitionDiagnostics;
        use std::ffi::CStr;
        use std::os::raw::c_char;
        use std::sync::atomic::AtomicBool;
        use std::sync::Condvar;
        use std::time::Instant;

        struct DeliveryBarrier {
            armed: AtomicBool,
            entered: (Mutex<bool>, Condvar),
            release: (Mutex<bool>, Condvar),
        }

        impl DeliveryBarrier {
            fn new() -> Self {
                Self {
                    armed: AtomicBool::new(false),
                    entered: (Mutex::new(false), Condvar::new()),
                    release: (Mutex::new(false), Condvar::new()),
                }
            }

            fn arm(&self) {
                *self.entered.0.lock().unwrap_or_else(|p| p.into_inner()) = false;
                *self.release.0.lock().unwrap_or_else(|p| p.into_inner()) = false;
                self.armed.store(true, Ordering::SeqCst);
            }

            fn release_all(&self) {
                self.armed.store(false, Ordering::SeqCst);
                let (lock, cv) = &self.release;
                *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
                cv.notify_all();
            }

            fn wait_entered(&self, timeout: Duration) -> bool {
                let (lock, cv) = &self.entered;
                let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                let (guard, _) = cv
                    .wait_timeout_while(guard, timeout, |entered| !*entered)
                    .unwrap_or_else(|p| p.into_inner());
                *guard
            }

            fn on_matching_notice(&self) {
                if self
                    .armed
                    .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    return;
                }
                {
                    let (lock, cv) = &self.entered;
                    *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
                    cv.notify_all();
                }
                let (lock, cv) = &self.release;
                let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cv.wait_timeout_while(guard, Duration::from_secs(5), |done| !*done);
            }
        }

        struct ReleaseOnDrop(&'static DeliveryBarrier);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.release_all();
            }
        }

        static BARRIER: OnceLock<DeliveryBarrier> = OnceLock::new();
        extern "C" fn pause_on_captive_notice(
            level: i32,
            target: *const c_char,
            _message: *const c_char,
        ) {
            if level != 5 {
                return;
            }
            let target = unsafe { CStr::from_ptr(target) }.to_string_lossy();
            if target == "macdns_captive" {
                if let Some(barrier) = BARRIER.get() {
                    barrier.on_matching_notice();
                }
            }
        }

        /// Probe runtime that always asks the detector to retry so background
        /// probes never emit `OutcomeConfirmed` and race explicit `sink.emit`.
        struct PendingRuntime;
        impl CaptiveProbeRuntime for PendingRuntime {
            fn probe_http(
                &self,
            ) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>> {
                Box::pin(async { CaptiveHttpProbeEvidence::Inconclusive })
            }

            fn probe_resolver_and_network(
                &self,
                _http: CaptiveHttpProbeEvidence,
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
                Box::pin(async {
                    (
                        DirectDoHProbeEvidence::NotRun,
                        NetworkDnsProbeEvidence::NotRun,
                        ResolverProbeAvailability::Available { warming_up: true },
                    )
                })
            }
        }

        let _e2e_guard = ResolverE2eGuard::acquire();
        let doh = LoopbackDohServer::start();
        let blocklist_srv = HoldableBlocklistServer::start();
        crate::providers::set_local_doh_upstream(doh.url(), doh.ca_pem()).unwrap();
        crate::blocklist_scheduler::sources::set_validated_base_url_override(
            &blocklist_srv.base_url(),
        )
        .unwrap();

        let paths = IsolatedPaths::new();
        let port = allocate_free_loopback_port();
        let host = Arc::new(TestPlatformHost::new());
        let (engine, _resolver) = paths.build_engine(port, Arc::clone(&host), None);

        let captive_cfg = CaptivePortalConfig {
            determination_interval: Duration::from_secs(60),
            error_retry_interval: Duration::from_secs(60),
            captive_polling_interval: Duration::from_secs(60),
            ..CaptivePortalConfig::default()
        };
        let (live_detector, detector_cell, sink) = build_live_captive_detector_with_runtime(
            &engine,
            captive_cfg,
            Arc::new(PendingRuntime),
        );
        engine.set_captive_detector(Arc::clone(&live_detector) as Arc<dyn CaptiveDetectorBackend>);

        assert!(
            engine.start_services(false, None, None, false),
            "engine must start resolver for captive sink generation test"
        );
        engine.drain_captive_queue();
        assert!(
            !engine.network_ready_gate().is_ready(),
            "network_ready gate must begin closed"
        );

        let detector_handle = detector_cell
            .get()
            .expect("detector handle must be initialized");
        let stale_probe_gen = detector_handle.current_probe_generation();
        let lifecycle_gen = engine.snapshot_lifecycle_state().lifecycle_generation;

        let healthy_diagnostics = CaptiveTransitionDiagnostics {
            http: CaptiveHttpProbeEvidence::Normal,
            direct_doh: DirectDoHProbeEvidence::Success,
            network_dns: NetworkDnsProbeEvidence::NotRun,
            warming_up: false,
            trigger: CaptiveRecheckTrigger::ServiceStart,
            announcing_polling: false,
            polling_interval_secs: 10,
        };

        // (a) Advance probe_generation via production invalidation, then deliver
        // an already-confirmed Healthy event carrying the stale pre-invalidation
        // probe_generation. The sink's generation check under delivery_lock must
        // drop it without opening network_ready.
        live_detector.invalidate_for_network_transition();
        let current_probe_gen = detector_handle.current_probe_generation();
        assert!(
            current_probe_gen > stale_probe_gen,
            "invalidation must advance probe_generation (before={stale_probe_gen}, after={current_probe_gen})"
        );

        sink.emit(CaptiveDetectorEvent::OutcomeConfirmed {
            old_outcome: None,
            new_outcome: CaptiveConnectivityOutcome::Healthy,
            probe_generation: stale_probe_gen,
            lifecycle_generation: lifecycle_gen,
            diagnostics: healthy_diagnostics,
        });
        engine.drain_captive_queue();
        assert!(
            !engine.network_ready_gate().is_ready(),
            "stale confirmed Healthy event delivered after invalidation must NOT open network_ready"
        );

        // (b) Pause an in-flight delivery inside AgentCaptiveEventSink::emit
        // while delivery_lock is held, then invoke production invalidation on
        // another thread and assert it waits until delivery releases the lock.
        let barrier = BARRIER.get_or_init(DeliveryBarrier::new);
        let _log_guard = crate::log_hooks::install_test_log_callback(pause_on_captive_notice);
        let _release_guard = ReleaseOnDrop(barrier);
        barrier.arm();

        let sink_for_thread = Arc::clone(&sink);
        let delivery_thread = std::thread::spawn(move || {
            sink_for_thread.emit(CaptiveDetectorEvent::OutcomeConfirmed {
                old_outcome: None,
                new_outcome: CaptiveConnectivityOutcome::Healthy,
                probe_generation: current_probe_gen,
                lifecycle_generation: lifecycle_gen,
                diagnostics: healthy_diagnostics,
            });
        });
        assert!(
            barrier.wait_entered(Duration::from_secs(2)),
            "in-flight delivery must enter AgentCaptiveEventSink notice emission while holding delivery_lock"
        );

        let inv_done = Arc::new((Mutex::new(false), Condvar::new()));
        let inv_done_bg = Arc::clone(&inv_done);
        let det_for_inv = Arc::clone(&live_detector);
        let invalidation_thread = std::thread::spawn(move || {
            det_for_inv.invalidate_for_network_transition();
            let (lock, cv) = &*inv_done_bg;
            *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
            cv.notify_all();
        });

        {
            let (lock, cv) = &*inv_done;
            let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            let (guard, _) = cv
                .wait_timeout_while(guard, Duration::from_millis(150), |done| !*done)
                .unwrap_or_else(|p| p.into_inner());
            assert!(
                !*guard,
                "invalidate_for_network_transition must stay blocked while sink.emit holds delivery_lock"
            );
        }
        assert_eq!(
            detector_handle.current_probe_generation(),
            current_probe_gen,
            "probe_generation must not advance while invalidation is blocked on delivery_lock"
        );

        let released_at = Instant::now();
        barrier.release_all();

        delivery_thread
            .join()
            .expect("in-flight delivery thread must complete cleanly");
        invalidation_thread
            .join()
            .expect("invalidation thread must complete promptly once delivery_lock is released");
        assert!(
            *inv_done.0.lock().unwrap_or_else(|p| p.into_inner()),
            "invalidation must complete after delivery releases delivery_lock"
        );
        assert!(
            released_at.elapsed() < Duration::from_secs(2),
            "invalidation must complete promptly after delivery release, took {:?}",
            released_at.elapsed()
        );
        assert!(
            detector_handle.current_probe_generation() > current_probe_gen,
            "invalidation must advance probe_generation once delivery finishes"
        );

        // Positive control: the current-generation Healthy event from (b) WAS
        // delivered and opens network_ready on this engine, confirming (a) was
        // genuinely blocked by the sink's probe_generation guard.
        engine.drain_captive_queue();
        assert!(
            engine.network_ready_gate().is_ready(),
            "current-generation Healthy event must release network_ready"
        );

        assert!(engine.stop_all_services(false, false, None, false));
    }
}
