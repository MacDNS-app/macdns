// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! C-ABI bridge for the `macdns_agent` policy and orchestration crate.
//!
//! Exports the pure-JSON policy evaluator (`dns_agent_eval_json` /
//! `dns_agent_free_json`), the platform HTTP transport hook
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
use macdns_agent::allowlist_ops::{
    classify_allowlist, AllowlistClassification, AllowlistEntry, AllowlistOrchestrator,
};
use macdns_agent::blocklist_ops::{
    BlocklistOrchestrator, BlocklistSettings, BlocklistSettingsMutation, BlocklistSettingsStore,
    StagedBlocklistUpdate, StateFileBlocklistSettingsStore,
};
use macdns_agent::captive_orch::{
    format_detector_polling_notice, format_detector_transition_notice,
};
use macdns_agent::engine::{AgentEngine, AgentEngineConfig, DEFAULT_RESOLVER_PORT};
use macdns_agent::lifecycle::{CaptiveBypassApprovalRecord, LifecycleState, RestoreSession};
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::policies::LicenseStatusChangeAction;
use macdns_agent::traits::{
    AgentPlatformHost, AgentResolverBackend, AllowlistListError, AllowlistResolverBackend,
    BlocklistResolverBackend, CaptiveDetectorBackend, CaptivePortalStatus, CaptiveRecheckTrigger,
    DarwinNotificationKind, EphemeralRoute, NetworkProfileSnapshot, ProxyControlStateReport,
    ResolverLifecycleState, ResolverOptions, ResolverStatsSnapshot, SessionBlocklistApplyResult,
    SessionBlocklistUpdateResult, SystemAgentClock,
};
use macdns_agent::update_checker::{UpdateChecker, UpdateInfo, APPCAST_FEED_URL};
use macdns_captive::connectivity::{
    CaptiveConnectivityOutcome, CaptiveConnectivityPolicy, CaptiveHttpProbeEvidence,
    DirectDoHProbeEvidence, NetworkDnsProbeEvidence, ResolverProbeAvailability,
};
use macdns_captive::detector::{
    CaptiveDetectorEvent, CaptiveDetectorHandle, CaptiveEventSink, CaptivePortalConfig,
    CaptiveProbeRuntime,
};
use macdns_captive::http_probe::{
    ReqwestHttpProbeClient, TransportHttpProbeClient, DEFAULT_APPLE_PROBE_URL,
};
use macdns_config::base64;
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
/// Independent of `dns_init`/`dns_shutdown` so update checks and stopped-state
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
    use_host_config_core: bool,
    has_host_on_network_ready: bool,
}

impl FfiAgentPlatformHost {
    fn new(handle_id: u64, use_host_config_core: bool, has_host_on_network_ready: bool) -> Self {
        Self {
            handle_id,
            use_host_config_core,
            has_host_on_network_ready,
        }
    }

    fn call_host(&self, request: Value) -> Option<Value> {
        let cb = current_host_callback()?;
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
        let raw = slot.bytes?;
        serde_json::from_slice(&raw).ok()
    }
}

impl AgentPlatformHost for FfiAgentPlatformHost {
    fn ensure_directories_exist(&self) -> Result<(), String> {
        let Some(reply) = self.call_host(json!({ "op": "ensure_directories_exist" })) else {
            return Ok(());
        };
        if reply["ok"] == json!(false) {
            return Err(reply["error"]
                .as_str()
                .unwrap_or("ensure_directories_exist failed")
                .to_owned());
        }
        Ok(())
    }

    fn start_network_monitor(&self, lifecycle_generation: u64) -> bool {
        self.call_host(json!({
            "op": "start_network_monitor",
            "lifecycle_generation": lifecycle_generation,
        }))
        .and_then(|v| v["started"].as_bool())
        .unwrap_or(false)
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

    fn is_network_connected(&self) -> bool {
        self.call_host(json!({ "op": "is_network_connected" }))
            .and_then(|v| v["connected"].as_bool())
            .unwrap_or(false)
    }

    fn proxy_control_ensure_session(&self) {
        let _ = self.call_host(json!({ "op": "proxy_control_ensure_session" }));
    }

    fn proxy_control_disconnect(&self) {
        let _ = self.call_host(json!({ "op": "proxy_control_disconnect" }));
    }

    fn proxy_control_state_report(&self, timeout_ms: u64) -> ProxyControlStateReport {
        let Some(reply) = self.call_host(json!({
            "op": "proxy_control_state_report",
            "timeout_ms": timeout_ms,
        })) else {
            return ProxyControlStateReport::default();
        };
        ProxyControlStateReport {
            interception_state: reply["interception_state"].as_str().map(str::to_owned),
            interception_reason: reply["interception_reason"].as_str().map(str::to_owned),
            provider_version: reply["provider_version"].as_str().map(str::to_owned),
            unreachable: reply["unreachable"].as_bool(),
        }
    }

    fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
        let kind_str = match kind {
            DarwinNotificationKind::ProxyEnable => "proxy_enable",
            DarwinNotificationKind::ProxyDisable => "proxy_disable",
            DarwinNotificationKind::BypassEnable => "bypass_enable",
            DarwinNotificationKind::BypassDisable => "bypass_disable",
            DarwinNotificationKind::WakeBypassProbe => "wake_bypass_probe",
            DarwinNotificationKind::CaptivePortalDetected => "captive_portal_detected",
            DarwinNotificationKind::CaptivePortalResolved => "captive_portal_resolved",
            DarwinNotificationKind::LicenseStatusChanged => "license_status_changed",
            DarwinNotificationKind::UpdateAvailable => "update_available",
            DarwinNotificationKind::StateChanged => "state_changed",
            DarwinNotificationKind::Custom(ref name) => name.as_str(),
        };
        let _ = self.call_host(json!({
            "op": "post_darwin_notification",
            "kind": kind_str,
        }));
    }

    fn license_cached_service_allowed(&self) -> bool {
        self.call_host(json!({ "op": "license_cached_service_allowed" }))
            .and_then(|v| v["allowed"].as_bool())
            .unwrap_or(false)
    }

    fn license_set_services_running(&self, running: bool) {
        let _ = self.call_host(json!({
            "op": "license_set_services_running",
            "running": running,
        }));
    }

    fn current_network_identity(&self) -> Option<String> {
        self.call_host(json!({ "op": "current_network_identity" }))
            .and_then(|v| v["identity"].as_str().map(str::to_owned))
    }

    fn dhcp_dns_servers(&self) -> Vec<String> {
        self.call_host(json!({ "op": "dhcp_dns_servers" }))
            .and_then(|v| {
                v["servers"].as_array().map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    fn current_ephemeral_routes(&self) -> Vec<EphemeralRoute> {
        let Some(reply) = self.call_host(json!({ "op": "current_ephemeral_routes" })) else {
            return Vec::new();
        };
        let Some(items) = reply["routes"].as_array() else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|item| {
                let domain = item["domain"].as_str()?.to_owned();
                let servers: Vec<String> = if let Some(arr) = item["servers"].as_array() {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(str::to_owned))
                        .collect()
                } else if let Some(ip) = item["forward_ip"]
                    .as_str()
                    .or_else(|| item["forwardIP"].as_str())
                {
                    vec![ip.to_owned()]
                } else {
                    Vec::new()
                };
                if servers.is_empty() {
                    return None;
                }
                Some(EphemeralRoute { domain, servers })
            })
            .collect()
    }

    fn current_network_profile(&self) -> NetworkProfileSnapshot {
        let Some(reply) = self.call_host(json!({ "op": "current_network_profile" })) else {
            return NetworkProfileSnapshot::default();
        };
        let dns_servers = reply["dns_servers"]
            .as_array()
            .or_else(|| reply["resolvers"].as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let search_domains = reply["search_domains"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let primary_interface = reply["primary_interface"]
            .as_str()
            .or_else(|| reply["interface"].as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let interface_index = reply["interface_index"]
            .as_u64()
            .or_else(|| reply["interfaceIndex"].as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        NetworkProfileSnapshot {
            primary_interface,
            interface_index,
            network_identity: reply["network_identity"].as_str().map(str::to_owned),
            dns_servers,
            search_domains,
            is_connected: reply["is_connected"].as_bool().unwrap_or(false),
            has_ipv4: reply["has_ipv4"]
                .as_bool()
                .or_else(|| reply["ipv4"].as_bool())
                .unwrap_or(false),
            has_ipv6: reply["has_ipv6"]
                .as_bool()
                .or_else(|| reply["ipv6"].as_bool())
                .unwrap_or(false),
        }
    }

    fn license_reconcile_after_wake(&self) {
        let _ = self.call_host(json!({ "op": "license_reconcile_after_wake" }));
    }

    fn emit_notice(&self, message: &str) {
        crate::log_hooks::emit_notice("macdns_agent", message);
    }

    fn on_network_ready(
        &self,
        reason: &str,
        stop_generation: u64,
        captive_outcome_generation: u64,
        network_ready_generation: u64,
    ) -> bool {
        let _ = self.call_host(json!({
            "op": "on_network_ready",
            "reason": reason,
            "stop_generation": stop_generation,
            "captive_outcome_generation": captive_outcome_generation,
            "network_ready_generation": network_ready_generation,
        }));
        self.has_host_on_network_ready
    }

    fn config_validate_override(
        &self,
        meta: &[u8],
        doc1: Option<&[u8]>,
        doc2: Option<&[u8]>,
    ) -> Option<Result<String, String>> {
        if !self.use_host_config_core {
            return None;
        }
        let Some(reply) = self.call_host(json!({
            "op": "config_validate",
            "meta_b64": base64::encode(meta),
            "doc1_b64": doc1.map(base64::encode),
            "doc2_b64": doc2.map(base64::encode),
        })) else {
            return Some(Err("host config_validate returned no reply".to_owned()));
        };
        if reply["ok"] == json!(true) {
            if let Some(envelope_json) = reply["envelope_json"].as_str() {
                return Some(Ok(envelope_json.to_owned()));
            }
            return Some(Err("host config_validate missing envelope_json".to_owned()));
        }
        Some(Err(reply["error"]
            .as_str()
            .unwrap_or("host config_validate failed")
            .to_owned()))
    }

    fn config_store_override(
        &self,
        meta: &[u8],
        doc1: Option<&[u8]>,
        doc2: Option<&[u8]>,
    ) -> Option<Result<String, String>> {
        if !self.use_host_config_core {
            return None;
        }
        let Some(reply) = self.call_host(json!({
            "op": "config_store",
            "meta_b64": base64::encode(meta),
            "doc1_b64": doc1.map(base64::encode),
            "doc2_b64": doc2.map(base64::encode),
        })) else {
            return Some(Err("host config_store returned no reply".to_owned()));
        };
        if reply["ok"] == json!(true) {
            if let Some(envelope_json) = reply["envelope_json"].as_str() {
                return Some(Ok(envelope_json.to_owned()));
            }
            return Some(Err("host config_store missing envelope_json".to_owned()));
        }
        Some(Err(reply["error"]
            .as_str()
            .unwrap_or("host config_store failed")
            .to_owned()))
    }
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

    fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot> {
        let raw = crate::stats::snapshot();
        Some(ResolverStatsSnapshot {
            below_nxdomain_hits: raw.below_nxdomain_hits,
            blocked: raw.blocked,
            cache_hits: raw.cache_hits,
            cache_misses: raw.cache_misses,
            prefetch_refills: raw.prefetch_refills,
            queries_total: raw.queries_total,
            rebinding_filtered: raw.rebinding_filtered,
            servfail: raw.servfail,
            stale_served: raw.stale_served,
            tcp_overload_drops: raw.tcp_overload_drops,
            udp_overload_drops: raw.udp_overload_drops,
        })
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
        let payload = json!({
            "ipv4": profile.has_ipv4,
            "ipv6": profile.has_ipv6,
            "interface": profile.primary_interface.as_deref().unwrap_or(""),
            "interfaceIndex": profile.interface_index,
            "resolvers": profile.dns_servers,
        });
        let raw = payload.to_string();
        crate::dns_apply_network_snapshot_in_process(Some(&raw))
    }

    fn enable_forwarding(&self, servers: &[String]) -> bool {
        crate::dns_enable_forwarding_in_process(servers)
    }

    fn on_network_change(&self) {
        crate::dns_notify_network_change_in_process();
    }
}

/// Host-forwarded captive detector used in hermetic Swift acceptance tests
/// (`use_host_captive_detector: true`).
struct HostCaptiveDetector(Arc<FfiAgentPlatformHost>);

impl CaptiveDetectorBackend for HostCaptiveDetector {
    fn invalidate_for_network_transition(&self) {
        let _ = self
            .0
            .call_host(json!({ "op": "captive_invalidate_network" }));
    }

    fn supersede_pending_callbacks(&self) {
        let _ = self
            .0
            .call_host(json!({ "op": "captive_supersede_pending" }));
    }

    fn get_current_status(&self) -> CaptivePortalStatus {
        let raw = self
            .0
            .call_host(json!({ "op": "captive_get_status" }))
            .and_then(|v| v["status"].as_str().map(str::to_owned));
        match raw.as_deref() {
            Some("normal") => CaptivePortalStatus::Normal,
            Some("captive") => CaptivePortalStatus::Captive,
            Some("dns_intercepted") | Some("dnsIntercepted") => CaptivePortalStatus::DnsIntercepted,
            _ => CaptivePortalStatus::Unknown,
        }
    }

    fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64) {
        let _ = self.0.call_host(json!({
            "op": "captive_force_recheck",
            "trigger": trigger.as_str(),
            "lifecycle_generation": lifecycle_generation,
        }));
    }

    fn schedule_retry_after_resolver_prep_failure(
        &self,
        lifecycle_generation: u64,
        failure_count: i32,
        max_failures: i32,
    ) {
        let _ = self.0.call_host(json!({
            "op": "captive_schedule_prep_retry",
            "lifecycle_generation": lifecycle_generation,
            "failure_count": failure_count,
            "max_failures": max_failures,
        }));
    }
}

/// Production captive probe runtime wired directly to `AgentPlatformHost`
/// and in-process resolver probes (no global `DHCP_SERVERS` round-trip).
struct AgentCaptiveProbeRuntime {
    host: Arc<dyn AgentPlatformHost>,
    http_probe_timeout: Duration,
    http_client: Option<ReqwestHttpProbeClient>,
    #[cfg(any(test, feature = "test-hooks"))]
    test_http_client: Option<ReqwestHttpProbeClient>,
}

impl AgentCaptiveProbeRuntime {
    fn new(host: Arc<dyn AgentPlatformHost>, http_probe_timeout: Duration) -> Self {
        let http_client = match ReqwestHttpProbeClient::new(http_probe_timeout) {
            Ok(client) => Some(client),
            Err(error) => {
                log::error!("agent captive HTTP probe client init failed: {error}");
                None
            }
        };
        #[cfg(any(test, feature = "test-hooks"))]
        let test_http_client = match ReqwestHttpProbeClient::new(http_probe_timeout) {
            Ok(mut client) => {
                client.set_honor_debug_file(false);
                Some(client)
            }
            Err(error) => {
                log::error!("agent captive test HTTP probe client init failed: {error}");
                None
            }
        };
        Self {
            host,
            http_probe_timeout,
            http_client,
            #[cfg(any(test, feature = "test-hooks"))]
            test_http_client,
        }
    }
}

impl CaptiveProbeRuntime for AgentCaptiveProbeRuntime {
    fn probe_http(&self) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>> {
        Box::pin(async move {
            #[cfg(any(test, feature = "test-hooks"))]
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
    network_ready_initially_open: bool,
    #[serde(default)]
    use_host_config_core: bool,
    #[serde(default)]
    use_host_captive_detector: bool,
    #[serde(default)]
    use_host_license_admission: bool,
    #[serde(default)]
    license_file: Option<String>,
    #[serde(default)]
    keygen_trial_token: Option<String>,
    #[serde(default)]
    license_request_timeout_secs: Option<f64>,
    #[serde(default)]
    license_validation_wait_timeout_secs: Option<f64>,
    #[serde(default)]
    has_host_on_network_ready: bool,
    #[serde(default)]
    captive_protection_restore_retry_interval_ms: Option<u64>,
    #[serde(default)]
    feed_url: Option<String>,
    #[serde(default)]
    current_version: Option<String>,
}

struct AgentFfiHandle {
    default_state_file: String,
    blocklists_dir: String,
    current_version: Arc<Mutex<String>>,
    update_checker: UpdateChecker,
    resolver: Arc<ResolverBackendImpl>,
    blocklist_store: Option<Arc<ResolverStateFileBlocklistSettingsStore>>,
    blocklist_orchestrator: OnceLock<BlocklistOrchestrator>,
    allowlist: AllowlistOrchestrator,
    engine: Option<Arc<AgentEngine>>,
}

impl AgentFfiHandle {
    fn from_config(handle_id: u64, config: AgentHandleConfig) -> Self {
        let feed_url = config
            .feed_url
            .unwrap_or_else(|| APPCAST_FEED_URL.to_owned());
        let initial_version = config
            .current_version
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "0.0.0".to_owned());
        let current_version = Arc::new(Mutex::new(initial_version));
        let version_reader = Arc::clone(&current_version);
        let transport = Arc::new(FfiUpdateHttpTransport::new(current_http_transport_callback));
        let update_checker = UpdateChecker::new(
            feed_url.clone(),
            Arc::clone(&transport) as Arc<dyn macdns_agent::traits::UpdateHttpTransport>,
            Arc::new(move || {
                version_reader
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
            }),
        );

        let resolver = Arc::new(ResolverBackendImpl::new(
            config.state_file.clone(),
            config.blocklists_dir.clone(),
            config.resolver_cache_file.clone(),
            config.query_history_db.clone(),
        ));
        let (blocklist_store, engine) = if !config.state_file.is_empty()
            && !config.blocklists_dir.is_empty()
        {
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
            engine_cfg.update_checker_enabled = false;
            engine_cfg.arm_network_ready_timeout_fallback = false;
            engine_cfg.appcast_feed_url = feed_url;
            engine_cfg.use_host_license_admission = config.use_host_license_admission;
            if let Some(retry_ms) = config.captive_protection_restore_retry_interval_ms {
                engine_cfg.captive_protection_restore_retry_interval =
                    Duration::from_millis(retry_ms);
            }

            let gate = if config.network_ready_initially_open {
                NetworkReadyGate::already_ready()
            } else {
                NetworkReadyGate::new()
            };
            let host = Arc::new(FfiAgentPlatformHost::new(
                handle_id,
                config.use_host_config_core,
                config.has_host_on_network_ready,
            ));
            let engine = Arc::new(AgentEngine::new(
                engine_cfg,
                Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
                Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
                Arc::new(SystemAgentClock),
                gate,
                Some(transport as Arc<dyn macdns_agent::traits::UpdateHttpTransport>),
                Some(agent_runtime().handle().clone()),
            ));
            engine.start_captive_worker();
            if config.use_host_captive_detector {
                engine.set_captive_detector(Arc::new(HostCaptiveDetector(host)));
            } else {
                let detector =
                    build_live_captive_detector(&engine, host, CaptivePortalConfig::default());
                engine.set_captive_detector(detector);
            }
            if !config.use_host_license_admission {
                if let Some(license_path) = config.license_file.as_deref().filter(|s| !s.is_empty())
                {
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
                            Duration::from_secs_f64(request_timeout_secs),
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
                    match RustLicenseManager::from_config_with_platform_hooks(
                        lic_cfg,
                        Arc::new(system_wall_clock_secs),
                        Arc::new(crate::license_ffi::native_monotonic_secs),
                        crate::license_ffi::native_fingerprint_provider(),
                        Some(on_status_change),
                        None,
                        Some(license_transport),
                        crate::license_ffi::native_host_metadata_provider(),
                    ) {
                        Ok(manager) => {
                            engine.set_license_manager_with_runtime(
                                manager,
                                license_rt.handle().clone(),
                            );
                        }
                        Err(error) => {
                            log::error!(
                                    "dns_agent_create: failed to initialize in-process LicenseManager: {error}"
                                );
                        }
                    }
                }
            }
            (Some(store), Some(engine))
        } else {
            (None, None)
        };
        let allowlist =
            AllowlistOrchestrator::new(Arc::clone(&resolver) as Arc<dyn AllowlistResolverBackend>);

        Self {
            default_state_file: config.state_file,
            blocklists_dir: config.blocklists_dir,
            current_version,
            update_checker,
            resolver,
            blocklist_store,
            blocklist_orchestrator: OnceLock::new(),
            allowlist,
            engine,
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

    fn blocklist_orchestrator(&self) -> Result<&BlocklistOrchestrator, (&'static str, String)> {
        let store = self.blocklist_store.as_ref().ok_or_else(|| {
            (
                "invalid_argument",
                "handle was created without state_file and blocklists_dir".to_string(),
            )
        })?;
        Ok(self.blocklist_orchestrator.get_or_init(|| {
            // In Slice 3A, Swift's `NetworkReadyWorkGate` owns boot-time deferral
            // for `J18` until Slice 3B moves `NetworkReadySignal` into Rust.
            BlocklistOrchestrator::new(
                Arc::clone(&self.resolver) as Arc<dyn BlocklistResolverBackend>,
                Arc::clone(store) as Arc<dyn BlocklistSettingsStore>,
                self.blocklists_dir.clone(),
                NetworkReadyGate::already_ready(),
            )
        }))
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

#[derive(Debug, Deserialize)]
struct BlocklistRollbackDoc {
    expected_current: BlocklistSettings,
    previous: BlocklistSettings,
}

#[derive(Debug, Deserialize)]
struct BlocklistFinishRefreshDoc {
    new_settings: BlocklistSettings,
    previous_settings: BlocklistSettings,
}

#[derive(Debug, Deserialize)]
struct AllowlistEntryDoc {
    domain: String,
    enabled: bool,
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

fn parse_captive_outcome_str(
    raw: &str,
    field: &str,
) -> Result<CaptiveConnectivityOutcome, (&'static str, String)> {
    match raw {
        "healthy" => Ok(CaptiveConnectivityOutcome::Healthy),
        "captive" => Ok(CaptiveConnectivityOutcome::Captive),
        "compatibility_required_not_cleared" => {
            Ok(CaptiveConnectivityOutcome::CompatibilityRequired {
                portal_cleared: false,
            })
        }
        "compatibility_required_cleared" => Ok(CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        }),
        _ => Err((
            "invalid_argument",
            format!("cmd.{field} is not a recognized captive connectivity outcome"),
        )),
    }
}

fn opt_captive_outcome(
    obj: &json_codec::JsonObject,
    key: &str,
) -> Result<Option<CaptiveConnectivityOutcome>, (&'static str, String)> {
    match obj.get(key) {
        None | Some(RawJsonValue::Null) => Ok(None),
        Some(RawJsonValue::String(s)) => parse_captive_outcome_str(s, key).map(Some),
        Some(_) => Err((
            "invalid_argument",
            format!("cmd.{key} must be a string or null"),
        )),
    }
}

fn encode_approval_record(record: &CaptiveBypassApprovalRecord) -> Value {
    json!({
        "network_identity": record.network_identity,
        "granted_at_ref_secs": record.granted_at_ref_secs,
        "expires_at_ref_secs": record.expires_at_ref_secs,
    })
}

fn encode_lifecycle_state(state: &LifecycleState, resolver_running: bool) -> Value {
    json!({
        "is_starting_services": state.is_starting_services,
        "is_stopping_services": state.is_stopping_services,
        "is_restoring_services": state.is_restoring_services,
        "stop_generation": state.stop_generation,
        "explicit_stop_generation": state.explicit_stop_generation,
        "lifecycle_generation": state.lifecycle_generation,
        "accepts_network_callbacks": state.accepts_network_callbacks,
        "captive_portal_bypass_enabled": state.captive_portal_bypass_enabled,
        "is_in_forwarding_mode": state.is_in_forwarding_mode,
        "has_captive_full_bypass_approval": state.has_approval(),
        "captive_full_bypass_approval": state
            .captive_full_bypass_approval
            .as_ref()
            .map(encode_approval_record),
        "captive_protection_restore_pending": state.captive_protection_restore_pending,
        "forwarding_transition_generation": state.forwarding_transition_generation,
        "captive_outcome_generation": state.captive_outcome_generation,
        "network_ready_generation": state.network_ready_generation,
        "resolver_running": resolver_running,
    })
}

fn dispatch_command(
    handle: &AgentFfiHandle,
    op: &str,
    cmd_obj: &json_codec::JsonObject,
    doc_bytes: Option<&[u8]>,
) -> Result<Value, (&'static str, String)> {
    match op {
        "update_check_once" => {
            if let Some(version_val) = cmd_obj.get("current_version") {
                match version_val {
                    RawJsonValue::Null => {}
                    RawJsonValue::String(version) => {
                        *handle
                            .current_version
                            .lock()
                            .unwrap_or_else(|p| p.into_inner()) = version.clone();
                    }
                    _ => {
                        return Err((
                            "invalid_argument",
                            "cmd.current_version must be a string or null".to_string(),
                        ));
                    }
                }
            }
            let info = agent_runtime().block_on(handle.update_checker.check_for_updates());
            Ok(encode_update_info(info))
        }
        "update_get_cached" => {
            let info = handle.update_checker.get_cached_update_info();
            Ok(encode_update_info(info))
        }
        "blocklist_get_settings" => {
            let store = handle.blocklist_store.as_ref().ok_or_else(|| {
                (
                    "invalid_argument",
                    "handle was created without state_file and blocklists_dir".to_string(),
                )
            })?;
            let settings = store.settings();
            serde_json::to_value(&settings).map_err(|err| {
                (
                    "invalid_argument",
                    format!("failed to serialize blocklist settings: {err}"),
                )
            })
        }
        "blocklist_bootstrap" => {
            let store = handle.blocklist_store.as_ref().ok_or_else(|| {
                (
                    "invalid_argument",
                    "handle was created without state_file and blocklists_dir".to_string(),
                )
            })?;
            let bootstrapped = store.bootstrap_settings();
            Ok(json!({ "bootstrapped": bootstrapped }))
        }
        "blocklist_update_settings" => {
            let reload_after_update = match cmd_obj.get("reload_after_update") {
                None => false,
                Some(RawJsonValue::Bool(v)) => *v,
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.reload_after_update must be a boolean".to_string(),
                    ));
                }
            };
            let expected_session = match cmd_obj.get("expected_session") {
                None | Some(RawJsonValue::Null) => None,
                Some(RawJsonValue::Number(num)) => {
                    let parsed = num.as_str().parse::<u64>().map_err(|_| {
                        (
                            "invalid_argument",
                            "cmd.expected_session must be an unsigned integer or null".to_string(),
                        )
                    })?;
                    Some(parsed)
                }
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.expected_session must be an unsigned integer or null".to_string(),
                    ));
                }
            };
            let allow_refresh = match cmd_obj.get("allow_refresh") {
                None => true,
                Some(RawJsonValue::Bool(v)) => *v,
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.allow_refresh must be a boolean".to_string(),
                    ));
                }
            };
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for blocklist_update_settings".to_string(),
                )
            })?;
            let _ = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let settings: BlocklistSettings = serde_json::from_slice(doc).map_err(|err| {
                (
                    "invalid_argument",
                    format!("invalid blocklist settings doc: {err}"),
                )
            })?;
            let orchestrator = handle.blocklist_orchestrator()?;
            let updated = agent_runtime().block_on(orchestrator.update_settings_for_session(
                settings,
                reload_after_update,
                expected_session,
                allow_refresh,
            ));
            Ok(json!({ "updated": updated }))
        }
        "blocklist_stage_settings" => {
            let reload_after_update = match cmd_obj.get("reload_after_update") {
                None => false,
                Some(RawJsonValue::Bool(v)) => *v,
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.reload_after_update must be a boolean".to_string(),
                    ));
                }
            };
            let expected_session = match cmd_obj.get("expected_session") {
                None | Some(RawJsonValue::Null) => None,
                Some(RawJsonValue::Number(num)) => {
                    let parsed = num.as_str().parse::<u64>().map_err(|_| {
                        (
                            "invalid_argument",
                            "cmd.expected_session must be an unsigned integer or null".to_string(),
                        )
                    })?;
                    Some(parsed)
                }
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.expected_session must be an unsigned integer or null".to_string(),
                    ));
                }
            };
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for blocklist_stage_settings".to_string(),
                )
            })?;
            let _ = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let settings: BlocklistSettings = serde_json::from_slice(doc).map_err(|err| {
                (
                    "invalid_argument",
                    format!("invalid blocklist settings doc: {err}"),
                )
            })?;
            let orchestrator = handle.blocklist_orchestrator()?;
            match orchestrator.stage_settings_update(
                settings,
                reload_after_update,
                expected_session,
            ) {
                StagedBlocklistUpdate::Completed => Ok(json!({ "status": "completed" })),
                StagedBlocklistUpdate::Rejected => Ok(json!({ "status": "rejected" })),
                StagedBlocklistUpdate::NeedsRefresh {
                    previous_settings,
                    session_generation,
                    is_first_enable,
                } => {
                    let prev_json = serde_json::to_value(&previous_settings).map_err(|err| {
                        (
                            "invalid_argument",
                            format!("failed to serialize previous settings: {err}"),
                        )
                    })?;
                    Ok(json!({
                        "status": "needs_refresh",
                        "previous_settings": prev_json,
                        "session_generation": session_generation,
                        "is_first_enable": is_first_enable,
                    }))
                }
            }
        }
        "blocklist_finish_settings_refresh" => {
            let reload_after_update = match cmd_obj.get("reload_after_update") {
                None => false,
                Some(RawJsonValue::Bool(v)) => *v,
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.reload_after_update must be a boolean".to_string(),
                    ));
                }
            };
            let expected_session = match cmd_obj.get("expected_session") {
                Some(RawJsonValue::Number(num)) => num.as_str().parse::<u64>().map_err(|_| {
                    (
                        "invalid_argument",
                        "cmd.expected_session must be an unsigned integer".to_string(),
                    )
                })?,
                _ => {
                    return Err((
                        "invalid_argument",
                        "cmd.expected_session must be an unsigned integer".to_string(),
                    ));
                }
            };
            let is_first_enable = match cmd_obj.get("is_first_enable") {
                Some(RawJsonValue::Bool(v)) => *v,
                _ => {
                    return Err((
                        "invalid_argument",
                        "cmd.is_first_enable must be a boolean".to_string(),
                    ));
                }
            };
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for blocklist_finish_settings_refresh".to_string(),
                )
            })?;
            let _ = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let payload: BlocklistFinishRefreshDoc =
                serde_json::from_slice(doc).map_err(|err| {
                    (
                        "invalid_argument",
                        format!("invalid blocklist finish refresh doc: {err}"),
                    )
                })?;
            let orchestrator = handle.blocklist_orchestrator()?;
            let updated = agent_runtime().block_on(orchestrator.finish_staged_refresh(
                payload.new_settings,
                payload.previous_settings,
                expected_session,
                reload_after_update,
                is_first_enable,
            ));
            Ok(json!({ "updated": updated }))
        }
        "blocklist_rollback" => {
            let expected_session = match cmd_obj.get("expected_session") {
                None | Some(RawJsonValue::Null) => None,
                Some(RawJsonValue::Number(num)) => {
                    let parsed = num.as_str().parse::<u64>().map_err(|_| {
                        (
                            "invalid_argument",
                            "cmd.expected_session must be an unsigned integer or null".to_string(),
                        )
                    })?;
                    Some(parsed)
                }
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.expected_session must be an unsigned integer or null".to_string(),
                    ));
                }
            };
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for blocklist_rollback".to_string(),
                )
            })?;
            let _ = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let payload: BlocklistRollbackDoc = serde_json::from_slice(doc).map_err(|err| {
                (
                    "invalid_argument",
                    format!("invalid blocklist rollback doc: {err}"),
                )
            })?;
            let orchestrator = handle.blocklist_orchestrator()?;
            let rolled_back = orchestrator.rollback(
                &payload.expected_current,
                &payload.previous,
                expected_session,
            );
            Ok(json!({ "rolled_back": rolled_back }))
        }
        "blocklist_force_update" => {
            let expected_session = match cmd_obj.get("expected_session") {
                None | Some(RawJsonValue::Null) => None,
                Some(RawJsonValue::Number(num)) => {
                    let parsed = num.as_str().parse::<u64>().map_err(|_| {
                        (
                            "invalid_argument",
                            "cmd.expected_session must be an unsigned integer or null".to_string(),
                        )
                    })?;
                    Some(parsed)
                }
                Some(_) => {
                    return Err((
                        "invalid_argument",
                        "cmd.expected_session must be an unsigned integer or null".to_string(),
                    ));
                }
            };
            let orchestrator = handle.blocklist_orchestrator()?;
            let refreshed = match expected_session {
                Some(session) => {
                    agent_runtime().block_on(orchestrator.force_update_for_session(session))
                }
                None => agent_runtime().block_on(orchestrator.force_update()),
            };
            Ok(json!({ "refreshed": refreshed }))
        }
        "allowlist_sync_boot" => {
            if handle.default_state_file.is_empty() {
                return Err((
                    "invalid_argument",
                    "handle was created without a bound state_file".to_string(),
                ));
            }
            if let Some(override_val) = cmd_obj.get("state_file") {
                match override_val {
                    RawJsonValue::String(path) if path == &handle.default_state_file => {}
                    _ => {
                        return Err((
                            "invalid_argument",
                            "cmd.state_file does not match handle's bound state_file".to_string(),
                        ));
                    }
                }
            }
            let synced = handle
                .allowlist
                .sync_boot_from_state(&handle.default_state_file);
            Ok(json!({ "synced": synced }))
        }
        "allowlist_sync_strict" => {
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for allowlist_sync_strict".to_string(),
                )
            })?;
            let _ = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let raw_entries: Vec<AllowlistEntryDoc> =
                serde_json::from_slice(doc).map_err(|err| {
                    (
                        "invalid_argument",
                        format!("invalid allowlist entries doc: {err}"),
                    )
                })?;
            let entries: Vec<AllowlistEntry> = raw_entries
                .into_iter()
                .map(|e| AllowlistEntry::new(e.domain, e.enabled))
                .collect();
            let result = handle.allowlist.sync_to_lmdb_strict(&entries);
            Ok(json!({
                "success": result.success,
                "added": result.added,
                "removed": result.removed,
            }))
        }
        "allowlist_classify" => {
            let doc = doc_bytes.ok_or_else(|| {
                (
                    "null_input",
                    "doc is required for allowlist_classify".to_string(),
                )
            })?;
            let parsed = parse_validated_json("doc", doc, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
            let Some(obj) = parsed.as_object() else {
                return Err(("invalid_argument", "doc must be a JSON object".to_string()));
            };
            match classify_allowlist(obj) {
                AllowlistClassification::Missing => {
                    Ok(json!({ "status": "missing", "domains": null }))
                }
                AllowlistClassification::Invalid => {
                    Ok(json!({ "status": "invalid", "domains": null }))
                }
                AllowlistClassification::Valid(domains) => {
                    let wire: Vec<Value> = domains
                        .into_iter()
                        .map(|d| {
                            json!({
                                "id": d.id.to_string(),
                                "domain": d.domain,
                                "enabled": d.enabled,
                            })
                        })
                        .collect();
                    Ok(json!({ "status": "valid", "domains": wire }))
                }
            }
        }
        "engine_initialize_launch" => {
            let engine = handle.engine()?;
            engine.initialize_launch();
            Ok(json!({ "initialized": true }))
        }
        "engine_bootstrap" => {
            let engine = handle.engine()?;
            let bootstrapped = engine.bootstrap_required_files().is_some();
            let history_configured = engine.configure_history_at_launch();
            Ok(json!({
                "bootstrapped": bootstrapped,
                "history_configured": history_configured,
            }))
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
        "engine_begin_restore" => {
            let engine = handle.engine()?;
            match engine.begin_restore_if_enabled() {
                Some(session) => Ok(json!({
                    "acquired": true,
                    "should_restore": true,
                    "captured_lifecycle_generation": session.captured_lifecycle_generation,
                    "captured_stop_generation": session.captured_stop_generation,
                })),
                None => Ok(json!({
                    "acquired": false,
                    "should_restore": false,
                    "captured_lifecycle_generation": null,
                    "captured_stop_generation": null,
                })),
            }
        }
        "engine_finish_restore" => {
            let engine = handle.engine()?;
            let license_allowed = opt_bool(cmd_obj, "license_allowed")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.license_allowed is required".to_string(),
                )
            })?;
            let captured_lifecycle_generation = opt_u64(cmd_obj, "captured_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.captured_lifecycle_generation is required".to_string(),
                    )
                })?;
            let captured_stop_generation = opt_u64(cmd_obj, "captured_stop_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.captured_stop_generation is required".to_string(),
                    )
                })?;
            let started = engine.finish_restore_after_license_check(
                RestoreSession {
                    captured_lifecycle_generation,
                    captured_stop_generation,
                },
                license_allowed,
            );
            Ok(json!({ "started": started }))
        }
        "engine_abort_restore" => {
            let engine = handle.engine()?;
            engine.abort_restore();
            Ok(json!({ "aborted": true }))
        }
        "engine_license_status_changed" => {
            let engine = handle.engine()?;
            let allowed = opt_bool(cmd_obj, "allowed")?
                .ok_or_else(|| ("invalid_argument", "cmd.allowed is required".to_string()))?;
            let action = match engine.on_license_status_change(allowed) {
                LicenseStatusChangeAction::RestoreServices => "restore_services",
                LicenseStatusChangeAction::StopServices => "stop_services",
                LicenseStatusChangeAction::None => "none",
            };
            Ok(json!({ "action": action }))
        }
        "engine_license_initialize" => {
            let engine = handle.engine()?;
            engine.license_initialize();
            Ok(json!({ "initialized": true }))
        }
        "engine_license_cached_service_allowed" => {
            let engine = handle.engine()?;
            Ok(json!({ "allowed": engine.license_cached_service_allowed() }))
        }
        "engine_license_ensure_valid" => {
            let engine = handle.engine()?;
            Ok(json!({ "allowed": engine.license_ensure_valid() }))
        }
        "engine_license_set_services_running" => {
            let engine = handle.engine()?;
            let running = opt_bool(cmd_obj, "running")?
                .ok_or_else(|| ("invalid_argument", "cmd.running is required".to_string()))?;
            engine.license_set_services_running(running);
            Ok(json!({ "updated": true }))
        }
        "engine_license_reconcile_after_wake" => {
            let engine = handle.engine()?;
            engine.license_reconcile_after_wake();
            Ok(json!({ "reconciled": true }))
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
        "engine_is_network_ready_current" => {
            let engine = handle.engine()?;
            let stop_generation = opt_u64(cmd_obj, "stop_generation")?.ok_or((
                "invalid_argument",
                "cmd.stop_generation is required".to_string(),
            ))?;
            let captive_outcome_generation = opt_u64(cmd_obj, "captive_outcome_generation")?
                .ok_or((
                    "invalid_argument",
                    "cmd.captive_outcome_generation is required".to_string(),
                ))?;
            let network_ready_generation =
                opt_u64(cmd_obj, "network_ready_generation")?.ok_or((
                    "invalid_argument",
                    "cmd.network_ready_generation is required".to_string(),
                ))?;
            let current = engine.is_network_ready_current(
                stop_generation,
                captive_outcome_generation,
                network_ready_generation,
            );
            Ok(json!({ "current": current }))
        }
        "engine_lifecycle_snapshot" => {
            let engine = handle.engine()?;
            let state = engine.snapshot_lifecycle_state();
            let resolver_running = engine.resolver().is_running();
            Ok(encode_lifecycle_state(&state, resolver_running))
        }
        "engine_network_status_changed" => {
            let engine = handle.engine()?;
            let is_connected = opt_bool(cmd_obj, "is_connected")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.is_connected is required".to_string(),
                )
            })?;
            let callback_lifecycle_generation = opt_u64(cmd_obj, "callback_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.callback_lifecycle_generation is required".to_string(),
                    )
                })?;
            engine.network_status_changed(is_connected, callback_lifecycle_generation);
            Ok(json!({ "ok": true }))
        }
        "engine_network_config_changed" => {
            let engine = handle.engine()?;
            let is_connected = opt_bool(cmd_obj, "is_connected")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.is_connected is required".to_string(),
                )
            })?;
            let callback_lifecycle_generation = opt_u64(cmd_obj, "callback_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.callback_lifecycle_generation is required".to_string(),
                    )
                })?;
            engine.network_config_changed(is_connected, callback_lifecycle_generation);
            Ok(json!({ "ok": true }))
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
        "engine_captive_outcome_confirmed" => {
            let engine = handle.engine()?;
            let old_outcome = opt_captive_outcome(cmd_obj, "old_outcome")?;
            let new_outcome = opt_captive_outcome(cmd_obj, "new_outcome")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.new_outcome is required".to_string(),
                )
            })?;
            let callback_lifecycle_generation = opt_u64(cmd_obj, "callback_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.callback_lifecycle_generation is required".to_string(),
                    )
                })?;
            engine.on_captive_outcome_confirmed(
                old_outcome,
                new_outcome,
                callback_lifecycle_generation,
            );
            Ok(json!({ "ok": true }))
        }
        "engine_captive_resolver_prep_requested" => {
            let engine = handle.engine()?;
            let probe_generation = opt_u64(cmd_obj, "probe_generation")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.probe_generation is required".to_string(),
                )
            })?;
            let callback_lifecycle_generation = opt_u64(cmd_obj, "callback_lifecycle_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.callback_lifecycle_generation is required".to_string(),
                    )
                })?;
            engine.on_captive_resolver_prep_requested(
                probe_generation,
                callback_lifecycle_generation,
            );
            Ok(json!({ "ok": true }))
        }
        "engine_reconcile_effective_forwarding_mode" => {
            let engine = handle.engine()?;
            let expected_stop_generation = opt_u64(cmd_obj, "expected_stop_generation")?
                .ok_or_else(|| {
                    (
                        "invalid_argument",
                        "cmd.expected_stop_generation is required".to_string(),
                    )
                })?;
            let forwarding_enabled = opt_bool(cmd_obj, "forwarding_enabled")?.ok_or_else(|| {
                (
                    "invalid_argument",
                    "cmd.forwarding_enabled is required".to_string(),
                )
            })?;
            engine
                .reconcile_effective_forwarding_mode(expected_stop_generation, forwarding_enabled);
            Ok(json!({ "ok": true }))
        }
        _ => Err(("unknown_op", "cmd.op names no agent command".to_string())),
    }
}

/// Releases a string returned by `dns_agent_eval_json` or
/// `dns_agent_command_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by
/// `dns_agent_eval_json` or `dns_agent_command_json` and not yet released.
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

/// Evaluates one pure agent policy op (`macdns_agent::abi`).
///
/// `meta_ptr` / `meta_len` carry the UTF-8 JSON `{"op": ...}` request object;
/// `doc1` and `doc2` are optional auxiliary JSON documents. Answers
/// `{"ok": true, "data": ...}` or, for an invalid request,
/// `{"ok": false, "error": {"code", "message"}}`. The caller owns the returned
/// string and must release it through `dns_agent_free_json`. NULL is returned
/// only on panic or when the serialized answer contains an interior NUL byte.
///
/// # Safety
/// When any pointer is non-NULL and its length is `> 0`, it must be valid for
/// reads of that many bytes for the duration of this call. The bytes need no
/// NUL terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_agent_eval_json(
    meta_ptr: *const u8,
    meta_len: usize,
    doc1_ptr: *const u8,
    doc1_len: usize,
    doc2_ptr: *const u8,
    doc2_len: usize,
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
        let meta = to_slice(meta_ptr, meta_len);
        let doc1 = to_slice(doc1_ptr, doc1_len);
        let doc2 = to_slice(doc2_ptr, doc2_len);
        let json = macdns_agent::abi::eval_json_opt(meta, doc1, doc2);
        CString::new(json)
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
/// for OS-level macOS operations (network/wake monitors, proxy-control XPC,
/// Darwin notifications, license cache, and test config-core overrides).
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
/// `config_ptr` / `config_len` carry a UTF-8 JSON object with optional
/// `state_file`, `projection_file`, `blocklists_dir`, `allowlist_db`,
/// `resolver_cache_file`, `query_history_db`, `resolver_port`,
/// `maintenance_enabled`, `network_ready_initially_open`, `use_host_config_core`,
/// `feed_url`, and `current_version` fields. Returns a non-zero opaque handle ID
/// on success, or `0` on invalid input or panic.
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
    use macdns_config::base64;
    use std::ffi::{c_void, CStr};
    use tempfile::TempDir;

    static HTTP_CB_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn eval_call(meta: &[u8], doc1: Option<&[u8]>, doc2: Option<&[u8]>) -> Value {
        let (d1_ptr, d1_len) = doc1.map_or((std::ptr::null(), 0), |b| (b.as_ptr(), b.len()));
        let (d2_ptr, d2_len) = doc2.map_or((std::ptr::null(), 0), |b| (b.as_ptr(), b.len()));
        // SAFETY: test passes valid slice pointers and lengths.
        let raw = unsafe {
            dns_agent_eval_json(meta.as_ptr(), meta.len(), d1_ptr, d1_len, d2_ptr, d2_len)
        };
        assert!(!raw.is_null());
        // SAFETY: `raw` came from `dns_agent_eval_json` and is freed once below.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("UTF-8")
            .to_owned();
        unsafe { dns_agent_free_json(raw) };
        serde_json::from_str(&text).expect("valid JSON envelope")
    }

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
    fn eval_json_handles_policy_ops_and_protocol_errors() {
        // SAFETY: null pointer is handled gracefully by `dns_agent_eval_json`.
        let null_raw = unsafe {
            dns_agent_eval_json(
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
        };
        assert!(!null_raw.is_null());
        let null_text = unsafe { CStr::from_ptr(null_raw) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { dns_agent_free_json(null_raw) };
        let null_env: Value = serde_json::from_str(&null_text).unwrap();
        assert_eq!(null_env["ok"], json!(false));
        assert_eq!(null_env["error"]["code"], json!("null_input"));

        let ok = eval_call(
            br#"{"op":"lifecycle_generations_match","lifecycle_generation":7,"stop_generation":3,"expected_lifecycle_generation":7,"expected_stop_generation":3}"#,
            None,
            None,
        );
        assert_eq!(ok["ok"], json!(true));
        assert_eq!(ok["data"]["matches"], json!(true));

        let admitted = eval_call(
            br#"{"op":"blocklist_admitted_session","state1":"serving","gen1":4,"state2":"serving","gen2":4}"#,
            None,
            None,
        );
        assert_eq!(admitted["ok"], json!(true));
        assert_eq!(admitted["data"]["admitted_session"], json!(4));

        let unknown = eval_call(br#"{"op":"no_such_op"}"#, None, None);
        assert_eq!(unknown["ok"], json!(false));
        assert_eq!(unknown["error"]["code"], json!("unknown_op"));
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
    fn update_check_once_and_cached_use_registered_http_transport() {
        let _guard = HTTP_CB_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            dns_agent_set_http_transport_callback(Some(mock_appcast_cb)),
            1
        );
        let handle = create_handle(&json!({
            "feed_url": "https://example.test/appcast.xml",
            "current_version": "2.8.0"
        }));
        assert_ne!(handle, 0);

        let before = cmd_call(handle, &json!({"op": "update_get_cached"}), None);
        assert_eq!(before["ok"], json!(true));
        assert_eq!(before["data"]["found"], json!(false));

        let checked = cmd_call(
            handle,
            &json!({"op": "update_check_once", "current_version": "2.8.0"}),
            None,
        );
        assert_eq!(checked["ok"], json!(true));
        assert_eq!(checked["data"]["found"], json!(true));
        assert_eq!(checked["data"]["current_version"], json!("2.8.0"));
        assert_eq!(checked["data"]["latest_version"], json!("2.9.0"));
        assert_eq!(checked["data"]["is_update_available"], json!(true));

        let cached = cmd_call(handle, &json!({"op": "update_get_cached"}), None);
        assert_eq!(cached["ok"], json!(true));
        assert_eq!(cached["data"]["found"], json!(true));
        assert_eq!(cached["data"]["latest_version"], json!("2.9.0"));

        assert_eq!(dns_agent_destroy(handle), 1);
        assert_eq!(dns_agent_set_http_transport_callback(None), 1);
    }

    #[test]
    fn blocklist_commands_bootstrap_read_update_rollback_and_force_update() {
        let _state_guard = crate::state::test_lock();
        let _blocklist_guard = crate::blocklist::test_lock();
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists");

        let handle = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "projection_file": projection_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
        }));
        assert_ne!(handle, 0);

        let boot = cmd_call(handle, &json!({"op": "blocklist_bootstrap"}), None);
        assert_eq!(boot["ok"], json!(true));
        assert_eq!(boot["data"]["bootstrapped"], json!(true));

        let initial = cmd_call(handle, &json!({"op": "blocklist_get_settings"}), None);
        assert_eq!(initial["ok"], json!(true));
        assert_eq!(initial["data"]["enabled"], json!(true));

        let mut next = initial["data"].clone();
        next["enabled"] = json!(false);
        let updated = cmd_call(
            handle,
            &json!({"op": "blocklist_update_settings", "reload_after_update": false}),
            Some(&next),
        );
        assert_eq!(updated["ok"], json!(true));
        assert_eq!(updated["data"]["updated"], json!(true));

        let after_update = cmd_call(handle, &json!({"op": "blocklist_get_settings"}), None);
        assert_eq!(after_update["data"]["enabled"], json!(false));

        let rolled = cmd_call(
            handle,
            &json!({"op": "blocklist_rollback", "expected_session": 0}),
            Some(&json!({
                "expected_current": next,
                "previous": initial["data"],
            })),
        );
        assert_eq!(rolled["ok"], json!(true));
        assert_eq!(rolled["data"]["rolled_back"], json!(true));

        let after_rollback = cmd_call(handle, &json!({"op": "blocklist_get_settings"}), None);
        assert_eq!(after_rollback["data"]["enabled"], json!(true));

        // Resolver is stopped, so force_update returns refreshed=false cleanly.
        let forced = cmd_call(handle, &json!({"op": "blocklist_force_update"}), None);
        assert_eq!(forced["ok"], json!(true));
        assert_eq!(forced["data"]["refreshed"], json!(false));

        assert_eq!(dns_agent_destroy(handle), 1);
    }

    static ALLOWLIST_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn allowlist_classify_and_sync_commands_round_trip() {
        let _allowlist_guard = ALLOWLIST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let allowlist_db = dir.path().join("allowlist.mdb");
        crate::blocklist::set_allowlist_path(&allowlist_db);

        std::fs::write(
            &state_file,
            r#"{"schemaVersion":1,"allowlist":[{"id":"550e8400-e29b-41d4-a716-446655440000","domain":"boot.example","enabled":true}]}"#,
        )
        .unwrap();

        let handle = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "allowlist_db": allowlist_db.to_string_lossy(),
        }));
        assert_ne!(handle, 0);

        let missing = cmd_call(
            handle,
            &json!({"op": "allowlist_classify"}),
            Some(&json!({})),
        );
        assert_eq!(missing["ok"], json!(true));
        assert_eq!(missing["data"]["status"], json!("missing"));
        assert!(missing["data"]["domains"].is_null());

        let invalid = cmd_call(
            handle,
            &json!({"op": "allowlist_classify"}),
            Some(&json!({"allowlist": "bad"})),
        );
        assert_eq!(invalid["ok"], json!(true));
        assert_eq!(invalid["data"]["status"], json!("invalid"));

        let valid = cmd_call(
            handle,
            &json!({"op": "allowlist_classify"}),
            Some(&json!({
                "allowlist": [{
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "domain": "ok.example",
                    "enabled": true
                }]
            })),
        );
        assert_eq!(valid["ok"], json!(true));
        assert_eq!(valid["data"]["status"], json!("valid"));
        assert_eq!(valid["data"]["domains"][0]["domain"], json!("ok.example"));

        let boot = cmd_call(handle, &json!({"op": "allowlist_sync_boot"}), None);
        assert_eq!(boot["ok"], json!(true));
        assert_eq!(boot["data"]["synced"], json!(true));

        let strict = cmd_call(
            handle,
            &json!({"op": "allowlist_sync_strict"}),
            Some(&json!([
                {"domain": "fresh.example", "enabled": true},
                {"domain": "off.example", "enabled": false}
            ])),
        );
        assert_eq!(strict["ok"], json!(true));
        assert_eq!(strict["data"]["success"], json!(true));
        assert_eq!(strict["data"]["added"], json!(["fresh.example"]));
        assert_eq!(strict["data"]["removed"], json!(["boot.example"]));

        assert_eq!(dns_agent_destroy(handle), 1);
    }

    #[test]
    fn blocklist_bootstrap_reports_false_on_io_failure() {
        let dir = TempDir::new().unwrap();
        let missing_parent_state = dir.path().join("nonexistent-dir").join("state.json");
        let blocklists_dir = dir.path().join("blocklists");

        let handle = create_handle(&json!({
            "state_file": missing_parent_state.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
        }));
        assert_ne!(handle, 0);

        let result = cmd_call(handle, &json!({"op": "blocklist_bootstrap"}), None);
        assert_eq!(result["ok"], json!(true));
        assert_eq!(result["data"]["bootstrapped"], json!(false));

        assert_eq!(dns_agent_destroy(handle), 1);
    }

    #[test]
    fn allowlist_sync_boot_rejects_mismatched_state_file_override() {
        let _allowlist_guard = ALLOWLIST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let state_a = dir_a.path().join("state.json");
        let state_b = dir_b.path().join("state.json");
        let allowlist_a = dir_a.path().join("allowlist.db");

        std::fs::write(
            &state_a,
            r#"{"schemaVersion":1,"allowlist":[{"id":"550e8400-e29b-41d4-a716-446655440000","domain":"a.example","enabled":true}]}"#,
        )
        .unwrap();
        std::fs::write(
            &state_b,
            r#"{"schemaVersion":1,"allowlist":[{"id":"550e8400-e29b-41d4-a716-446655440001","domain":"b.example","enabled":true}]}"#,
        )
        .unwrap();
        crate::blocklist::set_allowlist_path(&allowlist_a);

        let handle_a = create_handle(&json!({
            "state_file": state_a.to_string_lossy(),
            "allowlist_db": allowlist_a.to_string_lossy(),
        }));
        assert_ne!(handle_a, 0);

        let mismatched = cmd_call(
            handle_a,
            &json!({"op": "allowlist_sync_boot", "state_file": state_b.to_string_lossy()}),
            None,
        );
        assert_eq!(mismatched["ok"], json!(false));
        assert_eq!(mismatched["error"]["code"], json!("invalid_argument"));

        let ok = cmd_call(handle_a, &json!({"op": "allowlist_sync_boot"}), None);
        assert_eq!(ok["ok"], json!(true));
        assert_eq!(ok["data"]["synced"], json!(true));

        let db = crate::blocklist::get_or_open_allowlist().unwrap().unwrap();
        assert_eq!(db.list_domains().unwrap(), vec!["a.example"]);

        assert_eq!(dns_agent_destroy(handle_a), 1);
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
                "unreachable": false,
            }),
            Some("license_cached_service_allowed") => json!({ "allowed": true }),
            Some("current_network_identity") => json!({ "identity": "wifi:test-net" }),
            Some("captive_get_status") => json!({ "status": "captive" }),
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
            "use_host_captive_detector": true,
            "use_host_license_admission": true,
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

        let lic = cmd_call(
            handle,
            &json!({"op": "engine_license_status_changed", "allowed": true}),
            None,
        );
        assert_eq!(lic["ok"], json!(true));
        assert_eq!(lic["data"]["action"], json!("restore_services"));

        // Captive status reads from the host detector and lifecycle flags.
        let status = cmd_call(handle, &json!({"op": "engine_get_captive_status"}), None);
        assert_eq!(status["ok"], json!(true));
        assert_eq!(status["data"]["status"], json!("captive|normal"));

        // Approving captive bypass binds to `current_network_identity` and stores approval in Rust.
        let approved = cmd_call(
            handle,
            &json!({"op": "engine_approve_captive_bypass"}),
            None,
        );
        assert_eq!(approved["ok"], json!(true));
        assert_eq!(approved["data"]["approved"], json!(true));
        let snap = cmd_call(handle, &json!({"op": "engine_lifecycle_snapshot"}), None);
        assert_eq!(
            snap["data"]["has_captive_full_bypass_approval"],
            json!(true)
        );
        assert_eq!(
            snap["data"]["captive_full_bypass_approval"]["network_identity"],
            json!("wifi:test-net")
        );

        // Network, wake, outcome, and prep commands validate arguments and dispatch cleanly.
        let net_status = cmd_call(
            handle,
            &json!({
                "op": "engine_network_status_changed",
                "is_connected": true,
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(net_status["ok"], json!(true));

        let net_cfg = cmd_call(
            handle,
            &json!({
                "op": "engine_network_config_changed",
                "is_connected": true,
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(net_cfg["ok"], json!(true));

        let wake = cmd_call(
            handle,
            &json!({
                "op": "engine_system_did_wake",
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(wake["ok"], json!(true));

        let outcome = cmd_call(
            handle,
            &json!({
                "op": "engine_captive_outcome_confirmed",
                "old_outcome": null,
                "new_outcome": "captive",
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(outcome["ok"], json!(true));

        let bad_outcome = cmd_call(
            handle,
            &json!({
                "op": "engine_captive_outcome_confirmed",
                "new_outcome": "not_a_real_outcome",
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(bad_outcome["ok"], json!(false));
        assert_eq!(bad_outcome["error"]["code"], json!("invalid_argument"));

        let prep = cmd_call(
            handle,
            &json!({
                "op": "engine_captive_resolver_prep_requested",
                "probe_generation": 1,
                "callback_lifecycle_generation": 0,
            }),
            None,
        );
        assert_eq!(prep["ok"], json!(true));

        // Retired Slice 3B bridge ops are gone.
        let retired = cmd_call(handle, &json!({"op": "engine_captive_bridge_update"}), None);
        assert_eq!(retired["ok"], json!(false));
        assert_eq!(retired["error"]["code"], json!("unknown_op"));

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

        // `engine_abort_restore` clears `is_restoring_services` via `AgentEngine::abort_restore()`.
        let begin = cmd_call(handle, &json!({"op": "engine_begin_restore"}), None);
        assert_eq!(begin["ok"], json!(true));
        assert_eq!(begin["data"]["should_restore"], json!(true));
        let aborted = cmd_call(handle, &json!({"op": "engine_abort_restore"}), None);
        assert_eq!(aborted["ok"], json!(true));
        assert_eq!(aborted["data"]["aborted"], json!(true));

        // `engine_is_network_ready_current` matches live generations and rejects stale ones.
        let snap = cmd_call(handle, &json!({"op": "engine_lifecycle_snapshot"}), None);
        assert_eq!(snap["ok"], json!(true));
        let stop_gen = snap["data"]["stop_generation"].as_u64().unwrap();
        let outcome_gen = snap["data"]["captive_outcome_generation"].as_u64().unwrap();
        let ready_gen = snap["data"]["network_ready_generation"].as_u64().unwrap();
        let current = cmd_call(
            handle,
            &json!({
                "op": "engine_is_network_ready_current",
                "stop_generation": stop_gen,
                "captive_outcome_generation": outcome_gen,
                "network_ready_generation": ready_gen,
            }),
            None,
        );
        assert_eq!(current["ok"], json!(true));
        assert_eq!(current["data"]["current"], json!(true));
        let stale = cmd_call(
            handle,
            &json!({
                "op": "engine_is_network_ready_current",
                "stop_generation": stop_gen,
                "captive_outcome_generation": outcome_gen,
                "network_ready_generation": ready_gen + 1,
            }),
            None,
        );
        assert_eq!(stale["ok"], json!(true));
        assert_eq!(stale["data"]["current"], json!(false));
        let snap = cmd_call(handle, &json!({"op": "engine_lifecycle_snapshot"}), None);
        assert_eq!(snap["data"]["is_restoring_services"], json!(false));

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

        // 1. Live mode without license_file fails closed on every command.
        let no_lic = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "use_host_captive_detector": true,
            "use_host_license_admission": false,
        }));
        assert_ne!(no_lic, 0);

        let init = cmd_call(no_lic, &json!({"op": "engine_license_initialize"}), None);
        assert_eq!(init["ok"], json!(true));
        assert_eq!(init["data"]["initialized"], json!(true));

        let cached = cmd_call(
            no_lic,
            &json!({"op": "engine_license_cached_service_allowed"}),
            None,
        );
        assert_eq!(cached["ok"], json!(true));
        assert_eq!(cached["data"]["allowed"], json!(false));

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

        // 2. Live mode with license_file attaches an in-process LicenseManager using
        // the registered HTTP transport callback (offline_http_cb here).
        let with_lic = create_handle(&json!({
            "state_file": state_file.to_string_lossy(),
            "blocklists_dir": blocklists_dir.to_string_lossy(),
            "use_host_captive_detector": true,
            "use_host_license_admission": false,
            "license_file": license_file.to_string_lossy(),
            "keygen_trial_token": "test-token",
            "license_request_timeout_secs": 1.0,
            "license_validation_wait_timeout_secs": 2.0,
        }));
        assert_ne!(with_lic, 0);

        let init = cmd_call(with_lic, &json!({"op": "engine_license_initialize"}), None);
        assert_eq!(init["ok"], json!(true));

        let cached = cmd_call(
            with_lic,
            &json!({"op": "engine_license_cached_service_allowed"}),
            None,
        );
        assert_eq!(cached["ok"], json!(true));
        assert_eq!(cached["data"]["allowed"], json!(false));

        let set_run = cmd_call(
            with_lic,
            &json!({"op": "engine_license_set_services_running", "running": true}),
            None,
        );
        assert_eq!(set_run["ok"], json!(true));
        assert_eq!(set_run["data"]["updated"], json!(true));

        let wake = cmd_call(
            with_lic,
            &json!({"op": "engine_license_reconcile_after_wake"}),
            None,
        );
        assert_eq!(wake["ok"], json!(true));
        assert_eq!(wake["data"]["reconciled"], json!(true));

        let set_stop = cmd_call(
            with_lic,
            &json!({"op": "engine_license_set_services_running", "running": false}),
            None,
        );
        assert_eq!(set_stop["ok"], json!(true));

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
        let host = Arc::new(FfiAgentPlatformHost::new(0, false, false));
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
            None,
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
        assert_eq!(
            host.on_network_ready_count.load(Ordering::SeqCst),
            0,
            "stale confirmed Healthy event must not invoke host on_network_ready"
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
