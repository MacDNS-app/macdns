// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Core traits and wire-compatible data models for the Wave 3 agent core.

pub use macdns_captive::connectivity::CaptivePortalStatus;
pub use macdns_captive::detector::CaptiveRecheckTrigger;
use macdns_config::policy_metadata;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Seconds between Unix epoch (`1970-01-01T00:00:00Z`) and Apple's
/// `CFAbsoluteTime` reference date (`2001-01-01T00:00:00Z`).
pub const APPLE_REFERENCE_DATE_EPOCH_OFFSET: f64 = 978_307_200.0;

/// Boxed `Send` future for object-safe async traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Lifecycle state reported by the resolver engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverLifecycleState {
    Stopped,
    Serving,
    Draining,
    Unknown,
}

impl ResolverLifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Serving => "serving",
            Self::Draining => "draining",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "stopped" => Some(Self::Stopped),
            "serving" => Some(Self::Serving),
            "draining" => Some(Self::Draining),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Outcome of a session-bound blocklist configure or reload call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionBlocklistApplyResult {
    Applied,
    SessionRetired,
    Failed,
}

impl SessionBlocklistApplyResult {
    pub const fn is_applied(self) -> bool {
        matches!(self, Self::Applied)
    }

    pub const fn from_status_code(raw: i32) -> Self {
        match raw {
            1 => Self::Applied,
            3 => Self::SessionRetired,
            _ => Self::Failed,
        }
    }
}

/// Outcome of a session-bound forced blocklist update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionBlocklistUpdateResult {
    Changed,
    Unchanged,
    /// Every selected list is loaded, but at least one could not be refreshed
    /// and continues filtering with the database already on disk.
    LoadedStale,
    SessionRetired,
    /// A selected list is not loaded, or the refresh could not run.
    Failed,
}

impl SessionBlocklistUpdateResult {
    /// Whether every selected list is loaded and filtering (what a settings save requires).
    pub const fn selection_loaded(self) -> bool {
        matches!(self, Self::Changed | Self::Unchanged | Self::LoadedStale)
    }

    /// Whether every selected list was freshly verified or updated (what "Update Now" requires).
    pub const fn refreshed(self) -> bool {
        matches!(self, Self::Changed | Self::Unchanged)
    }

    pub const fn is_session_retired(self) -> bool {
        matches!(self, Self::SessionRetired)
    }

    pub const fn from_status_code(raw: i32) -> Self {
        match raw {
            1 => Self::Changed,
            0 => Self::Unchanged,
            2 => Self::LoadedStale,
            3 => Self::SessionRetired,
            _ => Self::Failed,
        }
    }
}

/// Resolver runtime knobs derived from `state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverOptions {
    pub dnssec: bool,
    pub log_queries: bool,
    pub log_replies: bool,
    pub prefetch: bool,
    pub serve_expired: bool,
    pub doh_providers: Vec<String>,
    pub doh_dispatch_mode: String,
    pub dns_answer_refinement_enabled: bool,
}

impl Default for ResolverOptions {
    fn default() -> Self {
        Self {
            dnssec: true,
            log_queries: false,
            log_replies: false,
            prefetch: true,
            serve_expired: true,
            doh_providers: policy_metadata::DOH_DEFAULT_PROVIDER_IDS
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
            doh_dispatch_mode: policy_metadata::DOH_DEFAULT_DISPATCH_MODE.to_owned(),
            dns_answer_refinement_enabled: true,
        }
    }
}

/// Monotonic resolver counters read from the Rust engine.
///
/// Field declaration order matches alphabetical camelCase wire keys so default
/// `serde_json::to_string` output matches Swift's `JSONEncoder` with `.sortedKeys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResolverStatsSnapshot {
    #[serde(rename = "belowNXDomainHits")]
    pub below_nxdomain_hits: u64,
    #[serde(rename = "blocked")]
    pub blocked: u64,
    #[serde(rename = "cacheHits")]
    pub cache_hits: u64,
    #[serde(rename = "cacheMisses")]
    pub cache_misses: u64,
    #[serde(rename = "prefetchRefills")]
    pub prefetch_refills: u64,
    #[serde(rename = "queriesTotal")]
    pub queries_total: u64,
    #[serde(rename = "rebindingFiltered")]
    pub rebinding_filtered: u64,
    #[serde(rename = "servfail")]
    pub servfail: u64,
    #[serde(rename = "staleServed")]
    pub stale_served: u64,
    #[serde(rename = "tcpOverloadDrops")]
    pub tcp_overload_drops: u64,
    #[serde(rename = "udpOverloadDrops")]
    pub udp_overload_drops: u64,
}

/// Wire snapshot of agent runtime state returned by `getRuntimeState`.
///
/// Field declaration order matches alphabetical camelCase wire keys so
/// `serde_json::to_string` produces the exact `.sortedKeys` JSON verified in
/// `Tests/Fixtures/agent-abi/agent-runtime-state-snapshot.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRuntimeStateSnapshot {
    #[serde(rename = "captivePortalDetected")]
    pub captive_portal_detected: bool,
    #[serde(rename = "forwarding")]
    pub forwarding: bool,
    #[serde(rename = "lifecycleGeneration")]
    pub lifecycle_generation: u64,
    #[serde(
        rename = "proxyControlUnreachable",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxy_control_unreachable: Option<bool>,
    #[serde(
        rename = "proxyInterceptionReason",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxy_interception_reason: Option<String>,
    #[serde(
        rename = "proxyInterceptionState",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxy_interception_state: Option<String>,
    #[serde(
        rename = "proxyProviderVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxy_provider_version: Option<String>,
    #[serde(
        rename = "resolverStats",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub resolver_stats: Option<ResolverStatsSnapshot>,
    #[serde(rename = "servicesRunning")]
    pub services_running: bool,
    #[serde(rename = "transitionInProgress")]
    pub transition_in_progress: bool,
}

impl AgentRuntimeStateSnapshot {
    /// Serializes this snapshot to compact wire JSON with sorted camelCase keys
    /// and omitted `None` optionals.
    pub fn to_wire_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Deserializes a snapshot from wire JSON.
    pub fn from_wire_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Interception state reported by the DNS Proxy provider over proxy-control XPC.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyControlStateReport {
    pub interception_state: Option<String>,
    pub interception_reason: Option<String>,
    pub provider_version: Option<String>,
    pub unreachable: Option<bool>,
}

/// Snapshot of the primary network service the resolver publishes for DNS64.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkProfileSnapshot {
    pub primary_interface: Option<String>,
    pub interface_index: u32,
    pub dns_servers: Vec<String>,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
}

/// Ephemeral DHCP/VPN split-DNS route published to the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralRoute {
    pub domain: String,
    pub servers: Vec<String>,
}

/// Wire status of a `saveFullConfig` response, matching `Shared.FullConfigSaveResponse.Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FullConfigSaveStatus {
    /// Disk and required runtime projections converged.
    Committed,
    /// An identical request at the consumed revision was confirmed.
    AlreadyCommitted,
    /// Compare-and-swap revision mismatch.
    Conflict,
    /// Retryable: a lifecycle transition prevented the save.
    LifecycleBusy,
    /// Non-retryable failure.
    Rejected,
}

/// Wire rejection reason of a `saveFullConfig` response, matching
/// `Shared.FullConfigSaveResponse.RejectionReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FullConfigSaveRejectionReason {
    InvalidConfiguration,
    PersistenceFailure,
    RuntimeApplyFailure,
    RevisionExhausted,
}

/// Wire response for `saveFullConfig`, matching `Shared.FullConfigSaveResponse`.
///
/// Field order matches alphabetical camelCase keys so default serialization
/// matches Swift's `JSONEncoder` with `.sortedKeys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullConfigSaveResponse {
    #[serde(
        rename = "authoritativeRevision",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub authoritative_revision: Option<i64>,
    #[serde(
        rename = "rejectionReason",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rejection_reason: Option<FullConfigSaveRejectionReason>,
    #[serde(rename = "status")]
    pub status: FullConfigSaveStatus,
}

impl FullConfigSaveResponse {
    pub fn committed(authoritative_revision: i64) -> Self {
        Self {
            authoritative_revision: Some(authoritative_revision),
            rejection_reason: None,
            status: FullConfigSaveStatus::Committed,
        }
    }

    pub fn already_committed(authoritative_revision: Option<i64>) -> Self {
        Self {
            authoritative_revision,
            rejection_reason: None,
            status: FullConfigSaveStatus::AlreadyCommitted,
        }
    }

    pub fn conflict(authoritative_revision: Option<i64>) -> Self {
        Self {
            authoritative_revision,
            rejection_reason: None,
            status: FullConfigSaveStatus::Conflict,
        }
    }

    pub fn lifecycle_busy(authoritative_revision: Option<i64>) -> Self {
        Self {
            authoritative_revision,
            rejection_reason: None,
            status: FullConfigSaveStatus::LifecycleBusy,
        }
    }

    pub fn rejected(
        reason: FullConfigSaveRejectionReason,
        authoritative_revision: Option<i64>,
    ) -> Self {
        Self {
            authoritative_revision,
            rejection_reason: Some(reason),
            status: FullConfigSaveStatus::Rejected,
        }
    }

    /// Serializes this response to compact wire JSON compatible with Swift's `FullConfigSaveResponse`.
    pub fn to_wire_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Deserializes a response from wire JSON.
    pub fn from_wire_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Wire status of a `readFullConfig` response, matching `Shared.FullConfigReadResponse.Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FullConfigReadStatus {
    Loaded,
    Invalid,
    IoFailure,
    IncompatibleSchema,
}

mod opt_base64_bytes {
    use macdns_config::base64;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_str(&base64::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(encoded) => base64::decode(&encoded)
                .map(Some)
                .ok_or_else(|| serde::de::Error::custom("invalid base64 in configJSON")),
            None => Ok(None),
        }
    }
}

/// Wire response for `readFullConfig`, matching `Shared.FullConfigReadResponse`.
///
/// `configJSON` is serialized as a base64 JSON string to match Swift's default
/// `JSONEncoder` encoding of `Data?`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullConfigReadResponse {
    #[serde(
        rename = "canonicalDocumentBase64",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub canonical_document_base64: Option<String>,
    #[serde(
        rename = "configJSON",
        default,
        with = "opt_base64_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub config_json: Option<Vec<u8>>,
    #[serde(
        rename = "extractedRevision",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub extracted_revision: Option<i64>,
    #[serde(rename = "status")]
    pub status: FullConfigReadStatus,
}

impl FullConfigReadResponse {
    pub fn loaded(
        config_json: Vec<u8>,
        extracted_revision: i64,
        canonical_document_base64: String,
    ) -> Self {
        Self {
            canonical_document_base64: Some(canonical_document_base64),
            config_json: Some(config_json),
            extracted_revision: Some(extracted_revision),
            status: FullConfigReadStatus::Loaded,
        }
    }

    pub fn invalid() -> Self {
        Self {
            canonical_document_base64: None,
            config_json: None,
            extracted_revision: None,
            status: FullConfigReadStatus::Invalid,
        }
    }

    pub fn io_failure() -> Self {
        Self {
            canonical_document_base64: None,
            config_json: None,
            extracted_revision: None,
            status: FullConfigReadStatus::IoFailure,
        }
    }

    pub fn incompatible_schema() -> Self {
        Self {
            canonical_document_base64: None,
            config_json: None,
            extracted_revision: None,
            status: FullConfigReadStatus::IncompatibleSchema,
        }
    }

    /// Serializes this response to compact wire JSON compatible with Swift's `FullConfigReadResponse`.
    pub fn to_wire_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Deserializes a response from wire JSON.
    pub fn from_wire_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }
}

/// Unauthenticated Darwin wake-up notification kinds posted by the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DarwinNotificationKind {
    ProxyEnable,
    ProxyDisable,
    BypassEnable,
    BypassDisable,
    CaptivePortalDetected,
    CaptivePortalResolved,
    LicenseStatusChanged,
    UpdateAvailable,
}

impl DarwinNotificationKind {
    /// Every kind the agent posts. The host callback contract fixture lists
    /// the wire name of each, and the platform shell must map every one.
    pub const ALL: [Self; 8] = [
        Self::ProxyEnable,
        Self::ProxyDisable,
        Self::BypassEnable,
        Self::BypassDisable,
        Self::CaptivePortalDetected,
        Self::CaptivePortalResolved,
        Self::LicenseStatusChanged,
        Self::UpdateAvailable,
    ];
}

/// Response from an update-feed HTTP GET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateHttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

/// Errors returned by [`UpdateHttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpdateHttpError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("HTTP transport failed: {0}")]
    Transport(String),
    #[error("HTTP request timed out")]
    Timeout,
}

/// Errors returned when listing allowed domains from LMDB.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AllowlistListError {
    #[error("allowlist FFI call failed")]
    FfiFailure,
    #[error("allowlist backend error: {0}")]
    Backend(String),
}

/// Clock seam for testable timestamps.
pub trait AgentClock: Send + Sync {
    /// Current wall-clock time as seconds since Unix epoch (`1970-01-01T00:00:00Z`).
    fn now_unix_secs(&self) -> f64;

    /// Current wall-clock time as Apple reference-date seconds (`2001-01-01T00:00:00Z`).
    fn now_cf_absolute_secs(&self) -> f64 {
        self.now_unix_secs() - APPLE_REFERENCE_DATE_EPOCH_OFFSET
    }
}

/// Production wall-clock implementation backed by `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemAgentClock;

impl AgentClock for SystemAgentClock {
    fn now_unix_secs(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }
}

/// Injectable HTTP GET transport used by [`crate::update_checker::UpdateChecker`].
pub trait UpdateHttpTransport: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<UpdateHttpResponse, UpdateHttpError>>;
}

/// Resolver operations required by [`crate::blocklist_ops::BlocklistOrchestrator`].
pub trait BlocklistResolverBackend: Send + Sync {
    fn is_running(&self) -> bool;
    fn lifecycle_state(&self) -> ResolverLifecycleState;
    fn current_session_generation(&self) -> u64;
    fn configure_blocklist(
        &self,
        state_file: &str,
        blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult;
    fn reload_blocklist(
        &self,
        state_file: Option<&str>,
        blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult;
    fn force_blocklist_update(&self, expected_session: u64) -> SessionBlocklistUpdateResult;

    /// The session generation the core admits a settings write against, or
    /// `None` for backends whose sessions the core does not track.
    fn core_admission_session(&self, session: u64) -> Option<u64> {
        Some(session)
    }

    /// Checks whether `expected_session` is still admitted when committing a
    /// `state.json` blocklist mutation under lock.
    fn is_session_admitted(&self, _expected_session: u64) -> bool {
        true
    }
}

/// Resolver operations required by [`crate::allowlist_ops::AllowlistOrchestrator`].
pub trait AllowlistResolverBackend: Send + Sync {
    fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError>;
    fn replace_allowed_domains(&self, domains: &[String]) -> bool;

    fn sync_allowlist_from_state(&self, state_file: &str) -> bool {
        let _ = state_file;
        false
    }
}

/// Full resolver backend contract used by Wave 3 agent orchestration.
pub trait AgentResolverBackend:
    BlocklistResolverBackend + AllowlistResolverBackend + Send + Sync
{
    fn start(&self, port: u16, options: &ResolverOptions) -> Result<(), String>;
    fn stop(&self, force: bool, deadline_ms: Option<u64>) -> bool;
    fn wait_until_stopped(&self, timeout_ms: u64) -> bool;
    fn is_stopped(&self) -> bool {
        self.lifecycle_state() == ResolverLifecycleState::Stopped
    }
    fn can_apply_resolver_options(&self, options: &ResolverOptions) -> bool;
    fn update_resolver_options(&self, options: &ResolverOptions) -> bool;
    fn apply_policy_snapshot(&self, snapshot: &[u8]) -> Result<(), String>;
    fn disable_forwarding(&self) -> bool;
    fn set_proxy_bypass_requested(&self, requested: bool) -> bool;
    fn start_blocklist_scheduler(&self, expected_session: u64) -> bool;
    fn configure_history(
        &self,
        enabled: bool,
        retention_days: u32,
        popular_count: u32,
        popular_days: u32,
    ) -> bool;
    fn query_history(&self, query_json: &str) -> Result<String, String>;
    fn clear_history(&self) -> bool;
    fn flush_cache(&self) -> bool;
    fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot>;
    fn start_maintenance_timer(&self);
    fn stop_maintenance_timer(&self);

    fn set_allowlist_path(&self, _path: &str) -> bool {
        true
    }
    fn apply_ephemeral_routes(&self, _routes: &[EphemeralRoute]) -> bool {
        true
    }
    fn apply_network_snapshot(&self, _profile: &NetworkProfileSnapshot) -> bool {
        true
    }
    fn enable_forwarding(&self, _servers: &[String]) -> bool {
        false
    }
    fn on_network_change(&self) {}
}

/// Captive-portal detector backend plugged into [`crate::engine::AgentEngine`].
pub trait CaptiveDetectorBackend: Send + Sync {
    fn invalidate_for_network_transition(&self);
    fn supersede_pending_callbacks(&self);
    fn get_current_status(&self) -> CaptivePortalStatus;
    fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64);
    fn schedule_retry_after_resolver_prep_failure(
        &self,
        lifecycle_generation: u64,
        failure_count: i32,
        max_failures: i32,
    );
}

/// Default no-op [`CaptiveDetectorBackend`] used when no real detector is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCaptiveDetector;

impl CaptiveDetectorBackend for NoopCaptiveDetector {
    fn invalidate_for_network_transition(&self) {}

    fn supersede_pending_callbacks(&self) {}

    fn get_current_status(&self) -> CaptivePortalStatus {
        CaptivePortalStatus::Unknown
    }

    fn force_recheck(&self, _trigger: CaptiveRecheckTrigger, _lifecycle_generation: u64) {}

    fn schedule_retry_after_resolver_prep_failure(
        &self,
        _lifecycle_generation: u64,
        _failure_count: i32,
        _max_failures: i32,
    ) {
    }
}

/// Narrow macOS host seam implemented by the platform shell (Swift/OS integration).
pub trait AgentPlatformHost: Send + Sync {
    fn ensure_directories_exist(&self) -> Result<(), String>;
    fn start_network_monitor(&self, lifecycle_generation: u64) -> bool;
    fn stop_network_monitor(&self);
    fn start_wake_monitor(&self, lifecycle_generation: u64);
    fn stop_wake_monitor(&self);
    fn is_network_connected(&self) -> bool;
    fn proxy_control_ensure_session(&self);
    fn proxy_control_disconnect(&self);
    fn proxy_control_state_report(&self, timeout_ms: u64) -> ProxyControlStateReport;
    fn post_darwin_notification(&self, kind: DarwinNotificationKind);

    fn current_network_profile(&self) -> NetworkProfileSnapshot {
        NetworkProfileSnapshot::default()
    }
    fn current_network_identity(&self) -> Option<String> {
        None
    }
    fn dhcp_dns_servers(&self) -> Vec<String> {
        Vec::new()
    }
    fn current_ephemeral_routes(&self) -> Vec<EphemeralRoute> {
        Vec::new()
    }
    fn emit_notice(&self, message: &str) {
        log::info!("{message}");
    }
    fn current_bundle_version(&self) -> String {
        String::new()
    }
    fn on_update_available(&self) {
        self.post_darwin_notification(DarwinNotificationKind::UpdateAvailable);
    }
}

/// License verdict source the engine consults for service admission. Production
/// attaches the in-process Keygen `macdns_license::manager::LicenseManager`.
/// With none attached, every check fails closed.
pub trait LicenseAdmission: Send + Sync {
    /// Loads persisted license state once at launch.
    fn initialize(&self) -> BoxFuture<'_, ()>;
    fn cached_service_allowed(&self) -> bool;
    /// Full verification, creating the first-run trial when needed.
    fn ensure_valid(&self) -> BoxFuture<'_, bool>;
    /// Runs periodic validation only while services run. Callers hold
    /// `lifecycle_mu`, so a stop racing a start always leaves it stopped.
    fn set_services_running(&self, running: bool);
    fn reconcile_after_wake(&self);
    /// `Shared.LicenseInfo` wire JSON.
    fn info_json(&self) -> BoxFuture<'_, String>;
    /// Validates now and answers `Shared.LicenseInfo` wire JSON.
    fn validate_json(&self) -> BoxFuture<'_, String>;
    /// `Shared.LicenseActivationResult` wire JSON.
    fn activate_json<'a>(&'a self, key: &'a str) -> BoxFuture<'a, String>;
    /// Cancels timers and retries for good.
    fn shutdown(&self);
}
