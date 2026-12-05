// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure agent lifecycle, config-save, rollback, proxy-readiness, and wire-format
//! policies pinned by `Tests/Fixtures/agent-abi/`.

use crate::traits::ResolverOptions;
use macdns_captive::decision::CaptivePortalCompatibilityMode;
use macdns_config::json_codec::{JsonObject, RawJsonValue};
use macdns_config::normalization::{self, HistorySettings};
use macdns_config::policy_metadata;

/// Whether a running resolver needs reconciliation because callbacks are no longer accepted.
pub const fn should_reconcile_running_resolver(
    resolver_running: bool,
    accepting_callbacks: bool,
) -> bool {
    resolver_running && !accepting_callbacks
}

/// Full unsigned 64-bit generation equality check.
pub const fn generations_match(
    lifecycle_generation: u64,
    stop_generation: u64,
    expected_lifecycle_generation: u64,
    expected_stop_generation: u64,
) -> bool {
    lifecycle_generation == expected_lifecycle_generation
        && stop_generation == expected_stop_generation
}

/// Whether a restore may start services after awaiting license validation.
pub const fn can_restore_after_license_check(
    is_enabled_after_license_check: bool,
    current_lifecycle_generation: u64,
    current_stop_generation: u64,
    captured_lifecycle_generation: u64,
    captured_stop_generation: u64,
    transition_in_progress: bool,
) -> bool {
    if !is_enabled_after_license_check || transition_in_progress {
        return false;
    }
    generations_match(
        current_lifecycle_generation,
        current_stop_generation,
        captured_lifecycle_generation,
        captured_stop_generation,
    )
}

/// Action to take in response to a license authorization change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LicenseStatusChangeAction {
    RestoreServices,
    StopServices,
    None,
}

impl LicenseStatusChangeAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RestoreServices => "restore_services",
            Self::StopServices => "stop_services",
            Self::None => "none",
        }
    }
}

pub const fn license_status_change_action(
    allowed: bool,
    is_restoring_services: bool,
    resolver_running: bool,
) -> LicenseStatusChangeAction {
    if !allowed {
        return LicenseStatusChangeAction::StopServices;
    }
    if is_restoring_services || resolver_running {
        return LicenseStatusChangeAction::None;
    }
    LicenseStatusChangeAction::RestoreServices
}

/// Ordered readiness steps between the agent and the DNS Proxy provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyReadinessAction {
    NotifyProxyEnable,
    NotifyProxyDisable,
    SetBypassRequested(bool),
    WakeBypassProbe,
}

impl ProxyReadinessAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotifyProxyEnable => "notify_proxy_enable",
            Self::NotifyProxyDisable => "notify_proxy_disable",
            Self::SetBypassRequested(false) => "set_bypass_requested_false",
            Self::SetBypassRequested(true) => "set_bypass_requested_true",
            Self::WakeBypassProbe => "wake_bypass_probe",
        }
    }
}

pub fn proxy_readiness_start_actions(keep_proxy_bypass: bool) -> Vec<ProxyReadinessAction> {
    vec![
        ProxyReadinessAction::NotifyProxyEnable,
        ProxyReadinessAction::SetBypassRequested(keep_proxy_bypass),
        ProxyReadinessAction::WakeBypassProbe,
    ]
}

pub fn proxy_readiness_stop_actions() -> Vec<ProxyReadinessAction> {
    vec![
        ProxyReadinessAction::SetBypassRequested(true),
        ProxyReadinessAction::WakeBypassProbe,
        ProxyReadinessAction::NotifyProxyDisable,
    ]
}

pub fn proxy_readiness_captive_bypass_actions() -> Vec<ProxyReadinessAction> {
    vec![
        ProxyReadinessAction::SetBypassRequested(true),
        ProxyReadinessAction::WakeBypassProbe,
    ]
}

/// Recovery outcome when a configuration rollback cannot be fully restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IncompleteRollbackOutcome {
    Restored,
    Stopped,
    ForcedStop,
    /// Teardown was never confirmed; interception stays bypassed.
    Bypassed,
}

impl IncompleteRollbackOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Restored => "restored",
            Self::Stopped => "stopped",
            Self::ForcedStop => "forced_stop",
            Self::Bypassed => "bypassed",
        }
    }
}

/// Escalates an incomplete rollback: stop services, then fail-closed bypass
/// before attempting a forced stop.
pub fn incomplete_rollback_recovery<Stop, ForceStop, Bypass>(
    fully_restored: bool,
    stop_services: Stop,
    force_stop_services: ForceStop,
    fail_closed_bypass: Bypass,
) -> IncompleteRollbackOutcome
where
    Stop: FnOnce() -> bool,
    ForceStop: FnOnce() -> bool,
    Bypass: FnOnce(),
{
    if fully_restored {
        return IncompleteRollbackOutcome::Restored;
    }
    if stop_services() {
        return IncompleteRollbackOutcome::Stopped;
    }
    fail_closed_bypass();
    if force_stop_services() {
        IncompleteRollbackOutcome::ForcedStop
    } else {
        IncompleteRollbackOutcome::Bypassed
    }
}

/// Runs the six-checkpoint debounced network configuration change sequence.
#[allow(clippy::too_many_arguments)]
pub fn network_config_change_orchestrator<
    IsCurrent,
    Invalidate,
    PublishRoutes,
    RebuildInfra,
    PublishProfile,
    ForwardingActive,
    RefreshTargets,
    Recheck,
>(
    mut is_current: IsCurrent,
    invalidate_detector: Invalidate,
    publish_ephemeral_routes: PublishRoutes,
    rebuild_network_infrastructure: RebuildInfra,
    publish_network_profile: PublishProfile,
    forwarding_active: ForwardingActive,
    refresh_forwarding_targets: RefreshTargets,
    is_connected: bool,
    recheck_connectivity: Recheck,
) where
    IsCurrent: FnMut() -> bool,
    Invalidate: FnOnce(),
    PublishRoutes: FnOnce(),
    RebuildInfra: FnOnce(),
    PublishProfile: FnOnce(),
    ForwardingActive: FnOnce() -> bool,
    RefreshTargets: FnOnce(),
    Recheck: FnOnce(),
{
    if !is_current() {
        return;
    }
    invalidate_detector();
    if !is_current() {
        return;
    }
    publish_ephemeral_routes();
    if !is_current() {
        return;
    }
    rebuild_network_infrastructure();
    if !is_current() {
        return;
    }
    publish_network_profile();
    if !is_current() {
        return;
    }
    if forwarding_active() {
        refresh_forwarding_targets();
    }
    if !is_current() || !is_connected {
        return;
    }
    recheck_connectivity();
}

/// Derives [`ResolverOptions`] from a `state.json` object, falling back to
/// defaults for missing or wrong-typed keys and canonicalizing `dohProviders`
/// through `macdns-config`.
pub fn resolver_options_from_config(config: &JsonObject) -> ResolverOptions {
    let doh_providers = match config.get("dohProviders") {
        Some(RawJsonValue::Array(items)) => items
            .iter()
            .map(RawJsonValue::as_str)
            .collect::<Option<Vec<&str>>>()
            .map(|ids| policy_metadata::canonicalize_doh_providers(&ids)),
        _ => None,
    }
    .unwrap_or_else(|| policy_metadata::DOH_DEFAULT_PROVIDER_IDS.to_vec())
    .into_iter()
    .map(str::to_owned)
    .collect();

    let doh_dispatch_mode = config
        .get("dohDispatchMode")
        .and_then(RawJsonValue::as_str)
        .filter(|mode| policy_metadata::DOH_DISPATCH_MODE_IDS.contains(mode))
        .unwrap_or(policy_metadata::DOH_DEFAULT_DISPATCH_MODE)
        .to_owned();

    let rebinding = macdns_config::rebinding::parse_settings(config);
    let rebinding_blocked_ranges = rebinding
        .blocked_ranges
        .into_iter()
        .map(str::to_owned)
        .collect();
    let rebinding_allowed_domains = rebinding
        .allowed_domains
        .into_iter()
        .filter(|entry| entry.enabled)
        .map(|entry| entry.domain)
        .collect();

    ResolverOptions {
        dnssec: bool_or_default(
            config,
            "dnssecEnabled",
            policy_metadata::DEFAULT_DNSSEC_ENABLED,
        ),
        log_queries: bool_or_default(
            config,
            "logQueriesEnabled",
            policy_metadata::DEFAULT_LOG_QUERIES_ENABLED,
        ),
        log_replies: bool_or_default(
            config,
            "logRepliesEnabled",
            policy_metadata::DEFAULT_LOG_REPLIES_ENABLED,
        ),
        prefetch: bool_or_default(
            config,
            "prefetchEnabled",
            policy_metadata::DEFAULT_PREFETCH_ENABLED,
        ),
        serve_expired: bool_or_default(
            config,
            "serveExpiredEnabled",
            policy_metadata::DEFAULT_SERVE_EXPIRED_ENABLED,
        ),
        doh_providers,
        doh_dispatch_mode,
        dns_answer_refinement_enabled: bool_or_default(
            config,
            "dnsAnswerRefinementEnabled",
            policy_metadata::DEFAULT_DNS_ANSWER_REFINEMENT_ENABLED,
        ),
        rebinding_protection_enabled: rebinding.enabled,
        rebinding_blocked_ranges,
        rebinding_allowed_domains,
    }
}

/// Whether provider-level knobs (`dnssecEnabled` or raw `dohProviders`) changed
/// between `old` and `new`, requiring a resolver bounce.
pub fn provider_knob_differs(old: &JsonObject, new: &JsonObject) -> bool {
    let dnssec_differs = bool_or_default(
        old,
        "dnssecEnabled",
        policy_metadata::DEFAULT_DNSSEC_ENABLED,
    ) != bool_or_default(
        new,
        "dnssecEnabled",
        policy_metadata::DEFAULT_DNSSEC_ENABLED,
    );
    let providers_differs =
        raw_string_array(old, "dohProviders") != raw_string_array(new, "dohProviders");
    dnssec_differs || providers_differs
}

/// Outcome of comparing lookup-history settings between `old` and `new` `state.json` documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistorySettingsOutcome {
    Unchanged,
    Apply(HistorySettings),
    Rejected { reason: String },
}

/// Evaluates whether a config save must apply new lookup-history settings,
/// using `macdns_config::normalization::history_settings` (persisted exact-value
/// semantics). A malformed `old` document recovers to `None`, so any valid `new`
/// document yields [`HistorySettingsOutcome::Apply`].
pub fn history_settings_outcome(old: &JsonObject, new: &JsonObject) -> HistorySettingsOutcome {
    let pending = match normalization::history_settings(new) {
        Ok(settings) => settings,
        Err(error) => {
            return HistorySettingsOutcome::Rejected {
                reason: error.to_string(),
            }
        }
    };
    let previous = normalization::history_settings(old).ok();
    if previous == Some(pending) {
        HistorySettingsOutcome::Unchanged
    } else {
        HistorySettingsOutcome::Apply(pending)
    }
}

/// Whether the Content Filter stays enabled.
///
/// Scoped captive forwarding still routes every query through the DNS Proxy, so
/// DoH/DoT must stay blocked. Only an explicitly approved full bypass releases
/// the Content Filter.
pub const fn content_filter_should_keep_enabled(
    block_doh_dot_enabled: bool,
    is_enabled: bool,
    services_running: bool,
    dns_proxy_enabled: bool,
    captive_mode: CaptivePortalCompatibilityMode,
    license_valid: bool,
) -> bool {
    block_doh_dot_enabled
        && is_enabled
        && services_running
        && dns_proxy_enabled
        && !matches!(
            captive_mode,
            CaptivePortalCompatibilityMode::ApprovedFullBypass
        )
        && license_valid
}

fn bool_or_default(obj: &JsonObject, key: &str, default: bool) -> bool {
    match obj.get(key) {
        Some(RawJsonValue::Bool(v)) => *v,
        Some(RawJsonValue::Number(n)) => match n.to_exact_i64() {
            Some(1) => true,
            Some(0) => false,
            _ => default,
        },
        _ => default,
    }
}

fn raw_string_array<'a>(obj: &'a JsonObject, key: &str) -> Vec<&'a str> {
    match obj.get(key) {
        Some(RawJsonValue::Array(items)) => items
            .iter()
            .map(RawJsonValue::as_str)
            .collect::<Option<Vec<&str>>>()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_filter_stays_enabled_only_when_all_layers_active_and_not_full_bypass() {
        assert!(content_filter_should_keep_enabled(
            true,
            true,
            true,
            true,
            CaptivePortalCompatibilityMode::None,
            true,
        ));
        assert!(content_filter_should_keep_enabled(
            true,
            true,
            true,
            true,
            CaptivePortalCompatibilityMode::ScopedForwarding,
            true,
        ));
        assert!(!content_filter_should_keep_enabled(
            true,
            true,
            true,
            true,
            CaptivePortalCompatibilityMode::ApprovedFullBypass,
            true,
        ));
        for disable_bit in 0..5 {
            assert!(!content_filter_should_keep_enabled(
                disable_bit != 0,
                disable_bit != 1,
                disable_bit != 2,
                disable_bit != 3,
                CaptivePortalCompatibilityMode::None,
                disable_bit != 4,
            ));
        }
    }
}
