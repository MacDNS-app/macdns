// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Runtime state snapshot assembly for `getRuntimeState`.

use crate::engine::AgentEngine;
use crate::traits::AgentRuntimeStateSnapshot;

/// Short timeout for querying proxy-control interception state so
/// `getRuntimeState` never hangs an XPC caller.
pub const PROXY_CONTROL_STATE_TIMEOUT_MS: u64 = 500;

impl AgentEngine {
    /// Captures a consistent [`AgentRuntimeStateSnapshot`] combining lifecycle
    /// state, proxy-control interception state (with a 500 ms timeout), and
    /// live resolver stats.
    pub fn get_runtime_state(&self) -> AgentRuntimeStateSnapshot {
        let (
            services_running,
            captive_portal_detected,
            forwarding,
            lifecycle_generation,
            transition_in_progress,
        ) = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let transition_in_progress = state.is_starting_services || state.is_stopping_services;
            let running = self.resolver.is_running();
            (
                running,
                state.captive_portal_bypass_enabled,
                state.is_in_forwarding_mode,
                state.lifecycle_generation,
                transition_in_progress,
            )
        };

        let report = self
            .host
            .proxy_control_state_report(PROXY_CONTROL_STATE_TIMEOUT_MS);
        let resolver_stats = self.resolver.stats_snapshot();

        AgentRuntimeStateSnapshot {
            captive_portal_detected,
            forwarding,
            lifecycle_generation,
            proxy_control_unreachable: report.unreachable,
            proxy_interception_reason: report.interception_reason,
            proxy_interception_state: report.interception_state,
            proxy_provider_version: report.provider_version,
            resolver_stats,
            services_running,
            transition_in_progress,
        }
    }
}
