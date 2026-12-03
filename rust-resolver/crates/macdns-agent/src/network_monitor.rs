// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Network change monitoring for [`AgentEngine`].
//!
//! The platform shell owns the `SCDynamicStore` registration and forwards each
//! batch of changed keys through [`AgentEngine::network_keys_changed`] on a
//! later turn than the configd callback. The engine decides what the batch
//! means: a connectivity flip is handled at once, and the configuration change
//! is delivered once per burst, after [`AgentEngineConfig::network_change_debounce`].
//!
//! [`AgentEngineConfig::network_change_debounce`]: crate::engine::AgentEngineConfig

use crate::engine::AgentEngine;
use crate::network_state::{self, NetworkReachability, PendingConfigChange};
use std::sync::Arc;
use std::time::Duration;

/// Settling time before a configuration change is delivered, so a Wi-Fi roam
/// or VPN bring-up that rewrites several keys is handled once.
pub const DEFAULT_NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_secs(2);

impl AgentEngine {
    fn read_reachability(&self) -> NetworkReachability {
        network_state::read_reachability(&|keys| self.host.copy_network_values(keys))
    }

    /// Starts the host's change notifications for `lifecycle_generation` and
    /// binds the monitor to it.
    pub(crate) fn start_network_monitoring(&self, lifecycle_generation: u64) -> bool {
        if !self.host.start_network_monitor(lifecycle_generation) {
            return false;
        }
        self.network_monitor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .start(lifecycle_generation, || self.read_reachability());
        true
    }

    pub(crate) fn stop_network_monitoring(&self) {
        self.host.stop_network_monitor();
        self.network_monitor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop();
    }

    /// Whether the attached network is connected. Always `false` while the
    /// monitor is stopped.
    pub fn network_connected(&self) -> bool {
        let monitoring = self
            .network_monitor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation()
            .is_some();
        monitoring && self.host.is_network_connected()
    }

    /// Handles one batch of `SCDynamicStore` keys that changed while the
    /// monitor ran for `callback_lifecycle_generation`.
    pub fn network_keys_changed(
        self: &Arc<Self>,
        changed_keys: &[String],
        callback_lifecycle_generation: u64,
    ) {
        let effects = self
            .network_monitor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys_changed(changed_keys, callback_lifecycle_generation, || {
                self.read_reachability()
            });
        let Some(effects) = effects else {
            return;
        };
        log::debug!("Network configuration changed: {changed_keys:?}");
        if let Some(is_connected) = effects.status_changed {
            self.network_status_changed(is_connected, callback_lifecycle_generation);
        }
        self.schedule_config_change(effects.config_change);
    }

    fn schedule_config_change(self: &Arc<Self>, pending: PendingConfigChange) {
        let engine = Arc::downgrade(self);
        let delay = self.config.network_change_debounce;
        let spawned = std::thread::Builder::new()
            .name("macdns-network-debounce".to_owned())
            .spawn(move || {
                std::thread::sleep(delay);
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let current = engine
                    .network_monitor
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .config_change_is_current(&pending);
                if current {
                    engine.network_config_changed(pending.is_connected, pending.generation);
                }
            });
        if let Err(error) = spawned {
            log::error!("Network configuration change dropped: cannot start its timer: {error}");
        }
    }
}
