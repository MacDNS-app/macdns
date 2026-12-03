// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Ownership, retry and outage decisions for the proxy-control link.
//!
//! The platform shell holds the `NSXPCConnection` to the DNS Proxy and the
//! resolver session it installs. The engine decides who owns the link, when a
//! dropped link is retried and when repeated drops stop looking like a
//! provider restart.
//!
//! Ownership is a monotonic generation. Exactly one is current: a connection
//! owns the one minted when it was created, and the retry that replaces a
//! dropped connection owns the next. XPC handlers, bootstrap replies and
//! scheduled retries carry the generation they were created in and act only
//! while it is current. Without that check a delayed callback from a replaced
//! connection clears the HMAC session installed for its replacement, and a
//! retry scheduled before a disconnect reconnects after the service stopped.

use crate::engine::AgentEngine;
use crate::traits::DarwinNotificationKind;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

/// Drops that, with [`OUTAGE_MIN_SECS`], mark the launchd Mach-endpoint loss
/// that follows a system extension replacement race rather than a restart.
pub const OUTAGE_MIN_FAILURES: u32 = 4;
pub const OUTAGE_MIN_SECS: f64 = 30.0;

pub const INITIAL_RETRY_BACKOFF_SECS: f64 = 1.0;
pub const MAX_RETRY_BACKOFF_SECS: f64 = 30.0;
/// Upper bound of the random delay added to each retry, so agents do not
/// reconnect in step after a provider replacement.
pub const RETRY_JITTER_MAX_SECS: f64 = 0.5;

/// Whether bootstrap failures have lasted long enough to mean a lost Mach
/// endpoint. Only while the resolver runs, because a stopped resolver has no
/// link to keep.
pub fn is_persistent_outage(
    resolver_running: bool,
    consecutive_failures: u32,
    first_failure_at: Option<f64>,
    now: f64,
) -> bool {
    let Some(first_failure_at) = first_failure_at else {
        return false;
    };
    resolver_running
        && consecutive_failures >= OUTAGE_MIN_FAILURES
        && now - first_failure_at >= OUTAGE_MIN_SECS
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProxyControlDropAction {
    /// The generation no longer owns the link.
    Ignore,
    /// The resolver is stopped: no retry, every generation retired.
    Stop,
    /// Reconnect after `backoff_secs`, claiming `generation`.
    Retry { generation: u64, backoff_secs: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProxyControlDrop {
    pub action: ProxyControlDropAction,
    /// The persistent outage started with this drop.
    pub signal_outage: bool,
}

#[derive(Debug)]
pub struct ProxyControlLink {
    /// Zero is never handed out, so nothing matches the initial state.
    current: u64,
    backoff_secs: f64,
    consecutive_failures: u32,
    first_failure_at: Option<f64>,
    outage_signaled: bool,
}

impl Default for ProxyControlLink {
    fn default() -> Self {
        Self {
            current: 0,
            backoff_secs: INITIAL_RETRY_BACKOFF_SECS,
            consecutive_failures: 0,
            first_failure_at: None,
            outage_signaled: false,
        }
    }
}

impl ProxyControlLink {
    /// Mints the generation for a new connection or a pending retry, retiring
    /// whatever owned the link before it.
    pub fn begin(&mut self) -> u64 {
        self.current = self.current.wrapping_add(1);
        if self.current == 0 {
            self.current = 1;
        }
        self.current
    }

    /// A fresh connect (`None`) always claims the link. A scheduled retry
    /// claims it only while its generation is still current.
    pub fn claim(&mut self, retry_generation: Option<u64>) -> Option<u64> {
        match retry_generation {
            Some(generation) if !self.is_current(generation) => None,
            _ => Some(self.begin()),
        }
    }

    pub fn is_current(&self, generation: u64) -> bool {
        generation != 0 && generation == self.current
    }

    /// Retires every generation handed out so far without minting one, so
    /// their pending callbacks and retries do nothing.
    pub fn retire_all(&mut self) {
        self.begin();
    }

    fn reset_failures(&mut self) {
        self.backoff_secs = INITIAL_RETRY_BACKOFF_SECS;
        self.consecutive_failures = 0;
        self.first_failure_at = None;
        self.outage_signaled = false;
    }

    /// The service stopped: nothing outstanding may reconnect.
    pub fn disconnect(&mut self) {
        self.retire_all();
        self.reset_failures();
    }

    pub fn session_installed(&mut self) {
        self.reset_failures();
    }

    /// The link owned by `generation` dropped. `had_connection` is false when
    /// no connection existed yet, which is not a bootstrap failure.
    pub fn dropped(
        &mut self,
        generation: u64,
        had_connection: bool,
        resolver_running: bool,
        now: f64,
    ) -> ProxyControlDrop {
        if !self.is_current(generation) {
            return ProxyControlDrop {
                action: ProxyControlDropAction::Ignore,
                signal_outage: false,
            };
        }
        let mut signal_outage = false;
        if resolver_running && had_connection {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            let first_failure_at = *self.first_failure_at.get_or_insert(now);
            if !self.outage_signaled
                && is_persistent_outage(
                    true,
                    self.consecutive_failures,
                    Some(first_failure_at),
                    now,
                )
            {
                self.outage_signaled = true;
                signal_outage = true;
            }
        }
        if !resolver_running {
            self.retire_all();
            return ProxyControlDrop {
                action: ProxyControlDropAction::Stop,
                signal_outage,
            };
        }
        // The pending retry owns the link until it fires, so this drop cannot
        // be scheduled twice and a later disconnect retires it.
        let generation = self.begin();
        let backoff_secs = self.backoff_secs.min(MAX_RETRY_BACKOFF_SECS);
        self.backoff_secs = (self.backoff_secs * 2.0).min(MAX_RETRY_BACKOFF_SECS);
        ProxyControlDrop {
            action: ProxyControlDropAction::Retry {
                generation,
                backoff_secs,
            },
            signal_outage,
        }
    }

    pub fn outage_active(&self, resolver_running: bool, now: f64) -> bool {
        is_persistent_outage(
            resolver_running,
            self.consecutive_failures,
            self.first_failure_at,
            now,
        )
    }
}

/// A uniformly spread jitter in `[0, RETRY_JITTER_MAX_SECS]`. `RandomState`
/// is keyed from the OS random source, which is enough to spread reconnects.
fn retry_jitter_secs() -> f64 {
    let bits = RandomState::new().build_hasher().finish();
    (bits >> 11) as f64 / (1u64 << 53) as f64 * RETRY_JITTER_MAX_SECS
}

/// What the shell does after a drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyControlDropReply {
    Ignore,
    Stop,
    Retry { generation: u64, delay_ms: u64 },
}

impl AgentEngine {
    fn proxy_control_link(&self) -> std::sync::MutexGuard<'_, ProxyControlLink> {
        self.proxy_control_link
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Claims the link for a new connection, or for the scheduled retry that
    /// carries `retry_generation`. `None` when that retry was retired.
    pub fn proxy_control_begin(&self, retry_generation: Option<u64>) -> Option<u64> {
        self.proxy_control_link().claim(retry_generation)
    }

    pub fn proxy_control_is_current(&self, generation: u64) -> bool {
        self.proxy_control_link().is_current(generation)
    }

    /// The resolver accepted the session of the current link. Wakes the
    /// provider so it challenges at once instead of on its 5 s health timer:
    /// its own challenge after issuing the session ran against a keyless
    /// resolver.
    pub fn proxy_control_session_installed(&self) {
        self.proxy_control_link().session_installed();
        log::info!("Proxy control session installed");
        self.host
            .post_darwin_notification(DarwinNotificationKind::BypassDisable);
    }

    /// Decides what follows the drop of the link owned by `generation`.
    pub fn proxy_control_dropped(
        &self,
        generation: u64,
        had_connection: bool,
    ) -> ProxyControlDropReply {
        let resolver_running = self.resolver.is_running();
        let now = self.clock.now_unix_secs();
        let drop =
            self.proxy_control_link()
                .dropped(generation, had_connection, resolver_running, now);
        if drop.signal_outage {
            log::error!(
                "Proxy control endpoint unreachable persistently; requesting App-side recovery"
            );
            self.host
                .post_darwin_notification(DarwinNotificationKind::ProxyControlOutageChanged);
        }
        match drop.action {
            ProxyControlDropAction::Ignore => ProxyControlDropReply::Ignore,
            ProxyControlDropAction::Stop => ProxyControlDropReply::Stop,
            ProxyControlDropAction::Retry {
                generation,
                backoff_secs,
            } => ProxyControlDropReply::Retry {
                generation,
                delay_ms: ((backoff_secs + retry_jitter_secs()) * 1000.0).round() as u64,
            },
        }
    }

    /// True while bootstraps have been failing long enough to mean a lost
    /// Mach endpoint rather than a provider restart.
    pub fn proxy_control_outage_active(&self) -> bool {
        let resolver_running = self.resolver.is_running();
        self.proxy_control_link()
            .outage_active(resolver_running, self.clock.now_unix_secs())
    }

    /// Retires the link before the shell tears the connection down, so a retry
    /// already scheduled cannot reconnect after the service stopped.
    pub(crate) fn disconnect_proxy_control(&self) {
        self.proxy_control_link().disconnect();
        self.host.proxy_control_disconnect();
    }
}

#[cfg(test)]
mod tests;
