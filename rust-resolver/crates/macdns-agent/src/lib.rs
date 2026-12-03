// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust agent core for MacDNS.
//!
//! Built strictly as an `rlib` with zero C FFI exports. Platform bridges
//! (macOS XPC, Darwin notifications, SystemConfiguration, and C ABI shims)
//! plug into the traits in [`traits`].

pub mod abi;
pub mod allowlist_ops;
pub mod blocklist_ops;
pub mod captive_orch;
pub mod config_tx;
pub mod engine;
pub mod eval;
pub mod history_view;
pub mod license_orch;
pub mod lifecycle;
pub mod network_monitor;
pub mod network_ready;
pub mod network_state;
pub mod policies;
pub mod protection_status;
pub mod proxy_control;
pub mod runtime_state;
#[cfg(test)]
mod test_support;
pub mod traits;
pub mod update_checker;
