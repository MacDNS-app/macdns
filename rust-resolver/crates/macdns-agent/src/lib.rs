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
pub mod license_orch;
pub mod lifecycle;
pub mod network_ready;
pub mod policies;
pub mod runtime_state;
pub mod traits;
pub mod update_checker;

/// Returns the crate version string for workspace wiring verification.
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_version_is_the_manifest_version() {
        assert_eq!(crate_version(), "0.1.0");
    }
}
