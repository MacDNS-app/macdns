// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust licensing core for MacDNS.
//!
//! Built strictly as an `rlib` with no C FFI exports and no hardcoded
//! OS-specific hardware calls. Platform hardware readers and C ABI shims live
//! in `macdns-resolver` and plug into [`fingerprint::HardwareIdentitySource`]
//! and [`manager::LicenseManager`].

pub mod abi;
pub mod budget;
pub mod client;
pub mod clock;
pub mod fail_closed;
pub mod fingerprint;
pub mod manager;
pub mod models;
pub mod retry;
pub mod store;
pub mod verdict;
pub mod verifier;

/// Returns the crate version string for workspace wiring verification.
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
