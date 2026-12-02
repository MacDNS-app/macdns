// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust configuration validation and persistence core for MacDNS.
//!
//! This crate is built strictly as an `rlib` with no FFI exports (`extern "C"`),
//! no async runtime, no DNS transport or database dependencies, and no hardcoded
//! OS paths.

pub mod abi;
pub mod address;
pub mod base64;
pub mod blocklist;
pub mod domain_name;
pub mod file_lock;
pub mod json_codec;
pub mod normalization;
mod op_meta;
pub mod ops;
mod ops_domain;
mod ops_policy;
mod ops_ui;
pub mod policy_metadata;
pub mod policy_semantic;
pub mod policy_structural;
pub mod state_file;
pub mod store_normalization;
mod store_read;
pub use store_read::{build_full_config_read_wire_json, foundation_project};
pub mod store_recovery;
pub mod store_revision;
pub mod store_write;
pub mod ui_validation;
mod whitespace;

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
