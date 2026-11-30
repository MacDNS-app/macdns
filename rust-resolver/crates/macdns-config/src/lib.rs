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
pub mod store_recovery;
pub mod store_revision;
pub mod store_write;
pub mod ui_validation;
mod whitespace;

use serde::{Deserialize, Serialize};

/// Metadata describing this configuration core build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreMetadata {
    pub crate_version: String,
    pub unix_platform: bool,
}

/// Returns the crate version string for workspace wiring verification.
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Builds a JSON-serializable metadata snapshot and validates an ASCII label
/// through `idna`. Keeps the Fatia 0 crate dependencies wired before Wave 1
/// modules land in Fatias 1B-1D.
pub fn core_metadata_json() -> Result<String, serde_json::Error> {
    let _ = idna::domain_to_ascii_strict("example.com");
    #[cfg(unix)]
    let unix_platform = {
        let _pid: libc::pid_t = 0;
        true
    };
    #[cfg(not(unix))]
    let unix_platform = false;
    serde_json::to_string(&CoreMetadata {
        crate_version: crate_version().to_string(),
        unix_platform,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_version_and_metadata_smoke() {
        assert_eq!(crate_version(), "0.1.0");
        let json = core_metadata_json().expect("metadata must serialize");
        let parsed: CoreMetadata = serde_json::from_str(&json).expect("metadata must deserialize");
        assert_eq!(parsed.crate_version, "0.1.0");
        assert_eq!(parsed.unix_platform, cfg!(unix));
    }
}
