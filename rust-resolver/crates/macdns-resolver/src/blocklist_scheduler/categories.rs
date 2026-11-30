// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! MacDNS category vocabulary. The identifiers and levels match the ones the
//! UI shows and the `blocklist` fragment of `state.json` stores.
//!
//! The core LMDB layer (`crate::lmdb`) knows none of this.

/// One category of the `blocklist` fragment.
#[derive(Debug, Clone)]
pub struct MacdnsCategoryConfig {
    pub identifier: String,
    pub level: String,
    pub action: String,
    pub enabled: bool,
}

/// The `blocklist` fragment in the scheduler's vocabulary.
#[derive(Debug, Clone, Default)]
pub struct MacdnsBlocklistSettings {
    pub enabled: bool,
    pub categories: Vec<MacdnsCategoryConfig>,
}
