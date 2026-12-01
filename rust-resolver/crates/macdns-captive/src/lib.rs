// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust captive portal, connectivity, decision, and forwarding-transition
//! policy engine and JSON ABI dispatcher.

pub mod abi;
pub mod connectivity;
pub mod decision;
pub mod detector;
pub mod forwarding;
pub mod http_parse;
pub mod http_probe;
pub mod polling;
