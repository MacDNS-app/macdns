// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Keygen request and operation time budgets.
//!
//! Matches `Sources/Shared/LicenseRequestBudget.swift`. Every Keygen request
//! finishes within [`PER_REQUEST_SECS`] and no license operation sends more
//! than [`MAX_REQUESTS_PER_OPERATION`] requests in a row.

/// One Keygen request, from connecting to the last byte.
pub const PER_REQUEST_SECS: f64 = 10.0;

/// Longest chain of requests one license operation sends.
pub const MAX_REQUESTS_PER_OPERATION: usize = 4;

/// Hardware identity sampling, signature verification, and state persistence.
pub const LOCAL_WORK_SECS: f64 = 15.0;

/// Longest time one license operation takes in the Agent.
pub const OPERATION_SECS: f64 =
    PER_REQUEST_SECS * (MAX_REQUESTS_PER_OPERATION as f64) + LOCAL_WORK_SECS;
