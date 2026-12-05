// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! JSON envelope limits and protocol errors shared by `eval` (the App's
//! `dns_agent_eval_json`) and the engine commands in `macdns-resolver`.
//!
//! The policy ops pinned in `Tests/Fixtures/agent-abi/README.md` are
//! fixture-only and live in `test_ops`, compiled only for tests. Zero FFI
//! symbols live in this crate.

use macdns_config::json_codec::{self, ParseError, RawJsonValue};
use serde_json::{json, Value};

#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod test_ops;
#[cfg(test)]
use test_ops::{eval_json, eval_json_opt};

/// Maximum `meta` payload accepted, in bytes (1 MiB).
pub const MAX_META_BYTES: usize = 1_048_576;

/// Maximum JSON container nesting depth accepted for `meta`.
pub const MAX_META_DEPTH: usize = 16;

/// Maximum `doc1` / `doc2` payload accepted, in bytes (96 MiB).
pub const MAX_DOC_BYTES: usize = 96 * 1024 * 1024;

/// Maximum JSON container nesting depth accepted for `doc1` / `doc2`.
pub const MAX_DOC_DEPTH: usize = json_codec::MAX_JSON_DEPTH;

/// Deepest response envelope an op may produce.
pub const MAX_ENVELOPE_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolErrorCode {
    NullInput,
    InvalidUtf8,
    PayloadTooLarge,
    DepthExceeded,
    InvalidJson,
    UnknownOp,
    InvalidArgument,
}

impl ProtocolErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NullInput => "null_input",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::PayloadTooLarge => "payload_too_large",
            Self::DepthExceeded => "depth_exceeded",
            Self::InvalidJson => "invalid_json",
            Self::UnknownOp => "unknown_op",
            Self::InvalidArgument => "invalid_argument",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtocolError {
    code: ProtocolErrorCode,
    message: String,
}

impl ProtocolError {
    pub(crate) fn new(code: ProtocolErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ProtocolErrorCode::InvalidArgument, message)
    }
}

pub(crate) fn error_envelope(error: &ProtocolError) -> String {
    json!({
        "ok": false,
        "error": {
            "code": error.code.as_str(),
            "message": error.message,
        }
    })
    .to_string()
}

pub(crate) fn parse_part(
    name: &str,
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<RawJsonValue, ProtocolError> {
    if bytes.len() > max_bytes {
        return Err(ProtocolError::new(
            ProtocolErrorCode::PayloadTooLarge,
            format!("{name} is larger than {max_bytes} bytes"),
        ));
    }
    if bytes.contains(&0) {
        return Err(ProtocolError::invalid_argument(format!(
            "{name} contains a raw 0x00 byte"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ProtocolError::new(
            ProtocolErrorCode::InvalidUtf8,
            format!("{name} is not UTF-8 at byte {}", err.valid_up_to()),
        )
    })?;
    json_codec::parse(text, max_depth).map_err(|err| match err {
        ParseError::DepthExceeded { .. } => ProtocolError::new(
            ProtocolErrorCode::DepthExceeded,
            format!("{name} nests deeper than {max_depth} levels"),
        ),
        ParseError::Invalid { offset } => ProtocolError::new(
            ProtocolErrorCode::InvalidJson,
            format!("{name} is not valid JSON at byte {offset}"),
        ),
    })
}

/// Iterative container depth of a `serde_json::Value`.
pub(crate) fn value_depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(value, 0usize)];
    while let Some((node, depth)) = pending.pop() {
        match node {
            Value::Array(items) => {
                deepest = deepest.max(depth + 1);
                pending.extend(items.iter().map(|child| (child, depth + 1)));
            }
            Value::Object(map) => {
                deepest = deepest.max(depth + 1);
                pending.extend(map.values().map(|child| (child, depth + 1)));
            }
            _ => {}
        }
    }
    deepest
}

// ---- Field extraction helpers ------------------------------------------------

// ---- Lifecycle policies (8 ops) ----------------------------------------------

// ---- Update checker (3 ops) --------------------------------------------------

// ---- Config save matrix (3 ops) ----------------------------------------------

// ---- Blocklist transaction (3 ops) -------------------------------------------

// ---- Runtime state snapshot (1 op) -------------------------------------------
