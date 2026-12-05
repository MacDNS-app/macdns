// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The two-part configuration ABI (`meta` + `doc1`/`doc2`), transport side.
//!
//! `macdns-resolver` exports the C symbols and turns each `(ptr, len)` pair
//! into an `AbiPart`. Everything else lives here, so the protocol is tested
//! without FFI: the limits, the error codes and both envelopes.
//! `dns_config_validate_json` ([`validate_json`]) and `dns_config_store_json`
//! ([`store_json`]) share all of it and differ only in their op registry.
//!
//! - `{"ok": true, "data": <value>}` when the op ran. Validation failures are
//!   data, and so is every lock, I/O and size failure of a store op.
//! - `{"ok": false, "error": {"code", "part", "message"}}` only when the
//!   caller sent an invalid request. `code` is one of `ProtocolErrorCode`,
//!   `part` names the slot at fault. A retry with the same bytes fails the
//!   same way.
//! - `Err(InternalFault)` when this crate broke its own contract. The export
//!   returns NULL for it, the same sentinel as a panic.
//!
//! Each part is checked in this order: pointer, size, raw `0x00`, UTF-8,
//! JSON grammar and depth. `meta` is checked first, then the op is resolved,
//! then `doc1` and `doc2`.
//!
//! A store document is a `state.json` document, or part of one, that Swift
//! decoded with `jsonObject(with:)`, so `dns_config_store_json` accepts the
//! nesting that reader accepts ([`DocDepth::FoundationRead`]). The validate
//! ops keep [`MAX_DOC_DEPTH`].

use crate::json_codec::{self, ParseError, RawJsonValue};
use crate::ops::{self, DocUse, OpError, OpRequest, OpSpec};
use crate::state_file;
use serde_json::{json, Value};

/// Largest `meta` accepted, in bytes.
pub const MAX_META_BYTES: usize = 1024 * 1024;
/// Deepest `meta` accepted.
pub const MAX_META_DEPTH: usize = 16;
/// Largest `doc1` or `doc2` accepted, in bytes, each on its own.
pub const MAX_DOC_BYTES: usize = 96 * 1024 * 1024;
/// Deepest `doc1` or `doc2` accepted, each on its own.
pub const MAX_DOC_DEPTH: usize = json_codec::MAX_JSON_DEPTH;
/// Deepest envelope an op may produce.
pub const MAX_ENVELOPE_DEPTH: usize = 4;

/// How deep `doc1` and `doc2` may nest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocDepth {
    /// At most [`MAX_DOC_DEPTH`] open containers.
    Abi,
    /// What `jsonObject(with:)` reads: 513 open containers when the innermost
    /// is empty, 512 when it holds anything ([`state_file::within_read_depth`]).
    FoundationRead,
}

/// One `(ptr, len)` argument as the export received it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiPart<'a> {
    /// `NULL, 0`: the slot is not used.
    Absent,
    /// `NULL` with a non-zero length.
    NullWithLength,
    /// A non-NULL pointer whose length is above the slot's limit. The export
    /// does not build a slice it would only reject.
    Oversized,
    Bytes(&'a [u8]),
}

/// Which argument a protocol error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Meta,
    Doc1,
    Doc2,
}

impl Part {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Meta => "meta",
            Self::Doc1 => "doc1",
            Self::Doc2 => "doc2",
        }
    }

    /// The `(max bytes, max depth)` of this slot.
    pub const fn limits(self) -> (usize, usize) {
        match self {
            Self::Meta => (MAX_META_BYTES, MAX_META_DEPTH),
            Self::Doc1 | Self::Doc2 => (MAX_DOC_BYTES, MAX_DOC_DEPTH),
        }
    }
}

/// Codes of `{"ok": false}` envelopes.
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
pub struct ProtocolError {
    pub code: ProtocolErrorCode,
    pub part: Part,
    pub message: String,
}

impl ProtocolError {
    fn new(code: ProtocolErrorCode, part: Part, message: impl Into<String>) -> Self {
        Self {
            code,
            part,
            message: message.into(),
        }
    }
}

/// This crate produced an answer that breaks the ABI contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalFault {
    /// An op returned `data` deeper than the envelope allows.
    EnvelopeTooDeep { op: &'static str },
}

impl std::fmt::Display for InternalFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnvelopeTooDeep { op } => {
                write!(
                    f,
                    "op {op} returned data deeper than the {MAX_ENVELOPE_DEPTH}-level envelope"
                )
            }
        }
    }
}

/// Answers one `dns_config_validate_json` call.
pub fn validate_json(
    meta: AbiPart<'_>,
    doc1: AbiPart<'_>,
    doc2: AbiPart<'_>,
) -> Result<String, InternalFault> {
    dispatch(
        &[ops::VALIDATE_OPS, ops::FIXTURE_VALIDATE_OPS],
        DocDepth::Abi,
        meta,
        doc1,
        doc2,
    )
}

/// Answers one `dns_config_store_json` call.
pub fn store_json(
    meta: AbiPart<'_>,
    doc1: AbiPart<'_>,
    doc2: AbiPart<'_>,
) -> Result<String, InternalFault> {
    dispatch(
        &[ops::STORE_OPS, ops::FIXTURE_STORE_OPS],
        DocDepth::FoundationRead,
        meta,
        doc1,
        doc2,
    )
}

/// Runs the op named in `meta`, looked up in each of `registries` in turn.
pub(crate) fn dispatch(
    registries: &[&[OpSpec]],
    doc_depth: DocDepth,
    meta: AbiPart<'_>,
    doc1: AbiPart<'_>,
    doc2: AbiPart<'_>,
) -> Result<String, InternalFault> {
    match run(registries, doc_depth, meta, doc1, doc2) {
        Ok((spec, data)) => {
            let envelope = json!({ "ok": true, "data": data });
            if value_depth(&envelope) > MAX_ENVELOPE_DEPTH {
                return Err(InternalFault::EnvelopeTooDeep { op: spec.name });
            }
            Ok(envelope.to_string())
        }
        Err(error) => Ok(error_envelope(&error)),
    }
}

fn run<'r>(
    registries: &[&'r [OpSpec]],
    doc_depth: DocDepth,
    meta: AbiPart<'_>,
    doc1: AbiPart<'_>,
    doc2: AbiPart<'_>,
) -> Result<(&'r OpSpec, Value), ProtocolError> {
    let meta_value = parse_part(Part::Meta, meta, DocDepth::Abi)?.ok_or_else(|| {
        ProtocolError::new(ProtocolErrorCode::NullInput, Part::Meta, "meta is required")
    })?;
    let meta_object = meta_value.as_object().ok_or_else(|| {
        ProtocolError::new(
            ProtocolErrorCode::InvalidArgument,
            Part::Meta,
            "meta must be a JSON object",
        )
    })?;
    let op_name = meta_object
        .get("op")
        .and_then(RawJsonValue::as_str)
        .ok_or_else(|| {
            ProtocolError::new(
                ProtocolErrorCode::InvalidArgument,
                Part::Meta,
                "meta.op must be a string",
            )
        })?;
    // The name is not echoed: it is caller input of up to 1 MiB.
    let spec = registries
        .iter()
        .find_map(|registry| ops::find(registry, op_name))
        .ok_or_else(|| {
            ProtocolError::new(
                ProtocolErrorCode::UnknownOp,
                Part::Meta,
                "meta.op names no operation",
            )
        })?;

    let doc1_value = document_for(spec.doc1, Part::Doc1, doc1, doc_depth)?;
    let doc2_value = document_for(spec.doc2, Part::Doc2, doc2, doc_depth)?;
    let request = OpRequest {
        meta: meta_object,
        doc1: doc1_value.as_ref(),
        doc2: doc2_value.as_ref(),
    };
    let data = (spec.run)(&request).map_err(|error| match error {
        OpError::InvalidArgument { part, message } => {
            ProtocolError::new(ProtocolErrorCode::InvalidArgument, part, message)
        }
    })?;
    Ok((spec, data))
}

fn document_for(
    usage: DocUse,
    part: Part,
    input: AbiPart<'_>,
    doc_depth: DocDepth,
) -> Result<Option<RawJsonValue>, ProtocolError> {
    let parsed = parse_part(part, input, doc_depth)?;
    match (usage, parsed) {
        (DocUse::Required, Some(value)) => Ok(Some(value)),
        (DocUse::Optional, parsed) => Ok(parsed),
        (DocUse::Required, None) => Err(ProtocolError::new(
            ProtocolErrorCode::InvalidArgument,
            part,
            format!("this operation requires {}", part.as_str()),
        )),
        (DocUse::Unused, None) => Ok(None),
        (DocUse::Unused, Some(_)) => Err(ProtocolError::new(
            ProtocolErrorCode::InvalidArgument,
            part,
            format!("this operation takes no {}; pass NULL, 0", part.as_str()),
        )),
    }
}

/// Checks one slot against its limits and parses it. `Ok(None)` is `NULL, 0`.
/// `doc_depth` applies to `doc1` and `doc2` only.
fn parse_part(
    part: Part,
    input: AbiPart<'_>,
    doc_depth: DocDepth,
) -> Result<Option<RawJsonValue>, ProtocolError> {
    let (max_bytes, abi_depth) = part.limits();
    let foundation_read = part != Part::Meta && doc_depth == DocDepth::FoundationRead;
    let max_depth = if foundation_read {
        state_file::MAX_READ_CONTAINERS
    } else {
        abi_depth
    };
    let name = part.as_str();
    let bytes = match input {
        AbiPart::Absent => return Ok(None),
        AbiPart::NullWithLength => {
            return Err(ProtocolError::new(
                ProtocolErrorCode::NullInput,
                part,
                format!("{name} is NULL with a non-zero length"),
            ))
        }
        AbiPart::Oversized => return Err(too_large(part, max_bytes)),
        AbiPart::Bytes(bytes) if bytes.len() > max_bytes => return Err(too_large(part, max_bytes)),
        AbiPart::Bytes(bytes) => bytes,
    };
    if bytes.contains(&0) {
        return Err(ProtocolError::new(
            ProtocolErrorCode::InvalidArgument,
            part,
            format!("{name} contains a raw 0x00 byte"),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::InvalidUtf8,
            part,
            format!("{name} is not UTF-8 at byte {}", error.valid_up_to()),
        )
    })?;
    let too_deep = || {
        let message = if foundation_read {
            format!("{name} nests deeper than Foundation's jsonObject(with:) reads")
        } else {
            format!("{name} nests deeper than {max_depth} levels")
        };
        ProtocolError::new(ProtocolErrorCode::DepthExceeded, part, message)
    };
    match json_codec::parse(text, max_depth) {
        Ok(value) if foundation_read && !state_file::within_read_depth(&value) => Err(too_deep()),
        Ok(value) => Ok(Some(value)),
        Err(ParseError::DepthExceeded { .. }) => Err(too_deep()),
        Err(ParseError::Invalid { offset }) => Err(ProtocolError::new(
            ProtocolErrorCode::InvalidJson,
            part,
            format!("{name} is not valid JSON at byte {offset}"),
        )),
    }
}

fn too_large(part: Part, max_bytes: usize) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorCode::PayloadTooLarge,
        part,
        format!("{} is larger than {max_bytes} bytes", part.as_str()),
    )
}

fn error_envelope(error: &ProtocolError) -> String {
    json!({
        "ok": false,
        "error": {
            "code": error.code.as_str(),
            "part": error.part.as_str(),
            "message": error.message,
        },
    })
    .to_string()
}

/// Nesting depth of a `serde_json::Value`, counted like `json_codec`, without
/// recursion.
fn value_depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(value, 0usize)];
    while let Some((node, depth)) = pending.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match node {
            Value::Array(items) => Box::new(items.iter()),
            Value::Object(map) => Box::new(map.values()),
            _ => continue,
        };
        deepest = deepest.max(depth + 1);
        pending.extend(children.map(|child| (child, depth + 1)));
    }
    deepest
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every name `dns_config_validate_json` may register (Wave 1 plan, 2.3).
    const PLANNED_VALIDATE_OPS: &[&str] = &[
        "domain_canonicalize",
        "ui_validate_domain",
        "ui_validate_ip",
        "ui_validate_override_value",
        "ui_public_tld_warning",
        "ui_reserved_tlds",
        "policy_metadata",
        "canonicalize_doh_providers",
        "rebinding_parse_settings",
        "rebinding_domain_status",
        "policy_validate_structural",
        "policy_validate_semantic",
        // The semantic rules alone, for `DNSPolicySemanticPolicy.rejection`,
        // whose callers hold typed entries that never passed structural
        // validation (`Tests/Fixtures/config-abi/README.md`).
        "policy_validate_semantic_entries",
        "policy_build_runtime_snapshot",
        "ui_validate_cname_exclusivity",
        // App decisions over facts the App observed (Swift-shell plan, L1).
        "persisted_state_load_decision",
        "state_file_fallback_outcome",
        "blocklist_settings_load_source",
        "local_record_block",
        "local_record_unblock",
        "local_record_add",
        "local_record_initial_type",
        "history_settings_parse",
        "history_settings_set_retention",
        "doh_toggle_provider",
        "allowlist_domain_status",
    ];

    /// Every name `dns_config_store_json` may register (Wave 1 plan, 2.3).
    const PLANNED_STORE_OPS: &[&str] = &[
        "load_raw",
        "load_and_validate_state_file",
        "build_full_config_read_response",
        "compare_key_subset",
        "schema_compatibility",
        "revision_extract",
        "normalize_full_config",
        "validate_history_settings",
        "validate_allowlist",
        "prepare_full_config_save",
        "commit_full_config_write",
        "rollback_full_config_write",
        "discard_full_config_tx",
        "bootstrap_state",
        "cas_save_app_fallback",
        "blocklist_bootstrap",
        "blocklist_mutate",
        "blocklist_read",
        // The App's save decisions over `state.json` documents (Swift-shell
        // plan, L1).
        "full_config_rebase",
        "full_config_write_landing",
        "full_config_changed_keys",
    ];

    fn echo(request: &OpRequest<'_>) -> Result<Value, OpError> {
        Ok(json!({
            "meta_keys": request.meta.len(),
            "doc1": request.doc1.is_some(),
            "doc2": request.doc2.is_some(),
        }))
    }

    fn reject(_: &OpRequest<'_>) -> Result<Value, OpError> {
        Err(OpError::InvalidArgument {
            part: Part::Doc1,
            message: "rejected by the op".into(),
        })
    }

    fn too_deep(_: &OpRequest<'_>) -> Result<Value, OpError> {
        Ok(json!({"a": {"b": {"c": {}}}}))
    }

    fn deepest_allowed(_: &OpRequest<'_>) -> Result<Value, OpError> {
        Ok(json!({"a": {"b": {"c": 1}}}))
    }

    /// A store op in miniature: takes the `state.json` lock named by
    /// `meta.state_path` and reports a lock failure as an outcome.
    fn locked_read(request: &OpRequest<'_>) -> Result<Value, OpError> {
        let path = crate::op_meta::string(request.meta, "state_path")?;
        match crate::file_lock::acquire(std::path::Path::new(path)) {
            Ok(_guard) => Ok(json!({"status": "missing"})),
            Err(error) => Ok(ops::operational_failure("io_failure", error)),
        }
    }

    const TEST_OPS: &[OpSpec] = &[
        OpSpec {
            name: "locked_read",
            doc1: DocUse::Unused,
            doc2: DocUse::Unused,
            run: locked_read,
        },
        OpSpec {
            name: "echo",
            doc1: DocUse::Unused,
            doc2: DocUse::Unused,
            run: echo,
        },
        OpSpec {
            name: "echo_doc1",
            doc1: DocUse::Required,
            doc2: DocUse::Unused,
            run: echo,
        },
        OpSpec {
            name: "echo_both",
            doc1: DocUse::Required,
            doc2: DocUse::Required,
            run: echo,
        },
        OpSpec {
            name: "reject",
            doc1: DocUse::Required,
            doc2: DocUse::Unused,
            run: reject,
        },
        OpSpec {
            name: "too_deep",
            doc1: DocUse::Unused,
            doc2: DocUse::Unused,
            run: too_deep,
        },
        OpSpec {
            name: "deepest_allowed",
            doc1: DocUse::Unused,
            doc2: DocUse::Unused,
            run: deepest_allowed,
        },
    ];

    fn call(meta: AbiPart<'_>, doc1: AbiPart<'_>, doc2: AbiPart<'_>) -> Value {
        let text =
            dispatch(&[TEST_OPS], DocDepth::Abi, meta, doc1, doc2).expect("no internal fault");
        serde_json::from_str(&text).expect("envelope is JSON")
    }

    fn call_meta(meta: &[u8]) -> Value {
        call(AbiPart::Bytes(meta), AbiPart::Absent, AbiPart::Absent)
    }

    fn call_doc1(doc1: &[u8]) -> Value {
        call(
            AbiPart::Bytes(br#"{"op":"echo_doc1"}"#),
            AbiPart::Bytes(doc1),
            AbiPart::Absent,
        )
    }

    #[track_caller]
    fn assert_error(envelope: &Value, code: &str, part: &str) {
        assert_eq!(envelope["ok"], json!(false), "{envelope}");
        assert_eq!(envelope["error"]["code"], json!(code), "{envelope}");
        assert_eq!(envelope["error"]["part"], json!(part), "{envelope}");
        assert!(
            envelope["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "{envelope}"
        );
        assert_eq!(envelope.as_object().map(|o| o.len()), Some(2), "{envelope}");
    }

    #[track_caller]
    fn assert_ok(envelope: &Value) -> &Value {
        assert_eq!(envelope["ok"], json!(true), "{envelope}");
        assert_eq!(envelope.as_object().map(|o| o.len()), Some(2), "{envelope}");
        &envelope["data"]
    }

    fn nested_arrays(depth: usize) -> String {
        format!("{}{}", "[".repeat(depth), "]".repeat(depth))
    }

    /// A `meta` object of exactly `depth` levels: the object plus nested arrays.
    fn meta_of_depth(depth: usize) -> String {
        format!(r#"{{"op":"echo","nest":{}}}"#, nested_arrays(depth - 1))
    }

    /// A JSON string document of exactly `len` bytes.
    fn string_document(len: usize) -> Vec<u8> {
        let mut doc = vec![b'a'; len];
        doc[0] = b'"';
        doc[len - 1] = b'"';
        doc
    }

    #[test]
    fn success_envelope_carries_the_op_data() {
        let envelope = call_meta(br#"{"op":"echo","extra":1}"#);
        assert_eq!(
            assert_ok(&envelope),
            &json!({"meta_keys": 2, "doc1": false, "doc2": false})
        );

        let envelope = call(
            AbiPart::Bytes(br#"{"op":"echo_both"}"#),
            AbiPart::Bytes(b"[]"),
            AbiPart::Bytes(b"{}"),
        );
        assert_eq!(
            assert_ok(&envelope),
            &json!({"meta_keys": 1, "doc1": true, "doc2": true})
        );
    }

    #[test]
    fn first_op_key_wins_in_meta() {
        let envelope = call_meta(br#"{"op":"echo","op":"no_such_op"}"#);
        assert_ok(&envelope);
        assert_error(
            &call_meta(br#"{"op":"no_such_op","op":"echo"}"#),
            "unknown_op",
            "meta",
        );
    }

    #[test]
    fn null_input() {
        assert_error(
            &call(AbiPart::Absent, AbiPart::Absent, AbiPart::Absent),
            "null_input",
            "meta",
        );
        assert_error(
            &call(AbiPart::NullWithLength, AbiPart::Absent, AbiPart::Absent),
            "null_input",
            "meta",
        );
        let meta = AbiPart::Bytes(br#"{"op":"echo_doc1"}"#);
        assert_error(
            &call(meta, AbiPart::NullWithLength, AbiPart::Absent),
            "null_input",
            "doc1",
        );
        let meta = AbiPart::Bytes(br#"{"op":"echo_both"}"#);
        assert_error(
            &call(meta, AbiPart::Bytes(b"1"), AbiPart::NullWithLength),
            "null_input",
            "doc2",
        );
    }

    #[test]
    fn invalid_utf8() {
        assert_error(
            &call_meta(b"{\"op\":\"echo\",\"x\":\"\xff\"}"),
            "invalid_utf8",
            "meta",
        );
        assert_error(&call_doc1(b"\"\xc3\x28\""), "invalid_utf8", "doc1");
        // An encoded surrogate is not UTF-8 either.
        assert_error(&call_doc1(b"\"\xed\xa0\x80\""), "invalid_utf8", "doc1");
    }

    #[test]
    fn raw_nul_is_invalid_argument_but_escaped_nul_is_data() {
        assert_error(
            &call_meta(b"{\"op\":\"echo\"}\0"),
            "invalid_argument",
            "meta",
        );
        assert_error(&call_doc1(b"\"a\0b\""), "invalid_argument", "doc1");
        assert_error(&call_doc1(b"\xff\0"), "invalid_argument", "doc1");
        assert_ok(&call_doc1(br#""a\u0000b""#));
    }

    #[test]
    fn invalid_json() {
        assert_error(&call_meta(b""), "invalid_json", "meta");
        assert_error(&call_meta(br#"{"op":"echo",}"#), "invalid_json", "meta");
        assert_error(&call_doc1(b"[1,]"), "invalid_json", "doc1");
        assert_error(&call_doc1(b""), "invalid_json", "doc1");
        assert_error(&call_doc1("\u{FEFF}{}".as_bytes()), "invalid_json", "doc1");
    }

    #[test]
    fn meta_shape_is_invalid_argument() {
        assert_error(&call_meta(b"[]"), "invalid_argument", "meta");
        assert_error(&call_meta(br#""echo""#), "invalid_argument", "meta");
        assert_error(&call_meta(b"{}"), "invalid_argument", "meta");
        assert_error(&call_meta(br#"{"op":1}"#), "invalid_argument", "meta");
        assert_error(&call_meta(br#"{"op":null}"#), "invalid_argument", "meta");
    }

    #[test]
    fn unknown_op() {
        assert_error(&call_meta(br#"{"op":"no_such_op"}"#), "unknown_op", "meta");
        assert_error(&call_meta(br#"{"op":""}"#), "unknown_op", "meta");
        assert_error(&call_meta(br#"{"op":"ECHO"}"#), "unknown_op", "meta");
    }

    #[test]
    fn unknown_op_is_reported_before_any_document_is_read() {
        let envelope = call(
            AbiPart::Bytes(br#"{"op":"no_such_op"}"#),
            AbiPart::Bytes(b"not json"),
            AbiPart::NullWithLength,
        );
        assert_error(&envelope, "unknown_op", "meta");
    }

    #[test]
    fn document_slots_follow_the_op_spec() {
        let meta = br#"{"op":"echo"}"#;
        assert_error(
            &call(AbiPart::Bytes(meta), AbiPart::Bytes(b"{}"), AbiPart::Absent),
            "invalid_argument",
            "doc1",
        );
        assert_error(
            &call(AbiPart::Bytes(meta), AbiPart::Absent, AbiPart::Bytes(b"{}")),
            "invalid_argument",
            "doc2",
        );
        let meta = br#"{"op":"echo_doc1"}"#;
        assert_error(
            &call(AbiPart::Bytes(meta), AbiPart::Absent, AbiPart::Absent),
            "invalid_argument",
            "doc1",
        );
        // A malformed document in a slot the op does not use is still reported
        // as malformed, not silently ignored.
        let meta = br#"{"op":"echo"}"#;
        assert_error(
            &call(
                AbiPart::Bytes(meta),
                AbiPart::Bytes(b"[1,]"),
                AbiPart::Absent,
            ),
            "invalid_json",
            "doc1",
        );
    }

    #[test]
    fn op_invalid_argument_becomes_a_protocol_error() {
        assert_error(
            &call(
                AbiPart::Bytes(br#"{"op":"reject"}"#),
                AbiPart::Bytes(b"{}"),
                AbiPart::Absent,
            ),
            "invalid_argument",
            "doc1",
        );
    }

    #[test]
    fn meta_depth_16_is_accepted_and_17_is_rejected() {
        assert_ok(&call_meta(meta_of_depth(MAX_META_DEPTH).as_bytes()));
        assert_error(
            &call_meta(meta_of_depth(MAX_META_DEPTH + 1).as_bytes()),
            "depth_exceeded",
            "meta",
        );
    }

    #[test]
    fn document_depth_512_is_accepted_and_513_is_rejected() {
        assert_eq!(MAX_DOC_DEPTH, 512);
        assert_ok(&call_doc1(nested_arrays(MAX_DOC_DEPTH).as_bytes()));
        assert_error(
            &call_doc1(nested_arrays(MAX_DOC_DEPTH + 1).as_bytes()),
            "depth_exceeded",
            "doc1",
        );
        let meta = AbiPart::Bytes(br#"{"op":"echo_both"}"#);
        let deepest = nested_arrays(MAX_DOC_DEPTH);
        let too_deep = nested_arrays(MAX_DOC_DEPTH + 1);
        assert_error(
            &call(
                meta,
                AbiPart::Bytes(deepest.as_bytes()),
                AbiPart::Bytes(too_deep.as_bytes()),
            ),
            "depth_exceeded",
            "doc2",
        );
    }

    /// `v1-depth-512`: 513 open containers with an empty innermost, which
    /// `jsonObject(with:)` reads and the Agent classified before 1C.
    #[test]
    fn store_documents_nest_as_deep_as_foundation_reads() {
        let object = |arrays: usize, innermost: &str| {
            format!(
                r#"{{"configRevision":4,"deep":{}{innermost}{}}}"#,
                "[".repeat(arrays),
                "]".repeat(arrays)
            )
        };
        let store = |doc1: &str| {
            let text = store_json(
                AbiPart::Bytes(br#"{"op":"revision_extract"}"#),
                AbiPart::Bytes(doc1.as_bytes()),
                AbiPart::Absent,
            )
            .expect("no internal fault");
            serde_json::from_str::<Value>(&text).expect("envelope is JSON")
        };
        let read = object(MAX_DOC_DEPTH, "");
        assert_eq!(assert_ok(&store(&read))["revision"], json!(4));
        assert_error(
            &store(&object(MAX_DOC_DEPTH, "1")),
            "depth_exceeded",
            "doc1",
        );
        assert_error(
            &store(&object(MAX_DOC_DEPTH + 1, "")),
            "depth_exceeded",
            "doc1",
        );
        assert_error(
            &call(
                AbiPart::Bytes(br#"{"op":"echo_doc1"}"#),
                AbiPart::Bytes(read.as_bytes()),
                AbiPart::Absent,
            ),
            "depth_exceeded",
            "doc1",
        );
    }

    #[test]
    fn each_document_gets_its_own_depth_budget() {
        let deepest = nested_arrays(MAX_DOC_DEPTH);
        let envelope = call(
            AbiPart::Bytes(br#"{"op":"echo_both"}"#),
            AbiPart::Bytes(deepest.as_bytes()),
            AbiPart::Bytes(deepest.as_bytes()),
        );
        assert_ok(&envelope);
    }

    #[test]
    fn meta_size_boundary_is_one_mib() {
        assert_eq!(MAX_META_BYTES, 1_048_576);
        let prefix = br#"{"op":"echo","pad":""#;
        let suffix = br#""}"#;
        let mut meta = prefix.to_vec();
        meta.resize(MAX_META_BYTES - suffix.len(), b'a');
        meta.extend_from_slice(suffix);
        assert_eq!(meta.len(), MAX_META_BYTES);
        assert_ok(&call_meta(&meta));

        meta.insert(prefix.len(), b'a');
        assert_eq!(meta.len(), MAX_META_BYTES + 1);
        assert_error(&call_meta(&meta), "payload_too_large", "meta");
        assert_error(
            &call(AbiPart::Oversized, AbiPart::Absent, AbiPart::Absent),
            "payload_too_large",
            "meta",
        );
    }

    #[test]
    fn document_size_boundary_is_96_mib_each() {
        assert_eq!(MAX_DOC_BYTES, 100_663_296);
        let at_limit = string_document(MAX_DOC_BYTES);
        assert_ok(&call_doc1(&at_limit));
        let over_limit = string_document(MAX_DOC_BYTES + 1);
        assert_error(&call_doc1(&over_limit), "payload_too_large", "doc1");

        let envelope = call(
            AbiPart::Bytes(br#"{"op":"echo_both"}"#),
            AbiPart::Bytes(&at_limit),
            AbiPart::Bytes(&at_limit),
        );
        assert_ok(&envelope);
        let meta = AbiPart::Bytes(br#"{"op":"echo_both"}"#);
        assert_error(
            &call(meta, AbiPart::Bytes(b"1"), AbiPart::Oversized),
            "payload_too_large",
            "doc2",
        );
    }

    #[test]
    fn size_is_checked_before_content() {
        let mut oversized = string_document(MAX_DOC_BYTES + 1);
        oversized[1] = 0;
        oversized[2] = 0xff;
        assert_error(&call_doc1(&oversized), "payload_too_large", "doc1");
    }

    #[test]
    fn envelope_depth_four_is_the_ceiling() {
        let envelope = call_meta(br#"{"op":"deepest_allowed"}"#);
        assert_eq!(value_depth(&envelope), MAX_ENVELOPE_DEPTH);
        assert_ok(&envelope);
        assert_eq!(
            dispatch(
                &[TEST_OPS],
                DocDepth::Abi,
                AbiPart::Bytes(br#"{"op":"too_deep"}"#),
                AbiPart::Absent,
                AbiPart::Absent
            ),
            Err(InternalFault::EnvelopeTooDeep { op: "too_deep" })
        );
    }

    #[test]
    fn error_envelopes_stay_within_depth_four() {
        let envelope = call_meta(b"[]");
        assert!(value_depth(&envelope) <= MAX_ENVELOPE_DEPTH);
    }

    #[test]
    fn validate_json_answers_unknown_op_for_names_outside_the_registry() {
        let text = validate_json(
            AbiPart::Bytes(br#"{"op":"no_such_op"}"#),
            AbiPart::Absent,
            AbiPart::Absent,
        )
        .expect("no internal fault");
        let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
        assert_error(&envelope, "unknown_op", "meta");
    }

    #[test]
    fn a_lock_failure_is_an_outcome_inside_an_ok_envelope() {
        let missing_parent = std::env::temp_dir()
            .join(format!("macdns-abi-no-such-dir-{}", std::process::id()))
            .join("state.json");
        let meta = json!({"op": "locked_read", "state_path": missing_parent}).to_string();
        let envelope = call_meta(meta.as_bytes());
        let data = assert_ok(&envelope);
        assert_eq!(data["status"], json!("io_failure"), "{envelope}");
        assert!(data["reason"].as_str().is_some_and(|r| !r.is_empty()));
        assert!(!missing_parent.parent().is_some_and(std::path::Path::exists));

        let state_dir = std::env::temp_dir();
        let meta = json!({"op": "locked_read", "state_path": state_dir}).to_string();
        assert_eq!(
            assert_ok(&call_meta(meta.as_bytes()))["status"],
            json!("io_failure"),
            "a directory as state path is an outcome too"
        );
        // A meta the op cannot read is still a protocol error.
        assert_error(
            &call_meta(br#"{"op":"locked_read"}"#),
            "invalid_argument",
            "meta",
        );
    }

    #[test]
    fn store_json_shares_the_protocol_checks() {
        let answer = |meta: AbiPart<'_>, doc1: AbiPart<'_>| -> Value {
            let text = store_json(meta, doc1, AbiPart::Absent).expect("no internal fault");
            serde_json::from_str(&text).expect("envelope is JSON")
        };
        assert_error(
            &answer(AbiPart::Absent, AbiPart::Absent),
            "null_input",
            "meta",
        );
        assert_error(
            &answer(AbiPart::Oversized, AbiPart::Absent),
            "payload_too_large",
            "meta",
        );
        assert_error(
            &answer(AbiPart::Bytes(b"{\"op\":"), AbiPart::Absent),
            "invalid_json",
            "meta",
        );
        assert_error(
            &answer(AbiPart::Bytes(b"[]"), AbiPart::Absent),
            "invalid_argument",
            "meta",
        );
        assert_error(
            &answer(
                AbiPart::Bytes(meta_of_depth(MAX_META_DEPTH + 1).as_bytes()),
                AbiPart::Absent,
            ),
            "depth_exceeded",
            "meta",
        );
        // The store ABI reads ABI parts strictly too: disk rules are for files.
        assert_error(
            &answer(AbiPart::Bytes(br#"{"op":"load_raw",}"#), AbiPart::Absent),
            "invalid_json",
            "meta",
        );
        assert_error(
            &answer(
                AbiPart::Bytes(br#"{"op":"no_such_op"}"#),
                AbiPart::Bytes(b"not json"),
            ),
            "unknown_op",
            "meta",
        );
    }

    #[test]
    fn validate_and_store_registries_are_disjoint() {
        for spec in ops::STORE_OPS.iter().chain(ops::FIXTURE_STORE_OPS) {
            assert!(
                ops::find(ops::VALIDATE_OPS, spec.name).is_none()
                    && ops::find(ops::FIXTURE_VALIDATE_OPS, spec.name).is_none(),
                "{} is registered in both ABIs",
                spec.name
            );
        }
    }

    #[test]
    fn registered_store_ops_are_planned_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for spec in ops::STORE_OPS.iter().chain(ops::FIXTURE_STORE_OPS) {
            assert!(
                PLANNED_STORE_OPS.contains(&spec.name),
                "{} is not a planned store op",
                spec.name
            );
            assert!(seen.insert(spec.name), "{} is registered twice", spec.name);
        }
    }

    #[test]
    fn planned_store_ops_without_a_registration_answer_unknown_op() {
        for name in PLANNED_STORE_OPS.iter().chain(PLANNED_VALIDATE_OPS) {
            if ops::find(ops::STORE_OPS, name).is_some()
                || ops::find(ops::FIXTURE_STORE_OPS, name).is_some()
            {
                continue;
            }
            let meta = json!({ "op": name }).to_string();
            let text = store_json(
                AbiPart::Bytes(meta.as_bytes()),
                AbiPart::Absent,
                AbiPart::Absent,
            )
            .expect("no internal fault");
            let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
            assert_error(&envelope, "unknown_op", "meta");
        }
    }

    #[test]
    fn registered_validate_ops_are_planned_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for spec in ops::VALIDATE_OPS.iter().chain(ops::FIXTURE_VALIDATE_OPS) {
            assert!(
                PLANNED_VALIDATE_OPS.contains(&spec.name),
                "{} is not a planned validate op",
                spec.name
            );
            assert!(seen.insert(spec.name), "{} is registered twice", spec.name);
        }
    }

    #[test]
    fn planned_ops_without_a_registration_answer_unknown_op() {
        for name in PLANNED_VALIDATE_OPS {
            if ops::find(ops::VALIDATE_OPS, name).is_some()
                || ops::find(ops::FIXTURE_VALIDATE_OPS, name).is_some()
            {
                continue;
            }
            let meta = json!({ "op": name }).to_string();
            let text = validate_json(
                AbiPart::Bytes(meta.as_bytes()),
                AbiPart::Absent,
                AbiPart::Absent,
            )
            .expect("no internal fault");
            let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
            assert_error(&envelope, "unknown_op", "meta");
        }
    }
}
