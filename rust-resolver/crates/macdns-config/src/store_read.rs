// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The two reads that serve `state.json` to the App
//! (`Tests/Fixtures/config-abi/README.md`, "Store ops"):
//!
//! - `build_full_config_read_response`, the Agent's `readFullConfig` reply.
//! - `load_and_validate_state_file`, the App's own read while the Agent
//!   cannot run.
//!
//! Both read the file's bytes here, never through Foundation, and return two
//! documents without `blocklist`:
//!
//! - `canonical_document_b64` keeps every remaining key with its exact value,
//!   for `compare_key_subset`.
//! - `ui_document_b64` is what the App decodes with `JSONSerialization`:
//!   `configRevision` is the extracted revision, and `timestamp` and unknown
//!   keys holding a number `f64` cannot hold are left out, since Foundation
//!   refuses the whole document for one such number. So is every key, at any
//!   depth, that starts with U+FEFF, and a finite number Foundation refuses
//!   is spelled as its `f64` (`foundation_view`).
//!
//! Every other number keeps its source spelling in both. A reader decodes them as
//! values, and the exact decimal of `100000000000000000e127` takes 145 bytes
//! where the file spends 22: a 16 MiB file would become a reply too large to
//! decode within the App's XPC deadline.
//!
//! The XPC reply must also pass `JSONSerialization.isValidJSONObject`, which
//! accepts 512 open containers where `jsonObject(with:)` reads 513 (README,
//! "Depth"). The App's own read only decodes, so it serves every document the
//! file read accepts.

use crate::abi::MAX_DOC_BYTES;
use crate::blocklist;
use crate::json_codec::{self, JsonObject, RawJsonValue, MAX_JSON_DEPTH};
use crate::normalization::{self, BLOCKLIST_KEY};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::policy_structural;
use crate::state_file::{self, StateRead};
use crate::store_recovery::{lock, state_path, too_large_reason};
use crate::store_revision::{self, SchemaCompatibility};
use serde_json::{json, Map, Value};
use std::path::Path;

const REVISION_KEY: &str = "configRevision";

pub(crate) const BUILD_FULL_CONFIG_READ_RESPONSE: OpSpec = OpSpec {
    name: "build_full_config_read_response",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_build_full_config_read_response,
};

pub(crate) const LOAD_AND_VALIDATE_STATE_FILE: OpSpec = OpSpec {
    name: "load_and_validate_state_file",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_load_and_validate_state_file,
};

/// The file under its lock, unless the caller holds it. A lock that cannot be
/// taken is an I/O failure: the file was not read.
fn read_locked(path: &Path, assume_locked: bool) -> StateRead {
    match lock(path, assume_locked) {
        Ok(_guard) => state_file::read(path),
        Err(error) => StateRead::Io(error.to_string()),
    }
}

fn status(status: &str, reason: &str) -> Value {
    json!({ "status": status, "reason": reason })
}

// ---- build_full_config_read_response -----------------------------------------

/// Statuses: `loaded`, `incompatible_schema` (with `version`), `invalid`,
/// `file_too_large`, `io_failure`. A missing file serves the defaults, as the
/// Agent writes them on its next launch.
/// Reads `state.json` under its lock and formats the exact `FullConfigReadResponse`
/// wire JSON (`Shared.FullConfigReadResponse`) in a single pass without intermediate
/// JSON serialization or re-parsing of the base64 documents.
///
/// Returns `(log_detail, wire_json)`, where `log_detail` is `Some((status, reason))`
/// when the configuration could not be served.
pub fn build_full_config_read_wire_json(path: &Path) -> (Option<(&'static str, String)>, String) {
    let fail = |core_status: &'static str, reason: String, wire: &'static str| {
        (Some((core_status, reason)), wire.to_owned())
    };
    const IO_FAILURE_WIRE: &str = r#"{"status":"ioFailure"}"#;
    const INVALID_WIRE: &str = r#"{"status":"invalid"}"#;
    const INCOMPATIBLE_WIRE: &str = r#"{"status":"incompatibleSchema"}"#;

    let file = match read_locked(path, false) {
        StateRead::Missing => None,
        StateRead::Valid(document) => Some(document),
        StateRead::Invalid(reason) => return fail("invalid", reason, INVALID_WIRE),
        StateRead::TooLarge(bytes) => {
            return fail("file_too_large", too_large_reason(bytes), IO_FAILURE_WIRE)
        }
        StateRead::Io(reason) => return fail("io_failure", reason, IO_FAILURE_WIRE),
    };
    let normalized = match &file {
        None => normalization::defaults(),
        Some(document) => {
            match store_revision::schema_compatibility(document) {
                SchemaCompatibility::Incompatible { version } => {
                    return fail(
                        "incompatible_schema",
                        format!("schema version {version}"),
                        INCOMPATIBLE_WIRE,
                    )
                }
                SchemaCompatibility::Malformed => {
                    return fail(
                        "invalid",
                        "unreadable schemaVersion".to_owned(),
                        INVALID_WIRE,
                    )
                }
                SchemaCompatibility::Current => {}
            }
            match normalization::normalize_full_config(document, None) {
                Ok(normalized) => normalized,
                Err(rejection) => return fail("invalid", rejection.0, INVALID_WIRE),
            }
        }
    };
    let revision = store_revision::revision(&normalized);
    let mut canonical = normalized;
    canonical.remove(BLOCKLIST_KEY);
    if let Some(written) = file
        .as_ref()
        .and_then(|document| document.get(REVISION_KEY))
    {
        canonical.set(REVISION_KEY, written.clone());
    }
    let (ui, _) = ui_document(&canonical, Some(revision));
    if container_depth(&ui) > MAX_JSON_DEPTH {
        return fail(
            "invalid",
            format!(
                "the configuration nests deeper than the {MAX_JSON_DEPTH} containers XPC carries"
            ),
            INVALID_WIRE,
        );
    }
    let Some(canonical_text) =
        json_codec::to_lexeme_json_text(&RawJsonValue::Object(canonical), MAX_DOC_BYTES, true)
    else {
        return fail(
            "file_too_large",
            format!("state.json holds a document longer than {MAX_DOC_BYTES} bytes"),
            IO_FAILURE_WIRE,
        );
    };
    let canonical_b64 = crate::base64::encode(canonical_text.as_bytes());
    drop(canonical_text);

    let Some(ui_text) =
        json_codec::to_lexeme_json_text(&RawJsonValue::Object(ui), MAX_DOC_BYTES, false)
    else {
        return fail(
            "file_too_large",
            format!("state.json holds a document longer than {MAX_DOC_BYTES} bytes"),
            IO_FAILURE_WIRE,
        );
    };
    let ui_b64 = crate::base64::encode(ui_text.as_bytes());
    drop(ui_text);

    let rev_str = revision.to_string();
    // Standard base64 contains only ASCII `[A-Za-z0-9+/=]`, requiring no JSON escaping.
    let mut wire = String::with_capacity(96 + canonical_b64.len() + ui_b64.len() + rev_str.len());
    wire.push_str(r#"{"canonicalDocumentBase64":""#);
    wire.push_str(&canonical_b64);
    wire.push_str(r#"","configJSON":""#);
    wire.push_str(&ui_b64);
    wire.push_str(r#"","extractedRevision":"#);
    wire.push_str(&rev_str);
    wire.push_str(r#","status":"loaded"}"#);
    (None, wire)
}

fn run_build_full_config_read_response(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path"])?;
    let path = state_path(request.meta)?;
    let file = match read_locked(path, false) {
        StateRead::Missing => None,
        StateRead::Valid(document) => Some(document),
        StateRead::Invalid(reason) => return Ok(status("invalid", &reason)),
        StateRead::TooLarge(bytes) => {
            return Ok(status("file_too_large", &too_large_reason(bytes)))
        }
        StateRead::Io(reason) => return Ok(status("io_failure", &reason)),
    };
    let normalized = match &file {
        None => normalization::defaults(),
        Some(document) => {
            match store_revision::schema_compatibility(document) {
                SchemaCompatibility::Incompatible { version } => {
                    return Ok(json!({ "status": "incompatible_schema", "version": version }))
                }
                SchemaCompatibility::Malformed => {
                    return Ok(status("invalid", "unreadable schemaVersion"))
                }
                SchemaCompatibility::Current => {}
            }
            match normalization::normalize_full_config(document, None) {
                Ok(normalized) => normalized,
                Err(rejection) => return Ok(status("invalid", &rejection.0)),
            }
        }
    };
    let revision = store_revision::revision(&normalized);
    let mut canonical = normalized;
    canonical.remove(BLOCKLIST_KEY);
    // Normalizing replaced a revision that is not an exact integer by 0. The
    // canonical document keeps what the file holds.
    if let Some(written) = file
        .as_ref()
        .and_then(|document| document.get(REVISION_KEY))
    {
        canonical.set(REVISION_KEY, written.clone());
    }
    let (ui, _) = ui_document(&canonical, Some(revision));
    if container_depth(&ui) > MAX_JSON_DEPTH {
        return Ok(status(
            "invalid",
            &format!(
                "the configuration nests deeper than the {MAX_JSON_DEPTH} containers XPC carries"
            ),
        ));
    }
    let mut data = Map::new();
    data.insert("status".to_owned(), json!("loaded"));
    data.insert("extracted_revision".to_owned(), json!(revision));
    if let Err(failure) = insert_documents(&mut data, canonical, ui) {
        return Ok(failure);
    }
    Ok(Value::Object(data))
}

// ---- load_and_validate_state_file --------------------------------------------

/// Statuses: `missing`, `valid`, `invalid_configuration`, `file_too_large`,
/// `io_failure`. The schema is not checked: a save is what refuses a newer
/// one. A `valid` answer names in `reason` what the UI document left out.
fn run_load_and_validate_state_file(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path", "assume_locked"])?;
    let path = state_path(request.meta)?;
    let assume_locked = op_meta::boolean(request.meta, "assume_locked")?;
    let document = match read_locked(path, assume_locked) {
        StateRead::Missing => return Ok(json!({ "status": "missing" })),
        StateRead::Valid(document) => document,
        StateRead::Invalid(reason) => return Ok(status("invalid_configuration", &reason)),
        StateRead::TooLarge(bytes) => {
            return Ok(status("file_too_large", &too_large_reason(bytes)))
        }
        StateRead::Io(reason) => return Ok(status("io_failure", &reason)),
    };
    if let Some(key) = normalization::known_key_beyond_f64(&document) {
        return Ok(status(
            "invalid_configuration",
            &format!("{key} holds a number beyond f64"),
        ));
    }
    let validated = match policy_structural::normalized_document(&document) {
        Ok((_, RawJsonValue::Object(validated))) => validated,
        Ok(_) => return Ok(status("invalid_configuration", "document is not an object")),
        Err(rejection) => return Ok(status("invalid_configuration", rejection.reason())),
    };
    let revision = store_revision::revision(&validated);
    let settings = blocklist_settings(&validated);
    let mut canonical = validated;
    canonical.remove(BLOCKLIST_KEY);
    // A file without a revision is at revision 0, which is how the App reads
    // a document without one.
    let written_revision = canonical.get(REVISION_KEY).map(|_| revision);
    let (ui, omitted) = ui_document(&canonical, written_revision);
    let mut omitted_beyond_f64 = omitted.beyond_f64;
    let mut data = Map::new();
    data.insert("status".to_owned(), json!("valid"));
    data.insert("extracted_revision".to_owned(), json!(revision));
    if let Err(failure) = insert_documents(&mut data, canonical, ui) {
        return Ok(failure);
    }
    match settings {
        BlocklistSettings::Missing => {
            data.insert("blocklist_settings_status".to_owned(), json!("missing"));
        }
        BlocklistSettings::Malformed => {
            data.insert("blocklist_settings_status".to_owned(), json!("malformed"));
        }
        BlocklistSettings::Valid {
            fragment,
            last_updated_omitted,
        } => {
            if last_updated_omitted {
                omitted_beyond_f64.push("blocklist.last_updated".to_owned());
            }
            let Some(text) = json_codec::to_lexeme_json_text(&fragment, MAX_DOC_BYTES, true) else {
                return Ok(document_too_large());
            };
            data.insert("blocklist_settings_status".to_owned(), json!("valid"));
            data.insert(
                "blocklist_settings_b64".to_owned(),
                json!(crate::base64::encode(text.as_bytes())),
            );
        }
    }
    let mut reasons = Vec::new();
    if !omitted_beyond_f64.is_empty() {
        reasons.push(format!(
            "left out of the UI document, holding a number beyond f64: {}",
            omitted_beyond_f64.join(", ")
        ));
    }
    if omitted.byte_order_mark_keys {
        reasons.push("left out of the UI document: keys starting with U+FEFF".to_owned());
    }
    if !reasons.is_empty() {
        data.insert("reason".to_owned(), json!(reasons.join("; ")));
    }
    Ok(Value::Object(data))
}

// ---- shared -------------------------------------------------------------------

/// What `foundation_view` left out.
pub(crate) struct Omitted {
    /// Top-level keys holding a number `f64` cannot hold, in document order.
    pub(crate) beyond_f64: Vec<String>,
    /// Whether a key starting with U+FEFF was left out at any depth.
    pub(crate) byte_order_mark_keys: bool,
}

/// `document` as a `JSONSerialization` reader may decode it without the
/// result depending on what Foundation cannot hold:
///
/// - Every top-level key whose value holds a number `f64` cannot hold is left
///   out, since Foundation refuses the whole document for one. Every caller
///   judges the known settings on the file's text first, so only
///   `configRevision` (read as 0 then), `timestamp` and unknown keys leave.
/// - Every key, at any depth, that starts with U+FEFF is left out, since
///   Foundation drops that character from each key it decodes and
///   `"\u{FEFF}isEnabled"` would read as `isEnabled`. No known key starts
///   with U+FEFF. String values keep a leading U+FEFF:
///   `StateDocumentDecoder` restores it.
/// - Every finite number Foundation refuses (`foundation_reads`) is spelled
///   as its `f64`, the shortest text that reads back as it: Foundation would
///   refuse the whole document for `100000000000000000e128`, and reads
///   `1e145`. Every other number keeps its text.
///
/// `blocklist` is the exception: it stays even beyond `f64`, so Foundation
/// refuses the document. Left out, it would read as missing, and the Agent's
/// blocklist bootstrap would write the default profile over it.
/// Projects a `state.json` object into the Foundation-safe representation
/// decoded by Swift's `StateDocumentDecoder` (omitting U+FEFF-prefixed keys,
/// dropping top-level non-blocklist keys containing numbers beyond `f64`, and
/// rewriting finite numbers Foundation refuses as their shortest `f64` text).
pub fn foundation_project(document: &JsonObject) -> JsonObject {
    foundation_view(document).0
}

pub(crate) fn foundation_view(document: &JsonObject) -> (JsonObject, Omitted) {
    let mut omitted = Omitted {
        beyond_f64: Vec::new(),
        byte_order_mark_keys: false,
    };
    let view = document
        .iter()
        .filter_map(|(key, value)| {
            if key.starts_with(BYTE_ORDER_MARK) {
                omitted.byte_order_mark_keys = true;
                None
            } else if key != BLOCKLIST_KEY && normalization::holds_number_beyond_f64(value) {
                omitted.beyond_f64.push(key.to_owned());
                None
            } else {
                let kept = foundation_value(value, &mut omitted.byte_order_mark_keys);
                Some((key.to_owned(), kept))
            }
        })
        .collect();
    (view, omitted)
}

/// `canonical` as the App decodes it: its `foundation_view`, with
/// `configRevision` set to `revision` when there is one.
fn ui_document(canonical: &JsonObject, revision: Option<i64>) -> (JsonObject, Omitted) {
    let (mut ui, omitted) = foundation_view(canonical);
    if let Some(revision) = revision {
        ui.set(
            REVISION_KEY,
            RawJsonValue::Number(json_codec::RawNumber::from(revision)),
        );
    }
    (ui, omitted)
}

const BYTE_ORDER_MARK: char = '\u{FEFF}';

/// `value` without the object members, at any depth, whose key starts with
/// U+FEFF, and with each number as `foundation_number` spells it. Sets
/// `dropped` when it left a member out. Recursion is bounded by the nesting
/// the file read accepts.
fn foundation_value(value: &RawJsonValue, dropped: &mut bool) -> RawJsonValue {
    match value {
        RawJsonValue::Array(items) => RawJsonValue::Array(
            items
                .iter()
                .map(|item| foundation_value(item, dropped))
                .collect(),
        ),
        RawJsonValue::Object(object) => RawJsonValue::Object(
            object
                .iter()
                .filter_map(|(key, child)| {
                    if key.starts_with(BYTE_ORDER_MARK) {
                        *dropped = true;
                        return None;
                    }
                    Some((key.to_owned(), foundation_value(child, dropped)))
                })
                .collect(),
        ),
        RawJsonValue::Number(number) => foundation_number(number),
        scalar => scalar.clone(),
    }
}

/// `number` as written when Foundation reads it, else its `f64` in Rust's
/// shortest round-trip spelling (`1e145`, `-0e0`): at most 17 digits and an
/// exponent of at most 4 characters, which `strtod` reads back as the same
/// `f64`. A number beyond `f64` keeps its text, since no spelling holds it.
fn foundation_number(number: &json_codec::RawNumber) -> RawJsonValue {
    let lexeme = number.as_str();
    match lexeme.parse::<f64>() {
        Ok(value) if value.is_finite() && !foundation_reads(lexeme) => {
            json_codec::parse(&format!("{value:e}"), 0)
                .expect("Rust's exponent spelling of a finite f64 is a JSON number")
        }
        _ => RawJsonValue::Number(number.clone()),
    }
}

/// Whether `JSONSerialization.jsonObject(with:)` reads the JSON number
/// `lexeme`, as measured on macOS 27 (tests:
/// `foundation_reads_matches_what_foundation_measured`):
///
/// - The exponent, sign included, holds at most 4 characters.
/// - Up to 17 digits, not counting a lone leading `0`, go to `strtod`, which
///   reads every finite value and takes underflow as 0.
/// - More digits build a decimal: they fill a 128-bit mantissa until the
///   next would overflow it, every later integer digit raises the exponent,
///   every later fraction digit is dropped, and the exponent must end in
///   `-128..=127`.
///
/// Numbers of more than 100 digits were not measured and count as refused.
/// Refused is the safe answer: the number is spelled as the `f64` `strtod`
/// would have read.
fn foundation_reads(lexeme: &str) -> bool {
    const STRTOD_DIGITS: usize = 17;
    const MEASURED_DIGITS: usize = 100;
    let body = lexeme.strip_prefix('-').unwrap_or(lexeme);
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent),
        None => (body, "0"),
    };
    if exponent.len() > 4 {
        return false;
    }
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let integer = if integer == "0" { "" } else { integer };
    let digits = integer.len() + fraction.len();
    if digits <= STRTOD_DIGITS {
        return body.parse::<f64>().is_ok_and(f64::is_finite);
    }
    if digits > MEASURED_DIGITS {
        return false;
    }
    let mut value: u128 = 0;
    let mut scale: i64 = 0;
    let mut full = false;
    for (index, digit) in integer.bytes().chain(fraction.bytes()).enumerate() {
        let in_fraction = index >= integer.len();
        if !full {
            match value
                .checked_mul(10)
                .and_then(|shifted| shifted.checked_add(u128::from(digit - b'0')))
            {
                Some(next) => {
                    value = next;
                    scale -= i64::from(in_fraction);
                    continue;
                }
                None => full = true,
            }
        }
        scale += i64::from(!in_fraction);
    }
    exponent
        .parse::<i64>()
        .is_ok_and(|written| (-128..=127).contains(&(written + scale)))
}

/// Adds `canonical_document_b64` (keys sorted) and `ui_document_b64` (keys in
/// document order). The error is the `data` of a document too large for
/// another op to take back.
fn insert_documents(
    data: &mut Map<String, Value>,
    canonical: JsonObject,
    ui: JsonObject,
) -> Result<(), Value> {
    let encode = |document: JsonObject, sorted: bool| {
        json_codec::to_lexeme_json_text(&RawJsonValue::Object(document), MAX_DOC_BYTES, sorted)
            .map(|text| crate::base64::encode(text.as_bytes()))
            .ok_or_else(document_too_large)
    };
    data.insert(
        "canonical_document_b64".to_owned(),
        json!(encode(canonical, true)?),
    );
    data.insert("ui_document_b64".to_owned(), json!(encode(ui, false)?));
    Ok(())
}

fn document_too_large() -> Value {
    status(
        "file_too_large",
        &format!("state.json holds a document longer than {MAX_DOC_BYTES} bytes"),
    )
}

/// Open containers at the deepest point of `document`, the root included.
fn container_depth(document: &JsonObject) -> usize {
    let mut deepest = 1;
    let mut pending: Vec<(&RawJsonValue, usize)> =
        document.iter().map(|(_, child)| (child, 2)).collect();
    while let Some((node, depth)) = pending.pop() {
        let children: Box<dyn Iterator<Item = &RawJsonValue>> = match node {
            RawJsonValue::Array(items) => Box::new(items.iter()),
            RawJsonValue::Object(object) => Box::new(object.iter().map(|(_, child)| child)),
            _ => continue,
        };
        deepest = deepest.max(depth);
        pending.extend(children.map(|child| (child, depth + 1)));
    }
    deepest
}

enum BlocklistSettings {
    Missing,
    Malformed,
    /// The members of the grammar of [`blocklist::decode_fragment`], with
    /// `last_updated` as the file spells it when it is a number `f64` holds.
    Valid {
        fragment: RawJsonValue,
        last_updated_omitted: bool,
    },
}

/// The `blocklist` fragment of `document` in the grammar of
/// [`blocklist::decode_fragment`]. Other members are not part of the
/// settings and are not returned. A `last_updated` beyond `f64` reads as
/// absent: the refresh time is advisory and the next refresh writes it
/// again.
fn blocklist_settings(document: &JsonObject) -> BlocklistSettings {
    let Some(raw) = document.get(BLOCKLIST_KEY) else {
        return BlocklistSettings::Missing;
    };
    let Some(decoded) = blocklist::decode_fragment(raw) else {
        return BlocklistSettings::Malformed;
    };
    let written = blocklist::persisted_last_updated(document);
    let last_updated_omitted = written.is_some() && decoded.last_updated.is_none();
    let mut fragment = decoded.to_value();
    if decoded.last_updated.is_some() {
        blocklist::set_last_updated(&mut fragment, written);
    }
    BlocklistSettings::Valid {
        fragment,
        last_updated_omitted,
    }
}

#[cfg(test)]
mod tests;
