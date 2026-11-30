// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Structural validation of the DNS policy in a configuration document: the
//! shape of `customZones` and `dnsOverrides`, nothing about what the names or
//! values mean (that is `policy_semantic`).
//!
//! - An absent collection is `[]`. A present one must be an array, `null`
//!   included, of objects.
//! - Zones need `id`, `domain`, `forwardIP` and `enabled`. Overrides need
//!   `id`, `domain`, `value`, `qtype` and `enabled`.
//! - `id` follows Foundation's `UUID(uuidString:)`, which stops at a NUL
//!   ([`Uuid::parse_persisted`]), and is unique across both collections,
//!   compared by value, so case and the ignored tail do not matter.
//! - `domain`, `forwardIP` and `qtype` are non-empty strings without leading
//!   or trailing whitespace of Darwin's `CharacterSet.whitespacesAndNewlines`,
//!   which unlike Unicode's set includes U+200B. `value` is any string, kept exactly,
//!   because TXT whitespace is significant.
//! - `enabled` is a JSON boolean. `0`, `1`, strings and `null` are rejected.
//!
//! One bad entry rejects the whole document. The normalized document rewrites
//! only `id`, as its uppercase canonical form, and keeps every other key, at
//! the top level and inside each entry, so a file written by a newer build
//! survives a round trip through this one.

use crate::abi::{Part, MAX_DOC_BYTES};
use crate::json_codec::{self, JsonObject, RawJsonValue};
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::whitespace::has_surrounding_foundation_whitespace;
use std::collections::HashSet;
use std::fmt;

const ZONES_KEY: &str = "customZones";
const OVERRIDES_KEY: &str = "dnsOverrides";

/// Largest normalized document `policy_validate_structural` returns, before
/// base64. Exact decimals can be longer than the lexemes they replace
/// (`100000000000000000e127` is 145 digits), so the bound is on the output.
/// It holds the 700 000-number Gate 5 document (102 200 007 bytes once
/// expanded) and stops exponents from growing an answer without limit.
pub const MAX_NORMALIZED_DOCUMENT_BYTES: usize = 128 * 1024 * 1024;

/// A UUID: 8-4-4-4-12 hex digits in either case, no braces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// Exactly the 36 characters, nothing before or after. For values a
    /// caller sends now, which never went through Foundation.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 36 {
            return None;
        }
        let mut value = [0u8; 16];
        let mut nibbles = 0usize;
        for (index, &byte) in bytes.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return None;
                }
                continue;
            }
            let nibble = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return None,
            };
            value[nibbles / 2] |= nibble << if nibbles.is_multiple_of(2) { 4 } else { 0 };
            nibbles += 1;
        }
        Some(Self(value))
    }

    /// An `id` read from a configuration document, parsed as Foundation's
    /// `UUID(uuidString:)` parsed it in every earlier build. Foundation reads
    /// the string as a C string, so it stops at the first NUL and ignores
    /// whatever follows. Refusing such an id would quarantine a configuration
    /// those builds accepted. The normalized document stores the canonical
    /// form, which drops the tail.
    pub fn parse_persisted(text: &str) -> Option<Self> {
        Self::parse(text.split('\0').next().unwrap_or(text))
    }
}

/// The canonical form Foundation's `uuidString` writes: uppercase, hyphenated.
impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneEntry {
    pub id: Uuid,
    pub domain: String,
    pub forward_ip: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideEntry {
    pub id: Uuid,
    pub domain: String,
    pub value: String,
    pub qtype: String,
    pub enabled: bool,
}

/// Both collections, in document order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValidatedPolicy {
    pub custom_zones: Vec<ZoneEntry>,
    pub dns_overrides: Vec<OverrideEntry>,
}

/// Why a document is structurally invalid. The text is for logs and is not a
/// stable contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuralRejection(String);

impl StructuralRejection {
    pub fn reason(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StructuralRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validates both collections of `document`.
pub fn validate(document: &JsonObject) -> Result<ValidatedPolicy, StructuralRejection> {
    let mut seen = HashSet::new();
    let custom_zones = entries(document, ZONES_KEY)?
        .iter()
        .enumerate()
        .map(|(index, entry)| zone(entry, index, &mut seen))
        .collect::<Result<_, _>>()?;
    let dns_overrides = entries(document, OVERRIDES_KEY)?
        .iter()
        .enumerate()
        .map(|(index, entry)| dns_override(entry, index, &mut seen))
        .collect::<Result<_, _>>()?;
    Ok(ValidatedPolicy {
        custom_zones,
        dns_overrides,
    })
}

/// Validates `document` and returns it normalized: both collections present,
/// every `id` canonical, everything else as it was.
pub fn normalized_document(
    document: &JsonObject,
) -> Result<(ValidatedPolicy, RawJsonValue), StructuralRejection> {
    let policy = validate(document)?;
    let mut normalized = document.clone();
    let zone_ids: Vec<Uuid> = policy.custom_zones.iter().map(|z| z.id).collect();
    let override_ids: Vec<Uuid> = policy.dns_overrides.iter().map(|o| o.id).collect();
    for (key, ids) in [(ZONES_KEY, zone_ids), (OVERRIDES_KEY, override_ids)] {
        let mut items = match document.get(key) {
            Some(RawJsonValue::Array(items)) => items.clone(),
            _ => Vec::new(),
        };
        for (item, id) in items.iter_mut().zip(ids) {
            if let RawJsonValue::Object(entry) = item {
                entry.set("id", RawJsonValue::String(id.to_string()));
            }
        }
        normalized.set(key, RawJsonValue::Array(items));
    }
    Ok((policy, RawJsonValue::Object(normalized)))
}

pub(crate) const POLICY_VALIDATE_STRUCTURAL: OpSpec = OpSpec {
    name: "policy_validate_structural",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_validate,
};

/// `policy_validate_structural`: `data` is `{error, document_b64}` with
/// exactly one of the two non-null.
fn run_validate(request: &OpRequest<'_>) -> Result<serde_json::Value, OpError> {
    crate::op_meta::expect_fields(request.meta, &[])?;
    let document = request
        .doc1
        .and_then(RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part: Part::Doc1,
            message: "doc1 must be a JSON object".into(),
        })?;
    let normalized = match normalized_document(document) {
        Ok((_, normalized)) => normalized,
        Err(rejection) => {
            return Ok(serde_json::json!({
                "error": rejection.reason(),
                "document_b64": null,
            }))
        }
    };
    let text =
        json_codec::to_json_text(&normalized, MAX_NORMALIZED_DOCUMENT_BYTES).ok_or_else(|| {
            OpError::InvalidArgument {
                part: Part::Doc1,
                message: format!(
                    "doc1 normalizes to more than {MAX_NORMALIZED_DOCUMENT_BYTES} bytes"
                ),
            }
        })?;
    Ok(serde_json::json!({
        "error": null,
        "document_b64": crate::base64::encode(text.as_bytes()),
    }))
}

// The input bound is the ABI's: a document the op reads is at most this size.
const _: () = assert!(MAX_DOC_BYTES <= MAX_NORMALIZED_DOCUMENT_BYTES);

fn entries<'a>(
    document: &'a JsonObject,
    key: &str,
) -> Result<&'a [RawJsonValue], StructuralRejection> {
    match document.get(key) {
        None => Ok(&[]),
        Some(RawJsonValue::Array(items)) => Ok(items),
        Some(_) => Err(StructuralRejection(format!("{key} is not an array"))),
    }
}

/// Reads the fields of one entry, naming the entry in every rejection.
struct EntryReader<'a> {
    fields: &'a JsonObject,
    label: String,
}

impl<'a> EntryReader<'a> {
    fn new(entry: &'a RawJsonValue, key: &str, index: usize) -> Result<Self, StructuralRejection> {
        let label = format!("{key}[{index}]");
        match entry {
            RawJsonValue::Object(fields) => Ok(Self { fields, label }),
            _ => Err(StructuralRejection(format!("{label} is not an object"))),
        }
    }

    fn reject(&self, field: &str, problem: &str) -> StructuralRejection {
        StructuralRejection(format!("{}.{field} {problem}", self.label))
    }

    fn field(&self, field: &str) -> Result<&'a RawJsonValue, StructuralRejection> {
        self.fields
            .get(field)
            .ok_or_else(|| self.reject(field, "is missing"))
    }

    fn unique_id(&self, seen: &mut HashSet<Uuid>) -> Result<Uuid, StructuralRejection> {
        let text = self
            .field("id")?
            .as_str()
            .ok_or_else(|| self.reject("id", "is not a string"))?;
        // Earlier builds checked whitespace on the whole string, the tail
        // after a NUL included, before parsing it.
        if has_surrounding_foundation_whitespace(text) {
            return Err(self.reject("id", "has surrounding whitespace"));
        }
        let id = Uuid::parse_persisted(text).ok_or_else(|| self.reject("id", "is not a UUID"))?;
        if !seen.insert(id) {
            return Err(self.reject("id", "repeats an earlier id"));
        }
        Ok(id)
    }

    /// A non-empty string with no leading or trailing whitespace of Darwin's
    /// `CharacterSet.whitespacesAndNewlines`, the set earlier builds checked.
    fn trimmed(&self, field: &str) -> Result<String, StructuralRejection> {
        let text = self.any_string(field)?;
        if text.is_empty() || has_surrounding_foundation_whitespace(&text) {
            return Err(self.reject(field, "is empty or has surrounding whitespace"));
        }
        Ok(text)
    }

    fn any_string(&self, field: &str) -> Result<String, StructuralRejection> {
        self.field(field)?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| self.reject(field, "is not a string"))
    }

    fn boolean(&self, field: &str) -> Result<bool, StructuralRejection> {
        match self.field(field)? {
            RawJsonValue::Bool(value) => Ok(*value),
            _ => Err(self.reject(field, "is not a JSON boolean")),
        }
    }
}

fn zone(
    entry: &RawJsonValue,
    index: usize,
    seen: &mut HashSet<Uuid>,
) -> Result<ZoneEntry, StructuralRejection> {
    let reader = EntryReader::new(entry, ZONES_KEY, index)?;
    Ok(ZoneEntry {
        id: reader.unique_id(seen)?,
        domain: reader.trimmed("domain")?,
        forward_ip: reader.trimmed("forwardIP")?,
        enabled: reader.boolean("enabled")?,
    })
}

fn dns_override(
    entry: &RawJsonValue,
    index: usize,
    seen: &mut HashSet<Uuid>,
) -> Result<OverrideEntry, StructuralRejection> {
    let reader = EntryReader::new(entry, OVERRIDES_KEY, index)?;
    Ok(OverrideEntry {
        id: reader.unique_id(seen)?,
        domain: reader.trimmed("domain")?,
        value: reader.any_string("value")?,
        qtype: reader.trimmed("qtype")?,
        enabled: reader.boolean("enabled")?,
    })
}

#[cfg(test)]
mod tests;
