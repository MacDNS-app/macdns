// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The `dns_config_store_json` ops over [`crate::normalization`]:
//! `normalize_full_config`, `strip_blocklist`, `validate_history_settings`
//! and `validate_allowlist`. They read only their documents, never a file.
//! Shapes: `Tests/Fixtures/config-abi/README.md`.

use crate::abi::Part;
use crate::json_codec::{self, JsonObject, RawJsonValue};
use crate::normalization::{self, Allowlist};
use crate::ops::{operational_failure, DocUse, OpError, OpRequest, OpSpec};
use crate::policy_structural::MAX_NORMALIZED_DOCUMENT_BYTES;
use serde_json::{json, Value};

pub(crate) const NORMALIZE_FULL_CONFIG: OpSpec = OpSpec {
    name: "normalize_full_config",
    doc1: DocUse::Required,
    doc2: DocUse::Optional,
    run: run_normalize,
};

pub(crate) const STRIP_BLOCKLIST: OpSpec = OpSpec {
    name: "strip_blocklist",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_strip,
};

pub(crate) const VALIDATE_HISTORY_SETTINGS: OpSpec = OpSpec {
    name: "validate_history_settings",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_history,
};

pub(crate) const VALIDATE_ALLOWLIST: OpSpec = OpSpec {
    name: "validate_allowlist",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_allowlist,
};

/// `{status: "normalized", document_b64, reason: null}` or
/// `{status: "rejected", document_b64: null, reason}`.
fn run_normalize(request: &OpRequest<'_>) -> Result<Value, OpError> {
    crate::op_meta::expect_fields(request.meta, &[])?;
    let candidate = object(request.doc1, Part::Doc1)?;
    let persisted = request
        .doc2
        .map(|doc| object(Some(doc), Part::Doc2))
        .transpose()?;
    match normalization::normalize_full_config(candidate, persisted) {
        Ok(normalized) => Ok(match encoded(normalized) {
            Some(document) => json!({
                "status": "normalized",
                "document_b64": document,
                "reason": null,
            }),
            None => too_large(),
        }),
        Err(rejection) => Ok(json!({
            "status": "rejected",
            "document_b64": null,
            "reason": rejection.0,
        })),
    }
}

/// `{document_b64}`.
fn run_strip(request: &OpRequest<'_>) -> Result<Value, OpError> {
    crate::op_meta::expect_fields(request.meta, &[])?;
    let document = object(request.doc1, Part::Doc1)?;
    Ok(match encoded(normalization::strip_blocklist(document)) {
        Some(document) => json!({ "document_b64": document }),
        None => too_large(),
    })
}

/// `{error: null, settings: {...}}` or `{error, settings: null}`.
fn run_history(request: &OpRequest<'_>) -> Result<Value, OpError> {
    crate::op_meta::expect_fields(request.meta, &[])?;
    let document = object(request.doc1, Part::Doc1)?;
    Ok(match normalization::admitted_history_settings(document) {
        Ok(settings) => json!({
            "error": null,
            "settings": {
                "enabled": settings.enabled,
                "retention_days": settings.retention_days,
                "popular_count": settings.popular_count,
                "popular_days": settings.popular_days,
            },
        }),
        Err(error) => json!({ "error": error.to_string(), "settings": null }),
    })
}

/// `{status: "missing" | "valid" | "invalid", domains}`, `domains` non-null
/// only for `valid`.
fn run_allowlist(request: &OpRequest<'_>) -> Result<Value, OpError> {
    crate::op_meta::expect_fields(request.meta, &[])?;
    let document = object(request.doc1, Part::Doc1)?;
    Ok(match normalization::allowlist(document) {
        Allowlist::Missing => json!({ "status": "missing", "domains": null }),
        Allowlist::Invalid => json!({ "status": "invalid", "domains": null }),
        Allowlist::Valid(domains) => {
            let domains: Vec<Value> = domains
                .into_iter()
                .map(|entry| {
                    json!({
                        "id": entry.id.to_string(),
                        "domain": entry.domain,
                        "enabled": entry.enabled,
                    })
                })
                .collect();
            json!({ "status": "valid", "domains": domains })
        }
    })
}

fn object(doc: Option<&RawJsonValue>, part: Part) -> Result<&JsonObject, OpError> {
    doc.and_then(RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part,
            message: format!("{} must be a JSON object", part.as_str()),
        })
}

/// The document as base64 of its compact UTF-8 text, every number as its
/// source lexeme: neither op changes a number, so its spelling crosses the
/// ABI unchanged and the text stays about the size of the input. `None` when
/// that text is longer than [`MAX_NORMALIZED_DOCUMENT_BYTES`].
fn encoded(document: JsonObject) -> Option<String> {
    json_codec::to_lexeme_json_text(
        &RawJsonValue::Object(document),
        MAX_NORMALIZED_DOCUMENT_BYTES,
        false,
    )
    .map(|text| crate::base64::encode(text.as_bytes()))
}

fn too_large() -> Value {
    operational_failure(
        "too_large",
        format!("the result is longer than {MAX_NORMALIZED_DOCUMENT_BYTES} bytes"),
    )
}

#[cfg(test)]
mod tests {
    use crate::abi::{self, AbiPart};
    use crate::json_codec::{self, RawJsonValue};
    use serde_json::{json, Value};

    fn store(op: &str, doc1: &str) -> Value {
        let meta = json!({ "op": op }).to_string();
        let answer = abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Bytes(doc1.as_bytes()),
            AbiPart::Absent,
        )
        .expect("no internal fault");
        let envelope: Value = serde_json::from_str(&answer).expect("envelope is JSON");
        assert_eq!(envelope["ok"], json!(true), "{envelope}");
        envelope["data"].clone()
    }

    fn document(data: &Value) -> String {
        let encoded = data["document_b64"]
            .as_str()
            .unwrap_or_else(|| panic!("{data}"));
        String::from_utf8(crate::base64::decode(encoded).expect("base64")).expect("UTF-8")
    }

    fn lexeme(text: &str, key: &str) -> String {
        let value = json_codec::parse(text, json_codec::MAX_JSON_DEPTH).expect("JSON");
        match value.as_object().and_then(|object| object.get(key)) {
            Some(RawJsonValue::Number(number)) => number.as_str().to_owned(),
            other => panic!("{key}: {other:?}"),
        }
    }

    /// Gate 8: a number neither op changes leaves with the text it came in,
    /// so a short exponent never turns into a too-large answer.
    #[test]
    fn unchanged_numbers_keep_their_lexeme() {
        let stripped = document(&store(
            "strip_blocklist",
            r#"{"k":1e4,"x":7.100,"blocklist":{}}"#,
        ));
        assert_eq!(stripped, r#"{"k":1e4,"x":7.100}"#);
        let stripped = document(&store("strip_blocklist", r#"{"k":1e-135000000}"#));
        assert_eq!(stripped, r#"{"k":1e-135000000}"#);

        let data = store("normalize_full_config", r#"{"k":1e4,"x":7.100}"#);
        assert_eq!(data["status"], json!("normalized"), "{data}");
        let normalized = document(&data);
        assert_eq!(lexeme(&normalized, "k"), "1e4");
        assert_eq!(lexeme(&normalized, "x"), "7.100");

        let data = store("normalize_full_config", r#"{"k":1e-135000000}"#);
        assert_eq!(data["status"], json!("normalized"), "{data}");
        assert_eq!(lexeme(&document(&data), "k"), "1e-135000000");
    }
}
