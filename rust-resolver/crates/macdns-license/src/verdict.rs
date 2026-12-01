// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Semantic verdict parsers for verified Keygen `validate-key` responses and
//! stored offline validation receipts.
//!
//! Matches `LicenseManager.parseKeyValidationVerdict`,
//! `LicenseManager.parseTrialLookupVerdict`, and `LicenseManager.offlineProof`
//! in `Sources/MacDNSAgent/Services/LicenseManager.swift`.

use crate::fail_closed::LicenseOfflineProof;
use crate::models::LicenseValidationReceipt;
use crate::verifier::{
    parse_iso8601_date, AuthoritativeEvidence, LicenseResponseVerifier, VerificationFailure,
};
use serde_json::{Map, Value};

/// Semantic verdict parsed out of an already verified `validate-key` response.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyValidationVerdict {
    Valid {
        license_id: String,
        expires_at: Option<f64>,
    },
    MachineActivationRequired {
        license_id: String,
        expires_at: Option<f64>,
    },
    Invalid,
    Expired,
    Suspended,
    /// Transport or protocol problem. Retryable, never a verdict.
    ProtocolFailure(String),
}

/// Semantic verdict of a trial lookup by machine fingerprint, parsed out of
/// an already verified `validate-key` response.
#[derive(Debug, Clone, PartialEq)]
pub enum TrialLookupVerdict {
    /// No license carries this fingerprint as its key, so a trial may be created.
    NotFound,
    Active {
        license_id: String,
        expires_at: Option<f64>,
    },
    Expired {
        license_id: String,
    },
    /// Suspended or banned on the server.
    Revoked {
        license_id: String,
    },
    /// Transport or protocol problem. Retryable, never a verdict.
    ProtocolFailure(String),
}

/// Reads the signed license key from a Keygen `data` object.
///
/// Keygen signs its response, not the request body, so a relay that reads the
/// nonce can ask about another license and pass that signed answer on. Only
/// the license named inside the signed body proves what was answered.
pub fn signed_license_key(data: &Map<String, Value>) -> Option<&str> {
    data.get("attributes")?.as_object()?.get("key")?.as_str()
}

/// Checks whether a Keygen `data` object belongs to this machine's trial under
/// `policy_id`.
pub fn is_trial_data(data: &Map<String, Value>, fingerprint: &str, policy_id: &str) -> bool {
    let signed_policy = data
        .get("relationships")
        .and_then(Value::as_object)
        .and_then(|r| r.get("policy"))
        .and_then(Value::as_object)
        .and_then(|p| p.get("data"))
        .and_then(Value::as_object)
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str);
    signed_license_key(data) == Some(fingerprint) && signed_policy == Some(policy_id)
}

/// Parses a `validate-key` response for a paid license key.
///
/// Keygen returns real license rejections as `200` + `meta.valid`/`meta.code`,
/// so any other status is an availability or protocol problem and stays
/// retryable instead of becoming a durable rejection.
pub fn parse_key_validation_verdict(
    data: &[u8],
    status_code: i64,
    now_unix: f64,
    expected_key: Option<&str>,
) -> KeyValidationVerdict {
    parse_key_validation_verdict_inner(data, status_code, now_unix, false, expected_key, "")
}

/// Parses a paid `validate-key` response and enforces signed `meta.scope`
/// binding to this machine's fingerprint and MacDNS product ID.
///
/// - Any response carrying an explicit `meta.scope` that disagrees with the
///   requested product or fingerprint (including negative responses such as a
///   cross-product `PRODUCT_SCOPE_MISMATCH` replay) is rejected as
///   [`KeyValidationVerdict::ProtocolFailure`] so it cannot overwrite the
///   installed license or receipt.
/// - Authorizing verdicts (`Valid`, `MachineActivationRequired`) and
///   `PRODUCT_SCOPE_MISMATCH` require the expected `meta.scope` fields to be
///   present and matching.
pub fn parse_scoped_key_validation_verdict(
    data: &[u8],
    status_code: i64,
    now_unix: f64,
    expected_key: Option<&str>,
    expected_fingerprint: &str,
    expected_product_id: &str,
) -> KeyValidationVerdict {
    let verdict = parse_key_validation_verdict(data, status_code, now_unix, expected_key);
    if matches!(verdict, KeyValidationVerdict::ProtocolFailure(_)) {
        return verdict;
    }
    let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(data) else {
        return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
    };
    let Some(meta) = json.get("meta").and_then(Value::as_object) else {
        return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
    };

    let scope = match meta.get("scope") {
        None | Some(Value::Null) => None,
        Some(Value::Object(scope)) => {
            for (key, value) in scope {
                match key.as_str() {
                    "product" => {
                        if value.as_str() != Some(expected_product_id) {
                            return KeyValidationVerdict::ProtocolFailure(
                                "Validation response product scope mismatch".to_string(),
                            );
                        }
                    }
                    "fingerprint" => {
                        if value.as_str() != Some(expected_fingerprint) {
                            return KeyValidationVerdict::ProtocolFailure(
                                "Validation response fingerprint scope mismatch".to_string(),
                            );
                        }
                    }
                    _ => {
                        let is_unset =
                            value.is_null() || matches!(value, Value::Array(arr) if arr.is_empty());
                        if !is_unset {
                            return KeyValidationVerdict::ProtocolFailure(
                                "Validation response contains unrequested scope constraint"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
            Some(scope)
        }
        Some(_) => {
            return KeyValidationVerdict::ProtocolFailure(
                "Validation response has invalid scope".to_string(),
            );
        }
    };

    let code = meta.get("code").and_then(Value::as_str).unwrap_or("");
    if code == "PRODUCT_SCOPE_MISMATCH"
        && scope.and_then(|s| s.get("product")).and_then(Value::as_str) != Some(expected_product_id)
    {
        return KeyValidationVerdict::ProtocolFailure(
            "Validation response missing expected product scope".to_string(),
        );
    }
    if (code.ends_with("_SCOPE_MISMATCH")
        && code != "PRODUCT_SCOPE_MISMATCH"
        && code != "FINGERPRINT_SCOPE_MISMATCH")
        || code.ends_with("_SCOPE_EMPTY")
        || code.ends_with("_SCOPE_REQUIRED")
        || matches!(
            code,
            "ENTITLEMENTS_MISSING" | "COMPONENTS_MISSING" | "NO_ENTITLEMENTS" | "NO_COMPONENTS"
        )
    {
        return KeyValidationVerdict::ProtocolFailure(format!(
            "Validation response rejected unrequested scope: {code}"
        ));
    }

    if !matches!(
        verdict,
        KeyValidationVerdict::Valid { .. } | KeyValidationVerdict::MachineActivationRequired { .. }
    ) {
        return verdict;
    }

    let Some(scope) = scope else {
        return KeyValidationVerdict::ProtocolFailure(
            "Validation response missing signed scope".to_string(),
        );
    };
    if scope.get("product").and_then(Value::as_str) != Some(expected_product_id) {
        return KeyValidationVerdict::ProtocolFailure(
            "Validation response product scope mismatch".to_string(),
        );
    }
    if scope.get("fingerprint").and_then(Value::as_str) != Some(expected_fingerprint) {
        return KeyValidationVerdict::ProtocolFailure(
            "Validation response fingerprint scope mismatch".to_string(),
        );
    }
    verdict
}

/// Extracts the verified `license_id` from a signature-verified stored paid
/// `validate-key` receipt body bound to `(expected_key, expected_fingerprint,
/// expected_product_id)`.
///
/// Only a verified receipt proves which Keygen license ID belongs to an
/// installed paid key; `licenseId` from the user-writable `license.json` must
/// never override signed responses.
pub fn verified_paid_license_id_from_receipt_body(
    body: &[u8],
    validated_at_unix: f64,
    expected_key: &str,
    expected_fingerprint: &str,
    expected_product_id: &str,
) -> Option<String> {
    match parse_scoped_key_validation_verdict(
        body,
        200,
        validated_at_unix,
        Some(expected_key),
        expected_fingerprint,
        expected_product_id,
    ) {
        KeyValidationVerdict::Valid { license_id, .. } => Some(license_id),
        _ => None,
    }
}

/// Parses a `validate-key` response for an already-installed paid license.
///
/// In addition to [`parse_scoped_key_validation_verdict`]:
/// - Every verdict (`Valid`, `MachineActivationRequired`, `Invalid`, `Expired`,
///   `Suspended`) must carry a signed `data` object identifying this installed
///   license: `data.id == expected_license_id` when a trusted ID (derived from
///   a verified signed receipt or earlier verified Keygen response) is known,
///   or `data.attributes.key == expected_key` when no trusted ID is available.
/// - An unbound negative such as `NOT_FOUND` with `data: null` becomes
///   `ProtocolFailure` so it cannot overwrite a valid installed receipt and drop
///   DNS protection; retries keep checking and offline grace still expires
///   fail-closed at 72 h.
pub fn parse_installed_key_validation_verdict(
    data: &[u8],
    status_code: i64,
    now_unix: f64,
    expected_key: &str,
    expected_license_id: Option<&str>,
    expected_fingerprint: &str,
    expected_product_id: &str,
) -> KeyValidationVerdict {
    let verdict = parse_scoped_key_validation_verdict(
        data,
        status_code,
        now_unix,
        Some(expected_key),
        expected_fingerprint,
        expected_product_id,
    );
    if matches!(verdict, KeyValidationVerdict::ProtocolFailure(_)) {
        return verdict;
    }
    let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(data) else {
        return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
    };
    let Some(data_obj) = json.get("data").and_then(Value::as_object) else {
        return KeyValidationVerdict::ProtocolFailure(
            "Validation response does not identify installed license".to_string(),
        );
    };
    let response_id = data_obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty());
    let response_key = signed_license_key(data_obj);
    let matches_installed = match expected_license_id.filter(|id| !id.is_empty()) {
        Some(expected_id) => response_id == Some(expected_id),
        None => response_key == Some(expected_key),
    };
    if !matches_installed {
        return KeyValidationVerdict::ProtocolFailure(
            "Validation response does not match installed license".to_string(),
        );
    }
    verdict
}

/// Parameterized variant supporting the ABI op's optional trial policy check.
pub fn parse_key_validation_verdict_with_policy(
    data: &[u8],
    status_code: i64,
    now_unix: f64,
    is_trial: bool,
    expected_key: Option<&str>,
    trial_policy_id: &str,
) -> KeyValidationVerdict {
    parse_key_validation_verdict_inner(
        data,
        status_code,
        now_unix,
        is_trial,
        expected_key,
        trial_policy_id,
    )
}

fn parse_key_validation_verdict_inner(
    data: &[u8],
    status_code: i64,
    now_unix: f64,
    is_trial: bool,
    expected_key: Option<&str>,
    trial_policy_id: &str,
) -> KeyValidationVerdict {
    if status_code != 200 {
        return KeyValidationVerdict::ProtocolFailure(format!("API error: {status_code}"));
    }

    let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(data) else {
        return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
    };
    let Some(meta) = json.get("meta").and_then(Value::as_object) else {
        return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
    };
    let Some(valid) = meta.get("valid").and_then(Value::as_bool) else {
        return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
    };

    let data_object = json.get("data").and_then(Value::as_object);
    let license_id = data_object
        .and_then(|obj| obj.get("id"))
        .and_then(Value::as_str);

    let mut expires_at: Option<f64> = None;
    if let Some(raw_attributes) = data_object.and_then(|obj| obj.get("attributes")) {
        let Some(attributes) = raw_attributes.as_object() else {
            return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
        };
        if let Some(raw_expiry) = attributes.get("expiry") {
            if raw_expiry.is_null() {
                expires_at = None;
            } else {
                let Some(expiry_str) = raw_expiry.as_str() else {
                    return KeyValidationVerdict::ProtocolFailure(
                        "Invalid response format".to_string(),
                    );
                };
                let Some(parsed) = parse_iso8601_date(expiry_str) else {
                    return KeyValidationVerdict::ProtocolFailure(
                        "Invalid response format".to_string(),
                    );
                };
                expires_at = Some(parsed);
            }
        }
    }

    if let Some(data_obj) = data_object {
        if is_trial {
            if let Some(key) = expected_key {
                if !is_trial_data(data_obj, key, trial_policy_id) {
                    return KeyValidationVerdict::ProtocolFailure(
                        "Response describes another license".to_string(),
                    );
                }
            }
        } else if let Some(key) = expected_key {
            // Keygen omits the key only for legacy encrypted licenses, so an
            // absent key cannot be held against the answer.
            if let Some(signed_key) = signed_license_key(data_obj) {
                if signed_key != key {
                    return KeyValidationVerdict::ProtocolFailure(
                        "Response describes another license".to_string(),
                    );
                }
            }
        }
    }

    if valid {
        let Some(id) = license_id.filter(|id| !id.is_empty()) else {
            return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
        };
        return KeyValidationVerdict::Valid {
            license_id: id.to_string(),
            expires_at,
        };
    }

    let code = meta.get("code").and_then(Value::as_str).unwrap_or("");
    if code == "SUSPENDED" {
        return KeyValidationVerdict::Suspended;
    }
    // `NO_MACHINE(S)` means the license has no machines yet, and
    // `FINGERPRINT_SCOPE_MISMATCH` means other machines hold its seats. Both
    // ask for this machine to be activated; the seat limit is enforced there.
    if matches!(
        code,
        "NO_MACHINE" | "NO_MACHINES" | "FINGERPRINT_SCOPE_MISMATCH"
    ) {
        let Some(id) = license_id.filter(|id| !id.is_empty()) else {
            return KeyValidationVerdict::ProtocolFailure("Invalid response format".to_string());
        };
        if let Some(expiry) = expires_at {
            if now_unix >= expiry {
                return KeyValidationVerdict::Expired;
            }
        }
        return KeyValidationVerdict::MachineActivationRequired {
            license_id: id.to_string(),
            expires_at,
        };
    }
    if code == "EXPIRED" {
        return KeyValidationVerdict::Expired;
    }
    KeyValidationVerdict::Invalid
}

/// Parses a trial lookup response.
///
/// The trial policy requires machines that onboarding never activates, so a
/// live trial answers `NO_MACHINES` and `meta.valid` cannot decide. Only
/// `NOT_FOUND`, `SUSPENDED` and `BANNED` are read from the code, everything
/// else from the signed expiry. A malformed body or expiry is a protocol
/// failure, so a garbled response can never disable an active trial.
pub fn parse_trial_lookup_verdict(
    data: &[u8],
    status_code: i64,
    now_unix: f64,
    fingerprint: &str,
    policy_id: &str,
) -> TrialLookupVerdict {
    if status_code != 200 {
        return TrialLookupVerdict::ProtocolFailure(format!("API error: {status_code}"));
    }

    let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(data) else {
        return TrialLookupVerdict::ProtocolFailure("Invalid response format".to_string());
    };
    let Some(meta) = json.get("meta").and_then(Value::as_object) else {
        return TrialLookupVerdict::ProtocolFailure("Invalid response format".to_string());
    };

    let code = meta.get("code").and_then(Value::as_str);
    if code == Some("NOT_FOUND") {
        return TrialLookupVerdict::NotFound;
    }
    if code == Some("POLICY_SCOPE_MISMATCH") {
        return TrialLookupVerdict::ProtocolFailure(
            "Fingerprint key belongs to another policy".to_string(),
        );
    }

    let Some(data_object) = json.get("data").and_then(Value::as_object) else {
        return TrialLookupVerdict::ProtocolFailure("Invalid response format".to_string());
    };
    let Some(license_id) = data_object
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    else {
        return TrialLookupVerdict::ProtocolFailure("Invalid response format".to_string());
    };

    if !is_trial_data(data_object, fingerprint, policy_id) {
        return TrialLookupVerdict::ProtocolFailure(
            "Response describes another license".to_string(),
        );
    }

    if matches!(code, Some("SUSPENDED" | "BANNED")) {
        return TrialLookupVerdict::Revoked {
            license_id: license_id.to_string(),
        };
    }

    let attributes = data_object.get("attributes").and_then(Value::as_object);
    let raw_expiry = attributes.and_then(|a| a.get("expiry"));
    match raw_expiry {
        None | Some(Value::Null) => TrialLookupVerdict::Active {
            license_id: license_id.to_string(),
            expires_at: None,
        },
        Some(Value::String(expiry_str)) => {
            let Some(expires_at) = parse_iso8601_date(expiry_str) else {
                return TrialLookupVerdict::ProtocolFailure("Invalid expiry format".to_string());
            };
            if now_unix < expires_at {
                TrialLookupVerdict::Active {
                    license_id: license_id.to_string(),
                    expires_at: Some(expires_at),
                }
            } else {
                TrialLookupVerdict::Expired {
                    license_id: license_id.to_string(),
                }
            }
        }
        Some(_) => TrialLookupVerdict::ProtocolFailure("Invalid expiry format".to_string()),
    }
}

/// Evaluates what an already signature-verified `validate-key` body proves for
/// offline grace.
pub fn offline_proof_from_body(
    body: &[u8],
    validated_at_unix: f64,
    license_key: Option<&str>,
    fingerprint: &str,
    trial_policy_id: &str,
    product_id: &str,
) -> Option<LicenseOfflineProof> {
    let Value::Object(json) = serde_json::from_slice::<Value>(body).ok()? else {
        return None;
    };

    let Some(key) = license_key else {
        let TrialLookupVerdict::Active { expires_at, .. } =
            parse_trial_lookup_verdict(body, 200, validated_at_unix, fingerprint, trial_policy_id)
        else {
            return None;
        };
        return Some(LicenseOfflineProof {
            validated_at: validated_at_unix,
            expires_at,
        });
    };

    let scope = json
        .get("meta")
        .and_then(Value::as_object)
        .and_then(|m| m.get("scope"))
        .and_then(Value::as_object)?;
    if scope.get("product").and_then(Value::as_str) != Some(product_id) {
        return None;
    }
    if scope.get("fingerprint").and_then(Value::as_str) != Some(fingerprint) {
        return None;
    }

    let KeyValidationVerdict::Valid { expires_at, .. } =
        parse_key_validation_verdict(body, 200, validated_at_unix, Some(key))
    else {
        return None;
    };
    Some(LicenseOfflineProof {
        validated_at: validated_at_unix,
        expires_at,
    })
}

/// Verifies a stored receipt's Ed25519 signature and extracts its offline proof.
pub fn verify_and_extract_offline_proof(
    verifier: &LicenseResponseVerifier,
    receipt: &LicenseValidationReceipt,
    validate_key_url: &str,
    license_key: Option<&str>,
    fingerprint: &str,
    trial_policy_id: &str,
    product_id: &str,
) -> Result<(AuthoritativeEvidence, Option<LicenseOfflineProof>), VerificationFailure> {
    let evidence = verifier.verify_stored_receipt(receipt, "POST", validate_key_url)?;
    let proof = offline_proof_from_body(
        &receipt.body,
        evidence.server_time(),
        license_key,
        fingerprint,
        trial_policy_id,
        product_id,
    );
    Ok((evidence, proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::{PRODUCT_ID, TRIAL_POLICY_ID};

    const NOW: f64 = 1_700_000_000.0;
    const VALIDATED_AT: f64 = 1_800_000_000.0;
    const EXPIRY_2030: f64 = 1_893_456_000.0;

    fn key_verdict(json: &str, status_code: i64) -> KeyValidationVerdict {
        parse_key_validation_verdict(json.as_bytes(), status_code, NOW, Some("paid-key"))
    }

    fn trial_verdict(json: &str, status_code: i64) -> TrialLookupVerdict {
        parse_trial_lookup_verdict(json.as_bytes(), status_code, NOW, "fp", "trial-policy")
    }

    #[test]
    fn key_validation_valid_and_perpetual() {
        assert_eq!(
            key_verdict(
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                200
            ),
            KeyValidationVerdict::Valid {
                license_id: "license-1".to_string(),
                expires_at: None,
            }
        );
        assert_eq!(
            key_verdict(
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":null}}}"#,
                200
            ),
            KeyValidationVerdict::Valid {
                license_id: "license-1".to_string(),
                expires_at: None,
            }
        );
        assert_eq!(
            key_verdict(
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#,
                200
            ),
            KeyValidationVerdict::Valid {
                license_id: "license-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );
    }

    #[test]
    fn key_validation_rejects_mismatched_key_and_malformed_expiry() {
        assert!(matches!(
            key_verdict(
                r#"{"meta":{"valid":true},"data":{"id":"donor","attributes":{"key":"donor-key"}}}"#,
                200
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
        assert!(matches!(
            key_verdict(
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":"not-a-date"}}}"#,
                200
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
        assert!(matches!(
            key_verdict(
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":123}}}"#,
                200
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
    }

    #[test]
    fn key_validation_activation_required_and_expiry_checks() {
        for code in ["NO_MACHINE", "NO_MACHINES", "FINGERPRINT_SCOPE_MISMATCH"] {
            let body = format!(
                r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"license-1","attributes":{{"expiry":"2030-01-01T00:00:00Z"}}}}}}"#
            );
            assert_eq!(
                key_verdict(&body, 200),
                KeyValidationVerdict::MachineActivationRequired {
                    license_id: "license-1".to_string(),
                    expires_at: Some(EXPIRY_2030),
                }
            );

            let expired_body = format!(
                r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"license-1","attributes":{{"expiry":"2000-01-01T00:00:00Z"}}}}}}"#
            );
            assert_eq!(
                key_verdict(&expired_body, 200),
                KeyValidationVerdict::Expired
            );
        }
    }

    #[test]
    fn key_validation_suspended_expired_invalid_and_non_200() {
        assert_eq!(
            key_verdict(
                r#"{"meta":{"valid":false,"code":"SUSPENDED"},"data":{"id":"l"}}"#,
                200
            ),
            KeyValidationVerdict::Suspended
        );
        assert_eq!(
            key_verdict(
                r#"{"meta":{"valid":false,"code":"EXPIRED"},"data":{"id":"l"}}"#,
                200
            ),
            KeyValidationVerdict::Expired
        );
        for code in [
            "PRODUCT_SCOPE_MISMATCH",
            "TOO_MANY_MACHINES",
            "BANNED",
            "NOT_FOUND",
        ] {
            let body = format!(
                r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"l","attributes":{{}}}}}}"#
            );
            assert_eq!(key_verdict(&body, 200), KeyValidationVerdict::Invalid);
        }
        for status in [400, 401, 404, 422, 503] {
            assert!(matches!(
                key_verdict("", status),
                KeyValidationVerdict::ProtocolFailure(_)
            ));
        }
    }

    #[test]
    fn trial_lookup_verdicts() {
        assert_eq!(
            trial_verdict(
                r#"{"meta":{"valid":false,"code":"NOT_FOUND"},"data":null}"#,
                200
            ),
            TrialLookupVerdict::NotFound
        );
        assert!(matches!(
            trial_verdict(
                r#"{"meta":{"valid":false,"code":"POLICY_SCOPE_MISMATCH"},"data":{"id":"other"}}"#,
                200
            ),
            TrialLookupVerdict::ProtocolFailure(_)
        ));
        assert_eq!(
            trial_verdict(
                r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":"2030-01-01T00:00:00Z"}}}"#,
                200
            ),
            TrialLookupVerdict::Active {
                license_id: "trial-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );
        assert_eq!(
            trial_verdict(
                r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":null}}}"#,
                200
            ),
            TrialLookupVerdict::Active {
                license_id: "trial-1".to_string(),
                expires_at: None,
            }
        );
        assert_eq!(
            trial_verdict(
                r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":"2000-01-01T00:00:00Z"}}}"#,
                200
            ),
            TrialLookupVerdict::Expired {
                license_id: "trial-1".to_string(),
            }
        );
        for code in ["SUSPENDED", "BANNED"] {
            let body = format!(
                r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"trial-1","relationships":{{"policy":{{"data":{{"type":"policies","id":"trial-policy"}}}}}},"attributes":{{"key":"fp","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
            );
            assert_eq!(
                trial_verdict(&body, 200),
                TrialLookupVerdict::Revoked {
                    license_id: "trial-1".to_string(),
                }
            );
        }
    }

    #[test]
    fn offline_proof_paid_and_trial() {
        let paid = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            offline_proof_from_body(
                paid.as_bytes(),
                VALIDATED_AT,
                Some("paid-key"),
                "this-mac",
                TRIAL_POLICY_ID,
                PRODUCT_ID,
            ),
            Some(LicenseOfflineProof {
                validated_at: VALIDATED_AT,
                expires_at: Some(EXPIRY_2030),
            })
        );
        // Wrong fingerprint -> None
        assert_eq!(
            offline_proof_from_body(
                paid.as_bytes(),
                VALIDATED_AT,
                Some("paid-key"),
                "other-mac",
                TRIAL_POLICY_ID,
                PRODUCT_ID,
            ),
            None
        );

        let trial = format!(
            r#"{{"meta":{{"valid":false,"code":"NO_MACHINES"}},"data":{{"id":"trial-1","relationships":{{"policy":{{"data":{{"type":"policies","id":"{TRIAL_POLICY_ID}"}}}}}},"attributes":{{"key":"this-mac","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            offline_proof_from_body(
                trial.as_bytes(),
                VALIDATED_AT,
                None,
                "this-mac",
                TRIAL_POLICY_ID,
                PRODUCT_ID,
            ),
            Some(LicenseOfflineProof {
                validated_at: VALIDATED_AT,
                expires_at: Some(EXPIRY_2030),
            })
        );
    }

    #[test]
    fn scoped_key_validation_requires_matching_fingerprint_and_product() {
        let matching = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            parse_scoped_key_validation_verdict(
                matching.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Valid {
                license_id: "license-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );

        let wrong_fingerprint = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"other-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                wrong_fingerprint.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let wrong_product = r#"{"meta":{"valid":true,"code":"VALID","scope":{"fingerprint":"this-mac","product":"other-product"}},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#;
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                wrong_product.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let missing_scope = r#"{"meta":{"valid":true,"code":"VALID"},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#;
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                missing_scope.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
    }

    #[test]
    fn scoped_key_validation_requires_scope_on_machine_activation_required() {
        let matching = format!(
            r#"{{"meta":{{"valid":false,"code":"NO_MACHINE","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            parse_scoped_key_validation_verdict(
                matching.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::MachineActivationRequired {
                license_id: "license-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );

        let wrong_product = r#"{"meta":{"valid":false,"code":"NO_MACHINE","scope":{"fingerprint":"this-mac","product":"other-product"}},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#;
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                wrong_product.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let wrong_fingerprint = format!(
            r#"{{"meta":{{"valid":false,"code":"NO_MACHINE","scope":{{"fingerprint":"other-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                wrong_fingerprint.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
    }

    #[test]
    fn scoped_key_validation_rejects_cross_scope_negative_replays() {
        // Replayed PRODUCT_SCOPE_MISMATCH from a query scoped to another product
        // must be treated as ProtocolFailure so it cannot invalidate an installed license.
        let cross_product_mismatch = r#"{"meta":{"valid":false,"code":"PRODUCT_SCOPE_MISMATCH","scope":{"fingerprint":"this-mac","product":"other-product"}},"data":{"id":"license-1","attributes":{"key":"paid-key"}}}"#;
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                cross_product_mismatch.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let unscoped_product_mismatch = r#"{"meta":{"valid":false,"code":"PRODUCT_SCOPE_MISMATCH"},"data":{"id":"license-1","attributes":{"key":"paid-key"}}}"#;
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                unscoped_product_mismatch.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        // Genuine PRODUCT_SCOPE_MISMATCH carrying this MacDNS product scope stays Invalid.
        let genuine_product_mismatch = format!(
            r#"{{"meta":{{"valid":false,"code":"PRODUCT_SCOPE_MISMATCH","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert_eq!(
            parse_scoped_key_validation_verdict(
                genuine_product_mismatch.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Invalid
        );

        // Explicit mismatched fingerprint on any negative verdict is also ProtocolFailure.
        let wrong_fp_negative = format!(
            r#"{{"meta":{{"valid":false,"code":"SUSPENDED","scope":{{"fingerprint":"other-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                wrong_fp_negative.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
    }

    #[test]
    fn installed_key_validation_rejects_unbound_not_found_with_null_data() {
        let unbound_not_found = r#"{"meta":{"valid":false,"code":"NOT_FOUND"},"data":null}"#;
        // Candidate key validation still reports Invalid so mistyped keys fail fast.
        assert_eq!(
            parse_scoped_key_validation_verdict(
                unbound_not_found.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Invalid
        );
        // Already-installed paid license rejects unbound NOT_FOUND as ProtocolFailure.
        assert!(matches!(
            parse_installed_key_validation_verdict(
                unbound_not_found.as_bytes(),
                200,
                NOW,
                "paid-key",
                Some("license-1"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        // Negative verdict naming a different license ID is rejected.
        let wrong_id = format!(
            r#"{{"meta":{{"valid":false,"code":"SUSPENDED","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-other","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert!(matches!(
            parse_installed_key_validation_verdict(
                wrong_id.as_bytes(),
                200,
                NOW,
                "paid-key",
                Some("license-1"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        // Negative verdict identifying the installed license ID is accepted.
        let matching_id = format!(
            r#"{{"meta":{{"valid":false,"code":"SUSPENDED","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert_eq!(
            parse_installed_key_validation_verdict(
                matching_id.as_bytes(),
                200,
                NOW,
                "paid-key",
                Some("license-1"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Suspended
        );

        // When no license ID is stored yet, matching signed key is required.
        assert_eq!(
            parse_installed_key_validation_verdict(
                matching_id.as_bytes(),
                200,
                NOW,
                "paid-key",
                None,
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Suspended
        );
        let missing_key_when_no_id = format!(
            r#"{{"meta":{{"valid":false,"code":"EXPIRED","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{}}}}}}"#
        );
        assert!(matches!(
            parse_installed_key_validation_verdict(
                missing_key_when_no_id.as_bytes(),
                200,
                NOW,
                "paid-key",
                None,
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
    }

    #[test]
    fn scoped_key_validation_rejects_unrequested_scope_mismatches_and_extra_constraints() {
        // POLICY_SCOPE_MISMATCH is never requested by paid validate-key and must be ProtocolFailure.
        let policy_mismatch = format!(
            r#"{{"meta":{{"valid":false,"code":"POLICY_SCOPE_MISMATCH","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                policy_mismatch.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let entitlements_missing = format!(
            r#"{{"meta":{{"valid":false,"code":"ENTITLEMENTS_MISSING","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                entitlements_missing.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        for empty_code in ["ENTITLEMENTS_SCOPE_EMPTY", "COMPONENTS_SCOPE_EMPTY"] {
            let empty_scope_resp = format!(
                r#"{{"meta":{{"valid":false,"code":"{empty_code}","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}","entitlements":[],"components":[]}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
            );
            assert!(
                matches!(
                    parse_scoped_key_validation_verdict(
                        empty_scope_resp.as_bytes(),
                        200,
                        NOW,
                        Some("paid-key"),
                        "this-mac",
                        PRODUCT_ID,
                    ),
                    KeyValidationVerdict::ProtocolFailure(_)
                ),
                "{empty_code} must be treated as ProtocolFailure"
            );
        }

        // Non-null unrequested scope constraint on any verdict is rejected.
        let extra_policy_scope = format!(
            r#"{{"meta":{{"valid":false,"code":"SUSPENDED","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}","policy":"other-pol"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key"}}}}}}"#
        );
        assert!(matches!(
            parse_scoped_key_validation_verdict(
                extra_policy_scope.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        // Keygen's echoed null / empty-array placeholders for unrequested scope fields are accepted.
        let with_unset_scope_fields = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}","policy":null,"entitlements":[]}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            parse_scoped_key_validation_verdict(
                with_unset_scope_fields.as_bytes(),
                200,
                NOW,
                Some("paid-key"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Valid {
                license_id: "license-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );
    }

    #[test]
    fn installed_key_validation_enforces_trusted_id_on_valid_and_activation_required() {
        let legacy_other_activation = format!(
            r#"{{"meta":{{"valid":false,"code":"NO_MACHINE","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-other","attributes":{{"expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert!(matches!(
            parse_installed_key_validation_verdict(
                legacy_other_activation.as_bytes(),
                200,
                NOW,
                "legacy-key",
                Some("license-1"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let legacy_other_valid = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-other","attributes":{{"expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert!(matches!(
            parse_installed_key_validation_verdict(
                legacy_other_valid.as_bytes(),
                200,
                NOW,
                "legacy-key",
                Some("license-1"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));

        let legacy_same_activation = format!(
            r#"{{"meta":{{"valid":false,"code":"NO_MACHINE","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            parse_installed_key_validation_verdict(
                legacy_same_activation.as_bytes(),
                200,
                NOW,
                "legacy-key",
                Some("license-1"),
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::MachineActivationRequired {
                license_id: "license-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );

        let valid_receipt = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            verified_paid_license_id_from_receipt_body(
                valid_receipt.as_bytes(),
                NOW,
                "legacy-key",
                "this-mac",
                PRODUCT_ID,
            ),
            Some("license-1".to_string())
        );

        // Without a trusted expected_license_id, Valid and MachineActivationRequired
        // must carry a matching signed attributes.key (rejecting keyless legacy replies).
        assert!(matches!(
            parse_installed_key_validation_verdict(
                legacy_same_activation.as_bytes(),
                200,
                NOW,
                "paid-key",
                None,
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
        assert!(matches!(
            parse_installed_key_validation_verdict(
                valid_receipt.as_bytes(),
                200,
                NOW,
                "paid-key",
                None,
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
        let keyed_valid = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID","scope":{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}}},"data":{{"id":"license-1","attributes":{{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
        );
        assert_eq!(
            parse_installed_key_validation_verdict(
                keyed_valid.as_bytes(),
                200,
                NOW,
                "paid-key",
                None,
                "this-mac",
                PRODUCT_ID,
            ),
            KeyValidationVerdict::Valid {
                license_id: "license-1".to_string(),
                expires_at: Some(EXPIRY_2030),
            }
        );
    }
}
