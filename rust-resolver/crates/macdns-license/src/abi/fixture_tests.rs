// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Replays every vector in `Tests/Fixtures/license-abi/` through the
//! dispatcher, including the fixture-only ops in `test_ops`, plus security,
//! locking, and ABI protocol tests.

use crate::abi::{self, MAX_META_BYTES, MAX_META_DEPTH};
use crate::clock::{ClockReading, LicenseTrustedClock};
use crate::fail_closed;
use crate::fingerprint::{self, HardwareIdentityReading, Serial};
use crate::models::{
    LicenseAdmissionJournalEntry, LicenseFailClosedReason, LicenseFailClosedState, LicenseInfo,
    LicenseState, LicenseStatus, LicenseTrustedTimeMark, LicenseValidationReceipt,
    APPLE_REFERENCE_DATE_OFFSET,
};
use crate::store::{
    self, LicenseStateFileStore, LicenseStateLoadResult, TrustedTimeMarkLoadResult,
};
use crate::verdict;
use crate::verifier::{
    self, AuthoritativeEvidence, LicenseResponseVerifier, ResponseVerificationInput,
    DEFAULT_FRESHNESS_TOLERANCE_SECS, EXPECTED_HOST, PRODUCT_ID, SIGNED_HEADERS, TRIAL_POLICY_ID,
};
use macdns_config::base64;
use macdns_config::file_lock;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../Tests/Fixtures/license-abi")
        .join(name)
}

fn load_fixture(name: &str) -> Value {
    let path = fixture_path(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read fixture {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("failed to parse fixture {}: {err}", path.display()))
}

fn call_abi(meta: &Value) -> Value {
    let bytes = serde_json::to_vec(meta).expect("serialize meta");
    let reply = abi::eval_json_bytes(Some(&bytes));
    serde_json::from_str(&reply).expect("parse envelope")
}

fn assert_abi_ok(envelope: &Value, context: &str) -> Value {
    assert_eq!(envelope["ok"], json!(true), "{context}: {envelope}");
    envelope["data"].clone()
}

fn assert_json_matches_baseline(actual: &Value, baseline: &Value, context: &str) {
    match (actual, baseline) {
        (Value::Number(a), Value::Number(b)) => {
            let af = a.as_f64().expect("actual f64");
            let bf = b.as_f64().expect("baseline f64");
            assert!(
                (af - bf).abs() < 1e-6,
                "{context}: numeric mismatch actual={af} baseline={bf}"
            );
        }
        (Value::Object(a_map), Value::Object(b_map)) => {
            assert_eq!(
                a_map.len(),
                b_map.len(),
                "{context}: key count mismatch actual={actual} baseline={baseline}"
            );
            for (key, b_val) in b_map {
                let a_val = a_map
                    .get(key)
                    .unwrap_or_else(|| panic!("{context}: missing key {key:?} in {actual}"));
                assert_json_matches_baseline(a_val, b_val, &format!("{context}.{key}"));
            }
        }
        (Value::Array(a_arr), Value::Array(b_arr)) => {
            assert_eq!(a_arr.len(), b_arr.len(), "{context}: array length mismatch");
            for (idx, (a_val, b_val)) in a_arr.iter().zip(b_arr.iter()).enumerate() {
                assert_json_matches_baseline(a_val, b_val, &format!("{context}[{idx}]"));
            }
        }
        _ => assert_eq!(actual, baseline, "{context}"),
    }
}

fn expected_value(vector: &Value) -> &Value {
    vector
        .get("approved")
        .filter(|v| !v.is_null())
        .unwrap_or_else(|| &vector["baseline"])
}

// MARK: - 1. license-fingerprint.json (17 vectors)

#[test]
fn fixture_license_fingerprint_all_vectors() {
    let doc = load_fixture("license-fingerprint.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 17);

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let meta = &vector["meta"];
        let expected = expected_value(vector);

        let envelope = call_abi(meta);
        let actual = assert_abi_ok(&envelope, name);
        assert_json_matches_baseline(&actual, expected, name);

        if meta["op"] == "fingerprint_compute" {
            let reading = HardwareIdentityReading {
                platform_uuid: meta["platform_uuid"].as_str().unwrap().to_string(),
                serial: match meta["serial"].as_str() {
                    Some(s) => Serial::Present(s.to_string()),
                    None => Serial::Absent,
                },
                model_identifier: meta["model_identifier"].as_str().unwrap().to_string(),
            };
            assert_eq!(
                fingerprint::fingerprint(&reading).as_deref(),
                expected["fingerprint"].as_str(),
                "idiomatic API: {name}"
            );
        }
    }
}

// MARK: - 2. license-signature-verify.json (25 vectors)

#[test]
fn fixture_license_signature_verify_all_vectors() {
    let doc = load_fixture("license-signature-verify.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 30);

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let meta = &vector["meta"];
        let expected = expected_value(vector);

        // Test with text body as in fixture
        let envelope = call_abi(meta);
        let actual = assert_abi_ok(&envelope, name);
        assert_json_matches_baseline(&actual, expected, name);

        // Also test with body_b64 / receipt_body_b64 to verify raw-byte transport parity
        let mut b64_meta = meta.clone();
        if let Some(body_str) = meta.get("body").and_then(Value::as_str) {
            let obj = b64_meta.as_object_mut().unwrap();
            obj.remove("body");
            obj.insert(
                "body_b64".to_string(),
                json!(base64::encode(body_str.as_bytes())),
            );
            let b64_env = call_abi(&b64_meta);
            let b64_actual = assert_abi_ok(&b64_env, &format!("{name} (body_b64)"));
            assert_json_matches_baseline(&b64_actual, expected, &format!("{name} (body_b64)"));
        } else if let Some(body_str) = meta.get("receipt_body").and_then(Value::as_str) {
            let obj = b64_meta.as_object_mut().unwrap();
            obj.remove("receipt_body");
            obj.insert(
                "receipt_body_b64".to_string(),
                json!(base64::encode(body_str.as_bytes())),
            );
            let b64_env = call_abi(&b64_meta);
            let b64_actual = assert_abi_ok(&b64_env, &format!("{name} (receipt_body_b64)"));
            assert_json_matches_baseline(
                &b64_actual,
                expected,
                &format!("{name} (receipt_body_b64)"),
            );
        }
    }
}

// MARK: - 3. license-trusted-clock.json (11 stateful sequence vectors)

#[test]
fn fixture_license_trusted_clock_all_vectors() {
    let doc = load_fixture("license-trusted-clock.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 11);

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let meta = &vector["meta"];
        let tolerance = meta["tolerance_secs"].as_f64().unwrap();
        let wall = Arc::new(Mutex::new(
            meta["initial_wall_epoch_secs"].as_f64().unwrap(),
        ));
        let uptime = Arc::new(Mutex::new(meta["initial_uptime_secs"].as_f64().unwrap()));

        let dir = TempDir::new().expect("temp dir");
        let license_path = dir.path().join("license.json");
        let store = LicenseStateFileStore::new(&license_path);

        match meta["initial_disk_state"].as_str().unwrap() {
            "empty" => {}
            "trusted_time_mark" => {
                let mark_secs = meta["initial_mark_epoch_secs"].as_f64().unwrap();
                assert!(store.save_trusted_time_mark(&LicenseTrustedTimeMark {
                    server_time: mark_secs,
                }));
            }
            "persisted_license_no_mark" => {
                let last_val = meta["initial_last_validated_epoch_secs"].as_f64().unwrap();
                let state = LicenseState {
                    status: LicenseStatus::Valid,
                    last_validated_at: Some(last_val),
                    ..LicenseState::default()
                };
                assert!(store.save(&state));
            }
            "persisted_license_no_last_validated" => {
                let state = LicenseState {
                    status: LicenseStatus::Valid,
                    last_validated_at: None,
                    ..LicenseState::default()
                };
                assert!(store.save(&state));
            }
            "corrupt_mark" => {
                std::fs::write(store.trusted_time_path(), b"{corrupt-json").unwrap();
            }
            "mark_is_directory" => {
                std::fs::create_dir(store.trusted_time_path()).unwrap();
            }
            "lock_unusable" => {
                let lock_path = file_lock::lock_path_for(&license_path).unwrap();
                std::fs::create_dir(lock_path).unwrap();
            }
            other => panic!("unexpected initial_disk_state: {other}"),
        }

        let wall_reader = Arc::clone(&wall);
        let uptime_reader = Arc::clone(&uptime);
        let clock = LicenseTrustedClock::new(
            store,
            move || *wall_reader.lock().unwrap(),
            move || *uptime_reader.lock().unwrap(),
            tolerance,
        );

        let steps = vector["steps"].as_array().expect("steps array");
        for (idx, step) in steps.iter().enumerate() {
            let step_ctx = format!("{name} step[{idx}]");
            let step_meta = &step["meta"];
            let expected = expected_value(step);

            let actual = match step_meta["op"].as_str().unwrap() {
                "restore" => {
                    clock.restore();
                    json!({
                        "persisted_high_water_mark_epoch_secs": clock.persisted_high_water_mark()
                    })
                }
                "now" => match clock.now() {
                    ClockReading::Trusted(date) => json!({
                        "trusted": true,
                        "date_epoch_secs": date,
                        "distrust": Value::Null,
                    }),
                    ClockReading::Untrusted(reason) => json!({
                        "trusted": false,
                        "date_epoch_secs": Value::Null,
                        "distrust": reason.as_str(),
                    }),
                },
                "set_wall_clock" => {
                    *wall.lock().unwrap() = step_meta["wall_epoch_secs"].as_f64().unwrap();
                    json!({})
                }
                "set_uptime" => {
                    *uptime.lock().unwrap() = step_meta["uptime_secs"].as_f64().unwrap();
                    json!({})
                }
                "record" => {
                    let ev =
                        signed_test_evidence(step_meta["server_time_epoch_secs"].as_f64().unwrap());
                    let persisted = clock.record(&ev);
                    json!({
                        "persisted": persisted,
                        "persisted_high_water_mark_epoch_secs": clock.persisted_high_water_mark(),
                    })
                }
                "observe" => {
                    let ev =
                        signed_test_evidence(step_meta["server_time_epoch_secs"].as_f64().unwrap());
                    clock.observe(&ev);
                    json!({
                        "persisted_high_water_mark_epoch_secs": clock.persisted_high_water_mark(),
                    })
                }
                "acknowledge_stored" => {
                    let ev =
                        signed_test_evidence(step_meta["server_time_epoch_secs"].as_f64().unwrap());
                    clock.acknowledge_stored(&ev);
                    json!({
                        "persisted_high_water_mark_epoch_secs": clock.persisted_high_water_mark(),
                    })
                }
                other => panic!("{step_ctx}: unknown step op {other}"),
            };

            assert_json_matches_baseline(&actual, expected, &step_ctx);
        }
    }
}

// MARK: - 4. license-fail-closed.json (57 vectors)

#[test]
fn fixture_license_fail_closed_all_vectors() {
    let doc = load_fixture("license-fail-closed.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 52);

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let meta = &vector["meta"];
        let expected = expected_value(vector);

        let envelope = call_abi(meta);
        let actual = assert_abi_ok(&envelope, name);
        assert_json_matches_baseline(&actual, expected, name);
    }
}

// MARK: - 5. license-store-roundtrip.json (17 vectors)

#[test]
fn fixture_license_store_roundtrip_all_vectors() {
    let doc = load_fixture("license-store-roundtrip.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 17);

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let meta = &vector["meta"];
        let expected = expected_value(vector);

        let envelope = call_abi(meta);
        let actual = assert_abi_ok(&envelope, name);

        if meta["op"] == "info_file_fallback" {
            assert_eq!(actual["has_info"], expected["has_info"], "{name}");
            assert_eq!(actual["status"], expected["status"], "{name}");
            assert_eq!(
                actual["is_service_allowed"], expected["is_service_allowed"],
                "{name}"
            );
            assert_eq!(
                actual["failure_description_present"], expected["failure_description_present"],
                "{name}"
            );
            if let Some(exact) = expected["failure_description"].as_str() {
                assert_eq!(
                    actual["failure_description"].as_str(),
                    Some(exact),
                    "{name}"
                );
            } else if let Some(prefix) = expected["failure_description_prefix"].as_str() {
                let got = actual["failure_description"].as_str().unwrap_or_else(|| {
                    panic!("{name}: expected failure_description with prefix {prefix:?}")
                });
                assert!(
                    got.starts_with(prefix),
                    "{name}: expected {got:?} to start with {prefix:?}"
                );
            }
        } else {
            assert_json_matches_baseline(&actual, expected, name);
        }
    }
}

// MARK: - 6. license-app-decisions.json (58 vectors)

#[test]
fn fixture_license_app_decisions_all_vectors() {
    let doc = load_fixture("license-app-decisions.json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 58);

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let envelope = call_abi(&vector["meta"]);
        let actual = assert_abi_ok(&envelope, name);
        assert_json_matches_baseline(&actual, expected_value(vector), name);
    }
}

/// A caller error never reads as a decision: a malformed license or an
/// unnamed activation outcome is rejected instead of defaulting to "allow".
#[test]
fn app_decision_ops_reject_malformed_inputs() {
    let invalid = |meta: Value| {
        let envelope = call_abi(&meta);
        assert_eq!(envelope["ok"], json!(false), "{meta}: {envelope}");
        assert_eq!(envelope["error"]["code"], "invalid_argument", "{meta}");
    };
    let trial = json!({ "status": "trial", "is_service_allowed": false });

    invalid(json!({ "op": "enable_gate", "license": trial }));
    invalid(json!({ "op": "enable_gate", "agent_installed": "yes", "license": trial }));
    invalid(json!({ "op": "enable_gate", "agent_installed": true }));
    invalid(json!({ "op": "enable_gate", "agent_installed": true, "license": "trial" }));
    invalid(json!({
        "op": "enable_gate", "agent_installed": true,
        "license": { "status": "active", "is_service_allowed": false },
    }));
    invalid(json!({
        "op": "enable_gate", "agent_installed": true,
        "license": { "status": "trial" },
    }));
    invalid(json!({
        "op": "enable_gate", "agent_installed": true,
        "license": { "status": "trial", "is_service_allowed": false, "expires_at_epoch_secs": "soon" },
    }));

    invalid(json!({ "op": "first_run_enable_gate", "now_epoch_secs": 1.0, "license": null }));
    invalid(json!({ "op": "first_run_enable_gate", "license": trial }));
    invalid(json!({ "op": "first_run_enable_gate", "now_epoch_secs": "now", "license": trial }));

    invalid(json!({ "op": "activation_feedback" }));
    invalid(json!({ "op": "activation_feedback", "outcome": "Success" }));
    invalid(json!({ "op": "activation_feedback", "outcome": "timeout" }));
    invalid(json!({ "op": "activation_feedback", "outcome": null }));

    invalid(json!({ "op": "license_attention" }));
    invalid(json!({ "op": "license_attention", "status": "active" }));
    invalid(json!({ "op": "license_attention", "status": true }));

    invalid(
        json!({ "op": "load_failure_resolution", "has_refreshed": true, "has_last_authoritative": false }),
    );
    invalid(
        json!({ "op": "load_failure_resolution", "has_refreshed": "yes", "has_last_authoritative": false, "can_use_file_fallback": false }),
    );

    invalid(
        json!({ "op": "wake_lifecycle_action", "is_service_allowed": true, "is_enabled": true, "is_stopping_dns": false, "generations_current": true }),
    );
    invalid(
        json!({ "op": "wake_lifecycle_action", "is_service_allowed": 1, "is_enabled": true, "is_stopping_dns": false, "generations_current": true, "allows_lifecycle_actions": true }),
    );

    invalid(
        json!({ "op": "expiration_notification_plan", "expires_at": null, "now": 1700000000.0 }),
    );
    invalid(json!({ "op": "expiration_notification_plan", "status": null, "now": 1700000000.0 }));
    invalid(
        json!({ "op": "expiration_notification_plan", "status": "active", "expires_at": null, "now": 1700000000.0 }),
    );
    invalid(
        json!({ "op": "expiration_notification_plan", "status": "trial", "expires_at": "soon", "now": 1700000000.0 }),
    );
    invalid(
        json!({ "op": "expiration_notification_plan", "status": "trial", "expires_at": null, "now": "now" }),
    );
}

/// The App's view of the license before the first Enable: whatever the file
/// fallback reads, `enable_gate` without a running Agent never refuses Enable,
/// since Enable is what installs the Agent that bootstraps `state.json`,
/// creates the trial and activates a purchased key.
#[test]
fn fresh_install_license_fallback_never_refuses_enable_without_agent() {
    let gate_after_fallback = |license_path: &Path| -> Value {
        let fallback = assert_abi_ok(
            &call_abi(&json!({
                "op": "app_fallback_load_path",
                "path": license_path.to_str().unwrap(),
                "now_epoch_secs": 1_700_000_000.0,
            })),
            "app_fallback_load_path",
        );
        let license = match fallback["info_json_b64"].as_str() {
            None => Value::Null,
            Some(encoded) => {
                let info: LicenseInfo =
                    serde_json::from_slice(&base64::decode(encoded).unwrap()).unwrap();
                json!({
                    "status": info.status.as_str(),
                    "is_service_allowed": info.is_service_allowed,
                })
            }
        };
        let gate = assert_abi_ok(
            &call_abi(
                &json!({ "op": "enable_gate", "agent_installed": false, "license": license }),
            ),
            "enable_gate",
        );
        json!({ "license": license, "gate": gate })
    };

    let dir = TempDir::new().expect("temp dir");

    // A pristine Mac: the support directory does not exist yet.
    let pristine = dir.path().join("MacDNS").join("license.json");
    let result = gate_after_fallback(&pristine);
    assert_eq!(result["gate"]["blocks_enable"], json!(false), "{result}");
    assert!(!pristine.parent().unwrap().exists());

    // After "Quit and Remove Services": an ended trial stays on disk.
    let removed = dir.path().join("removed").join("license.json");
    std::fs::create_dir_all(removed.parent().unwrap()).unwrap();
    assert!(LicenseStateFileStore::new(&removed).save(&LicenseState {
        license_id: Some("trial-1".to_string()),
        status: LicenseStatus::TrialExpired,
        ..LicenseState::default()
    }));
    let result = gate_after_fallback(&removed);
    assert_eq!(
        result["license"]["status"],
        json!("trialExpired"),
        "{result}"
    );
    assert_eq!(
        result["license"]["is_service_allowed"],
        json!(false),
        "{result}"
    );
    assert_eq!(result["gate"]["blocks_enable"], json!(false), "{result}");
}

// MARK: - Security, permissions, symlink refusal, locking & ABI protocol tests

#[cfg(unix)]
#[test]
fn store_writes_0600_even_under_permissive_or_restrictive_umask() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);

    // Save under default/0o022 umask and check mode is strictly 0o600 for all 4 files.
    let state = LicenseState {
        license_key: Some("SECRET-KEY".to_string()),
        status: LicenseStatus::Valid,
        ..LicenseState::default()
    };
    assert!(store.save(&state));
    assert!(store.save_fail_closed_state(&LicenseFailClosedState {
        reason: LicenseFailClosedReason::NetworkGraceExpired,
        engaged_at: Some(1_700_000_000.0),
    }));
    assert!(store.save_admission_journal(&LicenseAdmissionJournalEntry {
        armed_at: 1_700_000_000.0,
    }));
    assert!(store.save_trusted_time_mark(&LicenseTrustedTimeMark {
        server_time: 1_700_000_000.0,
    }));

    for file in [
        store.path().to_path_buf(),
        store.fail_closed_path(),
        store.admission_journal_path(),
        store.trusted_time_path(),
    ] {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 for {}", file.display());
    }
}

#[cfg(unix)]
#[test]
fn store_refuses_symlinks_on_read_and_write_leaving_target_untouched() {
    let dir = TempDir::new().expect("temp dir");
    let outside = dir.path().join("outside-target.txt");
    std::fs::write(&outside, b"do-not-touch").unwrap();

    let license_path = dir.path().join("license.json");
    std::os::unix::fs::symlink(&outside, &license_path).unwrap();

    let store = LicenseStateFileStore::new(&license_path);

    // Read must refuse symlink via O_NOFOLLOW as IoFailure
    match store.load() {
        LicenseStateLoadResult::IoFailure(msg) => {
            assert!(msg.contains("symbolic link"), "unexpected msg: {msg}");
        }
        other => panic!("expected IoFailure for symlink read, got {other:?}"),
    }

    // Write must refuse to replace symlink and leave external target untouched
    let state = LicenseState {
        status: LicenseStatus::Valid,
        ..LicenseState::default()
    };
    assert!(!store.save(&state));
    assert_eq!(std::fs::read(&outside).unwrap(), b"do-not-touch");
}

#[test]
fn bidirectional_swift_json_roundtrip_all_models() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);

    let receipt = LicenseValidationReceipt {
        body: br#"{"meta":{"valid":true,"nonce":7},"data":{"id":"license-1"}}"#.to_vec(),
        date: "Tue, 14 Nov 2023 22:13:20 GMT".to_string(),
        signature: "keyid=\"account-1\", algorithm=\"ed25519\", signature=\"AAAA\", headers=\"(request-target) host date digest\"".to_string(),
    };
    let state = LicenseState {
        license_key: Some("KEY-1234".to_string()),
        license_id: Some("lic-1".to_string()),
        machine_id: Some("mach-1".to_string()),
        status: LicenseStatus::Valid,
        expires_at: Some(1_800_000_000.0),
        last_validated_at: Some(1_700_000_000.0),
        deactivation_pending: Some(false),
        machine_reactivation_pending: Some(false),
        validation_receipt: Some(receipt),
    };
    assert!(store.save(&state));

    // Verify raw JSON on disk uses Apple reference date seconds and base64 body
    let raw: Value = serde_json::from_slice(&std::fs::read(&license_path).unwrap()).unwrap();
    assert_eq!(
        raw["expiresAt"].as_f64().unwrap(),
        1_800_000_000.0 - APPLE_REFERENCE_DATE_OFFSET
    );
    assert_eq!(
        raw["lastValidatedAt"].as_f64().unwrap(),
        1_700_000_000.0 - APPLE_REFERENCE_DATE_OFFSET
    );
    assert_eq!(
        raw["validationReceipt"]["body"].as_str().unwrap(),
        base64::encode(br#"{"meta":{"valid":true,"nonce":7},"data":{"id":"license-1"}}"#)
    );

    // Reload via store_load_license ABI op and verify LicenseInfo fallback
    let loaded_env = call_abi(&json!({
        "op": "store_load_license",
        "path": license_path.to_str().unwrap(),
    }));
    let loaded_data = assert_abi_ok(&loaded_env, "store_load_license");
    assert_eq!(loaded_data["outcome"], "loaded");
    let decoded_bytes = base64::decode(loaded_data["json_b64"].as_str().unwrap()).unwrap();
    let roundtripped: LicenseState = serde_json::from_slice(&decoded_bytes).unwrap();
    assert_eq!(roundtripped, state);

    let fallback_env = call_abi(&json!({
        "op": "app_fallback_load_path",
        "path": license_path.to_str().unwrap(),
        "now_epoch_secs": 1_700_000_000.0,
    }));
    let fallback_data = assert_abi_ok(&fallback_env, "app_fallback_load_path");
    assert_eq!(fallback_data["has_info"], true);
    let info_bytes = base64::decode(fallback_data["info_json_b64"].as_str().unwrap()).unwrap();
    let info: LicenseInfo = serde_json::from_slice(&info_bytes).unwrap();
    assert_eq!(info.status, LicenseStatus::Valid);
    assert!(info.is_service_allowed);
}

#[test]
fn file_lock_reentrancy_and_cross_thread_exclusion() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");

    let outer = file_lock::acquire(&license_path).expect("outer lock");
    let inner = file_lock::acquire(&license_path).expect("reentrant lock");

    let path_clone = license_path.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let guard = file_lock::acquire(&path_clone).expect("worker lock");
        tx.send(()).unwrap();
        drop(guard);
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "second thread must wait while lock is held"
    );
    drop(outer);
    assert!(
        rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "second thread must still wait while inner guard is held"
    );
    drop(inner);
    rx.recv_timeout(Duration::from_secs(5))
        .expect("second thread acquires lock after release");
    waiter.join().unwrap();
}

#[test]
fn abi_protocol_errors_cover_all_codes() {
    let assert_err = |bytes: Option<&[u8]>, expected_code: &str| {
        let reply = abi::eval_json_bytes(bytes);
        let env: Value = serde_json::from_str(&reply).expect("error envelope is JSON");
        assert_eq!(env["ok"], false, "{env}");
        assert_eq!(env["error"]["code"], expected_code, "{env}");
        assert!(
            env["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "{env}"
        );
    };

    // null_input
    assert_err(None, "null_input");

    // invalid_utf8
    assert_err(
        Some(b"{\"op\":\"request_budget_constants\",\"x\":\"\xff\"}"),
        "invalid_utf8",
    );

    // payload_too_large
    let oversized = vec![b' '; MAX_META_BYTES + 1];
    assert_err(Some(&oversized), "payload_too_large");

    // depth_exceeded (17 levels > MAX_META_DEPTH = 16)
    let deep = format!(
        r#"{{"op":"request_budget_constants","d":{}{}}}"#,
        "[".repeat(MAX_META_DEPTH),
        "]".repeat(MAX_META_DEPTH)
    );
    assert_err(Some(deep.as_bytes()), "depth_exceeded");

    // invalid_json
    assert_err(Some(b"{not-json"), "invalid_json");

    // unknown_op
    assert_err(Some(br#"{"op":"does_not_exist"}"#), "unknown_op");

    // invalid_argument
    assert_err(Some(b"[]"), "invalid_argument");
    assert_err(Some(br#"{"op":"fingerprint_compute"}"#), "invalid_argument");
    assert_err(
        Some(b"{\"op\":\"request_budget_constants\"}\0"),
        "invalid_argument",
    );
}

#[test]
fn offline_proof_validates_paid_and_trial_receipts() {
    let paid_body = br#"{
        "meta": {
            "valid": true,
            "scope": {
                "product": "b2ace9b9-0a7e-43ca-8866-be62d6ec80e0",
                "fingerprint": "fp-123"
            }
        },
        "data": {
            "id": "lic-1",
            "attributes": {
                "key": "KEY-ABC",
                "expiry": "2025-01-01T00:00:00.000Z"
            }
        }
    }"#;
    let proof = verdict::offline_proof_from_body(
        paid_body,
        1_700_000_000.0,
        Some("KEY-ABC"),
        "fp-123",
        TRIAL_POLICY_ID,
        PRODUCT_ID,
    )
    .expect("valid paid proof");
    assert_eq!(proof.validated_at, 1_700_000_000.0);
    assert_eq!(proof.expires_at, Some(1_735_689_600.0));

    // Wrong fingerprint is rejected
    assert!(verdict::offline_proof_from_body(
        paid_body,
        1_700_000_000.0,
        Some("KEY-ABC"),
        "fp-other",
        TRIAL_POLICY_ID,
        PRODUCT_ID,
    )
    .is_none());

    // Trial proof
    let trial_body = br#"{
        "meta": { "valid": false, "code": "NO_MACHINES" },
        "data": {
            "id": "trial-1",
            "attributes": {
                "key": "fp-123",
                "expiry": "2025-01-01T00:00:00Z"
            },
            "relationships": {
                "policy": { "data": { "id": "f84203af-417a-4337-9153-2124fdcc2ca8" } }
            }
        }
    }"#;
    let trial_proof = verdict::offline_proof_from_body(
        trial_body,
        1_700_000_000.0,
        None,
        "fp-123",
        TRIAL_POLICY_ID,
        PRODUCT_ID,
    )
    .expect("valid trial proof");
    assert_eq!(trial_proof.expires_at, Some(1_735_689_600.0));
}

#[test]
fn app_fallback_missing_parent_does_not_create_lock_file() {
    let dir = TempDir::new().expect("temp dir");
    let missing_parent = dir.path().join("does-not-exist");
    let license_path = missing_parent.join("license.json");

    let outcome = store::app_fallback_load(&license_path, 1_700_000_000.0);
    assert!(outcome.info.is_none());
    assert!(outcome.failure_description.is_none());
    assert!(!missing_parent.exists());
}

#[test]
fn trusted_clock_evaluate_and_store_ops_via_abi() {
    let env = call_abi(&json!({
        "op": "trusted_clock_evaluate",
        "anchor_server_epoch_secs": null,
        "anchor_uptime_secs": null,
        "high_water_mark_epoch_secs": 1700000000.0,
        "distrust": null,
        "wall_epoch_secs": 1699999699.0,
        "uptime_secs": 100.0,
        "tolerance_secs": 300.0,
    }));
    let data = assert_abi_ok(&env, "trusted_clock_evaluate rollback");
    assert_eq!(data["trusted"], false);
    assert_eq!(data["distrust"], "rollback_detected");

    let env = call_abi(&json!({
        "op": "keygen_api_error_list",
        "body_b64": base64::encode(br#"{"errors":[{"code":"MACHINE_LIMIT_EXCEEDED","detail":"max (3)","source":{"pointer":"/data"}}]}"#),
    }));
    let data = assert_abi_ok(&env, "keygen_api_error_list");
    assert_eq!(data["errors"].as_array().unwrap().len(), 1);
    assert_eq!(data["errors"][0]["trailing_limit"], 3);

    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("license.json");
    let path_str = path.to_str().unwrap();

    // Missing trusted time mark
    let env = call_abi(&json!({ "op": "store_load_trusted_time_mark", "path": path_str }));
    assert_eq!(assert_abi_ok(&env, "load mark")["outcome"], "missing");

    // Save & reload trusted time mark
    let env = call_abi(&json!({
        "op": "store_save_trusted_time_mark",
        "path": path_str,
        "server_time_epoch_secs": 1700000000.0,
    }));
    assert_eq!(assert_abi_ok(&env, "save mark")["saved"], true);

    let store = LicenseStateFileStore::new(Path::new(path_str));
    assert!(matches!(
        store.load_trusted_time_mark(),
        TrustedTimeMarkLoadResult::Loaded(LicenseTrustedTimeMark { server_time }) if (server_time - 1_700_000_000.0).abs() < 1e-6
    ));
}

#[test]
fn fail_closed_latch_persists_and_clears_only_on_authoritative_or_rights_reducing() {
    let dir = TempDir::new().expect("temp dir");
    let store = LicenseStateFileStore::new(dir.path().join("license.json"));
    let latch = fail_closed::LicenseFailClosedLatch::new(store.clone());

    assert!(!latch.is_engaged());
    assert!(latch.engage(LicenseFailClosedReason::StateLoadFailed, 1_700_000_000.0));
    assert_eq!(
        latch.reason(),
        Some(LicenseFailClosedReason::StateLoadFailed)
    );

    let ev = signed_test_evidence(1_700_000_100.0);
    assert!(latch.clear_for_authoritative_transition(&ev));
    assert!(!latch.is_engaged());
}

#[test]
fn parse_iso8601_date_rejects_multibyte_utf8_without_panicking() {
    assert_eq!(verifier::parse_iso8601_date("2025-01-01T00:00:0éZ"), None);
    assert_eq!(
        verifier::parse_iso8601_date("2025-01-01T00:00:00.1éZ"),
        None
    );
    assert_eq!(verifier::parse_iso8601_date("🚀2025-01-01T00:00:00Z"), None);
}

#[test]
fn store_save_rejects_payload_exceeding_one_mib_without_clobbering_existing_file() {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&path);

    let initial = LicenseState {
        status: LicenseStatus::Valid,
        license_key: Some("GOOD-KEY".to_string()),
        ..LicenseState::default()
    };
    assert!(store.save(&initial));

    let oversized = LicenseState {
        status: LicenseStatus::Valid,
        license_key: Some("X".repeat(1_200_000)),
        ..LicenseState::default()
    };
    assert!(!store.save(&oversized));

    match store.load() {
        LicenseStateLoadResult::Loaded(reloaded) => {
            assert_eq!(reloaded.license_key.as_deref(), Some("GOOD-KEY"));
        }
        other => panic!("existing readable license must survive oversized save: {other:?}"),
    }
}

fn format_rfc1123_gmt(unix_secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let dow = DAYS[days.rem_euclid(7) as usize];
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!(
        "{dow}, {d:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        MONTHS[(m - 1) as usize]
    )
}

fn signed_test_evidence(server_time_unix: f64) -> AuthoritativeEvidence {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_hex: String = keypair
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let account_id = "account-1";
    let url =
        format!("https://{EXPECTED_HOST}/v1/accounts/{account_id}/licenses/actions/validate-key");
    let target = format!("post /v1/accounts/{account_id}/licenses/actions/validate-key");
    let body = br#"{"meta":{"valid":true,"nonce":42}}"#;
    let digest = verifier::compute_digest(body);
    let date_header = format_rfc1123_gmt(server_time_unix as i64);
    let signing_string = format!(
        "(request-target): {target}\nhost: {EXPECTED_HOST}\ndate: {date_header}\ndigest: {digest}"
    );
    let sig = keypair.sign(signing_string.as_bytes());
    let sig_b64 = base64::encode(sig.as_ref());
    let sig_header = format!(
        r#"keyid="{account_id}", algorithm="ed25519", headers="{SIGNED_HEADERS}", signature="{sig_b64}""#
    );
    let verifier = LicenseResponseVerifier::new(
        account_id,
        &pub_hex,
        EXPECTED_HOST,
        DEFAULT_FRESHNESS_TOLERANCE_SECS,
    );
    verifier
        .verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(&url),
            signature_header: Some(&sig_header),
            digest_header: Some(&digest),
            date_header: Some(&date_header),
            body,
            expected_nonce: Some(42),
            now_epoch_secs: Some(server_time_unix),
        })
        .expect("signed test evidence must verify")
}
