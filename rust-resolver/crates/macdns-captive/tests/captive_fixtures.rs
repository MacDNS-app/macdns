// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Fixture suite for `macdns-captive`: runs all 315 vectors across the 5 JSON
//! fixtures in `Tests/Fixtures/captive-abi/` through both the idiomatic Rust
//! APIs and `abi::eval_json_bytes`, plus protocol-error coverage.

use macdns_captive::abi::{self, MAX_META_BYTES, MAX_META_DEPTH};
use macdns_captive::connectivity::{
    CaptiveConnectivityConfirmationTracker, CaptiveConnectivityConfirmationUpdate,
    CaptiveConnectivityDecision, CaptiveConnectivityOutcome, CaptiveConnectivityPolicy,
    CaptiveHttpProbeEvidence, CaptivePortalStatus, DirectDoHProbeEvidence, NetworkDnsProbeEvidence,
    ResolverProbeAvailability,
};
use macdns_captive::decision::{
    CaptiveApprovalActivationPolicy, CaptivePortalCompatibilityMode, CaptivePortalDecisionPolicy,
    CaptivePortalFullBypassApproval,
};
use macdns_captive::forwarding::{
    CompatibilityTransitionPolicy, ForwardingFailSafeAuthorizationPolicy,
    ForwardingTransitionIntent, ForwardingTransitionPolicy, ForwardingTransitionSnapshot,
};
use macdns_captive::http_parse::{classify_http_probe, decode_base64, TransportErrorKind};
use macdns_captive::polling::CaptivePollingPhase;
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/captive-abi"
);

fn load_vectors(filename: &str) -> Vec<Value> {
    let path = format!("{FIXTURES}/{filename}");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let fixture: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    let vectors = fixture["vectors"]
        .as_array()
        .unwrap_or_else(|| panic!("{path}: vectors must be an array"))
        .clone();
    assert!(!vectors.is_empty(), "{path} has no vectors");
    vectors
}

fn expected(node: &Value) -> &Value {
    node.get("approved").unwrap_or(&node["baseline"])
}

fn call_abi_ok(meta: &Value) -> Value {
    let encoded = meta.to_string();
    let raw = abi::eval_json_bytes(Some(encoded.as_bytes()));
    let envelope: Value = serde_json::from_str(&raw).expect("ABI response must be valid JSON");
    assert_eq!(envelope["ok"], json!(true), "expected ok envelope: {raw}");
    assert_eq!(
        envelope.as_object().map(|o| o.len()),
        Some(2),
        "ok envelope must have 2 keys: {raw}"
    );
    envelope["data"].clone()
}

fn call_abi_err(meta: Option<&[u8]>, expected_code: &str) {
    let raw = abi::eval_json_bytes(meta);
    let envelope: Value = serde_json::from_str(&raw).expect("ABI error response must be JSON");
    assert_eq!(
        envelope["ok"],
        json!(false),
        "expected error envelope: {raw}"
    );
    assert_eq!(
        envelope.as_object().map(|o| o.len()),
        Some(2),
        "error envelope must have 2 keys: {raw}"
    );
    assert_eq!(
        envelope["error"]["code"],
        json!(expected_code),
        "unexpected error code: {raw}"
    );
    assert!(
        envelope["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "error message must be non-empty: {raw}"
    );
}

fn req_str<'a>(obj: &'a Value, key: &str) -> &'a str {
    obj[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} must be string in {obj}"))
}

fn req_bool(obj: &Value, key: &str) -> bool {
    obj[key]
        .as_bool()
        .unwrap_or_else(|| panic!("{key} must be bool in {obj}"))
}

fn req_u64(obj: &Value, key: &str) -> u64 {
    obj[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} must be u64 in {obj}"))
}

fn req_i64(obj: &Value, key: &str) -> i64 {
    obj[key]
        .as_i64()
        .unwrap_or_else(|| panic!("{key} must be i64 in {obj}"))
}

fn req_f64(obj: &Value, key: &str) -> f64 {
    obj[key]
        .as_f64()
        .unwrap_or_else(|| panic!("{key} must be f64 in {obj}"))
}

fn parse_approval(meta: &Value) -> Option<CaptivePortalFullBypassApproval> {
    match (
        meta["approval_network_identity"].as_str(),
        meta["approval_expires_at_epoch_secs"].as_f64(),
    ) {
        (Some(id), Some(exp)) => Some(CaptivePortalFullBypassApproval::new(id, exp)),
        (None, None) => None,
        _ => panic!("inconsistent approval in fixture: {meta}"),
    }
}

#[test]
fn connectivity_decide_fixture() {
    let vectors = load_vectors("captive-connectivity-decide.json");
    assert_eq!(vectors.len(), 153);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap_or("?");
        let meta = &vector["meta"];
        let op = req_str(meta, "op");

        match op {
            "connectivity_decide" => {
                let decision = CaptiveConnectivityPolicy::decide(
                    CaptiveHttpProbeEvidence::from_wire(req_str(meta, "http")).unwrap(),
                    DirectDoHProbeEvidence::from_wire(req_str(meta, "direct_doh")).unwrap(),
                    NetworkDnsProbeEvidence::from_wire(req_str(meta, "network_dns")).unwrap(),
                    ResolverProbeAvailability::from_wire(req_str(meta, "resolver")).unwrap(),
                );
                let outcome = decision.outcome();
                let rust_actual = json!({
                    "decision": decision.wire_name(),
                    "outcome": outcome.map(CaptiveConnectivityOutcome::wire_name),
                    "portal_cleared": outcome.and_then(CaptiveConnectivityOutcome::portal_cleared),
                    "status": outcome.map(|o| o.status().as_str()),
                });
                let exp = expected(vector);
                assert_eq!(&rust_actual, exp, "rust {name}");
                assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
            }
            "connectivity_needs_network_dns_probe" => {
                let needs_probe = CaptiveConnectivityPolicy::needs_network_dns_probe(
                    CaptiveHttpProbeEvidence::from_wire(req_str(meta, "http")).unwrap(),
                    DirectDoHProbeEvidence::from_wire(req_str(meta, "direct_doh")).unwrap(),
                    ResolverProbeAvailability::from_wire(req_str(meta, "resolver")).unwrap(),
                );
                let rust_actual = json!({ "needs_probe": needs_probe });
                let exp = expected(vector);
                assert_eq!(&rust_actual, exp, "rust {name}");
                assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
            }
            "connectivity_tracker_sequence" => {
                let confirmations_required = req_u64(meta, "confirmations_required") as usize;
                let mut tracker =
                    CaptiveConnectivityConfirmationTracker::new(confirmations_required)
                        .expect("valid confirmations_required");

                // Mirror state for the stateless ABI step op.
                let mut confirmed_outcome: Value = Value::Null;
                let mut confirmed_portal_cleared: Value = Value::Null;
                let mut candidate_outcome: Value = Value::Null;
                let mut candidate_portal_cleared: Value = Value::Null;
                let mut candidate_streak: u64 = 0;

                let steps = vector["steps"].as_array().expect("steps array");
                for (idx, step) in steps.iter().enumerate() {
                    let step_meta = &step["meta"];
                    let step_op = req_str(step_meta, "op");
                    let exp = expected(step);

                    match step_op {
                        "connectivity_tracker_consume" => {
                            let decision = match req_str(step_meta, "decision") {
                                "candidate" => {
                                    let out = CaptiveConnectivityOutcome::from_wire_parts(
                                        req_str(step_meta, "outcome"),
                                        step_meta["portal_cleared"].as_bool(),
                                    )
                                    .unwrap();
                                    CaptiveConnectivityDecision::Candidate(out)
                                }
                                "retry" => CaptiveConnectivityDecision::Retry,
                                "prepare_resolver" => CaptiveConnectivityDecision::PrepareResolver,
                                other => panic!("unexpected decision {other} in {name}"),
                            };
                            let update = tracker.consume(decision);
                            let (out_name, out_cleared, changed) = match update {
                                CaptiveConnectivityConfirmationUpdate::Confirmed {
                                    outcome,
                                    changed,
                                } => (
                                    Some(outcome.wire_name()),
                                    outcome.portal_cleared(),
                                    Some(changed),
                                ),
                                _ => (None, None, None),
                            };
                            let confirmed = tracker.confirmed_outcome();
                            let rust_actual = json!({
                                "update": update.wire_name(),
                                "outcome": out_name,
                                "portal_cleared": out_cleared,
                                "changed": changed,
                                "confirmed_outcome": confirmed.map(CaptiveConnectivityOutcome::wire_name),
                                "confirmed_portal_cleared": confirmed.and_then(CaptiveConnectivityOutcome::portal_cleared),
                            });
                            assert_eq!(&rust_actual, exp, "rust {name} step {idx}");

                            let abi_req = json!({
                                "op": "connectivity_tracker_step",
                                "confirmations_required": confirmations_required,
                                "confirmed_outcome": confirmed_outcome,
                                "confirmed_portal_cleared": confirmed_portal_cleared,
                                "candidate_outcome": candidate_outcome,
                                "candidate_portal_cleared": candidate_portal_cleared,
                                "candidate_streak": candidate_streak,
                                "decision": step_meta["decision"],
                                "outcome": step_meta["outcome"],
                                "portal_cleared": step_meta["portal_cleared"],
                            });
                            let abi_data = call_abi_ok(&abi_req);
                            let abi_projected = json!({
                                "update": abi_data["update"],
                                "outcome": abi_data["outcome"],
                                "portal_cleared": abi_data["portal_cleared"],
                                "changed": abi_data["changed"],
                                "confirmed_outcome": abi_data["confirmed_outcome"],
                                "confirmed_portal_cleared": abi_data["confirmed_portal_cleared"],
                            });
                            assert_eq!(&abi_projected, exp, "abi {name} step {idx}");

                            confirmed_outcome = abi_data["confirmed_outcome"].clone();
                            confirmed_portal_cleared = abi_data["confirmed_portal_cleared"].clone();
                            candidate_outcome = abi_data["candidate_outcome"].clone();
                            candidate_portal_cleared = abi_data["candidate_portal_cleared"].clone();
                            candidate_streak = req_u64(&abi_data, "candidate_streak");
                        }
                        "connectivity_tracker_reset_candidate" => {
                            tracker.reset_candidate();
                            let confirmed = tracker.confirmed_outcome();
                            let rust_actual = json!({
                                "confirmed_outcome": confirmed.map(CaptiveConnectivityOutcome::wire_name),
                                "confirmed_portal_cleared": confirmed.and_then(CaptiveConnectivityOutcome::portal_cleared),
                            });
                            assert_eq!(&rust_actual, exp, "rust {name} step {idx}");

                            candidate_outcome = Value::Null;
                            candidate_portal_cleared = Value::Null;
                            candidate_streak = 0;
                            let abi_state = json!({
                                "confirmed_outcome": confirmed_outcome,
                                "confirmed_portal_cleared": confirmed_portal_cleared,
                            });
                            assert_eq!(&abi_state, exp, "abi {name} step {idx}");
                        }
                        "connectivity_tracker_invalidate_network" => {
                            tracker.invalidate_network();
                            let confirmed = tracker.confirmed_outcome();
                            let rust_actual = json!({
                                "confirmed_outcome": confirmed.map(CaptiveConnectivityOutcome::wire_name),
                                "confirmed_portal_cleared": confirmed.and_then(CaptiveConnectivityOutcome::portal_cleared),
                            });
                            assert_eq!(&rust_actual, exp, "rust {name} step {idx}");

                            confirmed_outcome = Value::Null;
                            confirmed_portal_cleared = Value::Null;
                            candidate_outcome = Value::Null;
                            candidate_portal_cleared = Value::Null;
                            candidate_streak = 0;
                            let abi_state = json!({
                                "confirmed_outcome": confirmed_outcome,
                                "confirmed_portal_cleared": confirmed_portal_cleared,
                            });
                            assert_eq!(&abi_state, exp, "abi {name} step {idx}");
                        }
                        other => panic!("unexpected tracker step op {other} in {name}"),
                    }
                }
            }
            other => panic!("unexpected op {other} in {name}"),
        }
    }
}

#[test]
fn polling_phase_fixture() {
    let vectors = load_vectors("captive-polling-phase.json");
    assert_eq!(vectors.len(), 9);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap_or("?");
        let meta = &vector["meta"];
        assert_eq!(req_str(meta, "op"), "polling_phase_sequence", "{name}");
        let max_attempts = req_i64(meta, "max_attempts");

        let mut phase = CaptivePollingPhase::new(max_attempts);
        let mut attempts: i64 = 0;
        let mut is_exhausted = false;

        let steps = vector["steps"].as_array().expect("steps array");
        for (idx, step) in steps.iter().enumerate() {
            let step_meta = &step["meta"];
            let step_op = req_str(step_meta, "op");
            let exp = expected(step);

            match step_op {
                "polling_confirm_captive" => {
                    let status_changed = req_bool(step_meta, "status_changed");
                    let is_polling = req_bool(step_meta, "is_polling");
                    let decision = phase.confirm_captive(status_changed, is_polling);
                    let rust_actual = json!({
                        "decision": decision.as_str(),
                        "attempts": phase.attempts(),
                        "is_exhausted": phase.is_exhausted(),
                    });
                    assert_eq!(&rust_actual, exp, "rust {name} step {idx}");

                    let abi_req = json!({
                        "op": "polling_confirm_captive_step",
                        "max_attempts": max_attempts,
                        "attempts": attempts,
                        "is_exhausted": is_exhausted,
                        "status_changed": status_changed,
                        "is_polling": is_polling,
                    });
                    let abi_data = call_abi_ok(&abi_req);
                    assert_eq!(&abi_data, exp, "abi {name} step {idx}");
                    attempts = req_i64(&abi_data, "attempts");
                    is_exhausted = req_bool(&abi_data, "is_exhausted");
                }
                "polling_record_attempt" => {
                    let allowed = phase.record_attempt();
                    let rust_actual = json!({
                        "allowed": allowed,
                        "attempts": phase.attempts(),
                        "is_exhausted": phase.is_exhausted(),
                    });
                    assert_eq!(&rust_actual, exp, "rust {name} step {idx}");

                    let abi_req = json!({
                        "op": "polling_record_attempt_step",
                        "max_attempts": max_attempts,
                        "attempts": attempts,
                        "is_exhausted": is_exhausted,
                    });
                    let abi_data = call_abi_ok(&abi_req);
                    assert_eq!(&abi_data, exp, "abi {name} step {idx}");
                    attempts = req_i64(&abi_data, "attempts");
                    is_exhausted = req_bool(&abi_data, "is_exhausted");
                }
                "polling_reset" => {
                    phase.reset();
                    let rust_actual = json!({
                        "attempts": phase.attempts(),
                        "is_exhausted": phase.is_exhausted(),
                    });
                    assert_eq!(&rust_actual, exp, "rust {name} step {idx}");

                    attempts = 0;
                    is_exhausted = false;
                    let abi_state = json!({
                        "attempts": attempts,
                        "is_exhausted": is_exhausted,
                    });
                    assert_eq!(&abi_state, exp, "abi {name} step {idx}");
                }
                other => panic!("unexpected polling step op {other} in {name}"),
            }
        }
    }
}

#[test]
fn decision_policy_fixture() {
    let vectors = load_vectors("captive-decision-policy.json");
    assert_eq!(vectors.len(), 53);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap_or("?");
        let meta = &vector["meta"];
        let op = req_str(meta, "op");
        let exp = expected(vector);

        let rust_actual = match op {
            "compatibility_mode_from_flags" => {
                let mode = CaptivePortalCompatibilityMode::from_flags(
                    req_bool(meta, "full_bypass_active"),
                    req_bool(meta, "forwarding"),
                );
                json!({ "mode": mode.as_str() })
            }
            "approval_grant" => {
                let approval = CaptivePortalFullBypassApproval::grant(
                    req_str(meta, "network_identity"),
                    req_f64(meta, "now_epoch_secs"),
                );
                json!({
                    "network_identity": approval.network_identity,
                    "expires_at_epoch_secs": approval.expires_at_epoch_secs,
                    "window_secs": CaptivePortalFullBypassApproval::WINDOW_SECS,
                })
            }
            "approval_authorizes" => {
                let approval = CaptivePortalFullBypassApproval::new(
                    req_str(meta, "approval_network_identity"),
                    req_f64(meta, "approval_expires_at_epoch_secs"),
                );
                let authorized = approval.authorizes(
                    meta["network_identity"].as_str(),
                    req_f64(meta, "now_epoch_secs"),
                );
                json!({ "authorized": authorized })
            }
            "decision_policy_mode" => {
                let approval = parse_approval(meta);
                let mode = CaptivePortalDecisionPolicy::mode(
                    req_bool(meta, "portal_suspected"),
                    meta["network_identity"].as_str(),
                    approval.as_ref(),
                    req_f64(meta, "now_epoch_secs"),
                );
                json!({ "mode": mode.as_str() })
            }
            "decision_policy_continuation" => {
                let approval = parse_approval(meta);
                let continuation = CaptivePortalDecisionPolicy::continuation(
                    req_bool(meta, "full_bypass_active"),
                    meta["network_identity"].as_str(),
                    approval.as_ref(),
                    req_f64(meta, "now_epoch_secs"),
                );
                json!({ "continuation": continuation.as_str() })
            }
            "approval_activation_applies_immediately" => {
                let status =
                    CaptivePortalStatus::from_wire(req_str(meta, "detector_status")).unwrap();
                let applies = CaptiveApprovalActivationPolicy::applies_immediately(
                    status,
                    req_bool(meta, "full_bypass_active"),
                );
                json!({ "applies_immediately": applies })
            }
            "approval_activation_needs_constrained_forwarding" => {
                let status =
                    CaptivePortalStatus::from_wire(req_str(meta, "detector_status")).unwrap();
                let needs = CaptiveApprovalActivationPolicy::needs_constrained_forwarding(status);
                json!({ "needs_constrained_forwarding": needs })
            }
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn forwarding_transition_fixture() {
    let vectors = load_vectors("captive-forwarding-transition.json");
    assert_eq!(vectors.len(), 72);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap_or("?");
        let meta = &vector["meta"];
        let op = req_str(meta, "op");
        let exp = expected(vector);

        let rust_actual = match op {
            "compatibility_transition_action" => {
                let action = CompatibilityTransitionPolicy::action(
                    req_bool(meta, "forwarding_enabled"),
                    req_bool(meta, "full_bypass_active"),
                    req_bool(meta, "portal_cleared"),
                );
                json!({ "action": action.as_str() })
            }
            "forwarding_next_intent" => {
                let intent = ForwardingTransitionPolicy::next_intent(
                    req_u64(meta, "current_stop_generation"),
                    req_u64(meta, "current_transition_generation"),
                    req_u64(meta, "current_lifecycle_generation"),
                    req_u64(meta, "callback_lifecycle_generation"),
                    req_bool(meta, "accepting_callbacks"),
                    req_bool(meta, "is_stopping"),
                    req_bool(meta, "resolver_running"),
                    req_bool(meta, "captive_bypass_enabled"),
                );
                match intent {
                    Some(i) => json!({
                        "accepted": true,
                        "stop_generation": i.stop_generation,
                        "transition_generation": i.transition_generation,
                    }),
                    None => json!({
                        "accepted": false,
                        "stop_generation": null,
                        "transition_generation": null,
                    }),
                }
            }
            "forwarding_is_current_intent" => {
                let intent = ForwardingTransitionIntent {
                    stop_generation: req_u64(meta, "intent_stop_generation"),
                    transition_generation: req_u64(meta, "intent_transition_generation"),
                };
                let is_current = ForwardingTransitionPolicy::is_current_intent(
                    intent,
                    req_u64(meta, "current_stop_generation"),
                    req_u64(meta, "current_transition_generation"),
                    req_bool(meta, "is_stopping"),
                    req_bool(meta, "resolver_running"),
                    req_bool(meta, "captive_bypass_enabled"),
                );
                json!({ "is_current": is_current })
            }
            "forwarding_may_publish" => {
                let captured = ForwardingTransitionSnapshot {
                    stop_generation: req_u64(meta, "captured_stop_generation"),
                    transition_generation: req_u64(meta, "captured_transition_generation"),
                    resolver_running: req_bool(meta, "captured_resolver_running"),
                    forwarding_enabled: req_bool(meta, "captured_forwarding_enabled"),
                };
                let current = ForwardingTransitionSnapshot {
                    stop_generation: req_u64(meta, "current_stop_generation"),
                    transition_generation: req_u64(meta, "current_transition_generation"),
                    resolver_running: req_bool(meta, "current_resolver_running"),
                    forwarding_enabled: req_bool(meta, "current_forwarding_enabled"),
                };
                let may_publish = ForwardingTransitionPolicy::may_publish(captured, current);
                json!({ "may_publish": may_publish })
            }
            "forwarding_generation_after_fail_safe" => {
                let next = ForwardingTransitionPolicy::generation_after_fail_safe_state_change(
                    req_u64(meta, "expected_generation"),
                    req_u64(meta, "current_generation"),
                );
                json!({ "next_generation": next })
            }
            "forwarding_fail_safe_authorization" => {
                let action = ForwardingFailSafeAuthorizationPolicy::action(
                    req_bool(meta, "is_stopping"),
                    req_bool(meta, "stop_generation_matches"),
                    req_bool(meta, "transition_generation_matches"),
                    req_bool(meta, "bypass_already_active"),
                    req_bool(meta, "full_bypass_authorized"),
                );
                json!({ "action": action.as_str() })
            }
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn http_probe_parse_fixture() {
    let vectors = load_vectors("captive-http-probe-parse.json");
    assert_eq!(vectors.len(), 28);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap_or("?");
        let meta = &vector["meta"];
        assert_eq!(req_str(meta, "op"), "http_probe_classify", "{name}");
        let exp = expected(vector);

        let transport_error_kind =
            TransportErrorKind::from_wire(req_str(meta, "transport_error_kind")).unwrap();
        let status_code = meta["status_code"].as_i64();
        let body = meta["body_b64"]
            .as_str()
            .map(|b64| decode_base64(b64).expect("valid fixture base64"));
        let evidence = classify_http_probe(transport_error_kind, status_code, body.as_deref());
        let rust_actual = json!({ "evidence": evidence.as_str() });

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn protocol_error_null_input() {
    call_abi_err(None, "null_input");
}

#[test]
fn protocol_error_invalid_utf8() {
    call_abi_err(
        Some(b"{\"op\":\"http_probe_classify\",\"x\":\"\xff\"}"),
        "invalid_utf8",
    );
    call_abi_err(Some(b"\xed\xa0\x80"), "invalid_utf8");
}

#[test]
fn protocol_error_payload_too_large() {
    let oversized = vec![b' '; MAX_META_BYTES + 1];
    call_abi_err(Some(&oversized), "payload_too_large");
}

#[test]
fn protocol_error_depth_exceeded() {
    let at_limit = format!(
        "{}{}",
        "[".repeat(MAX_META_DEPTH),
        "]".repeat(MAX_META_DEPTH)
    );
    // At limit parses as JSON array -> invalid_argument (not depth_exceeded).
    call_abi_err(Some(at_limit.as_bytes()), "invalid_argument");

    let over_limit = format!(
        "{}{}",
        "[".repeat(MAX_META_DEPTH + 1),
        "]".repeat(MAX_META_DEPTH + 1)
    );
    call_abi_err(Some(over_limit.as_bytes()), "depth_exceeded");

    // Brackets inside a string literal must not trip depth_exceeded.
    let brackets_in_string = format!(
        r#"{{"op":"unknown","s":"{}"}}"#,
        "[".repeat(MAX_META_DEPTH + 5)
    );
    call_abi_err(Some(brackets_in_string.as_bytes()), "unknown_op");
}

#[test]
fn protocol_error_invalid_json() {
    call_abi_err(Some(b""), "invalid_json");
    call_abi_err(Some(br#"{"op":"approval_grant",}"#), "invalid_json");
    call_abi_err(Some("\u{FEFF}{}".as_bytes()), "invalid_json");
}

#[test]
fn protocol_error_unknown_op() {
    call_abi_err(Some(br#"{"op":"no_such_op"}"#), "unknown_op");
    call_abi_err(Some(br#"{"op":""}"#), "unknown_op");
}

#[test]
fn protocol_error_invalid_argument() {
    // Non-object root or missing/non-string op.
    call_abi_err(Some(b"[]"), "invalid_argument");
    call_abi_err(Some(b"{}"), "invalid_argument");
    call_abi_err(Some(br#"{"op":123}"#), "invalid_argument");

    // Extra unknown key rejected.
    call_abi_err(
        Some(br#"{"op":"compatibility_mode_from_flags","full_bypass_active":false,"forwarding":false,"extra":1}"#),
        "invalid_argument",
    );

    // Missing required key rejected.
    call_abi_err(
        Some(br#"{"op":"compatibility_mode_from_flags","full_bypass_active":false}"#),
        "invalid_argument",
    );

    // Wrong JSON type rejected (boolean where integer expected, string where bool expected).
    call_abi_err(
        Some(br#"{"op":"polling_record_attempt_step","max_attempts":true,"attempts":0,"is_exhausted":false}"#),
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"compatibility_mode_from_flags","full_bypass_active":"false","forwarding":false}"#),
        "invalid_argument",
    );

    // Domain constraints: confirmations_required == 0, invalid base64, partial approval.
    call_abi_err(
        Some(br#"{"op":"connectivity_tracker_step","confirmations_required":0,"confirmed_outcome":null,"confirmed_portal_cleared":null,"candidate_outcome":null,"candidate_portal_cleared":null,"candidate_streak":0,"decision":"retry","outcome":null,"portal_cleared":null}"#),
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"http_probe_classify","transport_error_kind":"none","status_code":200,"body_b64":"not-valid-b64!"}"#),
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"decision_policy_mode","portal_suspected":true,"network_identity":"svc-A","approval_network_identity":"svc-A","approval_expires_at_epoch_secs":null,"now_epoch_secs":1000.0}"#),
        "invalid_argument",
    );
}
