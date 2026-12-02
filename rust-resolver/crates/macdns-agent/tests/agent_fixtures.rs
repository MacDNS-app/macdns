// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Golden fixture parity suite for `macdns-agent`.
//!
//! Runs 100% of all 196 vectors across the 5 JSON fixtures in
//! `Tests/Fixtures/agent-abi/` through BOTH `macdns_agent::abi::eval_json`
//! and the idiomatic Rust APIs, plus protocol error and envelope depth checks.

use macdns_agent::abi::{self, MAX_ENVELOPE_DEPTH, MAX_META_BYTES, MAX_META_DEPTH};
use macdns_agent::blocklist_ops::{
    admitted_session, changed_categories, has_same_configuration_ignoring_last_updated,
    needs_refresh_when_running, BlocklistSettings, CategoryConfig,
};
use macdns_agent::policies::{
    can_restore_after_license_check, captive_status_wire_string, concurrent_stop_sequencer,
    generations_match, history_settings_outcome, incomplete_rollback_recovery,
    license_status_change_action, network_config_change_orchestrator, provider_knob_differs,
    proxy_readiness_captive_bypass_actions, proxy_readiness_start_actions,
    proxy_readiness_stop_actions, resolver_options_from_config, should_reconcile_running_resolver,
    HistorySettingsOutcome, ProxyReadinessAction,
};
use macdns_agent::traits::{
    AgentRuntimeStateSnapshot, ResolverLifecycleState, ResolverStatsSnapshot,
};
use macdns_agent::update_checker::{
    parse_appcast_version, UpdateInfo, CHECK_INTERVAL_SECS, INITIAL_RETRY_DELAYS,
};
use macdns_captive::connectivity::CaptivePortalStatus;
use macdns_config::base64;
use macdns_config::json_codec;
use serde_json::{json, Value};
use std::cell::RefCell;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/agent-abi"
);

fn load_vectors(filename: &str) -> Vec<Value> {
    let path = format!("{FIXTURES}/{filename}");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let fixture: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(fixture["baseline_source"], json!("swift"), "{path}");
    let vectors = fixture["vectors"]
        .as_array()
        .unwrap_or_else(|| panic!("{path}: vectors must be an array"))
        .clone();
    assert!(!vectors.is_empty(), "{path} has no vectors");
    vectors
}

fn expected(vector: &Value) -> &Value {
    vector.get("approved").unwrap_or(&vector["baseline"])
}

fn value_depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(value, 0usize)];
    while let Some((node, d)) = stack.pop() {
        match node {
            Value::Array(items) => {
                deepest = deepest.max(d + 1);
                stack.extend(items.iter().map(|c| (c, d + 1)));
            }
            Value::Object(map) => {
                deepest = deepest.max(d + 1);
                stack.extend(map.values().map(|c| (c, d + 1)));
            }
            _ => {}
        }
    }
    deepest
}

fn call_abi_ok(meta: &Value) -> Value {
    let encoded = meta.to_string();
    let raw = abi::eval_json(encoded.as_bytes(), None, None);
    let envelope: Value = serde_json::from_str(&raw).expect("ABI response must be valid JSON");
    assert_eq!(envelope["ok"], json!(true), "expected ok envelope: {raw}");
    assert_eq!(
        envelope.as_object().map(|o| o.len()),
        Some(2),
        "ok envelope must have 2 keys: {raw}"
    );
    assert!(
        value_depth(&envelope) <= MAX_ENVELOPE_DEPTH,
        "response envelope depth exceeded {MAX_ENVELOPE_DEPTH}: {raw}"
    );
    envelope["data"].clone()
}

fn call_abi_err(meta: Option<&[u8]>, doc1: Option<&[u8]>, doc2: Option<&[u8]>, code: &str) {
    let raw = abi::eval_json_opt(meta, doc1, doc2);
    let envelope: Value = serde_json::from_str(&raw).expect("ABI error response must be JSON");
    assert_eq!(
        envelope["ok"],
        json!(false),
        "expected error envelope: {raw}"
    );
    assert_eq!(envelope.as_object().map(|o| o.len()), Some(2), "{raw}");
    assert_eq!(
        envelope["error"]["code"],
        json!(code),
        "unexpected error code: {raw}"
    );
    assert!(
        envelope["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "error message must be non-empty: {raw}"
    );
}

#[test]
fn total_vector_count_across_all_five_fixtures_is_196() {
    let counts = [
        ("agent-lifecycle-policies.json", 60),
        ("agent-update-checker.json", 45),
        ("agent-save-config-matrix.json", 37),
        ("agent-blocklist-transaction.json", 33),
        ("agent-runtime-state-snapshot.json", 21),
    ];
    let mut total = 0;
    for (file, expected_count) in counts {
        let vectors = load_vectors(file);
        assert_eq!(vectors.len(), expected_count, "{file}");
        total += vectors.len();
    }
    assert_eq!(total, 196);
}

#[test]
fn agent_lifecycle_policies_fixture_100_percent() {
    let vectors = load_vectors("agent-lifecycle-policies.json");
    assert_eq!(vectors.len(), 60);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let meta = &vector["meta"];
        let exp = expected(vector);
        let op = meta["op"].as_str().unwrap();

        let rust_actual = match op {
            "lifecycle_should_reconcile_running_resolver" => json!({
                "should_reconcile": should_reconcile_running_resolver(
                    meta["resolver_running"].as_bool().unwrap(),
                    meta["accepting_callbacks"].as_bool().unwrap(),
                )
            }),
            "lifecycle_generations_match" => json!({
                "matches": generations_match(
                    meta["lifecycle_generation"].as_u64().unwrap(),
                    meta["stop_generation"].as_u64().unwrap(),
                    meta["expected_lifecycle_generation"].as_u64().unwrap(),
                    meta["expected_stop_generation"].as_u64().unwrap(),
                )
            }),
            "lifecycle_can_restore_after_license_check" => json!({
                "can_restore": can_restore_after_license_check(
                    meta["is_enabled_after_license_check"].as_bool().unwrap(),
                    meta["current_lifecycle_generation"].as_u64().unwrap(),
                    meta["current_stop_generation"].as_u64().unwrap(),
                    meta["captured_lifecycle_generation"].as_u64().unwrap(),
                    meta["captured_stop_generation"].as_u64().unwrap(),
                    meta["transition_in_progress"].as_bool().unwrap(),
                )
            }),
            "license_status_change_action" => json!({
                "action": license_status_change_action(
                    meta["allowed"].as_bool().unwrap(),
                    meta["is_restoring_services"].as_bool().unwrap(),
                    meta["resolver_running"].as_bool().unwrap(),
                ).as_str()
            }),
            "proxy_readiness_actions" => {
                let actions = match meta["event"].as_str().unwrap() {
                    "start" => {
                        proxy_readiness_start_actions(meta["keep_proxy_bypass"].as_bool().unwrap())
                    }
                    "stop" => proxy_readiness_stop_actions(),
                    "captive_portal_bypass" => proxy_readiness_captive_bypass_actions(),
                    other => panic!("unexpected event {other}"),
                };
                let wire: Vec<&str> = actions
                    .into_iter()
                    .map(ProxyReadinessAction::as_str)
                    .collect();
                json!({ "actions": wire })
            }
            "incomplete_rollback_recovery" => {
                let steps: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
                let stop_ok = meta["stop_succeeds"].as_bool().unwrap();
                let force_ok = meta["forced_stop_succeeds"].as_bool().unwrap();
                let outcome = incomplete_rollback_recovery(
                    meta["fully_restored"].as_bool().unwrap(),
                    || {
                        steps.borrow_mut().push("stop_services");
                        stop_ok
                    },
                    || {
                        steps.borrow_mut().push("force_stop_services");
                        force_ok
                    },
                    || steps.borrow_mut().push("fail_closed_bypass"),
                );
                json!({ "outcome": outcome.as_str(), "steps": steps.into_inner() })
            }
            "concurrent_stop_sequencer" => {
                let mut remaining = meta["in_flight_rounds"].as_u64().unwrap() as usize;
                let wait_results: Vec<bool> = meta["wait_results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_bool().unwrap())
                    .collect();
                let stopped_after = meta["resolver_stopped_after"].as_bool().unwrap();
                let mut enqueue_calls = 0usize;
                let mut wait_calls = 0usize;
                let stopped = concurrent_stop_sequencer(
                    || {
                        enqueue_calls += 1;
                        if remaining == 0 {
                            return None;
                        }
                        remaining -= 1;
                        Some(enqueue_calls)
                    },
                    |_| {
                        let i = wait_calls;
                        wait_calls += 1;
                        wait_results.get(i).copied().unwrap_or(false)
                    },
                    || stopped_after,
                );
                json!({
                    "stopped": stopped,
                    "enqueue_calls": enqueue_calls,
                    "wait_calls": wait_calls,
                })
            }
            "network_config_change_orchestrator" => {
                let is_cur: Vec<bool> = meta["is_current_results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_bool().unwrap())
                    .collect();
                let forwarding = meta["forwarding_active"].as_bool().unwrap();
                let connected = meta["is_connected"].as_bool().unwrap();
                let steps: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
                let mut calls = 0usize;
                network_config_change_orchestrator(
                    || {
                        let i = calls;
                        calls += 1;
                        is_cur.get(i).copied().unwrap_or(false)
                    },
                    || steps.borrow_mut().push("invalidate_detector"),
                    || steps.borrow_mut().push("publish_ephemeral_routes"),
                    || steps.borrow_mut().push("rebuild_network_infrastructure"),
                    || steps.borrow_mut().push("publish_network_profile"),
                    || {
                        steps.borrow_mut().push("check_forwarding_active");
                        forwarding
                    },
                    || steps.borrow_mut().push("refresh_forwarding_targets"),
                    connected,
                    || steps.borrow_mut().push("recheck_connectivity"),
                );
                json!({ "steps": steps.into_inner(), "is_current_calls": calls })
            }
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn agent_update_checker_fixture_100_percent() {
    let vectors = load_vectors("agent-update-checker.json");
    assert_eq!(vectors.len(), 45);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let meta = &vector["meta"];
        let exp = expected(vector);
        let op = meta["op"].as_str().unwrap();

        let rust_actual = match op {
            "update_info_compare" => {
                let info = UpdateInfo::new(
                    meta["current_version"].as_str().unwrap(),
                    meta["latest_version"].as_str().unwrap(),
                );
                json!({ "is_update_available": info.is_update_available })
            }
            "appcast_parse_version" => {
                let bytes = base64::decode(meta["xml_b64"].as_str().unwrap()).unwrap();
                json!({ "version": parse_appcast_version(&bytes) })
            }
            "update_retry_schedule" => json!({
                "initial_retry_delays_secs": INITIAL_RETRY_DELAYS.map(|v| v as u64),
                "check_interval_secs": CHECK_INTERVAL_SECS as u64,
            }),
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn agent_save_config_matrix_fixture_100_percent() {
    let vectors = load_vectors("agent-save-config-matrix.json");
    assert_eq!(vectors.len(), 37);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let meta = &vector["meta"];
        let exp = expected(vector);
        let op = meta["op"].as_str().unwrap();

        let raw_meta = json_codec::parse(&meta.to_string(), MAX_META_DEPTH).unwrap();
        let raw_obj = raw_meta.as_object().unwrap();

        let rust_actual = match op {
            "resolver_options_from_config" => {
                let cfg = raw_obj.get("config").unwrap().as_object().unwrap();
                let opts = resolver_options_from_config(cfg);
                json!({
                    "dnssec": opts.dnssec,
                    "log_queries": opts.log_queries,
                    "log_replies": opts.log_replies,
                    "prefetch": opts.prefetch,
                    "serve_expired": opts.serve_expired,
                    "doh_providers": opts.doh_providers,
                    "doh_dispatch_mode": opts.doh_dispatch_mode,
                    "dns_answer_refinement_enabled": opts.dns_answer_refinement_enabled,
                })
            }
            "provider_knob_differs" => {
                let old = raw_obj.get("old").unwrap().as_object().unwrap();
                let new = raw_obj.get("new").unwrap().as_object().unwrap();
                json!({ "differs": provider_knob_differs(old, new) })
            }
            "history_settings_outcome" => {
                let old = raw_obj.get("old").unwrap().as_object().unwrap();
                let new = raw_obj.get("new").unwrap().as_object().unwrap();
                match history_settings_outcome(old, new) {
                    HistorySettingsOutcome::Unchanged => json!({
                        "outcome": "unchanged",
                        "enabled": null,
                        "retention_days": null,
                        "popular_count": null,
                        "popular_days": null,
                        "reason": null,
                    }),
                    HistorySettingsOutcome::Apply(s) => json!({
                        "outcome": "apply",
                        "enabled": s.enabled,
                        "retention_days": s.retention_days,
                        "popular_count": s.popular_count,
                        "popular_days": s.popular_days,
                        "reason": null,
                    }),
                    HistorySettingsOutcome::Rejected { reason } => json!({
                        "outcome": "rejected",
                        "enabled": null,
                        "retention_days": null,
                        "popular_count": null,
                        "popular_days": null,
                        "reason": reason,
                    }),
                    HistorySettingsOutcome::Unavailable { reason } => json!({
                        "outcome": "unavailable",
                        "enabled": null,
                        "retention_days": null,
                        "popular_count": null,
                        "popular_days": null,
                        "reason": reason,
                    }),
                }
            }
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn agent_blocklist_transaction_fixture_100_percent() {
    let vectors = load_vectors("agent-blocklist-transaction.json");
    assert_eq!(vectors.len(), 33);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let meta = &vector["meta"];
        let exp = expected(vector);
        let op = meta["op"].as_str().unwrap();

        let rust_actual = match op {
            "blocklist_admitted_session" => {
                let s1 =
                    ResolverLifecycleState::from_wire(meta["state1"].as_str().unwrap()).unwrap();
                let g1 = meta["gen1"].as_u64().unwrap();
                let s2 =
                    ResolverLifecycleState::from_wire(meta["state2"].as_str().unwrap()).unwrap();
                let g2 = meta["gen2"].as_u64().unwrap();
                json!({ "admitted_session": admitted_session(s1, g1, s2, g2) })
            }
            "blocklist_changed_categories" => {
                let make = |enabled: bool, map: &serde_json::Map<String, Value>| {
                    let mut pairs: Vec<(&str, &str)> = map
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str().unwrap()))
                        .collect();
                    pairs.sort_by_key(|(k, _)| *k);
                    BlocklistSettings {
                        enabled,
                        categories: pairs
                            .into_iter()
                            .map(|(id, lvl)| CategoryConfig::new(id, id, lvl))
                            .collect(),
                        db_base_path: String::new(),
                        last_updated: None,
                    }
                };
                let old = make(
                    meta["old_enabled"].as_bool().unwrap(),
                    meta["old_levels"].as_object().unwrap(),
                );
                let new = make(
                    meta["new_enabled"].as_bool().unwrap(),
                    meta["new_levels"].as_object().unwrap(),
                );
                let changed: Vec<&str> = changed_categories(&old, &new)
                    .into_iter()
                    .map(|c| c.identifier())
                    .collect();
                json!({
                    "changed_categories": changed,
                    "needs_refresh_when_running": needs_refresh_when_running(&old, &new),
                })
            }
            "blocklist_same_configuration_ignoring_last_updated" => {
                let parse_cats = |arr: &Value| -> Vec<CategoryConfig> {
                    arr.as_array()
                        .unwrap()
                        .iter()
                        .map(|c| CategoryConfig {
                            name: c["name"].as_str().unwrap().to_owned(),
                            identifier: c["identifier"].as_str().unwrap().to_owned(),
                            level: c["level"].as_str().unwrap().to_owned(),
                            action: c["action"].as_str().unwrap().to_owned(),
                            enabled: c["enabled"].as_bool().unwrap(),
                        })
                        .collect()
                };
                let lhs = BlocklistSettings {
                    enabled: meta["lhs_enabled"].as_bool().unwrap(),
                    db_base_path: meta["lhs_db_base_path"].as_str().unwrap().to_owned(),
                    last_updated: meta["lhs_last_updated_ref_secs"].as_f64(),
                    categories: parse_cats(&meta["lhs_categories"]),
                };
                let rhs = BlocklistSettings {
                    enabled: meta["rhs_enabled"].as_bool().unwrap(),
                    db_base_path: meta["rhs_db_base_path"].as_str().unwrap().to_owned(),
                    last_updated: meta["rhs_last_updated_ref_secs"].as_f64(),
                    categories: parse_cats(&meta["rhs_categories"]),
                };
                json!({
                    "same_configuration": has_same_configuration_ignoring_last_updated(&lhs, &rhs)
                })
            }
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn agent_runtime_state_snapshot_fixture_100_percent() {
    let vectors = load_vectors("agent-runtime-state-snapshot.json");
    assert_eq!(vectors.len(), 21);

    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        let meta = &vector["meta"];
        let exp = expected(vector);
        let op = meta["op"].as_str().unwrap();

        let rust_actual = match op {
            "runtime_state_snapshot_wire_roundtrip" => {
                let stats = meta["resolver_stats"]
                    .as_object()
                    .map(|s| ResolverStatsSnapshot {
                        queries_total: s["queries_total"].as_u64().unwrap(),
                        cache_hits: s["cache_hits"].as_u64().unwrap(),
                        cache_misses: s["cache_misses"].as_u64().unwrap(),
                        blocked: s["blocked"].as_u64().unwrap(),
                        servfail: s["servfail"].as_u64().unwrap(),
                        prefetch_refills: s["prefetch_refills"].as_u64().unwrap(),
                        stale_served: s["stale_served"].as_u64().unwrap(),
                        rebinding_filtered: s["rebinding_filtered"].as_u64().unwrap(),
                        below_nxdomain_hits: s["below_nxdomain_hits"].as_u64().unwrap(),
                        udp_overload_drops: s["udp_overload_drops"].as_u64().unwrap(),
                        tcp_overload_drops: s["tcp_overload_drops"].as_u64().unwrap(),
                    });
                let snapshot = AgentRuntimeStateSnapshot {
                    services_running: meta["services_running"].as_bool().unwrap(),
                    captive_portal_detected: meta["captive_portal_detected"].as_bool().unwrap(),
                    forwarding: meta["forwarding"].as_bool().unwrap(),
                    lifecycle_generation: meta["lifecycle_generation"].as_u64().unwrap(),
                    transition_in_progress: meta["transition_in_progress"].as_bool().unwrap(),
                    proxy_interception_state: meta["proxy_interception_state"]
                        .as_str()
                        .map(str::to_owned),
                    proxy_interception_reason: meta["proxy_interception_reason"]
                        .as_str()
                        .map(str::to_owned),
                    proxy_provider_version: meta["proxy_provider_version"]
                        .as_str()
                        .map(str::to_owned),
                    proxy_control_unreachable: meta["proxy_control_unreachable"].as_bool(),
                    resolver_stats: stats,
                };
                let wire = snapshot.to_wire_json().unwrap();
                let round_tripped = AgentRuntimeStateSnapshot::from_wire_json(&wire).unwrap();
                assert_eq!(round_tripped, snapshot, "roundtrip {name}");
                json!({ "wire_json": wire })
            }
            "captive_status_wire_string" => {
                let status =
                    CaptivePortalStatus::from_wire(meta["detector_status"].as_str().unwrap())
                        .unwrap();
                let wire = captive_status_wire_string(
                    status,
                    meta["full_bypass_active"].as_bool().unwrap(),
                    meta["forwarding"].as_bool().unwrap(),
                );
                json!({ "wire_string": wire })
            }
            other => panic!("unexpected op {other} in {name}"),
        };

        assert_eq!(&rust_actual, exp, "rust {name}");
        assert_eq!(&call_abi_ok(meta), exp, "abi {name}");
    }
}

#[test]
fn protocol_error_handling() {
    // Null input
    call_abi_err(None, None, None, "null_input");

    // Invalid UTF-8
    call_abi_err(
        Some(b"{\"op\":\"update_retry_schedule\",\"x\":\"\xff\"}"),
        None,
        None,
        "invalid_utf8",
    );

    // Raw NUL byte
    call_abi_err(
        Some(b"{\"op\":\"update_retry_schedule\"}\0"),
        None,
        None,
        "invalid_argument",
    );

    // Oversized meta
    let oversized = vec![b' '; MAX_META_BYTES + 1];
    call_abi_err(Some(&oversized), None, None, "payload_too_large");

    // Depth exceeded
    let too_deep = format!(
        r#"{{"op":"update_retry_schedule","d":{}{}}}"#,
        "[".repeat(MAX_META_DEPTH),
        "]".repeat(MAX_META_DEPTH)
    );
    call_abi_err(Some(too_deep.as_bytes()), None, None, "depth_exceeded");

    // Invalid JSON
    call_abi_err(Some(b""), None, None, "invalid_json");
    call_abi_err(
        Some(br#"{"op":"update_retry_schedule",}"#),
        None,
        None,
        "invalid_json",
    );

    // Unknown op
    call_abi_err(Some(br#"{"op":"no_such_op"}"#), None, None, "unknown_op");

    // Invalid arguments
    call_abi_err(Some(b"[]"), None, None, "invalid_argument");
    call_abi_err(Some(b"{}"), None, None, "invalid_argument");
    call_abi_err(
        Some(br#"{"op":"update_retry_schedule","extra":1}"#),
        None,
        None,
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"proxy_readiness_actions","event":"start","keep_proxy_bypass":null}"#),
        None,
        None,
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"proxy_readiness_actions","event":"stop","keep_proxy_bypass":true}"#),
        None,
        None,
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"appcast_parse_version","xml_b64":"not-valid-base64!"}"#),
        None,
        None,
        "invalid_argument",
    );

    // Unexpected doc1 / doc2 slots
    call_abi_err(
        Some(br#"{"op":"update_retry_schedule"}"#),
        Some(b"{}"),
        None,
        "invalid_argument",
    );
    call_abi_err(
        Some(br#"{"op":"update_retry_schedule"}"#),
        None,
        Some(b"{}"),
        "invalid_argument",
    );
}
