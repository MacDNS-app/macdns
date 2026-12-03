# Captive portal ABI fixtures

These golden fixtures pin the policy behavior of `macdns-captive` (captive portal connectivity, polling, decision, forwarding-transition, and HTTP probe classification). In production, `macdns-agent` invokes `macdns-captive` directly in-process, while the App reaches `compatibility_mode_from_flags` through `dns_captive_eval_json`, the only op the export serves. Every other op below is fixture-only: it is compiled only into the crate's tests (`src/abi/test_ops.rs`) and the export answers `unknown_op`.

| File | Ops | Rust owner |
| --- | --- | --- |
| `captive-connectivity-decide.json` | `connectivity_decide`, `connectivity_needs_network_dns_probe`, `connectivity_tracker_sequence` | `macdns_captive::connectivity` |
| `captive-polling-phase.json` | `polling_phase_sequence` | `macdns_captive::polling` |
| `captive-decision-policy.json` | `compatibility_mode_from_flags`, `approval_grant`, `approval_authorizes`, `decision_policy_mode`, `decision_policy_continuation`, `approval_activation_applies_immediately`, `approval_activation_needs_constrained_forwarding` | `macdns_captive::decision` |
| `captive-forwarding-transition.json` | `compatibility_transition_action`, `forwarding_next_intent`, `forwarding_next_approval_restoration_intent`, `forwarding_is_current_intent`, `forwarding_may_publish`, `forwarding_generation_after_fail_safe`, `forwarding_fail_safe_authorization` | `macdns_captive::forwarding` |
| `captive-http-probe-parse.json` | `http_probe_classify` | `macdns_captive::http_parse` |

The Rust crate `macdns-captive` runs all five fixture files in `cargo test` (`src/abi/fixture_tests.rs`).

## Envelope

Every JSON op call uses the standard MacDNS C-ABI envelope at depth 4 or less:

- Success (the call reached an op): `{"ok": true, "data": {...}}`. Every policy outcome, rejection, or retry verdict is returned inside `data`. It never produces `"ok": false`.
- Protocol or argument error (malformed call): `{"ok": false, "error": {"code": "<error_code>", "message": "<reason>"}}`, reserved for null pointers, invalid UTF-8, oversized or too-deep JSON, invalid JSON, unknown op, or invalid argument.
- Every `meta` input and `data` output in this suite is flat (depth 1 inside `meta` and `data`, so the full envelope stays at depth 2, well within the depth <= 4 bound).
- Unsigned 64-bit generation counters (`u64`) travel as JSON integers up to `18446744073709551615` (`u64::MAX`). Wrapping arithmetic wraps `u64::MAX` to `0`.
- Timestamps travel as JSON numbers representing seconds since the Unix epoch (`f64`).

## Fixture format

Single-call vector:

```json
{
  "comment": ["..."],
  "baseline_source": "swift",
  "vectors": [
    {
      "name": "unique within the file",
      "note": "optional explanation",
      "meta": {"op": "<op_name>", "...": "..."},
      "baseline": {"...": "..."}
    }
  ]
}
```

Stateful sequence vector (used for `connectivity_tracker_sequence` and `polling_phase_sequence`):

```json
{
  "name": "unique within the file",
  "note": "optional explanation",
  "meta": {"op": "<sequence_op>", "...init fields...": "..."},
  "steps": [
    {
      "meta": {"op": "<step_op>", "...": "..."},
      "baseline": {"...": "..."}
    }
  ]
}
```

- `baseline` is the golden `data` object that `macdns-captive` must reproduce. `baseline_source` records where it was captured.
- `approved` is optional and present only if an approved Rust behavior intentionally diverges from `baseline`. No vector diverges.

## Ops

### `captive-connectivity-decide.json`

#### `connectivity_decide`

| | |
| --- | --- |
| `meta` | `http: "normal" \| "captive" \| "inconclusive" \| "error"`, `direct_doh: "not_run" \| "success" \| "failure"`, `network_dns: "not_run" \| "answered" \| "unanswered"`, `resolver: "unavailable" \| "available_warming_up" \| "available_ready"` |
| `data` | `decision: "candidate" \| "retry" \| "prepare_resolver"`, `outcome: "healthy" \| "captive" \| "compatibility_required" \| null`, `portal_cleared: bool \| null`, `status: "normal" \| "captive" \| "dns_intercepted" \| null` |
| Rust | `CaptiveConnectivityPolicy::decide` and `CaptiveConnectivityOutcome::status` (`connectivity.rs`, called from `detector.rs`) |

`outcome` and `status` are non-null only when `decision == "candidate"`. `portal_cleared` is non-null only when `outcome == "compatibility_required"`.

#### `connectivity_needs_network_dns_probe`

| | |
| --- | --- |
| `meta` | `http: "normal" \| "captive" \| "inconclusive" \| "error"`, `direct_doh: "not_run" \| "success" \| "failure"`, `resolver: "unavailable" \| "available_warming_up" \| "available_ready"` |
| `data` | `needs_probe: bool` |
| Rust | `CaptiveConnectivityPolicy::needs_network_dns_probe` (`connectivity.rs`, called from `detector.rs`) |

#### `connectivity_tracker_sequence`

Sequence-level `meta`: `confirmations_required: int` (`> 0`).

Step ops:

- `connectivity_tracker_consume`:
  - `meta`: `decision: "candidate" \| "retry" \| "prepare_resolver"`, `outcome: "healthy" \| "captive" \| "compatibility_required" \| null`, `portal_cleared: bool \| null`
  - `data`: `update: "pending" \| "confirmed" \| "retry" \| "prepare_resolver"`, `outcome: "healthy" \| "captive" \| "compatibility_required" \| null`, `portal_cleared: bool \| null`, `changed: bool \| null`, `confirmed_outcome: "healthy" \| "captive" \| "compatibility_required" \| null`, `confirmed_portal_cleared: bool \| null`
- `connectivity_tracker_reset_candidate`:
  - `meta`: none besides `op`
  - `data`: `confirmed_outcome`, `confirmed_portal_cleared`
- `connectivity_tracker_invalidate_network`:
  - `meta`: none besides `op`
  - `data`: `confirmed_outcome`, `confirmed_portal_cleared`

### `captive-polling-phase.json`

#### `polling_phase_sequence`

Sequence-level `meta`: `max_attempts: int`.

Step ops:

- `polling_confirm_captive`:
  - `meta`: `status_changed: bool`, `is_polling: bool`
  - `data`: `decision: "enter_intensive_polling" \| "continue_intensive_polling" \| "remain_in_health_check"`, `attempts: int`, `is_exhausted: bool`
- `polling_record_attempt`:
  - `meta`: none besides `op`
  - `data`: `allowed: bool`, `attempts: int`, `is_exhausted: bool`
- `polling_reset`:
  - `meta`: none besides `op`
  - `data`: `attempts: int`, `is_exhausted: bool`

### `captive-decision-policy.json`

#### `compatibility_mode_from_flags`

| | |
| --- | --- |
| `meta` | `full_bypass_active: bool`, `forwarding: bool` |
| `data` | `mode: "none" \| "scoped_forwarding" \| "approved_full_bypass"` |
| Rust | `CaptivePortalCompatibilityMode::from_flags` (`decision.rs`). The App calls it through `CaptivePortalCompatibilityMode.from(fullBypassActive:forwarding:)` in `Sources/Shared/CaptivePortalDecisionPolicy.swift` |

#### `approval_grant`

| | |
| --- | --- |
| `meta` | `network_identity: string`, `now_epoch_secs: number` |
| `data` | `network_identity: string`, `expires_at_epoch_secs: number`, `window_secs: number` |
| Rust | `CaptivePortalFullBypassApproval::grant` (`decision.rs`, `WINDOW_SECS = 900.0`, called from `captive_orch.rs`) |

#### `approval_authorizes`

| | |
| --- | --- |
| `meta` | `approval_network_identity: string`, `approval_expires_at_epoch_secs: number`, `network_identity: string \| null`, `now_epoch_secs: number` |
| `data` | `authorized: bool` |
| Rust | `CaptivePortalFullBypassApproval::authorizes` (`decision.rs`, `now < expires_at`, strict less-than) |

#### `decision_policy_mode`

| | |
| --- | --- |
| `meta` | `portal_suspected: bool`, `network_identity: string \| null`, `approval_network_identity: string \| null`, `approval_expires_at_epoch_secs: number \| null`, `now_epoch_secs: number` |
| `data` | `mode: "none" \| "scoped_forwarding" \| "approved_full_bypass"` |
| Rust | `CaptivePortalDecisionPolicy::mode` (`decision.rs`, called from `captive_orch.rs`) |

#### `decision_policy_continuation`

| | |
| --- | --- |
| `meta` | `full_bypass_active: bool`, `network_identity: string \| null`, `approval_network_identity: string \| null`, `approval_expires_at_epoch_secs: number \| null`, `now_epoch_secs: number` |
| `data` | `continuation: "none" \| "keep_bypass" \| "drop_approval" \| "revoke_bypass"` |
| Rust | `CaptivePortalDecisionPolicy::continuation` (`decision.rs`, called from `captive_orch.rs`) |

#### `approval_activation_applies_immediately`

| | |
| --- | --- |
| `meta` | `detector_status: "unknown" \| "normal" \| "captive" \| "dns_intercepted"`, `full_bypass_active: bool` |
| `data` | `applies_immediately: bool` |
| Rust | `CaptiveApprovalActivationPolicy::applies_immediately` (`decision.rs`, called from `captive_orch.rs`) |

#### `approval_activation_needs_constrained_forwarding`

| | |
| --- | --- |
| `meta` | `detector_status: "unknown" \| "normal" \| "captive" \| "dns_intercepted"` |
| `data` | `needs_constrained_forwarding: bool` |
| Rust | `CaptiveApprovalActivationPolicy::needs_constrained_forwarding` (`decision.rs`, called from `captive_orch.rs`) |

### `captive-forwarding-transition.json`

#### `compatibility_transition_action`

| | |
| --- | --- |
| `meta` | `forwarding_enabled: bool`, `full_bypass_active: bool`, `portal_cleared: bool` |
| `data` | `action: "keep_scoped_forwarding" \| "keep_approved_bypass" \| "restore_scoped_forwarding_from_bypass" \| "establish_scoped_forwarding"` |
| Rust | `CompatibilityTransitionPolicy::action` (`forwarding.rs`, called from `captive_orch.rs`) |

#### `forwarding_next_intent`

| | |
| --- | --- |
| `meta` | `current_stop_generation: u64`, `current_transition_generation: u64`, `current_lifecycle_generation: u64`, `callback_lifecycle_generation: u64`, `accepting_callbacks: bool`, `is_stopping: bool`, `resolver_running: bool`, `captive_bypass_enabled: bool` |
| `data` | `accepted: bool`, `stop_generation: u64 \| null`, `transition_generation: u64 \| null` |
| Rust | `ForwardingTransitionPolicy::next_intent` (`forwarding.rs`, called from `captive_orch.rs`) |

#### `forwarding_next_approval_restoration_intent`

| | |
| --- | --- |
| `meta` | `current_stop_generation: u64`, `current_transition_generation: u64`, `current_lifecycle_generation: u64`, `expected_lifecycle_generation: u64`, `is_stopping: bool`, `resolver_running: bool`, `captive_bypass_enabled: bool` |
| `data` | `accepted: bool`, `stop_generation: u64 \| null`, `transition_generation: u64 \| null` |
| Rust | `ForwardingTransitionPolicy::next_approval_restoration_intent` (`forwarding.rs`, called from `captive_orch.rs`) |

#### `forwarding_is_current_intent`

| | |
| --- | --- |
| `meta` | `intent_stop_generation: u64`, `intent_transition_generation: u64`, `current_stop_generation: u64`, `current_transition_generation: u64`, `is_stopping: bool`, `resolver_running: bool`, `captive_bypass_enabled: bool` |
| `data` | `is_current: bool` |
| Rust | `ForwardingTransitionPolicy::is_current_intent` (`forwarding.rs`, called from `captive_orch.rs`) |

#### `forwarding_may_publish`

| | |
| --- | --- |
| `meta` | `captured_stop_generation: u64`, `captured_transition_generation: u64`, `captured_resolver_running: bool`, `captured_forwarding_enabled: bool`, `current_stop_generation: u64`, `current_transition_generation: u64`, `current_resolver_running: bool`, `current_forwarding_enabled: bool` |
| `data` | `may_publish: bool` |
| Rust | `ForwardingTransitionPolicy::may_publish` (`forwarding.rs`, called from `captive_orch.rs`) |

#### `forwarding_generation_after_fail_safe`

| | |
| --- | --- |
| `meta` | `expected_generation: u64`, `current_generation: u64` |
| `data` | `next_generation: u64` |
| Rust | `ForwardingTransitionPolicy::generation_after_fail_safe_state_change` (`forwarding.rs`) |

#### `forwarding_fail_safe_authorization`

| | |
| --- | --- |
| `meta` | `is_stopping: bool`, `stop_generation_matches: bool`, `transition_generation_matches: bool`, `bypass_already_active: bool`, `full_bypass_authorized: bool` |
| `data` | `action: "discard" \| "claim_full_bypass" \| "keep_protection_closed"` |
| Rust | `ForwardingFailSafeAuthorizationPolicy::action` (`forwarding.rs`, called from `captive_orch.rs`) |

### `captive-http-probe-parse.json`

#### `http_probe_classify`

| | |
| --- | --- |
| `meta` | `transport_error_kind: "none" \| "too_many_redirects" \| "other"`, `status_code: int \| null`, `body_b64: string \| null` |
| `data` | `evidence: "normal" \| "captive" \| "inconclusive" \| "error"` |
| Rust | `classify_http_probe` (`http_parse.rs`, called from `http_probe.rs`, `EXPECTED_SUCCESS_MARKER = "<TITLE>Success</TITLE>"`) |

Classification precedence:

1. `transport_error_kind == "too_many_redirects"` -> `"captive"`.
2. `transport_error_kind == "other"` -> `"error"`.
3. `status_code == null` (no HTTP response) -> `"error"`.
4. `status_code` in `300...399` -> `"captive"`.
5. `status_code != 200` -> `"inconclusive"`.
6. `body_b64 == null` or decoded bytes are not valid UTF-8 -> `"inconclusive"`.
7. Decoded UTF-8 string contains `"<TITLE>Success</TITLE>"` (case-sensitive) -> `"normal"`; otherwise (including empty string `""`) -> `"captive"`.
