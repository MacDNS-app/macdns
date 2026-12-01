# Captive portal ABI fixtures

These fixtures pin the C-ABI for the captive portal, connectivity, decision, and forwarding-transition policies in Wave 2 (Slice 2.0). They are the contract between today's Swift implementation, the Rust port, and the Swift facade that will call the port.

| File | Ops | Rust owner |
| --- | --- | --- |
| `captive-connectivity-decide.json` | `connectivity_decide`, `connectivity_needs_network_dns_probe`, `connectivity_tracker_sequence` | `macdns_captive::connectivity` |
| `captive-polling-phase.json` | `polling_phase_sequence` | `macdns_captive::polling` |
| `captive-decision-policy.json` | `compatibility_mode_from_flags`, `approval_grant`, `approval_authorizes`, `decision_policy_mode`, `decision_policy_continuation`, `approval_activation_applies_immediately`, `approval_activation_needs_constrained_forwarding` | `macdns_captive::decision` (Swift facade: `CaptivePortalDecisionPolicy`) |
| `captive-forwarding-transition.json` | `compatibility_transition_action`, `forwarding_next_intent`, `forwarding_next_approval_restoration_intent`, `forwarding_is_current_intent`, `forwarding_may_publish`, `forwarding_generation_after_fail_safe`, `forwarding_fail_safe_authorization` | `macdns_captive::forwarding` (Swift facade: `ForwardingTransitionPolicy`) |
| `captive-http-probe-parse.json` | `http_probe_classify` | `macdns_captive::http_parse` |

The Rust crate `macdns-captive` runs all five fixture files in `cargo test` (`tests/captive_fixtures.rs`). `CaptiveABICharacterizationTests` verifies the live Swift facades (`captive-decision-policy.json` and `captive-forwarding-transition.json`).

## Envelope

Every JSON op call uses the standard MacDNS C-ABI envelope at depth 4 or less:

- Success (the call reached an op): `{"ok": true, "data": {...}}`. Every policy outcome, rejection, or retry verdict is returned inside `data`. It never produces `"ok": false`.
- Protocol or argument error (malformed call): `{"ok": false, "error": {"code": "<error_code>", "message": "<reason>"}}`, reserved for null pointers, invalid UTF-8, oversized or too-deep JSON, invalid JSON, unknown op, or invalid argument.
- Every `meta` input and `data` output in this suite is flat (depth 1 inside `meta` and `data`, so the full envelope stays at depth 2, well within the depth <= 4 bound).
- Unsigned 64-bit generation counters (`u64`) travel as JSON integers up to `18446744073709551615` (`UInt64.max`). Wrapping arithmetic (`&+ 1`) wraps `UInt64.max` to `0`.
- Timestamps travel as JSON numbers representing seconds since the Unix epoch (`TimeInterval` / `f64`).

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

- `baseline` is the `data` object produced by today's Swift implementation (Gate 2A).
- `approved` is optional and present only if a future approved Rust behavior intentionally diverges from `baseline`. None of the Gate 2A vectors diverge.

## Ops

### `captive-connectivity-decide.json`

#### `connectivity_decide`

| | |
| --- | --- |
| `meta` | `http: "normal" \| "captive" \| "inconclusive" \| "error"`, `direct_doh: "not_run" \| "success" \| "failure"`, `network_dns: "not_run" \| "answered" \| "unanswered"`, `resolver: "unavailable" \| "available_warming_up" \| "available_ready"` |
| `data` | `decision: "candidate" \| "retry" \| "prepare_resolver"`, `outcome: "healthy" \| "captive" \| "compatibility_required" \| null`, `portal_cleared: bool \| null`, `status: "normal" \| "captive" \| "dns_intercepted" \| null` |
| Swift | `CaptiveConnectivityPolicy.decide(http:directDoH:networkDNS:resolver:)` and `CaptiveConnectivityOutcome.status` |

`outcome` and `status` are non-null only when `decision == "candidate"`. `portal_cleared` is non-null only when `outcome == "compatibility_required"`.

#### `connectivity_needs_network_dns_probe`

| | |
| --- | --- |
| `meta` | `http: "normal" \| "captive" \| "inconclusive" \| "error"`, `direct_doh: "not_run" \| "success" \| "failure"`, `resolver: "unavailable" \| "available_warming_up" \| "available_ready"` |
| `data` | `needs_probe: bool` |
| Swift | `CaptiveConnectivityPolicy.needsNetworkDNSProbe(http:directDoH:resolver:)` |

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
| Swift | `CaptivePortalCompatibilityMode.from(fullBypassActive:forwarding:)` |

#### `approval_grant`

| | |
| --- | --- |
| `meta` | `network_identity: string`, `now_epoch_secs: number` |
| `data` | `network_identity: string`, `expires_at_epoch_secs: number`, `window_secs: number` |
| Swift | `CaptivePortalFullBypassApproval.grant(networkIdentity:at:)` (`window = 900.0`) |

#### `approval_authorizes`

| | |
| --- | --- |
| `meta` | `approval_network_identity: string`, `approval_expires_at_epoch_secs: number`, `network_identity: string \| null`, `now_epoch_secs: number` |
| `data` | `authorized: bool` |
| Swift | `CaptivePortalFullBypassApproval.authorizes(networkIdentity:at:)` (`now < expiresAt`, strict less-than) |

#### `decision_policy_mode`

| | |
| --- | --- |
| `meta` | `portal_suspected: bool`, `network_identity: string \| null`, `approval_network_identity: string \| null`, `approval_expires_at_epoch_secs: number \| null`, `now_epoch_secs: number` |
| `data` | `mode: "none" \| "scoped_forwarding" \| "approved_full_bypass"` |
| Swift | `CaptivePortalDecisionPolicy(portalSuspected:networkIdentity:approval:now:).mode` |

#### `decision_policy_continuation`

| | |
| --- | --- |
| `meta` | `full_bypass_active: bool`, `network_identity: string \| null`, `approval_network_identity: string \| null`, `approval_expires_at_epoch_secs: number \| null`, `now_epoch_secs: number` |
| `data` | `continuation: "none" \| "keep_bypass" \| "drop_approval" \| "revoke_bypass"` |
| Swift | `CaptivePortalDecisionPolicy.continuation(fullBypassActive:networkIdentity:approval:now:)` |

#### `approval_activation_applies_immediately`

| | |
| --- | --- |
| `meta` | `detector_status: "unknown" \| "normal" \| "captive" \| "dns_intercepted"`, `full_bypass_active: bool` |
| `data` | `applies_immediately: bool` |
| Swift | `CaptiveApprovalActivationPolicy.appliesImmediately(detectorStatus:fullBypassActive:)` |

#### `approval_activation_needs_constrained_forwarding`

| | |
| --- | --- |
| `meta` | `detector_status: "unknown" \| "normal" \| "captive" \| "dns_intercepted"` |
| `data` | `needs_constrained_forwarding: bool` |
| Swift | `CaptiveApprovalActivationPolicy.needsConstrainedForwarding(_:)` |

### `captive-forwarding-transition.json`

#### `compatibility_transition_action`

| | |
| --- | --- |
| `meta` | `forwarding_enabled: bool`, `full_bypass_active: bool`, `portal_cleared: bool` |
| `data` | `action: "keep_scoped_forwarding" \| "keep_approved_bypass" \| "restore_scoped_forwarding_from_bypass" \| "establish_scoped_forwarding"` |
| Swift | `CompatibilityTransitionPolicy.action(forwardingEnabled:fullBypassActive:portalCleared:)` |

#### `forwarding_next_intent`

| | |
| --- | --- |
| `meta` | `current_stop_generation: u64`, `current_transition_generation: u64`, `current_lifecycle_generation: u64`, `callback_lifecycle_generation: u64`, `accepting_callbacks: bool`, `is_stopping: bool`, `resolver_running: bool`, `captive_bypass_enabled: bool` |
| `data` | `accepted: bool`, `stop_generation: u64 \| null`, `transition_generation: u64 \| null` |
| Swift | `ForwardingTransitionPolicy.nextIntent(...)` |

#### `forwarding_next_approval_restoration_intent`

| | |
| --- | --- |
| `meta` | `current_stop_generation: u64`, `current_transition_generation: u64`, `current_lifecycle_generation: u64`, `expected_lifecycle_generation: u64`, `is_stopping: bool`, `resolver_running: bool`, `captive_bypass_enabled: bool` |
| `data` | `accepted: bool`, `stop_generation: u64 \| null`, `transition_generation: u64 \| null` |
| Swift | `ForwardingTransitionPolicy.nextApprovalRestorationIntent(...)` |

#### `forwarding_is_current_intent`

| | |
| --- | --- |
| `meta` | `intent_stop_generation: u64`, `intent_transition_generation: u64`, `current_stop_generation: u64`, `current_transition_generation: u64`, `is_stopping: bool`, `resolver_running: bool`, `captive_bypass_enabled: bool` |
| `data` | `is_current: bool` |
| Swift | `ForwardingTransitionPolicy.isCurrentIntent(...)` |

#### `forwarding_may_publish`

| | |
| --- | --- |
| `meta` | `captured_stop_generation: u64`, `captured_transition_generation: u64`, `captured_resolver_running: bool`, `captured_forwarding_enabled: bool`, `current_stop_generation: u64`, `current_transition_generation: u64`, `current_resolver_running: bool`, `current_forwarding_enabled: bool` |
| `data` | `may_publish: bool` |
| Swift | `ForwardingTransitionPolicy.mayPublish(captured:current:)` |

#### `forwarding_generation_after_fail_safe`

| | |
| --- | --- |
| `meta` | `expected_generation: u64`, `current_generation: u64` |
| `data` | `next_generation: u64` |
| Swift | `ForwardingTransitionPolicy.generationAfterFailSafeStateChange(expectedGeneration:currentGeneration:)` |

#### `forwarding_fail_safe_authorization`

| | |
| --- | --- |
| `meta` | `is_stopping: bool`, `stop_generation_matches: bool`, `transition_generation_matches: bool`, `bypass_already_active: bool`, `full_bypass_authorized: bool` |
| `data` | `action: "discard" \| "claim_full_bypass" \| "keep_protection_closed"` |
| Swift | `ForwardingFailSafeAuthorizationPolicy.action(...)` |

### `captive-http-probe-parse.json`

#### `http_probe_classify`

| | |
| --- | --- |
| `meta` | `transport_error_kind: "none" \| "too_many_redirects" \| "other"`, `status_code: int \| null`, `body_b64: string \| null` |
| `data` | `evidence: "normal" \| "captive" \| "inconclusive" \| "error"` |
| Swift | `CaptivePortalDetector.probeHTTP` classification rules (`expectedResponse = "<TITLE>Success</TITLE>"`) |

Classification precedence:

1. `transport_error_kind == "too_many_redirects"` -> `"captive"`.
2. `transport_error_kind == "other"` -> `"error"`.
3. `status_code == null` (no `HTTPURLResponse`) -> `"error"`.
4. `status_code` in `300...399` -> `"captive"`.
5. `status_code != 200` -> `"inconclusive"`.
6. `body_b64 == null` or decoded bytes are not valid UTF-8 -> `"inconclusive"`.
7. Decoded UTF-8 string contains `"<TITLE>Success</TITLE>"` (case-sensitive) -> `"normal"`; otherwise (including empty string `""`) -> `"captive"`.
