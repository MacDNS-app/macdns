# Agent ABI fixtures

These golden fixtures pin the pure policies of `macdns-agent` (lifecycle, update checker, config save matrix, blocklist transaction, and runtime-state snapshot). `macdns-agent` runs them directly inside `AgentEngine` (the standalone `dns_agent_eval_json` C export has been retired). The table below notes the pre-migration Swift types whose behavior these vectors originally captured.

| File | Ops | Swift baseline |
| --- | --- | --- |
| `agent-lifecycle-policies.json` | `lifecycle_should_reconcile_running_resolver`, `lifecycle_generations_match`, `lifecycle_can_restore_after_license_check`, `license_status_change_action`, `proxy_readiness_actions`, `incomplete_rollback_recovery`, `concurrent_stop_sequencer`, `network_config_change_orchestrator` | `AgentLifecycleGenerationPolicy`, `LicenseStatusChangePolicy`, `ProxyReadinessLifecyclePolicy`, `IncompleteRollbackRecoveryPolicy`, `ConcurrentStopSequencer`, `NetworkConfigurationChangeOrchestrator` |
| `agent-update-checker.json` | `update_info_compare`, `appcast_parse_version`, `update_retry_schedule` | `UpdateInfo`, `UpdateChecker` |
| `agent-save-config-matrix.json` | `resolver_options_from_config`, `provider_knob_differs`, `history_settings_outcome` | `MacDNSAgent.resolverOptions(from:)`, `MacDNSAgent.resolverKnobDiffers` / `resolverArrayKnobDiffers`, `MacDNSAgent.historySettingsOutcome(old:new:)` |
| `agent-blocklist-transaction.json` | `blocklist_admitted_session`, `blocklist_changed_categories`, `blocklist_same_configuration_ignoring_last_updated` | `BlocklistManager.admittedSession`, `BlocklistManager.updateSettings`, `BlocklistSettings.hasSameConfiguration(as:)` |
| `agent-runtime-state-snapshot.json` | `runtime_state_snapshot_wire_roundtrip`, `captive_status_wire_string` | `AgentRuntimeStateSnapshot`, `ResolverStatsSnapshot`, `MacDNSAgent.getCaptivePortalStatus` |

`macdns-agent` verifies 100% of every vector across all five fixture files in `cargo test -p macdns-agent` (`tests/agent_fixtures.rs`).

## Envelope

Every JSON op call uses the standard MacDNS C-ABI envelope at depth 4 or less:

- Success (the call reached an op): `{"ok": true, "data": {...}}`. Every policy outcome, rejection, or comparison verdict is returned inside `data`. It never produces `"ok": false`.
- Protocol or argument error (malformed call): `{"ok": false, "error": {"code": "<error_code>", "message": "<reason>"}}`, reserved for null pointers, invalid UTF-8, oversized or too-deep JSON, invalid JSON, unknown op, or invalid argument.
- Every `data` (`baseline`) object in this suite has container depth 2 or less, so the full response envelope `{"ok": true, "data": ...}` stays at depth 3 or less, well within the depth <= 4 bound.
- Unsigned 64-bit generation counters and resolver stats (`u64`) travel as JSON integers up to `18446744073709551615` (`UInt64.max`).
- Timestamps in `BlocklistSettings.lastUpdated` travel as Apple reference-date seconds (`TimeInterval` since `2001-01-01T00:00:00Z`), matching `JSONCoding.encoder` and `BlocklistSettingsTransactionPolicy`.

## Fixture format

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

- `baseline` is the `data` object produced by today's Swift implementation (Gate 3A).
- `approved` is optional and present only if a future approved Rust behavior intentionally diverges from `baseline`. None of the Gate 3A vectors diverge.

## Ops

### `agent-lifecycle-policies.json`

#### `lifecycle_should_reconcile_running_resolver`

| | |
| --- | --- |
| `meta` | `resolver_running: bool`, `accepting_callbacks: bool` |
| `data` | `should_reconcile: bool` |
| Swift | `AgentLifecycleGenerationPolicy.shouldReconcileRunningResolver(resolverRunning:acceptingCallbacks:)` |

Returns `resolver_running && !accepting_callbacks`.

#### `lifecycle_generations_match`

| | |
| --- | --- |
| `meta` | `lifecycle_generation: u64`, `stop_generation: u64`, `expected_lifecycle_generation: u64`, `expected_stop_generation: u64` |
| `data` | `matches: bool` |
| Swift | `AgentLifecycleGenerationPolicy.matches(lifecycleGeneration:stopGeneration:expectedLifecycleGeneration:expectedStopGeneration:)` |

Tests full unsigned 64-bit equality including `UInt64.max` (`18446744073709551615`) and post-wrap `0`.

#### `lifecycle_can_restore_after_license_check`

| | |
| --- | --- |
| `meta` | `is_enabled_after_license_check: bool`, `current_lifecycle_generation: u64`, `current_stop_generation: u64`, `captured_lifecycle_generation: u64`, `captured_stop_generation: u64`, `transition_in_progress: bool` |
| `data` | `can_restore: bool` |
| Swift | `AgentLifecycleGenerationPolicy.canRestoreAfterLicenseCheck(...)` |

#### `license_status_change_action`

| | |
| --- | --- |
| `meta` | `allowed: bool`, `is_restoring_services: bool`, `resolver_running: bool` |
| `data` | `action: "restore_services" \| "stop_services" \| "none"` |
| Swift | `LicenseStatusChangePolicy.action(allowed:isRestoringServices:resolverRunning:)` |

#### `proxy_readiness_actions`

| | |
| --- | --- |
| `meta` | `event: "start" \| "stop" \| "captive_portal_bypass"`, `keep_proxy_bypass: bool \| null` |
| `data` | `actions: ["notify_proxy_enable" \| "notify_proxy_disable" \| "set_bypass_requested_false" \| "set_bypass_requested_true" \| "wake_bypass_probe"]` |
| Swift | `ProxyReadinessLifecyclePolicy.startActions(keepProxyBypass:)`, `.stopActions`, `.captivePortalBypassActions` |

`keep_proxy_bypass` is required when `event == "start"` and `null` otherwise.

#### `incomplete_rollback_recovery`

| | |
| --- | --- |
| `meta` | `fully_restored: bool`, `stop_succeeds: bool`, `forced_stop_succeeds: bool` |
| `data` | `outcome: "restored" \| "stopped" \| "forced_stop" \| "bypassed"`, `steps: ["stop_services" \| "fail_closed_bypass" \| "force_stop_services"]` |
| Swift | `IncompleteRollbackRecoveryPolicy.recover(fullyRestored:stopServices:forceStopServices:failClosedBypass:)` |

When `fully_restored` is `false` and `stop_services` returns `false`, `fail_closed_bypass` always runs before `force_stop_services`.

#### `concurrent_stop_sequencer`

| | |
| --- | --- |
| `meta` | `in_flight_rounds: int`, `wait_results: [bool]`, `resolver_stopped_after: bool` |
| `data` | `stopped: bool`, `enqueue_calls: int`, `wait_calls: int` |
| Swift | `ConcurrentStopSequencer.awaitInFlightStop(enqueueWaiter:wait:resolverStopped:)` |

`enqueueWaiter` yields a waiter `in_flight_rounds` times and then returns `nil`. Each `wait` consumes the next boolean in `wait_results`; returning `false` breaks the loop immediately without calling `enqueueWaiter` again, and `resolverStopped` reports `resolver_stopped_after`.

#### `network_config_change_orchestrator`

| | |
| --- | --- |
| `meta` | `is_current_results: [bool]`, `forwarding_active: bool`, `is_connected: bool` |
| `data` | `steps: [string]`, `is_current_calls: int` |
| Swift | `NetworkConfigurationChangeOrchestrator.apply(...)` |

There are 6 `isCurrent()` checkpoints in order: before `invalidate_detector`, `publish_ephemeral_routes`, `rebuild_network_infrastructure`, `publish_network_profile`, `check_forwarding_active` (followed by `refresh_forwarding_targets` when `forwarding_active` is `true`), and `recheck_connectivity` (when `is_connected` is `true`).

### `agent-update-checker.json`

#### `update_info_compare`

| | |
| --- | --- |
| `meta` | `current_version: string`, `latest_version: string` |
| `data` | `is_update_available: bool` |
| Swift | `UpdateInfo(currentVersion:latestVersion:).isUpdateAvailable` (`latestVersion.compare(currentVersion, options: .numeric) == .orderedDescending`) |

Characterizes Foundation `.numeric` comparison edge cases: multi-digit segments (`"2.9.0"` vs `"2.10.0"`), trailing segment length (`"2.8"` vs `"2.8.0"`), leading zeros (`"2.08.0"` vs `"2.8.0"`), pre-release suffixes (`"2.8.0"` vs `"2.8.0-beta.1"`), empty strings, and build numbers.

#### `appcast_parse_version`

| | |
| --- | --- |
| `meta` | `xml_b64: string` |
| `data` | `version: string \| null` |
| Swift | `UpdateChecker.parseAppcastVersion(from:)` |

Decodes `xml_b64` bytes as UTF-8 (returning `null` on invalid UTF-8). Searches the entire document for `<sparkle:shortVersionString>([^<]+)</sparkle:shortVersionString>` first and returns capture group 1 of the first match verbatim (no trimming). Falls back to `<sparkle:version>([^<]+)</sparkle:version>` only when no non-empty `<sparkle:shortVersionString>` matched.

#### `update_retry_schedule`

| | |
| --- | --- |
| `meta` | `{ "op": "update_retry_schedule" }` |
| `data` | `initial_retry_delays_secs: [number]`, `check_interval_secs: number` |
| Swift | `UpdateChecker.initialRetryDelays` (`[15, 60, 300]`), `UpdateChecker.checkInterval` (`7200`) |

### `agent-save-config-matrix.json`

#### `resolver_options_from_config`

| | |
| --- | --- |
| `meta` | `config: object` |
| `data` | `dnssec: bool`, `log_queries: bool`, `log_replies: bool`, `prefetch: bool`, `serve_expired: bool`, `doh_providers: [string]`, `doh_dispatch_mode: string`, `dns_answer_refinement_enabled: bool` |
| Swift | `MacDNSAgent.resolverOptions(from:)` |

Missing or wrong-typed keys fall back to `ResolverModule.ResolverOptions.default`. `dohProviders` is canonicalized via `DoHProviderID.canonicalized` and `dohDispatchMode` falls back to `DoHDispatchMode.defaultMode` (`"staggeredParallel"`).

#### `provider_knob_differs`

| | |
| --- | --- |
| `meta` | `old: object`, `new: object` |
| `data` | `differs: bool` |
| Swift | `MacDNSAgent.resolverKnobDiffers(old:new:key: "dnssecEnabled") \|\| MacDNSAgent.resolverArrayKnobDiffers(old:new:key: "dohProviders")` |

`dnssecEnabled` defaults to `true` when absent or non-boolean. `dohProviders` defaults to `[]` and compares raw string arrays without canonicalization. Changes to live knobs (`logQueriesEnabled`, `logRepliesEnabled`, `prefetchEnabled`, `serveExpiredEnabled`, `dohDispatchMode`, `dnsAnswerRefinementEnabled`) do not trigger a bounce (`differs: false`).

#### `history_settings_outcome`

| | |
| --- | --- |
| `meta` | `old: object`, `new: object` |
| `data` | `outcome: "unchanged" \| "apply" \| "rejected" \| "unavailable"`, `enabled: bool \| null`, `retention_days: int \| null`, `popular_count: int \| null`, `popular_days: int \| null`, `reason: string \| null` |
| Swift | `MacDNSAgent.historySettingsOutcome(old:new:)` |

`enabled`, `retention_days`, `popular_count`, and `popular_days` are non-null only when `outcome == "apply"`. `reason` is non-null only when `outcome == "rejected"` or `"unavailable"`. A malformed `old` document recovers to `previous = nil`, so any valid `new` document yields `"apply"`.

### `agent-blocklist-transaction.json`

#### `blocklist_admitted_session`

| | |
| --- | --- |
| `meta` | `state1: "stopped" \| "serving" \| "draining" \| "unknown"`, `gen1: u64`, `state2: "stopped" \| "serving" \| "draining" \| "unknown"`, `gen2: u64` |
| `data` | `admitted_session: u64 \| null` |
| Swift | `BlocklistManager.admittedSession()` |

Reads `(lifecycleState, currentSessionGeneration)` twice. Returns `gen1` when `state1 == state2 == "serving"` and `gen1 == gen2 > 0`, returns `0` when `state1 == state2 == "stopped"` and `gen1 == gen2 == 0`, and returns `null` for any straddle, `draining`, `unknown`, or mismatched state/generation pair.

#### `blocklist_changed_categories`

| | |
| --- | --- |
| `meta` | `old_enabled: bool`, `new_enabled: bool`, `old_levels: object`, `new_levels: object` |
| `data` | `changed_categories: [string]`, `needs_refresh_when_running: bool` |
| Swift | `BlocklistManager.updateSettings(_:reloadAfterUpdate:completion:)` + `BlocklistSettings.level(for:)` |

`old_levels` and `new_levels` map category identifiers (`ads_tracking`, `malware_security`, `adult`, `gambling`, `social`, `misc`) to level strings. `changed_categories` lists every category in `BlocklistCategory.allCases` order whose resolved `CategoryLevel` changed. `needs_refresh_when_running` is `true` iff `new_enabled && (!old_enabled || !changed_categories.isEmpty)`.

#### `blocklist_same_configuration_ignoring_last_updated`

| | |
| --- | --- |
| `meta` | `lhs_enabled: bool`, `lhs_db_base_path: string`, `lhs_last_updated_ref_secs: number \| null`, `lhs_categories: [{name, identifier, level, action, enabled}]`, `rhs_enabled: bool`, `rhs_db_base_path: string`, `rhs_last_updated_ref_secs: number \| null`, `rhs_categories: [{name, identifier, level, action, enabled}]` |
| `data` | `same_configuration: bool` |
| Swift | `BlocklistSettings.hasSameConfiguration(as:)` |

Clears `lastUpdated` on both copies and compares `BlocklistSettings` equality (`enabled`, `dbBasePath`, and order-sensitive `categories` including `name`, `identifier`, `level`, `action`, `enabled`).

### `agent-runtime-state-snapshot.json`

#### `runtime_state_snapshot_wire_roundtrip`

| | |
| --- | --- |
| `meta` | `services_running: bool`, `captive_portal_detected: bool`, `forwarding: bool`, `lifecycle_generation: u64`, `transition_in_progress: bool`, `proxy_interception_state: string \| null`, `proxy_interception_reason: string \| null`, `proxy_provider_version: string \| null`, `proxy_control_unreachable: bool \| null`, `resolver_stats: object \| null` |
| `data` | `wire_json: string` |
| Swift | `AgentRuntimeStateSnapshot` + `ResolverStatsSnapshot` (`JSONEncoder` with `.sortedKeys`, round-tripped via `JSONCoding`) |

Pins exact camelCase wire keys, omission of `nil` optional fields, preservation of all-zero `resolverStats`, and `UInt64.max` fidelity.

#### `captive_status_wire_string`

| | |
| --- | --- |
| `meta` | `detector_status: "normal" \| "captive" \| "dns_intercepted" \| "unknown"`, `full_bypass_active: bool`, `forwarding: bool` |
| `data` | `wire_string: string` |
| Swift | `MacDNSAgent.getCaptivePortalStatus(withReply:)` |

Formats `"<status>|<mode>"` where `dns_intercepted` maps to camelCase `"dnsIntercepted"` and `full_bypass_active: true` always produces mode `"bypass"` even when `forwarding` is also `true`.
