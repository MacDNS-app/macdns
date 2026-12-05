# Agent ABI fixtures

These golden fixtures pin the pure policies of `macdns-agent` (lifecycle, update checker, config save matrix, blocklist transaction, and runtime-state snapshot), the contract of `dns_agent_eval_json`, and the contract of the host callback. The policy ops are fixture-only: the engine runs the same rules in-process, and the dispatcher that answers them (`abi::eval_json`, `src/abi/test_ops.rs`) is compiled only into the crate's tests, where `src/abi/fixture_tests.rs` replays every vector. The table below names the Rust code each fixture covers.

| File | Ops | Rust owner (`rust-resolver/crates/macdns-agent/src`) |
| --- | --- | --- |
| `agent-lifecycle-policies.json` | `lifecycle_should_reconcile_running_resolver`, `lifecycle_generations_match`, `lifecycle_can_restore_after_license_check`, `license_status_change_action`, `proxy_readiness_actions`, `incomplete_rollback_recovery`, `network_config_change_orchestrator` | `policies.rs`, called from `lifecycle.rs`, `config_tx.rs` and `captive_orch.rs` |
| `agent-update-checker.json` | `update_info_compare`, `appcast_parse_version`, `update_retry_schedule` | `update_checker.rs` (`UpdateInfo`, `UpdateChecker`) |
| `agent-save-config-matrix.json` | `resolver_options_from_config`, `provider_knob_differs`, `history_settings_outcome` | `policies.rs`, called from `config_tx.rs` |
| `agent-blocklist-transaction.json` | `blocklist_admitted_session`, `blocklist_changed_categories`, `blocklist_same_configuration_ignoring_last_updated` | `blocklist_ops.rs` (`BlocklistOrchestrator`, `BlocklistSettings`) |
| `agent-runtime-state-snapshot.json` | `runtime_state_snapshot_wire_roundtrip` | `traits.rs` (`AgentRuntimeStateSnapshot`) |

`agent-eval.json` is the contract of the App-facing export `dns_agent_eval_json` (see `agent-eval.json` below). Its ops are separate from the policy ops above, which have no App caller and are not served by the export.

`agent-host-callback.json` is a different kind of fixture. It has no ops and no envelope (see Host callback below).

`macdns-agent` verifies 100% of every vector across the five policy fixture files in `cargo test -p macdns-agent` (`src/abi/fixture_tests.rs`).

## Envelope

Every JSON op call uses the standard MacDNS C-ABI envelope at depth 4 or less:

- Success (the call reached an op): `{"ok": true, "data": {...}}`. Every policy outcome, rejection, or comparison verdict is returned inside `data`. It never produces `"ok": false`.
- Protocol or argument error (malformed call): `{"ok": false, "error": {"code": "<error_code>", "message": "<reason>"}}`, reserved for null pointers, invalid UTF-8, oversized or too-deep JSON, invalid JSON, unknown op, or invalid argument.
- Every `data` (`baseline`) object in this suite has container depth 2 or less, so the full response envelope `{"ok": true, "data": ...}` stays at depth 3 or less, well within the depth <= 4 bound.
- Unsigned 64-bit generation counters and resolver stats (`u64`) travel as JSON integers up to `18446744073709551615` (`u64::MAX`).
- Timestamps in `BlocklistSettings.last_updated` travel as Apple reference-date seconds (seconds since `2001-01-01T00:00:00Z`), the format of the `blocklist` fragment in `state.json`.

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

- `baseline` is the golden `data` object that `macdns-agent` must reproduce. `baseline_source` records where it was captured.
- `approved` is optional and present only if an approved Rust behavior intentionally diverges from `baseline`. No vector diverges.

## Ops

### `agent-lifecycle-policies.json`

#### `lifecycle_should_reconcile_running_resolver`

| | |
| --- | --- |
| `meta` | `resolver_running: bool`, `accepting_callbacks: bool` |
| `data` | `should_reconcile: bool` |
| Rust | `policies::should_reconcile_running_resolver` (called from `lifecycle.rs`) |

Returns `resolver_running && !accepting_callbacks`.

#### `lifecycle_generations_match`

| | |
| --- | --- |
| `meta` | `lifecycle_generation: u64`, `stop_generation: u64`, `expected_lifecycle_generation: u64`, `expected_stop_generation: u64` |
| `data` | `matches: bool` |
| Rust | `policies::generations_match` (called from `config_tx.rs`) |

Tests full unsigned 64-bit equality including `u64::MAX` (`18446744073709551615`) and post-wrap `0`.

#### `lifecycle_can_restore_after_license_check`

| | |
| --- | --- |
| `meta` | `is_enabled_after_license_check: bool`, `current_lifecycle_generation: u64`, `current_stop_generation: u64`, `captured_lifecycle_generation: u64`, `captured_stop_generation: u64`, `transition_in_progress: bool` |
| `data` | `can_restore: bool` |
| Rust | `policies::can_restore_after_license_check` (called from `lifecycle.rs`) |

#### `license_status_change_action`

| | |
| --- | --- |
| `meta` | `allowed: bool`, `is_restoring_services: bool`, `resolver_running: bool` |
| `data` | `action: "restore_services" \| "stop_services" \| "none"` |
| Rust | `policies::license_status_change_action` (called from `lifecycle.rs`) |

#### `proxy_readiness_actions`

| | |
| --- | --- |
| `meta` | `event: "start" \| "stop" \| "captive_portal_bypass"`, `keep_proxy_bypass: bool \| null` |
| `data` | `actions: ["notify_proxy_enable" \| "notify_proxy_disable" \| "set_bypass_requested_false" \| "set_bypass_requested_true" \| "wake_bypass_probe"]` |
| Rust | `policies::proxy_readiness_start_actions`, `proxy_readiness_stop_actions`, `proxy_readiness_captive_bypass_actions` (called from `lifecycle.rs`) |

`keep_proxy_bypass` is required when `event == "start"` and `null` otherwise.

#### `incomplete_rollback_recovery`

| | |
| --- | --- |
| `meta` | `fully_restored: bool`, `stop_succeeds: bool`, `forced_stop_succeeds: bool` |
| `data` | `outcome: "restored" \| "stopped" \| "forced_stop" \| "bypassed"`, `steps: ["stop_services" \| "fail_closed_bypass" \| "force_stop_services"]` |
| Rust | `policies::incomplete_rollback_recovery` (called from `config_tx.rs`) |

When `fully_restored` is `false` and `stop_services` returns `false`, `fail_closed_bypass` always runs before `force_stop_services`.

#### `network_config_change_orchestrator`

| | |
| --- | --- |
| `meta` | `is_current_results: [bool]`, `forwarding_active: bool`, `is_connected: bool` |
| `data` | `steps: [string]`, `is_current_calls: int` |
| Rust | `policies::network_config_change_orchestrator` (called from `captive_orch.rs`) |

There are 6 `isCurrent()` checkpoints in order: before `invalidate_detector`, `publish_ephemeral_routes`, `rebuild_network_infrastructure`, `publish_network_profile`, `check_forwarding_active` (followed by `refresh_forwarding_targets` when `forwarding_active` is `true`), and `recheck_connectivity` (when `is_connected` is `true`).

### `agent-update-checker.json`

#### `update_info_compare`

| | |
| --- | --- |
| `meta` | `current_version: string`, `latest_version: string` |
| `data` | `is_update_available: bool` |
| Rust | `UpdateInfo::new` with `compare_versions_numeric(latest, current) == Ordering::Greater` (`update_checker.rs`) |

Characterizes Foundation `.numeric` comparison edge cases: multi-digit segments (`"2.9.0"` vs `"2.10.0"`), trailing segment length (`"2.8"` vs `"2.8.0"`), leading zeros (`"2.08.0"` vs `"2.8.0"`), pre-release suffixes (`"2.8.0"` vs `"2.8.0-beta.1"`), empty strings, and build numbers.

#### `appcast_parse_version`

| | |
| --- | --- |
| `meta` | `xml_b64: string` |
| `data` | `version: string \| null` |
| Rust | `parse_appcast_version` (`update_checker.rs`, called from `UpdateChecker::check_for_updates`) |

Decodes `xml_b64` bytes as UTF-8 (returning `null` on invalid UTF-8). Searches the entire document for `<sparkle:shortVersionString>([^<]+)</sparkle:shortVersionString>` first and returns capture group 1 of the first match verbatim (no trimming). Falls back to `<sparkle:version>([^<]+)</sparkle:version>` only when no non-empty `<sparkle:shortVersionString>` matched.

#### `update_retry_schedule`

| | |
| --- | --- |
| `meta` | `{ "op": "update_retry_schedule" }` |
| `data` | `initial_retry_delays_secs: [number]`, `check_interval_secs: number` |
| Rust | `INITIAL_RETRY_DELAYS` (`[15, 60, 300]`), `CHECK_INTERVAL_SECS` (`7200`) in `update_checker.rs` |

### `agent-save-config-matrix.json`

#### `resolver_options_from_config`

| | |
| --- | --- |
| `meta` | `config: object` |
| `data` | `dnssec: bool`, `log_queries: bool`, `log_replies: bool`, `prefetch: bool`, `serve_expired: bool`, `doh_providers: [string]`, `doh_dispatch_mode: string`, `dns_answer_refinement_enabled: bool`, `rebinding_protection_enabled: bool`, `rebinding_blocked_ranges: [string]`, `rebinding_allowed_domains: [string]` |
| Rust | `policies::resolver_options_from_config` (called from `lifecycle.rs` and `config_tx.rs`) |

Missing or wrong-typed keys fall back to the defaults in `policies.rs`. `dohProviders` is canonicalized by `macdns_config::policy_metadata::canonicalize_doh_providers` and `dohDispatchMode` falls back to `DOH_DEFAULT_DISPATCH_MODE` (`"staggeredParallel"`).

#### `provider_knob_differs`

| | |
| --- | --- |
| `meta` | `old: object`, `new: object` |
| `data` | `differs: bool` |
| Rust | `policies::provider_knob_differs` (called from `config_tx.rs`) |

`dnssecEnabled` defaults to `true` when absent or non-boolean. `dohProviders` defaults to `[]` and compares raw string arrays without canonicalization. Changes to live knobs (`logQueriesEnabled`, `logRepliesEnabled`, `prefetchEnabled`, `serveExpiredEnabled`, `dohDispatchMode`, `dnsAnswerRefinementEnabled`) do not trigger a bounce (`differs: false`).

#### `history_settings_outcome`

| | |
| --- | --- |
| `meta` | `old: object`, `new: object` |
| `data` | `outcome: "unchanged" \| "apply" \| "rejected" \| "unavailable"`, `enabled: bool \| null`, `retention_days: int \| null`, `popular_count: int \| null`, `popular_days: int \| null`, `reason: string \| null` |
| Rust | `policies::history_settings_outcome` (called from `config_tx.rs`) |

`enabled`, `retention_days`, `popular_count`, and `popular_days` are non-null only when `outcome == "apply"`. `reason` is non-null only when `outcome == "rejected"` or `"unavailable"`. A malformed `old` document recovers to `previous = nil`, so any valid `new` document yields `"apply"`.

### `agent-blocklist-transaction.json`

#### `blocklist_admitted_session`

| | |
| --- | --- |
| `meta` | `state1: "stopped" \| "serving" \| "draining" \| "unknown"`, `gen1: u64`, `state2: "stopped" \| "serving" \| "draining" \| "unknown"`, `gen2: u64` |
| `data` | `admitted_session: u64 \| null` |
| Rust | `blocklist_ops::admitted_session` (called from `BlocklistOrchestrator::read_admitted_session`) |

Reads `(lifecycle_state, current_session_generation)` twice. Returns `gen1` when `state1 == state2 == "serving"` and `gen1 == gen2 > 0`, returns `0` when `state1 == state2 == "stopped"` and `gen1 == gen2 == 0`, and returns `null` for any straddle, `draining`, `unknown`, or mismatched state/generation pair.

#### `blocklist_changed_categories`

| | |
| --- | --- |
| `meta` | `old_enabled: bool`, `new_enabled: bool`, `old_levels: object`, `new_levels: object` |
| `data` | `changed_categories: [string]` |
| Rust | `blocklist_ops::changed_categories` and `BlocklistSettings::level` (called from `BlocklistOrchestrator::stage_settings_update`) |

`old_levels` and `new_levels` map category identifiers (`ads_tracking`, `malware_security`, `adult`, `gambling`, `social`, `misc`) to level strings. `changed_categories` lists every category in `BlocklistCategory::ALL` order whose resolved `CategoryLevel` changed.

#### `blocklist_same_configuration_ignoring_last_updated`

| | |
| --- | --- |
| `meta` | `lhs_enabled: bool`, `lhs_db_base_path: string`, `lhs_last_updated_ref_secs: number \| null`, `lhs_categories: [{name, identifier, level, action, enabled}]`, `rhs_enabled: bool`, `rhs_db_base_path: string`, `rhs_last_updated_ref_secs: number \| null`, `rhs_categories: [{name, identifier, level, action, enabled}]` |
| `data` | `same_configuration: bool` |
| Rust | `BlocklistSettings::has_same_configuration_ignoring_last_updated` (`blocklist_ops.rs`) |

Ignores `last_updated` and compares `BlocklistSettings` equality (`enabled`, `db_base_path`, and order-sensitive `categories` including `name`, `identifier`, `level`, `action`, `enabled`).

### `agent-runtime-state-snapshot.json`

#### `runtime_state_snapshot_wire_roundtrip`

| | |
| --- | --- |
| `meta` | `services_running: bool`, `captive_portal_detected: bool`, `forwarding: bool`, `lifecycle_generation: u64`, `transition_in_progress: bool`, `proxy_interception_state: string \| null`, `proxy_interception_reason: string \| null`, `proxy_provider_version: string \| null`, `proxy_control_unreachable: bool \| null` |
| `data` | `wire_json: string` |
| Rust | `AgentRuntimeStateSnapshot::to_wire_json` (`traits.rs`, built by `AgentEngine::get_runtime_state`). The App decodes the same wire JSON into `AgentRuntimeStateSnapshot` (`Sources/Shared/AgentRuntimeStateSnapshot.swift`). |

Pins exact camelCase wire keys, omission of `nil` optional fields, and `u64::MAX` fidelity.

### `agent-host-callback.json`

This file is the contract of the host callback that `macdns-agent` uses for macOS work (network and wake monitors, `SCDynamicStore` reads, proxy-control XPC, Darwin notifications). It has no `ops` and no envelope.

```json
{
  "comment": ["..."],
  "cases": [
    {
      "op": "<host op>",
      "request": {"op": "<host op>", "...": "..."},
      "reply": {"...": "..."},
      "expected": "<value Rust parses from reply, or null>"
    }
  ],
  "darwin_notification_kinds": ["proxy_enable", "..."]
}
```

- One case per host op and reply shape. `request` is the exact JSON `FfiAgentPlatformHost` sends. `reply` is the exact JSON `MacDNSAgent.handleHostRequest` returns. `expected` is the value Rust parses from `reply`, or `null` for ops whose reply Rust ignores.
- `darwin_notification_kinds` lists every Darwin notification kind the engine can post through `post_darwin_notification`.
- Rust tests it in `rust-resolver/crates/macdns-resolver/src/agent_ffi.rs`: each request byte for byte, each parse, `darwin_notification_kinds`, and that a missing or wrong-typed reply key logs an error and yields the safe default.
- Swift tests it in `Tests/MacDNSTests/AgentHostCallbackContractTests.swift`: `handleHostRequest` answers each request with exactly its reply shape and maps each Darwin notification kind to its `DarwinNotifications` name.

#### `copy_network_values`

The shell copies the `SCDynamicStore` dictionaries under `keys` and returns them unread: `{"values": {"<key>": {...}}}`, with a key the store does not hold left out. A `CFData` value travels as `{"$data": "<standard base64>"}` (the primary service's DHCP `Option_6`). Every network fact is derived in Rust (`macdns-agent/src/network_state.rs`): reachability from `Global/IPv4` and `Global/IPv6`, the network identity that binds a captive approval (adds the primary IPv4 service's `Router` and the usable `Global/DNS` resolvers, sorted), DHCP DNS servers (`Global/DNS`, then `Option_6` of the primary IPv4 service's `DHCP`), search-domain routes (`SearchDomains` and `DomainName` of `Global/DNS`, to its first usable resolver), and the network profile for DNS64 (the primary service's own `DNS`, at most 8 usable unscoped resolvers, never `Global/DNS`).

A reply without an object under `values` logs an error and reads as an empty store, which means disconnected. An entry that is not a dictionary logs an error naming its key and reads as absent. Inside a dictionary a field of another type than configd uses counts as absent, as it always did. The interface index of the profile comes from `if_nametoindex` in `agent_ffi.rs`, not from the shell.

The engine reads reachability when it starts the network monitor and on each batch of changed keys the shell forwards with the `engine_network_keys_changed` command. It reports a connectivity flip at once and the configuration change once per burst, 2 s after the last batch (`macdns-agent/src/network_monitor.rs`).

#### Proxy-control link

The shell holds the `NSXPCConnection` to the DNS Proxy and installs the session it bootstraps. The engine owns the link decisions (`macdns-agent/src/proxy_control.rs`) through commands, not host ops: `engine_proxy_control_begin {retry_generation}` mints the generation a connection or a scheduled retry owns, `engine_proxy_control_is_current {generation}` gates every callback, `engine_proxy_control_session_installed` resets the backoff and posts `bypass_disable` through the host, and `engine_proxy_control_dropped {generation, had_connection}` answers `ignore`, `stop` or `retry` with `retry_generation` and `retry_delay_ms`, posting `proxy_control_outage_changed` once a persistent outage starts. The `proxy_control_state_report` reply carries only what the provider said. The engine reports the outage in the runtime state itself.

### `agent-eval.json`

The contract of `dns_agent_eval_json`, the stateless export (no agent handle) the App calls for pure Agent decisions, in the format of the policy fixtures above. Answers are released with `dns_agent_free_json`. The App passes every input, including the Agent snapshot it holds and the current time. Every `meta` field is required with one type, and an unexpected key is `invalid_argument`. Rust replays every vector in `macdns-agent/tests/agent_eval_fixture.rs` and through the export in `macdns-resolver/src/agent_ffi.rs`. Swift replays it through `AgentOp`.

#### `protection_status`

| | |
| --- | --- |
| `meta` | `is_enabled: bool`, `dns_proxy_enabled: bool`, `extension_active: bool`, `availability: "loading" \| "unavailable" \| "invalid_configuration" \| "loaded" \| "agent_setup_required"`, `services_running: bool`, `captive_portal_detected: bool`, `forwarding: bool`, `proxy_interception_state: string \| null`, `proxy_interception_reason: string \| null` |
| `data` | `status: "ready" \| "starting" \| "dns_proxy_inactive" \| "captive_bypass" \| "provider_bypass" \| "provider_unknown" \| "degraded_forwarding" \| "active"`, `bypass_reason: "starting" \| "agent_unavailable" \| "session_unavailable" \| "resolver_not_ready" \| "probe_failed" \| "dns_destinations_unavailable" \| "stopping" \| "unknown" \| null`, `protection_active: bool`, `tone: "active" \| "degraded" \| "inactive" \| "waiting" \| "configuration_error"`, `resolver_mode: "encrypted" \| "forwarding" \| "paused" \| "unknown"`, `health_interception: "off" \| "intercepting" \| "bypass" \| "unknown"`, `health_system_extension: "extension_active" \| "installed" \| "inactive"`, `health_resolver_mode: "reported" \| "stopped"` |
| Rust | `protection_status.rs` |

`dns_proxy_enabled` and `extension_active` come from the App, the only process that touches `NEDNSProxyManager`. The snapshot fields are those of the Agent's `getRuntimeState`. When the App holds no readable snapshot it passes `proxy_interception_state: null` and `forwarding: false`, so the provider is unknown, never intercepting. A state or reason from a newer extension reads as `unknown`. `bypass_reason` is non-null exactly when the provider bypasses (`proxy_interception_state` is `"bypass"`), and serves both the status message and the resolver mode. The App owns every word and icon.

#### History period and paging

The XPC `queryHistory` request is unchanged: the App builds it from these answers. `range` is `"1h" \| "24h" \| "7d" \| "30d"`, a zoom is `{"span": "1h" \| "24h", "start": int}`, and a filter is `{"result": "all" \| "answered" \| "blocked" \| "notFound" \| "failed", "query": string, "zoom": zoom \| null}`. Times are Unix seconds. Rust: `history_view.rs`.

| Op | `meta` | `data` |
| --- | --- | --- |
| `history_zoom_into` | `range`, `zoom: zoom \| null`, `bucket_start: int`, `now: int` | `zoom: zoom \| null`: a day of 7D or 30D, or an hour of 24H or of a zoomed day while its single lookups are kept (7 days). `null` for five-minute bars and bars that have not started. |
| `history_single_lookups_expired` | `zoom: zoom \| null`, `now: int` | `expired: bool`: the zoom starts before the oldest single lookup the resolver keeps (7 days), so its empty log was purged. `false` without a zoom. |
| `history_bucket_range` | `range`, `zoom: zoom \| null` | `bucket_range`: `"24h"` for a zoomed day, `"1h"` for a zoomed hour, else `range` |
| `history_next_host_limit` | `shown: int`, `total_hosts: int` | `limit: int \| null`: 50 more, capped at the resolver's 1000. `null` once every host is shown or the cap is reached. |
| `history_merge_newest_log` | `newest_ids: [int]` (newest first), `loaded_newest_id: int \| null` | `prepend_count: int \| null`: how many of the newest page go on top of the loaded log. `null` when the page does not reach the loaded rows. |
| `history_adds_newer_log` | `is_automatic: bool`, `loaded_count: int`, `page_size: int`, `loaded_with: filter \| null`, `current: filter` | `adds_newer: bool`: an automatic refresh with older pages loaded under the filters on screen |
| `history_older_log_request` | `before_id: int`, `page_size: int`, `loaded_with: filter \| null`, `current: filter` | `request: {"result", "query", "zoom", "limit", "before_id"} \| null`: asked with the filters the list came from, `null` while the filters on screen differ |
| `history_classify_outcomes` | `entries: [{"route": string, "rcode": int}]` | `outcomes: ["blocked" \| "failed" \| "notFound" \| "answered" \| "other"]`: batch classification matching `OUTCOME_SQL` |
| `history_dominant_outcome` | `count: int`, `blocked: int`, `not_found: int`, `failed: int` | `outcome: "answered" \| "blocked" \| "notFound" \| "failed"`: highest count with ties broken in that order |
| `history_answer_sources` | `routes: {"<route>": int}`, `providers: [{"name": string, "count": int}]` | `total: int`, `sources: [{"kind": "provider" \| "route", "name": string, "count": int, "percent": int, "under_one_percent": bool}]`: top 3 sources |
| `history_activity_summary` | `category_filter: string \| null`, `entries: [{"domain": string, "category": string, "block_count": int}]` | `filtered_indices: [int]`, `domain_count: int`, `total_blocks: int`, `top_category: string \| null` |

#### `content_filter_should_keep_enabled`

| | |
| --- | --- |
| `meta` | `block_doh_dot_enabled: bool`, `is_enabled: bool`, `services_running: bool`, `dns_proxy_enabled: bool`, `captive_mode: "none" \| "scoped_forwarding" \| "approved_full_bypass"`, `license_valid: bool` |
| `data` | `keep_enabled: bool` |
| Rust | `policies::content_filter_should_keep_enabled` |

True only when all boolean gates hold and `captive_mode` is not `"approved_full_bypass"`.

#### `runtime_state_needs_refresh`

| | |
| --- | --- |
| `meta` | `has_state: bool`, `transition_in_progress: bool`, `services_running: bool`, `captive_portal_detected: bool`, `proxy_interception_state: string \| null`, `proxy_interception_reason: string \| null` |
| `data` | `needs_refresh: bool` |
| Rust | `protection_status::runtime_state_needs_refresh` |

True when no snapshot is loaded, a transition is in progress, or services are running without a captive portal while the provider is neither `"intercepting"` nor `"bypass"` with reason `"stopping"`.

