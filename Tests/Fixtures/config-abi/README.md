# `dns_config_validate_json` fixtures

These fixtures pin the `macdns-config` validation and store ops exposed via `dns_config_validate_json` and `dns_config_store_json` (used by the App directly over FFI and by `macdns-agent` / `macdns-resolver` in-process).

Ten ops have no production caller: `policy_validate_semantic`, `policy_build_runtime_snapshot`, `ui_reserved_tlds`, `load_raw`, `blocklist_read`, `schema_compatibility`, `build_full_config_read_response`, `normalize_full_config`, `validate_history_settings` and `validate_allowlist`. They pin rules that Rust runs in-process, are served only in `cargo test -p macdns-config` (`ops::FIXTURE_VALIDATE_OPS` and `ops::FIXTURE_STORE_OPS`), and both exports answer them `unknown_op`.

| Files | Owner | What they pin |
| --- | --- | --- |
| `validate-protocol-*.json` | ABI transport | The envelope and every protocol error (`null_input`, `invalid_utf8`, `payload_too_large`, `depth_exceeded`, `invalid_json`, `unknown_op`, `invalid_argument`). Their `description` field defines their own format. |
| `validate-<op>.json` | Per-op golden vectors | The `meta` and `doc1` each op accepts and the `data` it returns. One file per op. |

`macdns-config` runs every `validate-<op>.json` fixture in `cargo test -p macdns-config` (`tests/validate_fixtures.rs`). The Swift suite runs only the protocol fixtures (`Tests/MacDNSTests/ConfigBindingsTests.swift`). Swift facades of the validate ops are tested against the same core in their own test classes, for example `DNSPolicySemanticFacadeTests`.

## Envelope

The protocol fixtures are authoritative. In short:

- A call that reaches an op returns `{"ok": true, "data": {...}}`. A rejected value (an invalid domain, a duplicate record) is a normal result inside `data`. It never produces `"ok": false`.
- `"ok": false` is reserved for a malformed call: bad pointers, bad UTF-8, oversized or too deep input, invalid JSON, an unknown op or an invalid argument.
- The envelope stays at depth 4 or less. An op that returns a whole document returns it as `document_b64`, standard base64 of the UTF-8 JSON bytes.

## Rules every validate op follows

- `meta` is a JSON object with `op` plus exactly the fields the op lists below. A missing field, a field of the wrong JSON type, a field the op does not list, or an enum value outside the listed set is `invalid_argument` on `meta`. The op never guesses a default.
- `doc1` is `NULL, 0` unless the op lists it. A `doc1` the op does not take, or a `doc1` that is not a JSON object when the op takes one, is `invalid_argument` on `doc1`. `doc2` is always `NULL, 0`.
- Strings are processed after JSON decoding. An escaped `\u0000` is a legal character inside a string and reaches the op. A raw `0x00` byte is a protocol error.
- Error strings in `data` are user-visible (Settings, save rejections, logs) and must match the fixture byte for byte. The only exception is a structural rejection, whose text is not frozen (see `"*"` below).
- Array order in `data` is significant.

## Fixture format

```json
{
  "comment": ["..."],
  "op": "domain_canonicalize",
  "baseline_source": "swift",
  "vectors": [
    {
      "name": "unique within the file",
      "note": "optional, why the vector exists",
      "meta": {"op": "domain_canonicalize", "name": "Ａ.example", "role": "override_owner"},
      "baseline": {"canonical": null, "error": "invalid IDN domain"},
      "approved": {"canonical": "a.example", "error": null}
    }
  ]
}
```

- `meta` is sent as its JSON serialization.
- `doc1` (a JSON value) is serialized and sent as `doc1`. `doc1_text` replaces it when the exact bytes matter, as for the decision 6 numbers, and is sent as its UTF-8 bytes, unparsed.
- `baseline` is the golden `data` object. `baseline_source` says where it was captured: `"swift"` for the Swift behavior the port started from, `"rust"` for an op with no Swift implementation.
- `approved` is present exactly when the unified behavior, the Rust port that both the App and the resolver call, returns something other than `baseline`. A vector whose unified result equals `baseline` has no `approved`. Every `approved` vector has a `note` that starts with the name of its decision class (see "Vectors with two columns"). `cargo test -p macdns-config` checks the unified behavior and uses `approved` when present and `baseline` otherwise.
- `"*"` as an expected string means any non-empty string. It marks rejections whose reason text is not frozen.
- Expected documents appear decoded under `document`, standing for `document_b64`. Compare them as JSON values: object key order is irrelevant, `true` and `false` never equal `1` and `0`, and numbers compare by value.
- `number_checks` pin a number inside `data` by its text. `path` walks keys and array indexes from the root of `data`, `baseline_text` is what `JSONSerialization` writes for the value, and `approved_decimal` is the RFC 8259 exact decimal the Rust port must preserve, normalized as in decision 6.
- `baseline_source: "rust"` marks an op with no Swift implementation. Its baseline is the Rust behavior, and only `cargo test` asserts it.

## Ops

### `domain_canonicalize`

| | |
| --- | --- |
| `meta` | `name: string`, `role: "override_owner" \| "forward_zone" \| "rdata_target"` |
| `data` | `canonical: string \| null`, `error: string \| null` |
| Swift | `DNSPolicySemanticPolicy.canonicalName(_:role:)` for the two owner roles. `rdata_target` has no Swift caller and is exercised by the Rust fixture runner |

Accepted: `canonical` is the lowercase A-label form without the root dot, with `*.` kept for a wildcard owner, and `error` is null. Rejected: `canonical` is null and `error` is the reason. For `rdata_target` the op only validates, so `canonical` is always null.

The owner roles trim surrounding whitespace before validating, with the same set as `policy_validate_structural` (Darwin's `CharacterSet.whitespacesAndNewlines`, U+200B included). `rdata_target` does not.

### `ui_validate_domain`

| | |
| --- | --- |
| `meta` | `domain: string`, `allows_single_label_host: bool` |
| `data` | `error: string \| null`, `canonical_host: string \| null`, `comparable_domain: string` |
| Swift | `DomainValidator.validate(_:allowsSingleLabelHost:)` reads `error`. `canonical_host` and `comparable_domain` have no Swift reader and are exercised by the Rust fixture runner |

A domain that starts or ends with whitespace of the `policy_validate_structural` set (U+200B included) is rejected with the invalid-characters message, because the save gate refuses it. U+200B inside the name is left to UTS-46, which deletes it.

`canonical_host` and `comparable_domain` are computed whether or not the domain is valid. `canonical_host` only encodes: it strips one root dot and a `*.` prefix, encodes each label, and is null only when a label cannot be encoded. It does not check characters, so `a_b.com` stays `a_b.com` and `a。test` encodes as the single label `xn--atest-7t3d`. `comparable_domain` is `canonical_host`, or the lowercased input when that is null.

The `validate*WithErrorBinding` helpers are not ops and stay in Swift (`DomainValidator`): an empty input clears the binding and returns false, anything else maps `error` onto the binding.

### `ui_validate_ip`

| | |
| --- | --- |
| `meta` | `value: string`, `family: "ipv4" \| "ipv6" \| "forward_target"` |
| `data` | `error: string \| null` |
| Swift | `DomainValidator.validateIP` with `family: "forward_target"`. `ipv4` and `ipv6` have no Swift caller and are exercised by the Rust fixture runner |

### `ui_validate_override_value`

| | |
| --- | --- |
| `meta` | `value: string`, `qtype: string` |
| `data` | `error: string \| null` |
| Swift | `DomainValidator.validateOverrideValue(_:forType:)` |

This is the UI check, not the save gate. It accepts any value for a type it has no rule for, `SRV` included, while `policy_validate_semantic` rejects `SRV` and unknown types.

### `ui_public_tld_warning`

| | |
| --- | --- |
| `meta` | `domain: string` |
| `data` | `warning: string \| null` |
| Swift | `DomainValidator.publicTLDWarning(forOverrideDomain:)` |

### `ui_reserved_tlds`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `data` | `tlds: [string]`, the 18 reserved TLDs in ascending byte order |

### `policy_metadata`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `data` | `config_defaults: {is_enabled, dnssec_enabled, log_queries_enabled, log_replies_enabled, prefetch_enabled, serve_expired_enabled, dns_answer_refinement_enabled, block_doh_dot_enabled}`, `history_retention_day_choices: [int]`, `history_popular_count_choices: [int]`, `history_popular_day_choices: [int]`, `history_default_enabled: bool`, `history_default_retention_days: int`, `history_default_popular_count: int`, `history_default_popular_days: int`, `history_single_lookup_days: int`, `history_host_page_size: int`, `history_log_page_size: int`, `history_top_blocked_limit: int`, `doh_provider_ids: [string]`, `doh_default_provider_ids: [string]`, `doh_provider_hosts: {cloudflare, google, quad9}`, `doh_dispatch_mode_ids: [string]` (indexed by FFI value), `doh_default_dispatch_mode: string`, `blocklist_categories: [{identifier, name, default_level, is_binary}]`, `blocklist_levels: [{category, level, list_id, entry_name}]`, `local_record_types: [string]`, `rebinding_default_enabled: bool`, `rebinding_range_ids: [string]`, `rebinding_default_blocked_range_ids: [string]` |
| Swift | `QueryHistorySettings` choices and `default`, `historySingleLookupDays` (the Queries Log caption and empty note), `DoHProviderID.defaultProviders` and `DoHDispatchMode.defaultMode`, all read through `PolicyMetadata` (`Sources/Shared/PolicyMetadata.swift`), which checks the provider and mode ids against `DoHProviderID.allCases` and `DoHDispatchMode.allCases`. `PolicyMetadata.blocklistCatalog` (`BlocklistCatalog`) checks the category identifiers against `BlocklistCategory.allCases` in order and feeds `CategoryLevel.availableLevels(for:)`, `BlocklistSettings.level(for:)`, `setLevel(_:for:)`, the default `BlocklistSettings` profile and the exact lookup of history tags. `localRecordTypes` feeds `LocalRecordShortcut.recordTypes` and the type pickers of `OverridesPopover` and `OverridesSection` |

The blocklist catalog has one owner, `macdns_config::blocklist_catalog`, which the Agent (`blocklist_ops.rs`), the scheduler (`blocklist_scheduler`) and the fresh-install profile (`BlocklistFragment::default_profile`) read too. `blocklist_categories` lists the categories in App order. `identifier` is the persisted `identifier` and the tag lookup history records, `name` the persisted name of the category, `default_level` the level of a fresh install, `is_binary` true when the category offers a single non-disabled level with an empty `display_name` (`adult`, `social`). `blocklist_levels` holds one row per level a category offers, in category order and lightest first, flat so `data` stays at depth 3. `level` is one of `light`, `normal`, `pro`, `pro_plus`, `ultimate`, `list_id` the persisted `level` of the category entry, `entry_name` its persisted `name`. Every category also offers `disabled`, which writes no entry and is not listed. A persisted `level` that is not one of the category's `list_id`s reads as `disabled`. Identifiers and list ids are persisted, so none may change.

`history_single_lookup_days` is `HISTORY_SINGLE_LOOKUP_DAYS`, the one constant the history store purges single lookups by and the Agent's Queries zoom rule (`macdns-agent/src/history_view.rs`) reads.

Level labels (`Pro+`), category descriptions and the names of DoH providers and modes stay in Swift. They are presentation, not policy.

### `canonicalize_doh_providers`

| | |
| --- | --- |
| `meta` | `providers: [string]` |
| `data` | `providers: [string]` |
| Swift | `DoHProviderID.canonicalized(_:)` |

Keeps the known ids once each, in the canonical order `cloudflare`, `google`, `quad9`. Ids are case-sensitive. When none is known the result is every provider. An absent `dohProviders` key is the caller's to handle: it sends the defaults.

### `rebinding_parse_settings`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `doc1` | configuration object (at least the `rebinding*` keys) |
| `data` | `enabled: bool`, `blocked_ranges: [string]`, `allowed_domains: [{id, domain, enabled}]` |
| Swift | `RebindingPolicyBridge.parseSettings(from:dylib:)` |

Fail-closed reader of `rebindingProtectionEnabled`, `rebindingBlockedRanges`, and `rebindingAllowedDomains`. Non-boolean `rebindingProtectionEnabled` defaults to `true`. Any unknown range id or non-string entry in `rebindingBlockedRanges` falls back to all default ranges, while an explicit empty array `[]` stays empty. Any malformed or invalid domain entry in `rebindingAllowedDomains` makes the list read as empty.

### `rebinding_domain_status`

| | |
| --- | --- |
| `meta` | `domain: string`, `block_rule: string` |
| `doc1` | `{"entries": [{"domain": string, "enabled": bool}]}` |
| `data` | `valid: bool`, `is_covered: bool`, `matching_entry_index: int \| null`, `target_domain: string \| null`, `next_domain_to_allow: string \| null` |
| Swift | `RebindingPolicyBridge.domainStatus(domain:blockRule:entries:dylib:)` |

Evaluates `domain` (and any secondary target owner named in `block_rule` as `... via <target>`) against `rebindingAllowedDomains` using the resolver's UTS-46 strict rule identity (`matching_entry_index`, keeping `straße.example` and `strasse.example` distinct) and enabled rule coverage (`is_covered`, requiring both `domain` and any `target_domain` to be covered, with `next_domain_to_allow` naming the next domain still needing approval).

### `policy_validate_structural`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `doc1` | the configuration object, at least its `customZones` and `dnsOverrides` |
| `data` | `error: string \| null`, `document_b64: string \| null` |
| Swift | `DNSPolicyStructuralPolicy.validate(_:dylib:)`. Rust: `policy_structural::validate`, called from `config_tx.rs` |

Accepted: `error` is null and `document_b64` holds the normalized document. Absent collections become `[]`. Each entry keeps its unknown keys, its known keys are rewritten in canonical form (`id` as an uppercase UUID), and keys outside the two collections are kept unchanged. Numbers in unknown keys survive as exact decimals (decision 6). Rejected: `document_b64` is null and `error` is a reason for the log, whose text is not frozen.

An entry is rejected when it is not an object or misses a field. Zones need `id`, `domain`, `forwardIP` and `enabled`. Overrides need `id`, `domain`, `value`, `qtype` and `enabled`. Beyond that:

- `id` is parsed as Foundation's `UUID(uuidString:)` parses it: 8-4-4-4-12 hex digits in either case, no braces, no surrounding whitespace, and nothing after the 36 characters except a NUL and whatever follows it. Foundation reads the string as a C string, so `<uuid>\u0000junk` was accepted by every earlier build and is accepted here, written back as the canonical uppercase UUID. The whitespace check covers the whole string, the tail included. It is unique across both collections, compared by canonical value, so case and the tail do not matter.
- `domain`, `forwardIP` and `qtype` are non-empty strings without leading or trailing whitespace of Darwin's `CharacterSet.whitespacesAndNewlines`: Unicode `White_Space` plus U+200B ZERO WIDTH SPACE, 26 code points. U+FEFF and U+180E are not in it.
- `value` is any string, the empty string included, with whitespace kept exactly.
- `enabled` is a JSON boolean. `0`, `1`, `1e0`, strings and `null` are rejected.
- A collection that is present but not an array, `null` included, is rejected.

A document whose normalized form would exceed 128 MiB (exact decimals can be much longer than the exponents they replace) is `invalid_argument` on `doc1`, checked after the structural verdict.

`DNSPolicyStructuralPolicy.validate` sends only the known fields of each entry and merges the result back into the full dictionary itself. The op still honors the full contract above.

### `policy_validate_semantic`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `doc1` | same as `policy_validate_structural` |
| `data` | `stage: "structural" \| "semantic" \| null`, `error: string \| null` |
| Rust | `validate_dns_policy` in `macdns-agent/src/config_tx.rs`: `policy_structural::validate`, then `RuntimeSnapshot::first_rejection`, the order every writer applies. Swift applies the same two halves through `DNSPolicyStructuralPolicy.validate` and `policy_validate_semantic_entries` |

`stage` is null when the policy is accepted. `"structural"` comes with a log reason that is not frozen. `"semantic"` comes with the exact rejection, which names the first rejected record as `override <domain> <qtype>: <reason>` or `forward zone <domain>: <reason>`. Disabled entries are skipped, and every enabled override is checked before any zone.

Generic record types such as `CAA` are validated offline by name only, against the 36 types hickory can name. Their value is parsed when the resolver applies the snapshot, and a rejection there keeps the previous snapshot (decision 5(b)).

### `policy_validate_semantic_entries`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `doc1` | `{"customZones": [{"domain", "forwardIP", "enabled"}], "dnsOverrides": [{"domain", "qtype", "value", "enabled"}]}`, exactly these keys, strings and JSON booleans. Anything else is `invalid_argument` on `doc1`. |
| `data` | `error: string \| null` |
| Swift | `DNSPolicySemanticPolicy.rejection(zones:overrides:)` |

The semantic half of `policy_validate_semantic` without the structural half: `DNSPolicySemanticPolicy.rejection(zones:overrides:)` sends entries it already holds as typed values, which never passed structural validation (an empty domain is a semantic `domain is empty`). Same rules, order and rejection texts. It has no fixture of its own: `DNSPolicySemanticFacadeTests` and the `policy_validate_semantic` vectors cover its rules.

### `policy_build_runtime_snapshot`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `doc1` | same as `policy_validate_structural` |
| `data` | `error: string \| null`, `document_b64: string \| null` |
| Rust | `build_runtime_policy_snapshot` in `macdns-agent/src/config_tx.rs`, whose bytes the Agent hands to the resolver snapshot apply unchanged |

`document_b64` decodes to `{"overrides": [{"domain", "qtype", "value"}], "forwardZones": [{"domain", "forwardIP"}]}`: the enabled entries, in document order, with `domain` as written. The op applies structural validation only. Semantic checks run when the resolver applies the snapshot. A structural rejection returns a null document and a log reason.

### `ui_validate_cname_exclusivity`

| | |
| --- | --- |
| `meta` | `domain: string`, `qtype: string`, `exclude_id: string \| null` (a UUID in either case) |
| `doc1` | `{"dnsOverrides": [...]}`, the existing overrides in the structural shape. A list that fails structural validation is `invalid_argument` on `doc1`. |
| `data` | `error: string \| null` |
| Swift | `DomainValidator.validateCNAMEExclusivity(domain:qtype:existingOverrides:excludeId:)` |

Names compare by `comparable_domain`. The message quotes the existing entry's domain as stored.

### App decisions

These ops make decisions for the App. Their inputs are facts the App observed, their answers codes it maps to its own state and messages. UI timing (retry backoff, spinners) stays in Swift. The Swift row names the caller.

#### `persisted_state_load_decision`

| | |
| --- | --- |
| `meta` | `error: "timeout" \| "agent_not_responding" \| "connection_interrupted" \| "agent_state_unreadable" \| "decoding_failed" \| "agent_error"` (the `XPCError` of the Agent load), `can_use_state_file_fallback: bool` (no Agent can run, `AgentStateFileFallbackPolicy`) |
| `data` | `decision: "retry" \| "use_state_file_fallback" \| "invalid_configuration"`, `unavailable_reason: "timeout" \| "agent_not_responding" \| "connection_interrupted" \| "state_read_failure" \| null` |
| Swift | `PersistedStateLoadPolicy.decision(for:canUseStateFileFallback:)`, which the persisted-state load in `AppViewModel` calls |

The App reads `state.json` itself only when the Agent did not answer and cannot run. An Agent that answered it could not read the file (`agent_state_unreadable`) owns it, so its load is retried. `unavailable_reason` is the reason the App shows while it retries, and the reason it keeps when the file fallback leaves the state unavailable. It is null only for `invalid_configuration`.

#### `state_file_fallback_outcome`

| | |
| --- | --- |
| `meta` | `state_file: "valid" \| "missing" \| "invalid_configuration" \| "io_failure"` (the answer of `load_and_validate_state_file`), `support_directory_exists: bool` |
| `data` | `outcome: "apply_file" \| "agent_setup_required" \| "invalid_configuration" \| "unavailable"` |
| Swift | `StateFileFallbackPolicy.outcome(stateFile:supportDirectoryExists:)`, which the state file fallback in `AppViewModel` calls |

A fresh install is a missing file, or an I/O failure while the support directory does not exist (the lock cannot be opened on a pristine Mac). Only Enable may proceed then. Any other I/O failure stays `unavailable` and is never replaced by defaults.

#### `blocklist_settings_load_source`

| | |
| --- | --- |
| `meta` | `agent_has_settings: bool`, `file_has_settings: bool \| null` (null until the App has read `state.json`) |
| `data` | `resolution: "apply_agent" \| "read_file" \| "apply_file" \| "keep_unavailable"` |
| Swift | `BlocklistSettingsLoadResolution.resolve(agentSettings:fileSettings:)`, which asks twice: without the file, then with it when the answer is `read_file` |

The Agent's settings win, and the file is read only when the op answers `read_file`. When both fail the settings stay unavailable, so in-memory defaults never overwrite the user's categories.

#### Local Record shortcuts

| Op | `meta` | `data` | Swift |
| --- | --- | --- | --- |
| `local_record_block` | `host: string` | `status: "available" \| "blocked" \| "unavailable"`, `reason: string \| null`, `enable: [int]`, `add: [{qtype, value}]` | `LocalRecordShortcut.block(for:in:)`, `blocking(_:in:)` |
| `local_record_unblock` | `host: string` | `remove: [int]` | `LocalRecordShortcut.unblocking(_:in:)` |
| `local_record_add` | `host: string`, `qtype: string`, `value: string` | `error: string \| null`, `can_add: bool` | `LocalRecordShortcut.addCheck(host:qtype:value:in:)`, `adding(host:qtype:value:to:)` |
| `local_record_initial_type` | `lookup_type: string \| null` | `qtype: string` | `LocalRecordShortcut.initialType(forLookupType:)` |

The first three take `doc1` as `{"dnsOverrides": [...]}` in the structural shape, as `ui_validate_cname_exclusivity` does, and answer with indexes into that array. Blocking a host writes A `0.0.0.0` and AAAA `::`. A host's records match by `comparable_domain`, so `Ａ.example` and `a.example` are one host. `blocked` means both records are on, decided before the name is checked, so a blocked host can always be unblocked. `available` turns on the records at `enable` and appends `add` for the host, in that order of records: a blocking record that is off is turned on instead of being added twice, unless another spelling of the host has it on already, because the save gate refuses two enabled copies of one record. `enable` and `add` are empty unless `available`. `unavailable` and `local_record_add` give as `reason` and `error` the text the editor's validators return (`ui_validate_domain`, `ui_validate_cname_exclusivity`, `ui_validate_override_value`), never a text of their own. An empty value has no `error` yet, but the name and the type are already checked, and `can_add` is false. `local_record_unblock` removes the blocking records of the host whether on or off and keeps its other records. `local_record_initial_type` answers the looked-up type when it is one of `local_record_types` (case-sensitive), `A` otherwise.

#### `history_settings_parse`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `doc1` | configuration JSON object with optional `queryHistoryEnabled`, `queryHistoryRetentionDays`, `popularPrefetchCount`, `popularPrefetchDays` keys |
| `data` | `enabled: bool`, `retention_days: int`, `popular_count: int`, `popular_days: int` |

Lenient reader for display (`QueryHistorySettings.persisted(in:)`). Missing or mistyped keys fall back to `HISTORY_DEFAULT_*`. Booleans are not accepted as integers and integers are not accepted as booleans. Valid stored integers are returned as-is without clamping.

#### `history_settings_set_retention`

| | |
| --- | --- |
| `meta` | `enabled: bool`, `retention_days: int`, `popular_count: int`, `popular_days: int`, `new_retention_days: int` |
| `data` | `enabled: bool`, `retention_days: int`, `popular_count: int`, `popular_days: int`, `popular_day_choices: [int]` |

Updates `retention_days` to `new_retention_days`, computes `popular_day_choices` as `HISTORY_POPULAR_DAY_CHOICES` filtered to `<= new_retention_days`, and clamps `popular_days` to the last element of `popular_day_choices` when `popular_days > new_retention_days` (keeping `popular_days` if no choice fits).

#### `doh_toggle_provider`

| | |
| --- | --- |
| `meta` | `selected: [string]`, `provider: "cloudflare" \| "google" \| "quad9"` |
| `data` | `providers: [string]`, `changed: bool`, `can_deselect: bool` |

Canonicalizes `selected` (only known ids in canonical order, falling back to defaults when none are known), then removes `provider` if present and more than one remains (`changed: true`), keeps it if it is the last remaining provider (`changed: false`), or adds it in canonical order if absent (`changed: true`). `can_deselect` is `providers.len() > 1`.

#### `allowlist_domain_status`

| | |
| --- | --- |
| `meta` | `domain: string` |
| `doc1` | `{"entries": [{"domain": string, "enabled": bool}]}` |
| `data` | `valid: bool`, `is_covered: bool`, `matching_entry_index: int \| null` |

Evaluates `domain` against allowlist entries using the allowlist validator (`ui_validation::validate_domain(..., false)`) and LMDB `AllowlistDb` canonicalization (`*.` and trailing root dot stripped, lowercase ASCII / UTS-46 strict IDNA). An invalid `domain` answers `{valid: false, is_covered: false, matching_entry_index: null}`. `matching_entry_index` is the first entry (enabled or disabled) with the same canonical domain. `is_covered` is true when any enabled entry matches exactly or is a multi-label parent of `domain` (bare single-label entries only match exact names).

## Vectors with two columns

Each `approved` vector belongs to one of these classes, and its `note` starts with the class name.

- **Decision 5(a)**, IDNA: the `Ａ.example` owner, the `Ａ.example` CNAME target, the `K.example` owner (U+212A), the `K.example` RDATA target (U+212A) and the `é.xn--4db` owner move to the `idna::domain_to_ascii_strict` result. `Tests/Fixtures/domain-name-conformance.json` carries the same 5 vectors, whose `swift` column equals `rust` because the Swift validators call the Rust port.
- **Strict addresses**: user input and system configuration parse as Rust `IpAddr::from_str` parses them. IPv4 is four decimal octets without leading zeros (`01.2.3.4`, `010.0.0.1`, `::ffff:01.2.3.4` are rejected), IPv6 has no `%scope` (`fe80::1%en0`, `fe80::1%`), and a string holding NUL is rejected instead of being cut at it. The UI keeps its existing messages: `Invalid IPv4 address`, `Invalid IPv6 address`, `Invalid IP address`.
- **Owners follow the resolver**: override owners and forward-zone apexes accept exactly what `domain_name::canonicalize` accepts, with its canonical form. That takes in UTS-46 mappings (`ﬁ`, `①`, `ⅷ`, `ⓐ`, `ǅ`), symbols (`☃.test`), deleted code points (`corp​.example` with U+200B is `corp.example`, so beside `corp.example` it is a duplicate entry) and an A-label beside a Unicode label. It drops names Swift accepted and IDNA refuses: `--` in positions 3 and 4 of a label in a non-ASCII name, and Arabic-Indic digit labels that break the Bidi rule.
- **RDATA targets follow the resolver**: CNAME, PTR, NS and MX targets apply Swift's target rules intersected with what hickory's `Name::from_str` accepts, with hickory's UTS-46 flags (`Hyphens::Allow`). Mapped code points such as `ﬁ` are accepted. A non-ASCII label separator (`a。example`), a non-ASCII label holding `\` (the label is the text between unescaped dots, so `host\.café.example` is refused like `café\.host.example`, and `host\.east.café.example` stays accepted), a non-ASCII label starting with `_` and a label UTS-46 refuses (U+200C) are rejected. An empty target and `.` stay rejected.
- **Decision 6**, numbers: the `decision 6 number` vectors in `policy_validate_structural` send `1e16`, `92233720368547758e2`, `0.092233720368547758e20`, `7.1`, `7.10000000000000000` and `2.0000000000000004` in unknown keys.

Rejection texts in `approved` reuse the Swift wording wherever the baseline already freezes a message for the same verdict.

# `dns_config_store_json` fixtures

These fixtures pin the store ops: the `state.json` persistence engine in `macdns-config`. `Tests/Fixtures/state-golden/` holds the 23 golden files. The blocklist ops (`store-blocklist_*.json`) have no Swift implementation: their `baseline_source` is `"rust"`, and only `cargo test` runs them.

| Files | What they pin |
| --- | --- |
| `store-<op>.json` | The `meta`, `doc1`, `doc2` and files each op takes, the `data` it returns and the files it leaves. One file per op, except `full_config_transaction`, which holds sequences. |
| `../state-golden/<name>.json` | One `state.json` and six runs over it: every reader, the bootstrap and the App and Agent writers. |

`macdns-config` runs every `store-<op>.json` and `state-golden/*.json` fixture in `cargo test -p macdns-config` (`src/store_fixture_tests.rs`), using `approved` where present and `baseline` otherwise.

## Envelope and limits

The envelope is the one above: `{"ok": true, "data": {...}}` for every call that reaches an op, `{"ok": false, ...}` only for a malformed call. A lock that cannot be taken, an I/O error, a file above 16 MiB or a result above a size limit is a status inside `data`, never `"ok": false`. `doc1` and `doc2` follow the rules of the validate ops, except that a store op lists which of them it takes.

| Limit | Value | Applies to |
| --- | --- | --- |
| Existing `state.json` | 16,777,216 bytes | Every op that reads the file. A larger file is `file_too_large`: never parsed, never quarantined, never rewritten. |
| Written `state.json` | 16,777,216 bytes | Every writer, checked before the first rename. `prepare_full_config_save` checks the accepted document and the rollback document. |
| `blocklist` fragment | 128 categories, 1,048,576 bytes compact | Every writer of the fragment. |

Documents travel as base64 fields: `document_b64`, `canonical_document_b64`, `ui_document_b64`, `blocklist_settings_b64`, `accepted_document_b64`, `rollback_document_b64`, `previous_b64`. The envelope stays at depth 2.

## Fixture format

```json
{
  "op": "cas_save_app_fallback",
  "baseline_source": "swift",
  "vectors": [
    {
      "name": "unique within the file",
      "note": "why the vector exists; starts with its class when approved differs",
      "files": {"state.json": {"text": "{\"configRevision\":7}"}},
      "meta": {"op": "cas_save_app_fallback", "state_path": "@DIR@/state.json", "expected_revision": 7, "timestamp": 800000000.25, "preserve_persisted_blocklist_last_updated": true},
      "doc1": {"text": "{\"isEnabled\":true}"},
      "baseline": {"status": "refused", "revision": null},
      "baseline_files_after": {"state.json": "unchanged"},
      "approved": {"status": "conflict", "revision": null}
    }
  ]
}
```

A vector with `steps` runs each step in order on the same directory. Each step has `meta`, optional `doc1` and `doc2`, and its own columns.

Inputs:

- `files` is the directory before the call, keyed by name relative to `@DIR@`. A value is a part spec, `{"directory": true}` or `{"symlink": "<target>"}`.
- A part spec (`doc1`, `doc2`, a file) is `{"text": s}` for the UTF-8 bytes of `s`, `{"hex": h}` for raw bytes, `{"generate": {prefix, fill, suffix, total_bytes}}` for `prefix`, then the one-byte `fill` repeated, then `suffix`, exactly `total_bytes` long, or `{"repeat": {prefix, item, count, suffix}}` for `count` copies of `item` joined by commas.
- `@DIR@` in `meta` is a fresh empty directory. `@REVISION@` (in `meta` or a `doc1` text) is the revision the same column extracts from the initial `state.json`, 0 when it has none. `@TX_ID@` is the id the earlier step of the sequence returned.

Columns:

- `baseline` is the `data` the Swift code returns today, `approved` the `data` the Rust port must return where it differs. A vector without `approved` expects `baseline` from both. Every `approved` comes with a `note` that names its class (see "Vectors with two columns").
- `baseline_files_after` and `approved_files_after` describe the directory after the call, keyed like `files`: `"unchanged"` (the bytes before the call), `"input"` (the original `state.json` bytes under another name, as a quarantine), `null` (absent), `{"directory": true}`, `{"symlink": t}`, `{"text": s}` (the UTF-8 content), `{"hex": h}`, or `{"bytes": n, "sha256": h}` above 64 KiB. Lock files and `blocklist_settings.json` are not listed. A top-level `"timestamp"` the Swift writers stamp from the clock reads `@TIMESTAMP@` in a `text`.
- `{"json": s}` appears only in `approved_files_after`: the file must hold the JSON value of `s`. The plan fixes the values a writer keeps, not its byte layout, so a written file is compared as a value.
- `baseline_projection`, left on the `Agent save` run of `v1-full`, records a `blocklist_settings.json` side file: `{"file_bytes": n, "value": <content of its value re-serialized with sorted keys>}`. No runner checks it, and no writer emits that file.

Comparison:

- Documents inside `data` (`document`, `canonical_document`, `ui_document`, `blocklist_settings`, `accepted_document`, `rollback_document`, `previous`) are JSON texts standing for the decoded base64 field. They are texts, not nested values, because a Foundation reader of this fixture would drop a leading U+FEFF and round the exact decimals before comparing. In `baseline` they are Foundation's compact output with sorted keys and unescaped slashes. Everywhere else they compare as JSON values: object key order is irrelevant, the first of two duplicate keys wins, numbers compare as exact decimals (`7.1` equals `7.10000000000000000`, `2.0000000000000001` does not equal `2`), `true` never equals `1`, and every Unicode scalar of a string counts, U+FEFF included.
- A document above 64 KiB is `{"bytes": n, "sha256": h}` of that compact sorted-key form.
- `"*"` stands for any non-empty string: a reason text or an id that is not frozen.
- A key missing from an expected `data` object must be missing from the answer. `null` means present and null.

## Depth

Foundation counts open objects and arrays, the root included. `jsonObject(with:)` reads 513 of them when the innermost is empty and 512 when it holds anything, as if a value inside a container were one more level, and `isValidJSONObject` accepts 512. In this section "depth N" is the number of arrays below the root object: `v1-depth-511` holds 512 open containers and is served over XPC, `v1-depth-512` holds 513, which XPC refuses and the App fallback reads. The validate ops above count the root. Read that way, `MAX_JSON_DEPTH = 512` refuses `v1-depth-512`, a file the App's Foundation readers accept, so a store op that reads `state.json` from disk accepts the nesting `jsonObject(with:)` accepts (`macdns_config::state_file::within_read_depth`). The `doc1` and `doc2` of a store op are documents Swift decoded the same way, so `dns_config_store_json` accepts that nesting in them too: 513 open containers with an empty innermost, 512 otherwise, and anything deeper is `depth_exceeded`. `meta` and the validate ops keep the 512 limit.

## Store ops

Every op that takes `state_path` takes `state.json.lock` beside it, unless `assume_locked` is true. The lock never creates a missing parent directory. An op that cannot take it returns `io_failure` (`refuse_unreadable` for `bootstrap_state`).

### Reads

| Op | `meta` | `data` | Production caller |
| --- | --- | --- | --- |
| `load_raw` | `state_path`, `assume_locked: bool` | `status: "missing" \| "valid" \| "invalid" \| "file_too_large" \| "io_failure"`, `document?`, `extracted_revision?`, `reason?` | none (exercised by the Rust fixture runner) |
| `load_and_validate_state_file` | `state_path`, `assume_locked: bool` | `status: "missing" \| "valid" \| "invalid_configuration" \| "file_too_large" \| "io_failure"`, `extracted_revision?`, `canonical_document?`, `ui_document?`, `blocklist_settings_status?: "valid" \| "missing" \| "malformed"`, `blocklist_settings?`, `reason?` | `StateFileFallbackRead.read` (`Sources/MacDNS/Services/StateFileFallbackRead.swift`) |
| `build_full_config_read_response` | `state_path` | `status: "loaded" \| "incompatible_schema" \| "invalid" \| "file_too_large" \| "io_failure"`, `extracted_revision?`, `canonical_document?`, `ui_document?`, `version?`, `reason?` | none (exercised by the Rust fixture runner). It formats the read that the Agent serves through `build_full_config_read_wire_json` (`AgentEngine::read_full_config_wire_json`) |

`load_raw` first judges the schema and the settings on the file's text as `bootstrap_state` does: a malformed `schemaVersion` (`0`, `1.0000000000000001`) or a known key holding a number f64 cannot hold is `invalid`, and a newer schema is `valid`, refused by the Agent itself. It returns the document with keys sorted by byte and every number as the file wrote it. The Agent decodes it with `JSONSerialization`, so it leaves out what Foundation cannot hold: every key, at any depth, that starts with U+FEFF, and every top-level key but `blocklist` whose value holds a number f64 cannot hold. A finite number Foundation refuses is spelled as its f64 in Rust's shortest form (`100000000000000000e128` is `1e145`): an exponent longer than 4 characters with its sign (`1.5e-0000400`), or more than 17 digits whose 128-bit decimal exponent leaves `-128..=127`, or more than 100 digits (`store_read::foundation_reads`). `accepted_document`, `rollback_document` and `ui_document` leave out and spell the same, while the transaction commits and rolls back the documents with every key the file held. A `blocklist` beyond f64 stays, so Foundation refuses the document instead of reading the fragment as missing. The value is exact and the text never grows past the file, so `100000000000000000e127` stays 22 bytes instead of its 145-digit decimal. Compare documents by value, never by text. The same holds for `accepted_document` and `rollback_document` of `prepare_full_config_save`. A file whose UTF-8 text exceeds the 96 MiB of an ABI document is `file_too_large`, kept like any file above 16 MiB.

`load_and_validate_state_file` and `build_full_config_read_response` both remove `blocklist` from `canonical_document` and `ui_document`. `ui_document` sets `configRevision` to `extracted_revision` and omits `timestamp`, unknown values f64 cannot hold and keys starting with U+FEFF. `canonical_document` keeps every other key with its exact value. A known key (one of `normalization::defaults()`) holding a number f64 cannot hold makes the file `invalid_configuration` or `invalid`. `blocklist_settings` is the fragment in `BlocklistSettingsTransactionPolicy.fragment` form, without `db_base_path`, and `last_updated` beyond f64 reads as absent. `build_full_config_read_response` checks the schema before the policy and checks `ui_document` against `isValidJSONObject` after removing `blocklist`. `load_and_validate_state_file` does not check the schema: a save is what refuses a newer schema. Both documents write every number as the file spells it, except the finite numbers Foundation refuses, which `ui_document` spells as `load_raw` does, so a 16 MiB file never grows into a reply the App cannot decode in time (`100000000000000000e127` is 145 digits as an exact decimal), and readers compare them as values. A `valid` answer of `load_and_validate_state_file` names in `reason` the keys it left out of `ui_document` and a `last_updated` it read as absent.

`extracted_revision` is an exact integer in `0..=Int64.max`. Anything else (a real fraction, a negative, a bool, a string, `9223372036854775808` or more) is 0, and an object without the key is 0. A relative `state_path` is `invalid_argument`.

### Pure ops

| Op | Input | `data` | Production caller |
| --- | --- | --- | --- |
| `compare_key_subset` | `meta.keys: [string]`, `doc1`, `doc2` | `equal: bool` | `FullConfigSaveCoordinator.holds` and `reconcile` |
| `schema_compatibility` | `doc1` | `compatibility: "current" \| "incompatible" \| "malformed"`, `version: int \| null` | `store_revision::schema_compatibility`, called from `macdns-agent` (`lifecycle.rs`, `captive_orch.rs`) |
| `revision_extract` | `doc1` | `revision: int` | `ConfigRevisionPolicy.revision(from:)` (Swift) and `store_revision::revision` (`macdns-agent`) |
| `normalize_full_config` | `doc1` candidate, optional `doc2` persisted | `status: "normalized" \| "rejected"`, `document`, `reason`, or `status: "too_large"`, `reason` | `normalization::normalize_full_config`, called from `macdns-agent` (`lifecycle.rs`, `captive_orch.rs`) and `macdns-resolver` (`blocklist.rs`) |
| `validate_history_settings` | `doc1` | `error: string \| null`, `settings: {enabled, retention_days, popular_count, popular_days} \| null` | `config_tx::history_integer_written_as_float`, then `normalization::history_settings` (`macdns-agent`, through `policies::history_settings_outcome` and `lifecycle.rs`) |
| `validate_allowlist` | `doc1` | `status: "missing" \| "valid" \| "invalid"`, `domains: [{id, domain, enabled}] \| null` | `normalization::allowlist`, called from `macdns-agent` (`allowlist_ops.rs`) and `macdns-resolver` (`blocklist.rs`) |
| `full_config_rebase` | `meta.{keys: [string], already_rebased: bool, edit_base_provenance, authoritative_provenance}`, optional `doc1` edit base, optional `doc2` authoritative | `decision: "resend" \| "drop_conflict" \| "drop_exhausted"` | `FullConfigSaveCoordinator.rebaseDecision` |
| `full_config_write_landing` | `meta.{expected_revision: int, authoritative_provenance}`, optional `doc1` snapshot written, optional `doc2` authoritative | `verdict: "landed" \| "not_landed" \| "overtaken"` | `FullConfigSaveCoordinator.landing` |
| `full_config_changed_keys` | `doc1` edit, `doc2` refused write | `keys: [string]` | `FullConfigSaveCoordinator.changedKeys` |

The three save decisions serve the App's save coordinator, which keeps the save state (pending, stalled and refused writes, the revision it holds) in Swift. They compare values as `compare_key_subset` does. A provenance is `"rust_exact"` (read by this crate from the Agent or `state.json`), `"legacy_agent"` (served by an Agent built before this crate read `state.json`: its numbers went through Foundation, so it proves nothing) or `"in_memory"` (a dictionary the App built). An absent document proves nothing either.

- `full_config_rebase` decides an edit that could not be written on the revision the App held: it is sent again at most once, and only when every value it writes (`keys`) still holds, in the authoritative configuration, the value of the edit base. Then the answer is `resend`, or `drop_exhausted` when it was already sent again once. Otherwise, a provenance of `legacy_agent` or an absent document included, it is `drop_conflict`. The App replaces a dropped edit with the authoritative configuration and maps `drop_exhausted` to the outcome of the path that called it.
- `full_config_write_landing` judges a write the Agent never answered, sent on `expected_revision`. `landed`: the authoritative revision is past it and every value of the snapshot holds; the Agent may have consumed more revisions for state of its own. `not_landed`: the authoritative revision is still `expected_revision`. `overtaken`: anything else, a `legacy_agent` answer and an absent authoritative document included, handled like a conflict.
- `full_config_changed_keys` lists, in byte order, the keys of the edit whose value differs from the refused write, `configRevision` and `timestamp` excluded. A key only the refused write holds is not an edit.

`compare_key_subset` keeps only `keys` in both documents, drops `configRevision` and `timestamp`, and compares the rest as exact values. `schemaVersion` is an exact integer: 1 is current, 2 up to `Int64.max` is incompatible, anything else (0, a real fraction, a value above `Int64.max`) is malformed. `too_large` is an operational status, not a verdict on the document. `normalize_full_config` returns every number they do not change with its source lexeme, and answer `{"status": "too_large", "reason"}` only instead of a result longer than 134,217,728 bytes (128 MiB) of compact JSON. Comparisons never build exact-decimal text, which can be far longer than the exponents it replaces: they compare sign, significant digits and exponent. `validate_history_settings` error texts are user-visible and frozen. A history number written with a fraction or an exponent (`30.0`, `3e1`) is the wrong type, the same verdict `CFNumberIsFloatType` gives at the XPC boundary.

### Writes

| Op | Input | `data` | Production caller |
| --- | --- | --- | --- |
| `cas_save_app_fallback` | `meta.{state_path, expected_revision, timestamp, preserve_persisted_blocklist_last_updated: bool}`, `doc1` snapshot | `status`, `revision: int \| null` | `StateFileStore.casSaveAppFallback`, called by `RevisionAwareConfigFileStore.save` |
| `bootstrap_state` | `meta.{state_path, timestamp}` | `decision: "use_existing" \| "create_defaults" \| "quarantine_then_create_defaults" \| "refuse_incompatible" \| "refuse_unreadable"`, `quarantine_name`, `version`, `reason`, each null when it does not apply | `AgentEngine::recover_state_file` (`macdns-agent/src/lifecycle.rs`) |
| `prepare_full_config_save` | `meta.state_path`, `doc1` client payload | `status: "accepted" \| "already_committed" \| "conflict" \| "invalid_configuration" \| "persistence_failure"`, `next_revision`, `authoritative_revision`, `accepted_document`, `rollback_document`, `detail`, `tx_id` (only when accepted) | `AgentEngine::save_full_config_locked` (`macdns-agent/src/config_tx.rs`) |
| `commit_full_config_write`, `rollback_full_config_write` | `meta.{tx_id, timestamp}` | `status: "written" \| "unknown_transaction" \| "file_too_large" \| "io_failure"`, `reason` | `AgentEngine::write_transaction_document` (`macdns-agent/src/config_tx.rs`) |
| `discard_full_config_tx` | `meta.tx_id` | `status: "discarded"` | `PreparedTxGuard` (`macdns-agent/src/config_tx.rs`) |

`cas_save_app_fallback` returns `status: "written" \| "conflict" \| "incompatible_schema" \| "invalid" \| "invalid_configuration" \| "revision_exhausted" \| "file_too_large" \| "blocklist_too_large" \| "io_failure"`. With `preserve_persisted_blocklist_last_updated`, the value the App sends, a `blocklist` in `doc1` keeps the `last_updated` the file holds, as written, and gets none when the file holds none: only the Agent stamps a refresh (F1D-02). A refusal is recorded as `"refused"` in `baseline`, and `RevisionAwareConfigFileStore.save` maps every status but `written` to nil. Only `cas_save_app_fallback` creates a missing parent directory.

Every writer stamps `schemaVersion` 1 and `timestamp` from `meta.timestamp`, keeps every key it does not replace with its exact value, and writes UTF-8 whatever encoding it read. A number the writer does not change keeps the text the file gave it (`1e16` stays `1e16`, `100000000000000000e127` stays 22 bytes), so a file this build read never grows past 16 MiB on its next write. The values the writer sets (`configRevision`, `timestamp`, the keys of `doc1`) are written as exact decimals. The layout is the pretty one of `JSONSerialization` with `.prettyPrinted` and `.sortedKeys`, or the same value compact with sorted keys when the indentation alone would pass 16 MiB (one line per element turns the 16.1 MB file of 700 000 numbers into about 20 MB). Files compare as values (`{"json": s}`), so neither choice shows in a comparison. `prepare_full_config_save` refuses, as `invalid_configuration`, a client payload whose history integer (`queryHistoryRetentionDays`, `popularPrefetchCount`, `popularPrefetchDays`) is written with a fraction or an exponent (`30.0`, `3e1`), whatever its value, so the bytes of a raw save get the verdict `CFNumberIsFloatType` gives at the XPC boundary. A persisted `30.0` stays readable and never blocks a save that does not send it. `prepare_full_config_save` reads under the `state.json.lock` the caller holds (`AgentEngine::save_full_config` takes `macdns_config::file_lock::acquire`), keeps the persisted `blocklist` whatever the client sent, and builds the rollback document at the consumed revision. `detail` names the limit a `persistence_failure` hit (`"file_too_large"` for the existing file, `"too_large"` for the accepted or rollback document, `"blocklist_too_large"` for the persisted fragment the accepted document carries), null otherwise. Both documents are sized with a `timestamp` of `MAX_TIMESTAMP_BYTES` (32) digits, the widest `meta.timestamp` any writer takes, so the commit and the rollback that follow always fit.

The transaction stays held after a commit or a rollback, so a commit can still be rolled back, until `discard_full_config_tx`. The caller holds `state.json.lock` from `prepare_full_config_save` until the discard. At most four transactions are held, the oldest dropped first.

`blocklist_too_large` is the fragment a writer would write above one of its limits: more than 128 categories or more than 1,048,576 bytes compact.

The lock is `macdns_config::file_lock` (`file_lock.rs`). It is reentrant per thread, so a caller that already holds it can call an op that takes it again without blocking. It has no fixture here.

### Blocklist

The `blocklist` fragment of `state.json` is the only persisted home of the blocklist settings (`macdns_config::blocklist`). Its grammar is `BlocklistSettingsTransactionPolicy.persisted`: `enabled` a JSON bool, `categories` objects whose `name`, `identifier`, `level` and `action` are strings and `enabled` a bool, `last_updated` absent or a number. A fragment is usable within its limits: at most 128 categories and 1,048,576 bytes compact. A fragment above them is `blocklist_too_large`, never malformed. A `last_updated` beyond f64 reads as absent and stays on disk.

| Op | Input | `data` |
| --- | --- | --- |
| `blocklist_read` | `meta.{state_path, assume_locked: bool}` | `status: "valid" \| "missing" \| "malformed" \| "blocklist_too_large" \| "incompatible_schema" \| "invalid_state" \| "file_too_large" \| "io_failure"`, `blocklist_settings` (only when valid), `version` (only for `incompatible_schema`), `reason` (for the last four) |
| `blocklist_mutate` | `meta.{state_path, timestamp, last_updated_policy: "preserve_persisted" \| "replace"}`, `doc1` fragment | `status: "written" \| "unchanged" \| "blocklist_too_large" \| "incompatible_schema" \| "invalid_state" \| "revision_exhausted" \| "file_too_large" \| "io_failure"`, `extracted_revision` and `previous` (only for `written` and `unchanged`, `previous` only when the file held a `blocklist`), `reason` (for refusals that have one) |
| `blocklist_bootstrap` | `meta.{state_path, legacy_projection_path, timestamp}` | `status: "written" \| "unchanged" \| "refused_incompatible" \| "invalid_state" \| "blocklist_too_large" \| "revision_exhausted" \| "file_too_large" \| "io_failure"`, `source: "fragment" \| "legacy_projection" \| "defaults" \| null`, `legacy_removed: bool`, `extracted_revision` (only for `written` and `unchanged`), `reason` (for `invalid_state`, `file_too_large` and `io_failure`) |

`blocklist_read` takes the lock unless `assume_locked`. The fragment it returns holds only the members of the grammar. `blocklist_mutate` writes `doc1` as the new fragment: `preserve_persisted`, every normal edit, keeps the `last_updated` the file holds and writes none when it holds none, whatever `doc1` carries, so a refresh stamped since the edit read the settings survives. `replace`, a rollback, writes the `last_updated` of `doc1`, or none. The refresh stamp has no ABI value: only `stamp_last_updated` in Rust writes one. A `doc1` outside the grammar, any other policy and `meta.expected_session` are `invalid_argument`: `dns_config_store_json` in `macdns-resolver` checks `expected_session` under `state.json.lock` and the session's commit guard, then removes it before this op runs. A file that already holds the result is `unchanged`, nothing written. Neither op creates a directory, and `blocklist_mutate` adds no key besides `blocklist`, `configRevision`, `schemaVersion` and `timestamp`: a missing `state.json` in an existing directory gets a document holding only those.

`blocklist_bootstrap` is decision 4. No `blocklist` writes the default profile and never adopts the legacy file. A usable fragment has every `nxdomain` action turned into `null`, in place, every other member kept, and is not rewritten when nothing changes. A malformed fragment adopts the legacy file at `legacy_projection_path` when it decodes as a `BlocklistSettings` document with no silent default (`db_base_path` required and never persisted, `last_updated` absent, null or a finite number, at most 1,048,576 bytes and 128 categories, `nxdomain` to `null` in every category), and writes the default profile otherwise. A newer schema, a fragment above its limits, a file this build does not rewrite, a file above 16 MiB and an I/O failure leave both files as they are. The legacy file is removed only once `state.json` holds a usable fragment, written now or already there, and only when it is a regular file or a symlink. It is opened without following a symlink and without waiting on a FIFO, so a symlink there is removed and never read. The fixtures name it `legacy-projection.json`, because `blocklist_settings.json` is left out of `files_after`.

## Golden files

Each file in `Tests/Fixtures/state-golden/` holds `name`, `note`, `input` (a part spec for `state.json`) and six `runs`: `read` (`load_raw`), `App fallback read`, `XPC read`, `bootstrap`, `App fallback save` (`cas_save_app_fallback` of `{"isEnabled":false,"dnssecEnabled":false}` on `@REVISION@`) and `Agent save` (`prepare_full_config_save` of `{"configRevision":@REVISION@,"isEnabled":false}`, then `commit_full_config_write`). Each run starts from `input` in a fresh directory. Steps carry `baseline` and `baseline_files_after` as above.

Golden files record the `baseline` of each step. A step of an op the port implements carries `approved` (and `approved_files_after`) where the port must differ, with a `note` naming its class. For the other ops, the store fixtures pin the approved value for the same input class. `v1-decimal-revisions` also carries `decision6`: for each decision 6 number, the text Foundation writes after one read (`baseline_read_text`), after the XPC hop (`baseline_xpc_text`, a second read and write) and the exact decimal the port keeps (`approved_decimal`), plus the revision extracted from `configRevision: 1e16` in both columns.

## Vectors with two columns

Each `approved` belongs to one class, named at the start of its `note`.

- **Decision 6**: exact RFC 8259 decimals. Revisions and schema versions are exact integers, unknown numbers keep every digit (Foundation keeps 39 significant digits of `12345678901234567890123456789012345678901234567890`), and two texts of one value compare equal.
- **CTO 1B decision (b)**: a string keeps a leading U+FEFF, raw or escaped. Foundation drops it on every read.
- **Non-f64 number**: Foundation refuses a whole file holding a number beyond f64 (`1e310`). The port reads it: a known key with such a value is invalid, `timestamp` and unknown keys keep the value on disk and in `canonical_document` and leave `ui_document`.
- **1C size limit**: the limits table above. Swift has none.
- **Decision 5(c)**: `allowlist[*].enabled` is a strict JSON boolean. Swift reads `0` and `1` as booleans.
- **Refusal cause**: the op names why it refused where Swift returns nil.
