# License ABI fixtures

These golden fixtures pin the licensing policies of `macdns-license`: hardware fingerprint derivation, Keygen HTTP response signature verification, trusted monotonic clock and rollback detection, fail-closed admission policies, block reason messaging, Keygen error parsing, retry backoff, request budgets, and on-disk JSON round-trip / App fallback classification.

In production, `macdns-agent` runs `macdns-license::LicenseManager` directly in-process, while the App's file fallback (`LicenseInfoFileFallback.load()`) calls `app_fallback_load_path` through `dns_license_eval_json`. The model types live in `macdns-license/src/models.rs`. The table below names the Rust code each fixture covers.

| File | Ops | Rust owner (`rust-resolver/crates/macdns-license/src`) |
| --- | --- | --- |
| `license-fingerprint.json` | `fingerprint_compute`, `fingerprint_resolve_sequence` | `fingerprint.rs` |
| `license-signature-verify.json` | `verify_response`, `verify_stored_receipt` | `verifier.rs` (`LicenseResponseVerifier`) |
| `license-trusted-clock.json` | `trusted_clock_sequence` | `clock.rs` (`LicenseTrustedClock`) |
| `license-fail-closed.json` | `fail_closed_is_runnable_status`, `fail_closed_effective_deadline`, `fail_closed_grace_hours_remaining`, `fail_closed_allows_service`, `validation_schedule_next_interval`, `block_reason_message`, `keygen_api_error_parse`, `retry_policy_delay`, `request_budget_constants` | `fail_closed.rs`, `models.rs` (`KeygenApiError`), `retry.rs` (`LicenseRetryPolicy`), `budget.rs` |
| `license-store-roundtrip.json` | `store_json_roundtrip`, `info_file_fallback` | `models.rs` (`LicenseState`, `LicenseFailClosedState`, `LicenseAdmissionJournalEntry`, `LicenseTrustedTimeMark`), `store.rs` (`LicenseStateFileStore`, `resolve_app_fallback`) |

The Rust crate `macdns-license` runs every fixture file in `cargo test` (`tests/license_fixtures.rs`).

## Envelope

Every JSON op call uses the standard MacDNS C-ABI envelope at depth 4 or less:

- Success (the call reached an op): `{"ok": true, "data": {...}}`. Every verification failure, policy denial, clock distrust, or store error is returned inside `data`. It never produces `"ok": false`.
- Protocol or argument error (malformed call): `{"ok": false, "error": {"code": "<error_code>", "message": "<reason>"}}`, reserved for null pointers, invalid UTF-8, oversized or too-deep JSON, invalid JSON, unknown op, or invalid argument.
- Every `meta` input and `data` output in this suite stays within the depth <= 4 envelope bound.
- Timestamps in `meta` and `data` travel as JSON numbers representing seconds since the Unix epoch (`f64`), except inside on-disk JSON payloads in `license-store-roundtrip.json` where the `models.rs` serializers write date fields as seconds since the Apple reference date (`2001-01-01T00:00:00Z`, i.e. `unix_epoch_secs - 978307200.0`).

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

Stateful sequence vector (used for `trusted_clock_sequence`):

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

- `baseline` is the golden `data` object that `macdns-license` must reproduce. `baseline_source` records where it was captured.
- `approved` is optional and present only if an approved Rust behavior intentionally diverges from `baseline`. No vector diverges.

## Ops

### `license-fingerprint.json`

#### `fingerprint_compute`

| | |
| --- | --- |
| `meta` | `platform_uuid: string`, `serial: string \| null`, `model_identifier: string` |
| `data` | `fingerprint: string \| null` |
| Rust | `fingerprint::fingerprint` |

`serial: null` maps to `Serial::Absent` (component skipped). `serial: ""` maps to `Serial::Present("")` (empty string appended between two `|` separators). Empty `platform_uuid` or `model_identifier` yields `null`. Output is 64 lowercase hex characters of SHA-256 over the UTF-8 bytes of the `|`-joined components.

#### `fingerprint_resolve_sequence`

| | |
| --- | --- |
| `meta` | `samples: [{readable: bool, platform_uuid: string \| null, serial: string \| null, model_identifier: string \| null}]` |
| `data` | `status: "fingerprint" \| "unreadable" \| "unstable"`, `fingerprint: string \| null`, `read_count: int`, `sleep_count: int` |
| Rust | `fingerprint::resolve` (`SERIAL_ABSENCE_SAMPLES = 3`, `SERIAL_ABSENCE_SAMPLE_INTERVAL_SECS = 1.0`) |

When the first sample has a present serial, resolution reads once and sleeps 0 times. When the first sample has an absent serial, resolution reads up to 3 samples (sleeping between samples); any unreadable sample returns `"unreadable"` immediately, and any sample not equal to the first returns `"unstable"` immediately.

### `license-signature-verify.json`

All signatures in this file are authentic Ed25519 signatures generated with deterministic test keypairs. Only the test public key hex is stored in the fixture (`public_key_hex`).

#### `verify_response`

| | |
| --- | --- |
| `meta` | `account_id: string`, `public_key_hex: string`, `expected_host: string`, `freshness_tolerance_secs: number`, `method: string \| null`, `url: string \| null`, `signature_header: string \| null`, `digest_header: string \| null`, `date_header: string \| null`, `body: string`, `expected_nonce: int \| null`, `now_epoch_secs: number \| null` |
| `data` | `valid: bool`, `failure: string \| null`, `failure_detail: string \| null`, `server_time_epoch_secs: number \| null`, `request_target: string \| null`, `has_receipt: bool \| null` |
| Rust | `LicenseResponseVerifier::verify_response` |

Failure tags (`failure`): `verify_key_not_configured`, `unexpected_host`, `malformed_request_target`, `missing_signature_header`, `malformed_signature_header`, `unsupported_algorithm`, `key_id_mismatch`, `signed_headers_mismatch`, `missing_digest_header`, `digest_mismatch`, `missing_date_header`, `malformed_date_header`, `stale_response`, `freshness_unverifiable`, `signature_mismatch`, `nonce_mismatch`.

`failure_detail` carries the associated value for `unexpected_host` (host), `unsupported_algorithm` (algorithm), and `signed_headers_mismatch` (headers string), and is `null` for all other failures.

#### `verify_stored_receipt`

| | |
| --- | --- |
| `meta` | `account_id: string`, `public_key_hex: string`, `expected_host: string`, `method: string`, `url: string`, `receipt_body: string`, `receipt_date: string`, `receipt_signature: string` |
| `data` | Same shape as `verify_response` |
| Rust | `LicenseResponseVerifier::verify_stored_receipt` |

### `license-trusted-clock.json`

#### `trusted_clock_sequence`

Sequence-level `meta`:
- `tolerance_secs: number` (default `300.0`)
- `initial_wall_epoch_secs: number`
- `initial_uptime_secs: number`
- `initial_disk_state: "empty" | "trusted_time_mark" | "persisted_license_no_mark" | "persisted_license_no_last_validated" | "corrupt_mark" | "mark_is_directory" | "lock_unusable"`
- `initial_mark_epoch_secs: number | null`
- `initial_last_validated_epoch_secs: number | null`

Step ops:
- `restore`: calls `LicenseTrustedClock::restore`. `data`: `persisted_high_water_mark_epoch_secs: number | null`.
- `now`: calls `now()`. `data`: `trusted: bool`, `date_epoch_secs: number | null`, `distrust: "rollback_detected" | "mark_unreadable" | null`.
- `set_wall_clock`: `meta.wall_epoch_secs: number`. `data`: `{}`.
- `set_uptime`: `meta.uptime_secs: number`. `data`: `{}`.
- `record`: `meta.server_time_epoch_secs: number`. Calls `record`. `data`: `persisted: bool`, `persisted_high_water_mark_epoch_secs: number | null`.
- `observe`: `meta.server_time_epoch_secs: number`. Calls `observe`. `data`: `persisted_high_water_mark_epoch_secs: number | null`.
- `acknowledge_stored`: `meta.server_time_epoch_secs: number`. Calls `acknowledge_stored`. `data`: `persisted_high_water_mark_epoch_secs: number | null`.

### `license-fail-closed.json`

#### `fail_closed_is_runnable_status`

| | |
| --- | --- |
| `meta` | `status: "trial" \| "trialExpired" \| "valid" \| "expired" \| "invalid" \| "unknown"` |
| `data` | `runnable: bool` |
| Rust | `fail_closed::is_runnable_status` |

#### `fail_closed_effective_deadline`

| | |
| --- | --- |
| `meta` | `status: string`, `machine_reactivation_pending: bool \| null`, `state_expires_at_epoch_secs: number \| null`, `proof_validated_at_epoch_secs: number \| null`, `proof_expires_at_epoch_secs: number \| null` |
| `data` | `deadline_epoch_secs: number \| null`, `grace_period_secs: number` |
| Rust | `fail_closed::effective_deadline` (`GRACE_PERIOD_SECS = 259200.0`) |

#### `fail_closed_grace_hours_remaining`

| | |
| --- | --- |
| `meta` | Same as `fail_closed_effective_deadline`, plus `now_epoch_secs: number` |
| `data` | `hours: int` |
| Rust | `fail_closed::grace_hours_remaining` |

#### `fail_closed_allows_service`

| | |
| --- | --- |
| `meta` | `status: string`, `machine_reactivation_pending: bool \| null`, `expires_at_epoch_secs: number \| null`, `now_epoch_secs: number` |
| `data` | `allowed: bool` |
| Rust | `fail_closed::allows_service` |

#### `validation_schedule_next_interval`

| | |
| --- | --- |
| `meta` | `now_epoch_secs: number`, `deadline_epoch_secs: number \| null`, `max_interval_secs: number` |
| `data` | `interval_secs: number` |
| Rust | `fail_closed::validation_schedule_next_interval` |

#### `block_reason_message`

| | |
| --- | --- |
| `meta` | `latch: "stateLoadFailed" \| "statePersistenceFailed" \| "networkGraceExpired" \| null`, `clock_trusted: bool`, `license_file_exists: bool`, `operation_interrupted: bool`, `machine_identity_unavailable: bool`, `check_unanswered: bool` |
| `data` | `message: string \| null` |
| Rust | `fail_closed::block_reason_message` |

#### `keygen_api_error_parse`

| | |
| --- | --- |
| `meta` | `body: string`, `query_code: string \| null`, `query_pointer: string \| null` |
| `data` | `count: int`, `first_code: string \| null`, `first_pointer: string \| null`, `first_detail: string \| null`, `first_trailing_limit: int \| null`, `contains_code_pointer: bool \| null` |
| Rust | `KeygenApiError::errors_in`, `trailing_limit`, `contains_code_pointer` |

#### `retry_policy_delay`

| | |
| --- | --- |
| `meta` | `base_delay_secs: number`, `multiplier: number`, `max_delay_secs: number`, `attempt: int` |
| `data` | `delay_secs: number` |
| Rust | `LicenseRetryPolicy::delay_for_attempt` |

#### `request_budget_constants`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `data` | `per_request_secs: number`, `max_requests_per_operation: int`, `local_work_secs: number`, `operation_secs: number` |
| Rust | `budget.rs` constants (`PER_REQUEST_SECS`, `MAX_REQUESTS_PER_OPERATION`, `LOCAL_WORK_SECS`, `OPERATION_SECS`). Swift mirrors them in `LicenseRequestBudget` (`Sources/Shared/LicenseRequestBudget.swift`) |

### `license-store-roundtrip.json`

#### `store_json_roundtrip`

| | |
| --- | --- |
| `meta` | `model: "license_state" \| "fail_closed_state" \| "admission_journal_entry" \| "trusted_time_mark"`, `json_text: string` |
| `data` | Model fields decoded from `json_text` and re-encoded by the `models.rs` serializers (dates as seconds since `2001-01-01T00:00:00Z`, and bytes as standard base64) |
| Rust | serde of `LicenseState`, `LicenseFailClosedState`, `LicenseAdmissionJournalEntry`, `LicenseTrustedTimeMark` (`models.rs`), read and written by `LicenseStateFileStore` (`store.rs`) |

#### `info_file_fallback`

| | |
| --- | --- |
| `meta` | `support_dir_exists: bool`, `license_json: string \| null`, `fail_closed_json: string \| null`, `admission_journal_json: string \| null` |
| `data` | `has_info: bool`, `status: string \| null`, `is_service_allowed: bool \| null`, `failure_description: string \| null`, `failure_description_prefix: string \| null`, `failure_description_present: bool` |
| Rust | `store::resolve_app_fallback` (`store.rs`). The App reaches the same logic through `LicenseInfoFileFallback.load()` and `app_fallback_load_path` |
