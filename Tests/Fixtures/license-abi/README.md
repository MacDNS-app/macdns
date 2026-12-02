# License ABI fixtures

These golden fixtures pin the licensing policies of `macdns-license`: hardware fingerprint derivation, Keygen HTTP response signature verification, trusted monotonic clock and rollback detection, fail-closed admission policies, block reason messaging, Keygen error parsing, retry backoff, request budgets, and on-disk JSON round-trip / App fallback classification.

In production, `macdns-agent` runs `macdns-license::LicenseManager` directly in-process, while the App's file fallback calls `app_fallback_load_path` through `dns_license_eval_json`. The table below notes the pre-migration Swift types whose behavior these vectors originally captured.

| File | Ops | Swift baseline |
| --- | --- | --- |
| `license-fingerprint.json` | `fingerprint_compute`, `fingerprint_resolve_sequence` | `MachineFingerprintPolicy` |
| `license-signature-verify.json` | `verify_response`, `verify_stored_receipt` | `LicenseResponseVerifier`, `KeygenVerifyKey` |
| `license-trusted-clock.json` | `trusted_clock_sequence` | `LicenseTrustedClock` |
| `license-fail-closed.json` | `fail_closed_is_runnable_status`, `fail_closed_effective_deadline`, `fail_closed_grace_hours_remaining`, `fail_closed_allows_service`, `validation_schedule_next_interval`, `block_reason_message`, `keygen_api_error_parse`, `retry_policy_delay`, `request_budget_constants` | `LicenseFailClosedPolicy`, `LicenseValidationSchedule`, `LicenseBlockReason`, `KeygenAPIError`, `LicenseRetryPolicy`, `LicenseRequestBudget` |
| `license-store-roundtrip.json` | `store_json_roundtrip`, `info_file_fallback` | `LicenseStateFileStore`, `LicenseState`, `LicenseFailClosedState`, `LicenseAdmissionJournalEntry`, `LicenseTrustedTimeMark`, `LicenseInfoFileFallback` |

The Rust crate `macdns-license` runs every fixture file in `cargo test` (`tests/license_fixtures.rs`).

## Envelope

Every JSON op call uses the standard MacDNS C-ABI envelope at depth 4 or less:

- Success (the call reached an op): `{"ok": true, "data": {...}}`. Every verification failure, policy denial, clock distrust, or store error is returned inside `data`. It never produces `"ok": false`.
- Protocol or argument error (malformed call): `{"ok": false, "error": {"code": "<error_code>", "message": "<reason>"}}`, reserved for null pointers, invalid UTF-8, oversized or too-deep JSON, invalid JSON, unknown op, or invalid argument.
- Every `meta` input and `data` output in this suite stays within the depth <= 4 envelope bound.
- Timestamps in `meta` and `data` travel as JSON numbers representing seconds since the Unix epoch (`TimeInterval` / `f64`), except inside on-disk JSON payloads in `license-store-roundtrip.json` where Swift's `JSONCoding.encoder` writes Foundation `Date` values as seconds since the Apple reference date (`2001-01-01T00:00:00Z`, i.e. `unix_epoch_secs - 978307200.0`).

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

- `baseline` is the `data` object produced by today's Swift implementation (Gate 2A).
- `approved` is optional and present only if a future approved Rust behavior intentionally diverges from `baseline`. None of the Gate 2A vectors diverge.

## Ops

### `license-fingerprint.json`

#### `fingerprint_compute`

| | |
| --- | --- |
| `meta` | `platform_uuid: string`, `serial: string \| null`, `model_identifier: string` |
| `data` | `fingerprint: string \| null` |
| Swift | `MachineFingerprintPolicy.fingerprint(for:)` |

`serial: null` maps to `HardwareIdentityReading.Serial.absent` (component skipped). `serial: ""` maps to `.present("")` (empty string appended between two `|` separators). Empty `platform_uuid` or `model_identifier` yields `null`. Output is 64 lowercase hex characters of SHA-256 over the UTF-8 bytes of the `|`-joined components.

#### `fingerprint_resolve_sequence`

| | |
| --- | --- |
| `meta` | `samples: [{readable: bool, platform_uuid: string \| null, serial: string \| null, model_identifier: string \| null}]` |
| `data` | `status: "fingerprint" \| "unreadable" \| "unstable"`, `fingerprint: string \| null`, `read_count: int`, `sleep_count: int` |
| Swift | `MachineFingerprintPolicy.resolve(read:sleep:)` (`serialAbsenceSamples = 3`, `serialAbsenceSampleInterval = 1.0`) |

When the first sample has a present serial, resolution reads once and sleeps 0 times. When the first sample has an absent serial, resolution reads up to 3 samples (sleeping between samples); any unreadable sample returns `"unreadable"` immediately, and any sample not equal to the first returns `"unstable"` immediately.

### `license-signature-verify.json`

All signatures in this file are authentic Ed25519 signatures generated with deterministic test keypairs. Only the test public key hex is stored in the fixture (`public_key_hex`).

#### `verify_response`

| | |
| --- | --- |
| `meta` | `account_id: string`, `public_key_hex: string`, `expected_host: string`, `freshness_tolerance_secs: number`, `method: string \| null`, `url: string \| null`, `signature_header: string \| null`, `digest_header: string \| null`, `date_header: string \| null`, `body: string`, `expected_nonce: int \| null`, `now_epoch_secs: number \| null` |
| `data` | `valid: bool`, `failure: string \| null`, `failure_detail: string \| null`, `server_time_epoch_secs: number \| null`, `request_target: string \| null`, `has_receipt: bool \| null` |
| Swift | `LicenseResponseVerifier.verify(request:response:body:expectedNonce:now:)` |

Failure tags (`failure`): `verify_key_not_configured`, `unexpected_host`, `malformed_request_target`, `missing_signature_header`, `malformed_signature_header`, `unsupported_algorithm`, `key_id_mismatch`, `signed_headers_mismatch`, `missing_digest_header`, `digest_mismatch`, `missing_date_header`, `malformed_date_header`, `stale_response`, `freshness_unverifiable`, `signature_mismatch`, `nonce_mismatch`.

`failure_detail` carries the associated value for `unexpected_host` (host), `unsupported_algorithm` (algorithm), and `signed_headers_mismatch` (headers string), and is `null` for all other failures.

#### `verify_stored_receipt`

| | |
| --- | --- |
| `meta` | `account_id: string`, `public_key_hex: string`, `expected_host: string`, `method: string`, `url: string`, `receipt_body: string`, `receipt_date: string`, `receipt_signature: string` |
| `data` | Same shape as `verify_response` |
| Swift | `LicenseResponseVerifier.verify(stored:method:url:)` |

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
- `restore`: calls `restore()`. `data`: `persisted_high_water_mark_epoch_secs: number | null`.
- `now`: calls `now()`. `data`: `trusted: bool`, `date_epoch_secs: number | null`, `distrust: "rollback_detected" | "mark_unreadable" | null`.
- `set_wall_clock`: `meta.wall_epoch_secs: number`. `data`: `{}`.
- `set_uptime`: `meta.uptime_secs: number`. `data`: `{}`.
- `record`: `meta.server_time_epoch_secs: number`. Calls `record(evidence)`. `data`: `persisted: bool`, `persisted_high_water_mark_epoch_secs: number | null`.
- `observe`: `meta.server_time_epoch_secs: number`. Calls `observe(evidence)`. `data`: `persisted_high_water_mark_epoch_secs: number | null`.
- `acknowledge_stored`: `meta.server_time_epoch_secs: number`. Calls `acknowledge(stored: evidence)`. `data`: `persisted_high_water_mark_epoch_secs: number | null`.

### `license-fail-closed.json`

#### `fail_closed_is_runnable_status`

| | |
| --- | --- |
| `meta` | `status: "trial" \| "trialExpired" \| "valid" \| "expired" \| "invalid" \| "unknown"` |
| `data` | `runnable: bool` |
| Swift | `LicenseFailClosedPolicy.isRunnableStatus(_:)` |

#### `fail_closed_effective_deadline`

| | |
| --- | --- |
| `meta` | `status: string`, `machine_reactivation_pending: bool \| null`, `state_expires_at_epoch_secs: number \| null`, `proof_validated_at_epoch_secs: number \| null`, `proof_expires_at_epoch_secs: number \| null` |
| `data` | `deadline_epoch_secs: number \| null`, `grace_period_secs: number` |
| Swift | `LicenseFailClosedPolicy.effectiveDeadline(for:proof:)` (`gracePeriod = 259200.0`) |

#### `fail_closed_grace_hours_remaining`

| | |
| --- | --- |
| `meta` | Same as `fail_closed_effective_deadline`, plus `now_epoch_secs: number` |
| `data` | `hours: int` |
| Swift | `LicenseFailClosedPolicy.graceHoursRemaining(_:proof:now:)` |

#### `fail_closed_allows_service`

| | |
| --- | --- |
| `meta` | `status: string`, `machine_reactivation_pending: bool \| null`, `expires_at_epoch_secs: number \| null`, `now_epoch_secs: number` |
| `data` | `allowed: bool` |
| Swift | `LicenseFailClosedPolicy.allowsService(_:now:)` |

#### `validation_schedule_next_interval`

| | |
| --- | --- |
| `meta` | `now_epoch_secs: number`, `deadline_epoch_secs: number \| null`, `max_interval_secs: number` |
| `data` | `interval_secs: number` |
| Swift | `LicenseValidationSchedule.nextInterval(now:deadline:maxInterval:)` |

#### `block_reason_message`

| | |
| --- | --- |
| `meta` | `latch: "stateLoadFailed" \| "statePersistenceFailed" \| "networkGraceExpired" \| null`, `clock_trusted: bool`, `license_file_exists: bool`, `operation_interrupted: bool`, `machine_identity_unavailable: bool`, `check_unanswered: bool` |
| `data` | `message: string \| null` |
| Swift | `LicenseBlockReason.message(latch:clockTrusted:licenseFileExists:operationInterrupted:machineIdentityUnavailable:checkUnanswered:)` |

#### `keygen_api_error_parse`

| | |
| --- | --- |
| `meta` | `body: string`, `query_code: string \| null`, `query_pointer: string \| null` |
| `data` | `count: int`, `first_code: string \| null`, `first_pointer: string \| null`, `first_detail: string \| null`, `first_trailing_limit: int \| null`, `contains_code_pointer: bool \| null` |
| Swift | `KeygenAPIError.errors(in:)`, `trailingLimit`, `[KeygenAPIError].contains(code:pointer:)` |

#### `retry_policy_delay`

| | |
| --- | --- |
| `meta` | `base_delay_secs: number`, `multiplier: number`, `max_delay_secs: number`, `attempt: int` |
| `data` | `delay_secs: number` |
| Swift | `LicenseRetryPolicy.delay(forAttempt:)` |

#### `request_budget_constants`

| | |
| --- | --- |
| `meta` | none besides `op` |
| `data` | `per_request_secs: number`, `max_requests_per_operation: int`, `local_work_secs: number`, `operation_secs: number` |
| Swift | `LicenseRequestBudget` |

### `license-store-roundtrip.json`

#### `store_json_roundtrip`

| | |
| --- | --- |
| `meta` | `model: "license_state" \| "fail_closed_state" \| "admission_journal_entry" \| "trusted_time_mark"`, `json_text: string` |
| `data` | Model fields decoded from `json_text` and re-encoded via `JSONCoding.encoder` (with Foundation's default `Date` strategy: seconds since `2001-01-01T00:00:00Z`, and `Data` as standard base64) |
| Swift | `JSONCoding.encoder`, `JSONCoding.decoder`, `LicenseState`, `LicenseFailClosedState`, `LicenseAdmissionJournalEntry`, `LicenseTrustedTimeMark` |

#### `info_file_fallback`

| | |
| --- | --- |
| `meta` | `support_dir_exists: bool`, `license_json: string \| null`, `fail_closed_json: string \| null`, `admission_journal_json: string \| null` |
| `data` | `has_info: bool`, `status: string \| null`, `is_service_allowed: bool \| null`, `failure_description: string \| null`, `failure_description_prefix: string \| null`, `failure_description_present: bool` |
| Swift | `LicenseInfoFileFallback.load()` |
