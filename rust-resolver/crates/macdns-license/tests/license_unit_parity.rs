// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Unit parity suite porting every behavioral test from the pre-Wave-2 Swift
//! licensing unit test suites (`LicenseTrustedClockTests`,
//! `LicenseFailClosedPolicyTests`, `LicenseBlockReasonTests`,
//! `LicenseMachineFingerprintTests`, `KeygenAPIErrorTests`,
//! `LicenseOfflineProofTests`, `LicenseStateFileStoreTests`,
//! `LicenseValidationResponseTests`, and `LicenseResponseSignatureTests`).

use macdns_config::base64;
use macdns_license::client::make_nonce;
use macdns_license::clock::{
    ClockReading, LicenseClockDistrust, LicenseTrustedClock, DEFAULT_TOLERANCE_SECS,
};
use macdns_license::fail_closed::{
    self, LicenseFailClosedLatch, LicenseOfflineProof, GRACE_PERIOD_SECS,
};
use macdns_license::fingerprint::{
    self, HardwareIdentityReading, MachineIdentityResolution, Serial, SERIAL_ABSENCE_SAMPLES,
};
use macdns_license::models::{
    KeygenApiError, LicenseAdmissionJournalEntry, LicenseFailClosedReason, LicenseFailClosedState,
    LicenseInfo, LicenseState, LicenseStatus, LicenseTrustedTimeMark, LicenseValidationReceipt,
};
use macdns_license::store::{
    FailClosedStateLoadResult, LicenseStateFileStore, LicenseStateLoadResult,
    TrustedTimeMarkLoadResult,
};
use macdns_license::verdict::{self, KeyValidationVerdict, TrialLookupVerdict};
use macdns_license::verifier::{
    self, AuthoritativeEvidence, LicenseResponseVerifier, ResponseVerificationInput,
    VerificationFailure, ACCOUNT_PUBLIC_KEY_HEX, DEFAULT_FRESHNESS_TOLERANCE_SECS, EXPECTED_HOST,
    PRODUCT_ID, SIGNED_HEADERS, TRIAL_POLICY_ID,
};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use std::collections::{HashSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

// MARK: - Shared Test Helpers

const ACCOUNT_ID: &str = "account-1";
const VALIDATE_URL: &str =
    "https://api.keygen.sh/v1/accounts/account-1/licenses/actions/validate-key";
const BASE_NOW: f64 = 1_700_000_000.0;

struct TestSigner {
    account_id: String,
    key_pair: Ed25519KeyPair,
    public_key_hex: String,
}

impl TestSigner {
    fn new(account_id: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 keypair");
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
        let public_key_hex: String = key_pair
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Self {
            account_id: account_id.to_string(),
            key_pair,
            public_key_hex,
        }
    }

    fn make_verifier(&self) -> LicenseResponseVerifier {
        LicenseResponseVerifier::new(
            &self.account_id,
            &self.public_key_hex,
            EXPECTED_HOST,
            DEFAULT_FRESHNESS_TOLERANCE_SECS,
        )
    }

    fn http_date(epoch_secs: f64) -> String {
        let secs = epoch_secs.floor() as i64;
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400);
        let hour = sod / 3600;
        let min = (sod % 3600) / 60;
        let sec = sod % 60;
        let dow = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
        // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        let mon = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ][(m - 1) as usize];
        format!("{dow}, {d:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_headers(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
        date_epoch_secs: f64,
        keyid: Option<&str>,
        algorithm: &str,
        signed_headers: &str,
    ) -> (String, String, String) {
        let date_hdr = Self::http_date(date_epoch_secs);
        let digest_hdr = verifier::compute_digest(body);
        let after_scheme = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or(url);
        let (host, path_and_query) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        let target = format!("{} {path_and_query}", method.to_ascii_lowercase());
        let signing_string = format!(
            "(request-target): {target}\nhost: {host}\ndate: {date_hdr}\ndigest: {digest_hdr}"
        );
        let sig = self.key_pair.sign(signing_string.as_bytes());
        let sig_b64 = base64::encode(sig.as_ref());
        let sig_hdr = format!(
            "keyid=\"{}\", algorithm=\"{algorithm}\", signature=\"{sig_b64}\", headers=\"{signed_headers}\"",
            keyid.unwrap_or(&self.account_id)
        );
        (sig_hdr, digest_hdr, date_hdr)
    }

    fn receipt(&self, body: &str, date_epoch_secs: f64) -> LicenseValidationReceipt {
        let (sig, _digest, date) = self.sign_headers(
            "POST",
            VALIDATE_URL,
            body.as_bytes(),
            date_epoch_secs,
            None,
            "ed25519",
            SIGNED_HEADERS,
        );
        LicenseValidationReceipt {
            body: body.as_bytes().to_vec(),
            date,
            signature: sig,
        }
    }

    fn make_evidence(server_time: f64) -> AuthoritativeEvidence {
        let signer = TestSigner::new("evidence-account");
        let url = "https://api.keygen.sh/v1/accounts/evidence-account/licenses/l";
        let body = b"{}";
        let (sig, digest, date) = signer.sign_headers(
            "GET",
            url,
            body,
            server_time,
            None,
            "ed25519",
            SIGNED_HEADERS,
        );
        signer
            .make_verifier()
            .verify_response(&ResponseVerificationInput {
                method: Some("GET"),
                url: Some(url),
                signature_header: Some(&sig),
                digest_header: Some(&digest),
                date_header: Some(&date),
                body,
                expected_nonce: None,
                now_epoch_secs: Some(server_time),
            })
            .expect("valid test evidence")
    }
}

fn sha256_hex(input: &str) -> String {
    digest::digest(&digest::SHA256, input.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// MARK: - 1. LicenseTrustedClock (17 tests)

struct ClockContext {
    _dir: TempDir,
    store: LicenseStateFileStore,
    wall: Arc<Mutex<f64>>,
    mono: Arc<Mutex<f64>>,
    trusted: LicenseTrustedClock,
}

impl ClockContext {
    fn new(wall_secs: f64, mono_secs: f64) -> Self {
        let dir = TempDir::new().unwrap();
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        let wall = Arc::new(Mutex::new(wall_secs));
        let mono = Arc::new(Mutex::new(mono_secs));
        let w = Arc::clone(&wall);
        let m = Arc::clone(&mono);
        let trusted = LicenseTrustedClock::new(
            store.clone(),
            move || *w.lock().unwrap(),
            move || *m.lock().unwrap(),
            DEFAULT_TOLERANCE_SECS,
        );
        Self {
            _dir: dir,
            store,
            wall,
            mono,
            trusted,
        }
    }

    fn advance(&self, wall_delta: f64, mono_delta: f64) {
        *self.wall.lock().unwrap() += wall_delta;
        *self.mono.lock().unwrap() += mono_delta;
    }

    fn set_wall(&self, wall_secs: f64) {
        *self.wall.lock().unwrap() = wall_secs;
    }

    fn persist_license(&self, last_validated_at: Option<f64>) {
        let state = LicenseState {
            license_key: Some("paid-key".to_string()),
            license_id: Some("license-1".to_string()),
            status: LicenseStatus::Valid,
            last_validated_at,
            ..Default::default()
        };
        assert!(self.store.save(&state));
    }

    fn loaded_mark(&self) -> Option<LicenseTrustedTimeMark> {
        match self.store.load_trusted_time_mark() {
            TrustedTimeMarkLoadResult::Loaded(m) => Some(m),
            _ => None,
        }
    }
}

#[test]
fn clock_without_evidence_uses_wall_clock() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    assert_eq!(ctx.trusted.now(), ClockReading::Trusted(BASE_NOW));
}

#[test]
fn clock_elapsed_time_measured_monotonically_from_verified_server_time() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let server_time = BASE_NOW + 500.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(server_time)));
    ctx.advance(-(10.0 * 86_400.0), 120.0);
    assert_eq!(
        ctx.trusted.now(),
        ClockReading::Trusted(server_time + 120.0)
    );
}

#[test]
fn clock_forward_wall_jump_cannot_manufacture_elapsed_time() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let server_time = BASE_NOW + 500.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(server_time)));
    ctx.advance(90.0 * 86_400.0, 5.0);
    assert_eq!(ctx.trusted.now(), ClockReading::Trusted(server_time + 5.0));
}

#[test]
fn clock_observed_server_time_anchors_boot_without_persisting_mark() {
    let ctx = ClockContext::new(BASE_NOW + 600.0, 1_000.0);
    ctx.trusted.observe(&TestSigner::make_evidence(BASE_NOW));
    ctx.advance(0.0, 30.0);
    assert_eq!(ctx.trusted.now(), ClockReading::Trusted(BASE_NOW + 30.0));
    assert!(ctx.loaded_mark().is_none());
}

#[test]
fn clock_verified_server_time_persists_high_water_mark() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let server_time = BASE_NOW + 500.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(server_time)));
    let mark = ctx.loaded_mark().expect("persisted mark");
    assert!((mark.server_time - server_time).abs() < 1.0);
}

#[test]
fn clock_older_server_time_does_not_lower_high_water_mark() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let newest = BASE_NOW + 1_000.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(newest)));
    assert!(ctx
        .trusted
        .record(&TestSigner::make_evidence(1_600_000_000.0)));
    let mark = ctx.loaded_mark().expect("persisted mark");
    assert!((mark.server_time - newest).abs() < 1.0);
}

#[test]
fn clock_rollback_across_boots_is_untrusted() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let server_time = BASE_NOW + 500.0;
    assert!(ctx
        .store
        .save_trusted_time_mark(&LicenseTrustedTimeMark { server_time }));
    ctx.set_wall(server_time - 30.0 * 86_400.0);
    ctx.trusted.restore();
    assert_eq!(
        ctx.trusted.now(),
        ClockReading::Untrusted(LicenseClockDistrust::RollbackDetected)
    );
    assert!(ctx.trusted.now().date().is_none());
}

#[test]
fn clock_unreadable_high_water_mark_is_untrusted() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    std::fs::create_dir_all(ctx.store.trusted_time_path()).unwrap();
    ctx.trusted.restore();
    assert_eq!(
        ctx.trusted.now(),
        ClockReading::Untrusted(LicenseClockDistrust::MarkUnreadable)
    );
    assert!(ctx.trusted.now().date().is_none());
}

#[test]
fn clock_failure_to_persist_high_water_mark_is_reported() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    std::fs::create_dir_all(ctx.store.trusted_time_path()).unwrap();
    assert!(!ctx
        .trusted
        .record(&TestSigner::make_evidence(BASE_NOW + 500.0)));
}

#[test]
fn clock_small_skew_within_tolerance_stays_trusted() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let server_time = BASE_NOW + 500.0;
    assert!(ctx
        .store
        .save_trusted_time_mark(&LicenseTrustedTimeMark { server_time }));
    let skewed = server_time - 60.0;
    ctx.set_wall(skewed);
    ctx.trusted.restore();
    assert_eq!(ctx.trusted.now(), ClockReading::Trusted(skewed));
}

#[test]
fn clock_restore_does_not_lower_already_higher_mark() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let newest = BASE_NOW + 2_000.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(newest)));
    assert!(ctx.store.save_trusted_time_mark(&LicenseTrustedTimeMark {
        server_time: 1_600_000_000.0,
    }));
    ctx.trusted.restore();
    let mark = ctx.trusted.persisted_high_water_mark().unwrap();
    assert!((mark - newest).abs() < 1.0);
}

#[test]
fn clock_replayed_server_time_does_not_rewind_clock() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let captured = BASE_NOW + 500.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(captured)));
    ctx.advance(600.0, 600.0);
    let projected = ctx.trusted.now().date().unwrap();
    assert!(ctx.trusted.record(&TestSigner::make_evidence(captured)));
    assert!((ctx.trusted.now().date().unwrap() - projected).abs() < 1.0);
}

#[test]
fn clock_server_time_behind_projection_does_not_rewind_clock() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    let first = BASE_NOW + 500.0;
    assert!(ctx.trusted.record(&TestSigner::make_evidence(first)));
    ctx.advance(600.0, 600.0);
    let projected = ctx.trusted.now().date().unwrap();
    assert!(ctx
        .trusted
        .record(&TestSigner::make_evidence(first + 100.0)));
    assert!((ctx.trusted.now().date().unwrap() - projected).abs() < 1.0);
}

#[test]
fn clock_retry_after_failed_persist_still_reports_failure() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    std::fs::create_dir_all(ctx.store.trusted_time_path()).unwrap();
    let evidence = TestSigner::make_evidence(BASE_NOW + 500.0);
    assert!(!ctx.trusted.record(&evidence));
    assert!(!ctx.trusted.record(&evidence));
    assert!(ctx.trusted.persisted_high_water_mark().is_none());
}

#[test]
fn clock_missing_mark_adopts_verified_time_of_persisted_license() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    ctx.persist_license(Some(BASE_NOW));
    ctx.trusted.restore();
    assert!(ctx.trusted.now().date().is_some());
    ctx.set_wall(BASE_NOW - 3_600.0);
    assert_eq!(
        ctx.trusted.now(),
        ClockReading::Untrusted(LicenseClockDistrust::RollbackDetected)
    );
}

#[test]
fn clock_missing_mark_for_never_validated_license_stays_trusted() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    ctx.persist_license(None);
    ctx.trusted.restore();
    assert!(ctx.trusted.now().date().is_some());
}

#[test]
fn clock_missing_mark_on_fresh_install_stays_trusted() {
    let ctx = ClockContext::new(BASE_NOW, 1_000.0);
    ctx.trusted.restore();
    assert!(ctx.trusted.now().date().is_some());
}

// MARK: - 2. Fail-Closed Policy, Validation Schedule & Latch (24 tests)

fn paid_state() -> LicenseState {
    LicenseState {
        license_key: Some("key".to_string()),
        status: LicenseStatus::Valid,
        ..Default::default()
    }
}

fn trial_state() -> LicenseState {
    LicenseState {
        license_id: Some("trial-1".to_string()),
        status: LicenseStatus::Trial,
        ..Default::default()
    }
}

fn within_grace(state: &LicenseState, proof: Option<&LicenseOfflineProof>, now: f64) -> bool {
    fail_closed::effective_deadline(state, proof).is_some_and(|d| now < d)
}

#[test]
fn fail_closed_effective_deadlines_and_grace_rules() {
    let validated = BASE_NOW;
    let proof_no_exp = LicenseOfflineProof {
        validated_at: validated,
        expires_at: None,
    };
    assert_eq!(
        fail_closed::effective_deadline(&trial_state(), Some(&proof_no_exp)),
        Some(validated + GRACE_PERIOD_SECS)
    );

    let short_exp = LicenseOfflineProof {
        validated_at: validated,
        expires_at: Some(validated + 3600.0),
    };
    assert_eq!(
        fail_closed::effective_deadline(&trial_state(), Some(&short_exp)),
        Some(validated + 3600.0)
    );

    let far_exp = LicenseOfflineProof {
        validated_at: validated,
        expires_at: Some(validated + GRACE_PERIOD_SECS * 2.0),
    };
    assert_eq!(
        fail_closed::effective_deadline(&paid_state(), Some(&far_exp)),
        Some(validated + GRACE_PERIOD_SECS)
    );
    assert_eq!(
        fail_closed::effective_deadline(&paid_state(), Some(&proof_no_exp)),
        Some(validated + GRACE_PERIOD_SECS)
    );

    let claimed = LicenseState {
        license_key: Some("key".to_string()),
        status: LicenseStatus::Valid,
        expires_at: None,
        last_validated_at: Some(BASE_NOW),
        ..Default::default()
    };
    assert_eq!(fail_closed::effective_deadline(&claimed, None), None);
    assert!(!within_grace(&claimed, None, BASE_NOW));

    let proof_earlier = LicenseOfflineProof {
        validated_at: BASE_NOW - 3600.0,
        expires_at: Some(BASE_NOW + 3600.0),
    };
    assert_eq!(
        fail_closed::effective_deadline(&claimed, Some(&proof_earlier)),
        Some(BASE_NOW + 3600.0)
    );

    let mut pending = paid_state();
    pending.machine_reactivation_pending = Some(true);
    assert_eq!(
        fail_closed::effective_deadline(&pending, Some(&proof_no_exp)),
        None
    );
    assert!(!within_grace(&pending, Some(&proof_no_exp), BASE_NOW));
    assert_eq!(
        fail_closed::grace_hours_remaining(&pending, Some(&proof_no_exp), BASE_NOW),
        0
    );

    assert!(within_grace(&paid_state(), Some(&proof_no_exp), BASE_NOW));
    let expired_proof = LicenseOfflineProof {
        validated_at: BASE_NOW - 60.0,
        expires_at: Some(BASE_NOW - 1.0),
    };
    assert!(!within_grace(&paid_state(), Some(&expired_proof), BASE_NOW));
    assert!(within_grace(&trial_state(), Some(&proof_no_exp), BASE_NOW));
    let expired_state = LicenseState {
        license_key: Some("key".to_string()),
        status: LicenseStatus::Expired,
        ..Default::default()
    };
    assert!(!within_grace(&expired_state, Some(&proof_no_exp), BASE_NOW));
}

#[test]
fn fail_closed_validation_schedule_bounds() {
    let max_interval = 8.0 * 3600.0;
    assert_eq!(
        fail_closed::validation_schedule_next_interval(BASE_NOW, None, max_interval),
        max_interval
    );
    assert!(
        (fail_closed::validation_schedule_next_interval(
            BASE_NOW,
            Some(BASE_NOW + 90.0),
            max_interval
        ) - 90.0)
            .abs()
            < 1e-6
    );
    assert_eq!(
        fail_closed::validation_schedule_next_interval(
            BASE_NOW,
            Some(BASE_NOW - 3600.0),
            max_interval
        ),
        1.0
    );
}

#[test]
fn fail_closed_service_admission_rules() {
    let trial_no_exp = trial_state();
    assert!(fail_closed::allows_service(&trial_no_exp, BASE_NOW));
    let info = LicenseInfo::from_state(&trial_no_exp, true, None, BASE_NOW);
    assert_eq!(info.status, LicenseStatus::Trial);
    assert!(info.expires_at.is_none());
    assert!(info.is_service_allowed);
    assert_eq!(info.status_description, "Trial active");

    let mut trial_future = trial_state();
    trial_future.expires_at = Some(BASE_NOW + 3600.0);
    assert!(fail_closed::allows_service(&trial_future, BASE_NOW));

    assert!(fail_closed::allows_service(&paid_state(), BASE_NOW));

    let mut expired_paid = paid_state();
    expired_paid.expires_at = Some(BASE_NOW - 1.0);
    assert!(!fail_closed::allows_service(&expired_paid, BASE_NOW));
}

/// The App never showed `trialHoursRemaining`, so the wire no longer carries
/// it. The hours still reach the user through `statusDescription`.
#[test]
fn trial_info_wire_carries_hours_only_in_the_status_description() {
    let mut trial = trial_state();
    trial.expires_at = Some(BASE_NOW + 5.0 * 3600.0);
    let info = LicenseInfo::from_state(&trial, true, None, BASE_NOW);
    let wire = serde_json::to_value(&info).unwrap();

    assert_eq!(wire["statusDescription"], json!("Trial: 5 hours left"));
    assert_eq!(wire["trialDaysRemaining"], json!(0));
    assert!(
        wire.get("trialHoursRemaining").is_none(),
        "unexpected trialHoursRemaining in {wire}"
    );
}

/// `LicenseInfo` is never persisted (`license.json` holds `LicenseState`), but
/// a payload a previous build encoded still decodes: the extra key is ignored.
#[test]
fn info_encoded_by_the_previous_build_with_trial_hours_still_decodes() {
    let previous = json!({
        "status": "trial",
        "statusDescription": "Trial: 5 hours left",
        "expiresAt": 0.0,
        "trialDaysRemaining": 0,
        "trialHoursRemaining": 5,
        "isServiceAllowed": true
    });

    let info: LicenseInfo = serde_json::from_value(previous).unwrap();

    assert_eq!(info.status, LicenseStatus::Trial);
    assert_eq!(info.status_description, "Trial: 5 hours left");
    assert_eq!(info.trial_days_remaining, Some(0));
    assert!(info.is_service_allowed);
}

#[test]
fn fail_closed_latch_lifecycle_persistence_and_failure_paths() {
    // Engage persists and restores across restart.
    let dir = TempDir::new().unwrap();
    let store = LicenseStateFileStore::new(dir.path().join("license.json"));
    let latch1 = LicenseFailClosedLatch::new(store.clone());
    assert!(latch1.engage(LicenseFailClosedReason::StateLoadFailed, BASE_NOW));
    assert_eq!(
        latch1.reason(),
        Some(LicenseFailClosedReason::StateLoadFailed)
    );

    let persisted = match store.load_fail_closed_state() {
        FailClosedStateLoadResult::Loaded(s) => s,
        other => panic!("expected loaded fail-closed state, got {other:?}"),
    };
    let latch2 = LicenseFailClosedLatch::new(store.clone());
    latch2.restore(persisted);
    assert_eq!(
        latch2.reason(),
        Some(LicenseFailClosedReason::StateLoadFailed)
    );

    // Keeps first reason on re-engage.
    assert!(latch2.engage(LicenseFailClosedReason::NetworkGraceExpired, BASE_NOW));
    assert_eq!(
        latch2.reason(),
        Some(LicenseFailClosedReason::StateLoadFailed)
    );

    // Clears after durable authoritative clear.
    let ev = TestSigner::make_evidence(BASE_NOW);
    assert!(latch2.clear_for_authoritative_transition(&ev));
    assert!(latch2.reason().is_none());
    assert!(matches!(
        store.load_fail_closed_state(),
        FailClosedStateLoadResult::Missing
    ));

    // Clears for rights-reducing transition without evidence.
    assert!(latch2.engage(LicenseFailClosedReason::NetworkGraceExpired, BASE_NOW));
    assert!(latch2.clear_for_rights_reducing_transition());
    assert!(latch2.reason().is_none());

    // Remains engaged in memory even if disk persistence fails.
    let missing_dir_store =
        LicenseStateFileStore::new(dir.path().join("nonexistent-dir").join("license.json"));
    let latch_unwritable = LicenseFailClosedLatch::new(missing_dir_store);
    assert!(!latch_unwritable.engage(LicenseFailClosedReason::StatePersistenceFailed, BASE_NOW));
    assert_eq!(
        latch_unwritable.reason(),
        Some(LicenseFailClosedReason::StatePersistenceFailed)
    );

    // Failed clear keeps latch engaged.
    let dir2 = TempDir::new().unwrap();
    let store2 = LicenseStateFileStore::new(dir2.path().join("license.json"));
    let latch3 = LicenseFailClosedLatch::new(store2.clone());
    latch3.restore(LicenseFailClosedState {
        reason: LicenseFailClosedReason::StatePersistenceFailed,
        engaged_at: Some(BASE_NOW),
    });
    std::fs::create_dir_all(store2.fail_closed_path()).unwrap();
    assert!(!latch3.clear_for_authoritative_transition(&ev));
    assert_eq!(
        latch3.reason(),
        Some(LicenseFailClosedReason::StatePersistenceFailed)
    );
}

// MARK: - 3. Block Reason Messages (10 tests)

#[test]
fn block_reason_precedence_and_user_guidance() {
    let load_failed = fail_closed::block_reason_message(
        Some(LicenseFailClosedReason::StateLoadFailed),
        true,
        true,
        false,
        false,
        false,
    )
    .unwrap();
    assert!(load_failed.contains("license.json"));
    assert!(load_failed.contains("~/Library/Application Support/MacDNS"));

    let removed = fail_closed::block_reason_message(
        Some(LicenseFailClosedReason::StateLoadFailed),
        true,
        false,
        false,
        false,
        false,
    )
    .unwrap();
    assert!(!removed.contains("Delete"));
    assert!(removed.contains("Turn MacDNS on"));

    let interrupted = fail_closed::block_reason_message(
        Some(LicenseFailClosedReason::StatePersistenceFailed),
        true,
        true,
        true,
        false,
        false,
    )
    .unwrap();
    assert!(!interrupted.contains("disk space"));
    assert!(interrupted.contains("Turn MacDNS on"));

    for latch in [None, Some(LicenseFailClosedReason::NetworkGraceExpired)] {
        let hw = fail_closed::block_reason_message(latch, true, true, false, true, false).unwrap();
        assert!(hw.contains("hardware ID"));
        assert!(!hw.contains("internet"));
        assert!(hw.contains("Refresh"));
    }

    for reason in [
        LicenseFailClosedReason::StateLoadFailed,
        LicenseFailClosedReason::StatePersistenceFailed,
        LicenseFailClosedReason::NetworkGraceExpired,
    ] {
        assert!(
            fail_closed::block_reason_message(Some(reason), true, true, false, false, false)
                .is_some()
        );
    }

    let clock = fail_closed::block_reason_message(None, false, true, false, false, false).unwrap();
    assert!(clock.contains("clock"));

    let unanswered =
        fail_closed::block_reason_message(None, true, true, false, false, true).unwrap();
    assert!(unanswered.contains("couldn't check your license"));
    assert!(unanswered.contains("internet"));

    // Unanswered never overrides clock, hardware, or grace.
    assert!(
        fail_closed::block_reason_message(None, false, true, false, false, true)
            .unwrap()
            .contains("clock")
    );
    assert!(
        fail_closed::block_reason_message(None, true, true, false, true, true)
            .unwrap()
            .contains("hardware ID")
    );
    assert!(fail_closed::block_reason_message(
        Some(LicenseFailClosedReason::NetworkGraceExpired),
        true,
        true,
        false,
        false,
        true
    )
    .unwrap()
    .contains("check your license online"));

    let grace = fail_closed::block_reason_message(
        Some(LicenseFailClosedReason::NetworkGraceExpired),
        true,
        true,
        false,
        false,
        false,
    )
    .unwrap();
    assert!(!grace.contains("72 hours"));
    assert!(grace.contains("internet"));

    assert!(fail_closed::block_reason_message(None, true, true, false, false, false).is_none());
}

// MARK: - 4. Machine Fingerprint Derivation & Resolution (12 tests)

fn hw_reading(serial: Serial) -> HardwareIdentityReading {
    HardwareIdentityReading {
        platform_uuid: "uuid-1".to_string(),
        serial,
        model_identifier: "MacBookPro18,1".to_string(),
    }
}

#[test]
fn fingerprint_v1_formula_and_validation() {
    assert_eq!(
        fingerprint::fingerprint(&hw_reading(Serial::Present("serial-1".into()))),
        Some(sha256_hex("uuid-1|serial-1|MacBookPro18,1"))
    );
    assert_eq!(
        fingerprint::fingerprint(&hw_reading(Serial::Absent)),
        Some(sha256_hex("uuid-1|MacBookPro18,1"))
    );
    assert_eq!(
        fingerprint::fingerprint(&hw_reading(Serial::Present(String::new()))),
        Some(sha256_hex("uuid-1||MacBookPro18,1"))
    );
    assert_eq!(
        fingerprint::fingerprint(&hw_reading(Serial::Present(" serial-1 ".into()))),
        Some(sha256_hex("uuid-1| serial-1 |MacBookPro18,1"))
    );
    assert_eq!(
        fingerprint::fingerprint(&HardwareIdentityReading {
            platform_uuid: String::new(),
            serial: Serial::Present("serial-1".into()),
            model_identifier: "MacBookPro18,1".into(),
        }),
        None
    );
    assert_eq!(
        fingerprint::fingerprint(&HardwareIdentityReading {
            platform_uuid: "uuid-1".into(),
            serial: Serial::Present("serial-1".into()),
            model_identifier: String::new(),
        }),
        None
    );
}

#[test]
fn fingerprint_resolution_sampling_rules() {
    // Failed read -> unreadable.
    assert_eq!(
        fingerprint::resolve(|| None, |_| {}),
        MachineIdentityResolution::Unreadable
    );

    // Present serial -> 1 read, 0 sleeps.
    let mut reads = 0;
    let mut sleeps = 0;
    let present = fingerprint::resolve(
        || {
            reads += 1;
            Some(hw_reading(Serial::Present("serial-1".into())))
        },
        |_| sleeps += 1,
    );
    assert_eq!(
        present,
        MachineIdentityResolution::Fingerprint(sha256_hex("uuid-1|serial-1|MacBookPro18,1"))
    );
    assert_eq!(reads, 1);
    assert_eq!(sleeps, 0);

    // Absent serial -> 3 consistent reads, 2 sleeps.
    reads = 0;
    sleeps = 0;
    let absent = fingerprint::resolve(
        || {
            reads += 1;
            Some(hw_reading(Serial::Absent))
        },
        |_| sleeps += 1,
    );
    assert_eq!(
        absent,
        MachineIdentityResolution::Fingerprint(sha256_hex("uuid-1|MacBookPro18,1"))
    );
    assert_eq!(reads, SERIAL_ABSENCE_SAMPLES);
    assert_eq!(sleeps, SERIAL_ABSENCE_SAMPLES - 1);

    // Serial reappearing on sample 2 -> unstable.
    let mut script = VecDeque::from([
        Some(hw_reading(Serial::Absent)),
        Some(hw_reading(Serial::Present("serial-1".into()))),
    ]);
    assert_eq!(
        fingerprint::resolve(|| script.pop_front().flatten(), |_| {}),
        MachineIdentityResolution::Unstable
    );

    // Read failure while confirming absence -> unreadable.
    let mut script2 = VecDeque::from([Some(hw_reading(Serial::Absent)), None]);
    assert_eq!(
        fingerprint::resolve(|| script2.pop_front().flatten(), |_| {}),
        MachineIdentityResolution::Unreadable
    );
}

#[test]
fn license_state_never_serializes_fingerprint_and_decodes_legacy_pinned_json() {
    let encoded = serde_json::to_value(paid_state()).unwrap();
    let obj = encoded.as_object().unwrap();
    assert!(!obj.contains_key("machineFingerprint"));
    assert!(!obj.contains_key("machineFingerprintVersion"));

    let pinned = br#"{"status":"valid","licenseKey":"key","machineFingerprint":"forged","machineFingerprintVersion":1}"#;
    let decoded: LicenseState = serde_json::from_slice(pinned).unwrap();
    assert_eq!(decoded.status, LicenseStatus::Valid);
    assert_eq!(decoded.license_key.as_deref(), Some("key"));
}

// MARK: - 5. KeygenApiError (5 tests)

#[test]
fn keygen_api_error_parsing_matching_and_limit_extraction() {
    let body = br#"{"errors":[{"title":"Unprocessable resource","detail":"has already been taken","code":"KEY_TAKEN","source":{"pointer":"/data/attributes/key"}},{"title":"Unprocessable resource","detail":"machine count has exceeded maximum allowed for license (3)","code":"MACHINE_LIMIT_EXCEEDED","source":{"pointer":"/data"}}]}"#;
    let errors = KeygenApiError::errors_in(body);
    assert_eq!(
        errors,
        vec![
            KeygenApiError {
                code: Some("KEY_TAKEN".into()),
                pointer: Some("/data/attributes/key".into()),
                detail: Some("has already been taken".into()),
            },
            KeygenApiError {
                code: Some("MACHINE_LIMIT_EXCEEDED".into()),
                pointer: Some("/data".into()),
                detail: Some("machine count has exceeded maximum allowed for license (3)".into()),
            },
        ]
    );

    assert_eq!(
        KeygenApiError::errors_in(br#"{"errors":[{"title":"Bad"}]}"#),
        vec![KeygenApiError {
            code: None,
            pointer: None,
            detail: None,
        }]
    );
    assert!(KeygenApiError::errors_in(b"not-json").is_empty());
    assert!(KeygenApiError::errors_in(br#"{"errors":"x"}"#).is_empty());

    let mixed = vec![
        KeygenApiError {
            code: Some("KEY_TAKEN".into()),
            pointer: Some("/data/attributes/key".into()),
            detail: None,
        },
        KeygenApiError {
            code: Some("NAME_INVALID".into()),
            pointer: Some("/data/attributes/name".into()),
            detail: Some("key taken".into()),
        },
    ];
    assert!(KeygenApiError::contains_code_pointer(
        &mixed,
        "KEY_TAKEN",
        "/data/attributes/key"
    ));
    assert!(!KeygenApiError::contains_code_pointer(
        &mixed,
        "KEY_TAKEN",
        "/data/attributes/name"
    ));
    assert!(!KeygenApiError::contains_code_pointer(
        &mixed,
        "NAME_TAKEN",
        "/data/attributes/key"
    ));

    assert_eq!(errors[1].trailing_limit(), Some(3));
    assert_eq!(
        KeygenApiError {
            code: None,
            pointer: None,
            detail: Some("no number".into()),
        }
        .trailing_limit(),
        None
    );
}

// MARK: - 6. Offline Proof Extraction (13 tests)

fn paid_answer_body(valid: bool, code: &str, scope: &str, key: &str, expiry: &str) -> String {
    format!(
        r#"{{"meta":{{"valid":{valid},"code":"{code}","scope":{scope}}},"data":{{"id":"license-1","attributes":{{"key":"{key}","expiry":{expiry}}}}}}}"#
    )
}

fn trial_answer_body(code: &str, key: &str, policy: &str, expiry: &str) -> String {
    format!(
        r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"trial-1","relationships":{{"policy":{{"data":{{"type":"policies","id":"{policy}"}}}}}},"attributes":{{"key":"{key}","expiry":"{expiry}"}}}}}}"#
    )
}

#[test]
fn offline_proof_all_paid_and_trial_cases() {
    let validated_at = 1_800_000_000.0;
    let expiry_2030 = 1_893_456_000.0;
    let good_scope = format!(r#"{{"fingerprint":"this-mac","product":"{PRODUCT_ID}"}}"#);
    let check = |body: &str, key: Option<&str>| {
        verdict::offline_proof_from_body(
            body.as_bytes(),
            validated_at,
            key,
            "this-mac",
            TRIAL_POLICY_ID,
            PRODUCT_ID,
        )
    };

    // Paid valid & perpetual.
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                &good_scope,
                "paid-key",
                r#""2030-01-01T00:00:00Z""#
            ),
            Some("paid-key")
        ),
        Some(LicenseOfflineProof {
            validated_at,
            expires_at: Some(expiry_2030),
        })
    );
    assert_eq!(
        check(
            &paid_answer_body(true, "VALID", &good_scope, "paid-key", "null"),
            Some("paid-key")
        ),
        Some(LicenseOfflineProof {
            validated_at,
            expires_at: None,
        })
    );

    // Donor machine, missing scope, missing fingerprint, another product.
    let donor_scope = format!(r#"{{"fingerprint":"donor-mac","product":"{PRODUCT_ID}"}}"#);
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                &donor_scope,
                "paid-key",
                r#""2030-01-01T00:00:00Z""#
            ),
            Some("paid-key")
        ),
        None
    );
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                "null",
                "paid-key",
                r#""2030-01-01T00:00:00Z""#
            ),
            Some("paid-key")
        ),
        None
    );
    let no_fp_scope = format!(r#"{{"product":"{PRODUCT_ID}"}}"#);
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                &no_fp_scope,
                "paid-key",
                r#""2030-01-01T00:00:00Z""#
            ),
            Some("paid-key")
        ),
        None
    );
    let other_prod = r#"{"fingerprint":"this-mac","product":"another-product"}"#;
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                other_prod,
                "paid-key",
                r#""2030-01-01T00:00:00Z""#
            ),
            Some("paid-key")
        ),
        None
    );

    // Non-valid codes, wrong key, trial answer for paid license.
    for code in [
        "NO_MACHINE",
        "FINGERPRINT_SCOPE_MISMATCH",
        "SUSPENDED",
        "EXPIRED",
    ] {
        assert_eq!(
            check(
                &paid_answer_body(
                    false,
                    code,
                    &good_scope,
                    "paid-key",
                    r#""2030-01-01T00:00:00Z""#
                ),
                Some("paid-key")
            ),
            None,
            "code={code}"
        );
    }
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                &good_scope,
                "another-key",
                r#""2030-01-01T00:00:00Z""#
            ),
            Some("paid-key")
        ),
        None
    );
    assert_eq!(
        check(
            &trial_answer_body(
                "NO_MACHINES",
                "this-mac",
                TRIAL_POLICY_ID,
                "2030-01-01T00:00:00Z"
            ),
            Some("paid-key")
        ),
        None
    );

    // Trial valid, donor machine, wrong policy, ended/suspended/not_found, malformed.
    assert_eq!(
        check(
            &trial_answer_body(
                "NO_MACHINES",
                "this-mac",
                TRIAL_POLICY_ID,
                "2030-01-01T00:00:00Z"
            ),
            None
        ),
        Some(LicenseOfflineProof {
            validated_at,
            expires_at: Some(expiry_2030),
        })
    );
    assert_eq!(
        check(
            &trial_answer_body(
                "NO_MACHINES",
                "donor-mac",
                TRIAL_POLICY_ID,
                "2030-01-01T00:00:00Z"
            ),
            None
        ),
        None
    );
    assert_eq!(
        check(
            &trial_answer_body(
                "NO_MACHINES",
                "this-mac",
                "another-policy",
                "2030-01-01T00:00:00Z"
            ),
            None
        ),
        None
    );
    assert_eq!(
        check(
            &paid_answer_body(
                true,
                "VALID",
                &good_scope,
                "this-mac",
                r#""2030-01-01T00:00:00Z""#
            ),
            None
        ),
        None
    );
    assert_eq!(
        check(
            &trial_answer_body(
                "NO_MACHINES",
                "this-mac",
                TRIAL_POLICY_ID,
                "2020-01-01T00:00:00Z"
            ),
            None
        ),
        None
    );
    assert_eq!(
        check(
            &trial_answer_body(
                "SUSPENDED",
                "this-mac",
                TRIAL_POLICY_ID,
                "2030-01-01T00:00:00Z"
            ),
            None
        ),
        None
    );
    assert_eq!(
        check(
            r#"{"meta":{"valid":false,"code":"NOT_FOUND"},"data":null}"#,
            None
        ),
        None
    );
    assert_eq!(check("not json", Some("paid-key")), None);
    assert_eq!(check("{}", None), None);
}

// MARK: - 7. State File Store (12 tests)

#[test]
fn store_load_save_error_classification_and_owner_only_permissions() {
    let dir = TempDir::new().unwrap();
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);

    // Missing.
    assert!(matches!(store.load(), LicenseStateLoadResult::Missing));

    // Valid round-trip.
    let state = LicenseState {
        license_id: Some("trial-1".into()),
        status: LicenseStatus::Trial,
        expires_at: Some(BASE_NOW + 3600.0),
        ..Default::default()
    };
    assert!(store.save(&state));
    match store.load() {
        LicenseStateLoadResult::Loaded(loaded) => {
            assert_eq!(loaded.license_id.as_deref(), Some("trial-1"));
            assert_eq!(loaded.status, LicenseStatus::Trial);
            assert!((loaded.expires_at.unwrap() - (BASE_NOW + 3600.0)).abs() < 1.0);
        }
        other => panic!("expected loaded, got {other:?}"),
    }

    // Corrupt & truncated JSON -> Invalid.
    std::fs::write(&license_path, b"{ not json").unwrap();
    assert!(matches!(store.load(), LicenseStateLoadResult::Invalid(_)));
    std::fs::write(&license_path, b"{}").unwrap();
    assert!(matches!(store.load(), LicenseStateLoadResult::Invalid(_)));

    // Directory at path -> IoFailure.
    std::fs::remove_file(&license_path).unwrap();
    std::fs::create_dir_all(&license_path).unwrap();
    assert!(matches!(store.load(), LicenseStateLoadResult::IoFailure(_)));
    std::fs::remove_dir_all(&license_path).unwrap();

    // Missing parent dir save -> false.
    let unwritable =
        LicenseStateFileStore::new(dir.path().join("missing-dir").join("license.json"));
    assert!(!unwritable.save(&LicenseState::default()));

    // Fail-closed round-trip, clear, corrupt, directory.
    let fc_state = LicenseFailClosedState {
        reason: LicenseFailClosedReason::NetworkGraceExpired,
        engaged_at: Some(BASE_NOW),
    };
    assert!(store.save_fail_closed_state(&fc_state));
    assert!(matches!(
        store.load_fail_closed_state(),
        FailClosedStateLoadResult::Loaded(loaded) if loaded == fc_state
    ));
    assert!(store.clear_fail_closed_state());
    assert!(matches!(
        store.load_fail_closed_state(),
        FailClosedStateLoadResult::Missing
    ));

    std::fs::write(store.fail_closed_path(), b"{ not json").unwrap();
    assert!(matches!(
        store.load_fail_closed_state(),
        FailClosedStateLoadResult::Invalid(_)
    ));
    std::fs::remove_file(store.fail_closed_path()).unwrap();

    std::fs::create_dir_all(store.fail_closed_path()).unwrap();
    assert!(matches!(
        store.load_fail_closed_state(),
        FailClosedStateLoadResult::IoFailure(_)
    ));
    assert!(!store.clear_fail_closed_state());
    std::fs::remove_dir_all(store.fail_closed_path()).unwrap();

    // Every persisted license file is 0600 owner-only.
    assert!(store.save(&state));
    assert!(store.save_fail_closed_state(&fc_state));
    assert!(store.save_admission_journal(&LicenseAdmissionJournalEntry { armed_at: BASE_NOW }));
    assert!(store.save_trusted_time_mark(&LicenseTrustedTimeMark {
        server_time: BASE_NOW,
    }));
    for path in [
        license_path.clone(),
        store.fail_closed_path(),
        store.admission_journal_path(),
        store.trusted_time_path(),
    ] {
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "file {} must be 0600", path.display());
    }

    // Save tightens a world-readable 0644 file back to 0600.
    std::fs::write(&license_path, b"{}").unwrap();
    std::fs::set_permissions(&license_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.save(&state));
    let mode = std::fs::metadata(&license_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // Old LicenseState without machineReactivationPending decodes as None.
    let legacy = br#"{"licenseKey":"paid-key","licenseId":"license-1","machineId":"machine-1","status":"valid"}"#;
    let decoded: LicenseState = serde_json::from_slice(legacy).unwrap();
    assert_eq!(decoded.machine_reactivation_pending, None);
}

// MARK: - 8. Validation Response Verdicts (27 tests)

#[test]
fn key_and_trial_validation_verdict_all_cases() {
    let key_verdict = |body: &str, status: i64| {
        verdict::parse_key_validation_verdict(body.as_bytes(), status, BASE_NOW, Some("paid-key"))
    };
    let trial_lookup = |body: &str, status: i64| {
        verdict::parse_trial_lookup_verdict(body.as_bytes(), status, BASE_NOW, "fp", "trial-policy")
    };

    // Signed answer identity.
    assert!(matches!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"donor","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"donor-fp","expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        TrialLookupVerdict::ProtocolFailure(_)
    ));
    assert!(matches!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"paid","relationships":{"policy":{"data":{"type":"policies","id":"paid-policy"}}},"attributes":{"key":"fp","expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        TrialLookupVerdict::ProtocolFailure(_)
    ));
    assert!(matches!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        TrialLookupVerdict::ProtocolFailure(_)
    ));
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":true},"data":{"id":"donor","attributes":{"key":"donor-key","expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        KeyValidationVerdict::ProtocolFailure(_)
    ));
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        KeyValidationVerdict::Valid { .. }
    ));

    // NO_MACHINE / NO_MACHINES / perpetual / malformed expiry.
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":false,"code":"NO_MACHINE"},"data":{"id":"license-1","attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        KeyValidationVerdict::MachineActivationRequired { ref license_id, expires_at: Some(_) } if license_id == "license-1"
    ));
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"attributes":{}}}"#,
            200
        ),
        KeyValidationVerdict::ProtocolFailure(_)
    ));
    assert_eq!(
        key_verdict(
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
            200
        ),
        KeyValidationVerdict::Valid {
            license_id: "license-1".into(),
            expires_at: None,
        }
    );
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":"not-a-date"}}}"#,
            200
        ),
        KeyValidationVerdict::ProtocolFailure(_)
    ));
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"expiry":123}}}"#,
            200
        ),
        KeyValidationVerdict::ProtocolFailure(_)
    ));

    // FINGERPRINT_SCOPE_MISMATCH + other scope rejections.
    assert!(matches!(
        key_verdict(
            r#"{"meta":{"valid":false,"code":"FINGERPRINT_SCOPE_MISMATCH"},"data":{"id":"license-1","attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        KeyValidationVerdict::MachineActivationRequired { ref license_id, expires_at: Some(_) } if license_id == "license-1"
    ));
    assert_eq!(
        key_verdict(
            r#"{"meta":{"valid":false,"code":"FINGERPRINT_SCOPE_MISMATCH"},"data":{"id":"license-1","attributes":{"expiry":"2000-01-01T00:00:00Z"}}}"#,
            200
        ),
        KeyValidationVerdict::Expired
    );
    for code in [
        "PRODUCT_SCOPE_MISMATCH",
        "TOO_MANY_MACHINES",
        "BANNED",
        "NOT_FOUND",
    ] {
        assert_eq!(
            key_verdict(
                &format!(
                    r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"license-1","attributes":{{}}}}}}"#
                ),
                200
            ),
            KeyValidationVerdict::Invalid,
            "code={code}"
        );
    }

    // 4xx/5xx stay retryable.
    for status in [400, 401, 403, 404, 407, 422, 503] {
        assert!(matches!(
            key_verdict("", status),
            KeyValidationVerdict::ProtocolFailure(_)
        ));
    }
    for status in [201, 301, 400, 404, 408, 422, 429, 500, 503, 599] {
        assert!(matches!(
            trial_lookup("{}", status),
            TrialLookupVerdict::ProtocolFailure(_)
        ));
    }

    // Trial lookup verdicts.
    assert_eq!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NOT_FOUND"},"data":null}"#,
            200
        ),
        TrialLookupVerdict::NotFound
    );
    assert_eq!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":"2030-01-01T00:00:00Z"}}}"#,
            200
        ),
        TrialLookupVerdict::Active {
            license_id: "trial-1".into(),
            expires_at: Some(1_893_456_000.0),
        }
    );
    for code in ["EXPIRED", "NO_MACHINES"] {
        assert_eq!(
            trial_lookup(
                &format!(
                    r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"trial-1","relationships":{{"policy":{{"data":{{"type":"policies","id":"trial-policy"}}}}}},"attributes":{{"key":"fp","expiry":"2000-01-01T00:00:00Z"}}}}}}"#
                ),
                200
            ),
            TrialLookupVerdict::Expired {
                license_id: "trial-1".into(),
            }
        );
    }
    for code in ["SUSPENDED", "BANNED"] {
        assert_eq!(
            trial_lookup(
                &format!(
                    r#"{{"meta":{{"valid":false,"code":"{code}"}},"data":{{"id":"trial-1","relationships":{{"policy":{{"data":{{"type":"policies","id":"trial-policy"}}}}}},"attributes":{{"key":"fp","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
                ),
                200
            ),
            TrialLookupVerdict::Revoked {
                license_id: "trial-1".into(),
            }
        );
    }
    assert!(matches!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"POLICY_SCOPE_MISMATCH"},"data":{"id":"other","attributes":{}}}"#,
            200
        ),
        TrialLookupVerdict::ProtocolFailure(_)
    ));
    assert_eq!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp"}}}"#,
            200
        ),
        TrialLookupVerdict::Active {
            license_id: "trial-1".into(),
            expires_at: None,
        }
    );
    assert_eq!(
        trial_lookup(
            r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":null}}}"#,
            200
        ),
        TrialLookupVerdict::Active {
            license_id: "trial-1".into(),
            expires_at: None,
        }
    );
    for bad in [
        "not-json",
        r#"{"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp"}}}"#,
        r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"attributes":{}}}"#,
        r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":"not-a-date"}}}"#,
        r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"trial-policy"}}},"attributes":{"key":"fp","expiry":123}}}"#,
    ] {
        assert!(matches!(
            trial_lookup(bad, 200),
            TrialLookupVerdict::ProtocolFailure(_)
        ));
    }
    assert_eq!(
        key_verdict(
            r#"{"meta":{"valid":false,"code":"NO_MACHINE"},"data":{"id":"license-1","attributes":{"expiry":"2000-01-01T00:00:00Z"}}}"#,
            200
        ),
        KeyValidationVerdict::Expired
    );
    assert_eq!(
        key_verdict(
            r#"{"meta":{"valid":false,"code":"SUSPENDED"},"data":{"id":"l"}}"#,
            200
        ),
        KeyValidationVerdict::Suspended
    );
    assert!(matches!(
        key_verdict("not-json", 200),
        KeyValidationVerdict::ProtocolFailure(_)
    ));
}

// MARK: - 9. Ed25519 Response Signature Verification & Stored Receipts (32 tests)

#[test]
fn response_signature_verification_and_stored_receipts() {
    let signer = TestSigner::new(ACCOUNT_ID);
    let verifier = signer.make_verifier();

    // 1. Happy path + server_time + request_target.
    let body = br#"{"meta":{"valid":true},"data":{"id":"license-1"}}"#;
    let (sig, dig, date) = signer.sign_headers(
        "POST",
        VALIDATE_URL,
        body,
        BASE_NOW,
        None,
        "ed25519",
        SIGNED_HEADERS,
    );
    let ev = verifier
        .verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        })
        .unwrap();
    assert!((ev.server_time() - BASE_NOW).abs() < 1.0);
    assert_eq!(
        ev.request_target(),
        "post /v1/accounts/account-1/licenses/actions/validate-key"
    );
    // Nonce-less answer carries no receipt.
    assert!(ev.receipt().is_none());

    // 2. Nonce-bound response verifies & carries a receipt that verifies without a clock.
    let nonce_body = br#"{"meta":{"valid":true,"nonce":4242},"data":{"id":"license-1"}}"#;
    let (sig_n, dig_n, date_n) = signer.sign_headers(
        "POST",
        VALIDATE_URL,
        nonce_body,
        BASE_NOW,
        None,
        "ed25519",
        SIGNED_HEADERS,
    );
    let ev_n = verifier
        .verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig_n),
            digest_header: Some(&dig_n),
            date_header: Some(&date_n),
            body: nonce_body,
            expected_nonce: Some(4242),
            now_epoch_secs: Some(BASE_NOW),
        })
        .unwrap();
    let receipt = ev_n.receipt().expect("nonce-bound carries receipt");
    let stored = verifier
        .verify_stored_receipt(receipt, "POST", VALIDATE_URL)
        .unwrap();
    assert!((stored.server_time() - BASE_NOW).abs() < 1.0);
    assert_eq!(stored.request_target(), ev_n.request_target());

    // 3. Unsigned response rejected.
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: None,
            digest_header: None,
            date_header: None,
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::MissingSignatureHeader)
    );

    // 4. Altered body rejected by digest.
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body: br#"{"meta":{"valid":false},"data":{"id":"license-1"}}"#,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::DigestMismatch)
    );

    // 5. Forged body with recomputed digest rejected by signature.
    let forged = br#"{"meta":{"valid":true},"data":{"id":"forged"}}"#;
    let forged_dig = verifier::compute_digest(forged);
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&forged_dig),
            date_header: Some(&date),
            body: forged,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::SignatureMismatch)
    );

    // 6. Another key rejected.
    let attacker = TestSigner::new(ACCOUNT_ID);
    let (a_sig, a_dig, a_date) = attacker.sign_headers(
        "POST",
        VALIDATE_URL,
        body,
        BASE_NOW,
        None,
        "ed25519",
        SIGNED_HEADERS,
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&a_sig),
            digest_header: Some(&a_dig),
            date_header: Some(&a_date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::SignatureMismatch)
    );

    // 7. Another account keyid rejected.
    let (k_sig, k_dig, k_date) = signer.sign_headers(
        "POST",
        VALIDATE_URL,
        body,
        BASE_NOW,
        Some("another-account"),
        "ed25519",
        SIGNED_HEADERS,
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&k_sig),
            digest_header: Some(&k_dig),
            date_header: Some(&k_date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::KeyIdMismatch)
    );

    // 8. Unsupported algorithm & narrower signed headers rejected.
    let (alg_sig, alg_dig, alg_date) = signer.sign_headers(
        "POST",
        VALIDATE_URL,
        body,
        BASE_NOW,
        None,
        "rsa-pss-sha256",
        SIGNED_HEADERS,
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&alg_sig),
            digest_header: Some(&alg_dig),
            date_header: Some(&alg_date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::UnsupportedAlgorithm(
            "rsa-pss-sha256".into()
        ))
    );
    let (hdr_sig, hdr_dig, hdr_date) = signer.sign_headers(
        "POST",
        VALIDATE_URL,
        body,
        BASE_NOW,
        None,
        "ed25519",
        "(request-target) host",
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&hdr_sig),
            digest_header: Some(&hdr_dig),
            date_header: Some(&hdr_date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::SignedHeadersMismatch(
            "(request-target) host".into()
        ))
    );

    // 9. Stale past/future responses rejected.
    for delta in [-3600.0, 3600.0] {
        let (s_sig, s_dig, s_date) = signer.sign_headers(
            "POST",
            VALIDATE_URL,
            body,
            BASE_NOW + delta,
            None,
            "ed25519",
            SIGNED_HEADERS,
        );
        assert_eq!(
            verifier.verify_response(&ResponseVerificationInput {
                method: Some("POST"),
                url: Some(VALIDATE_URL),
                signature_header: Some(&s_sig),
                digest_header: Some(&s_dig),
                date_header: Some(&s_date),
                body,
                expected_nonce: None,
                now_epoch_secs: Some(BASE_NOW),
            }),
            Err(VerificationFailure::StaleResponse)
        );
    }

    // 10. Nonce-bound response verifies despite local clock skew or missing trusted instant.
    let old_time = BASE_NOW - 30.0 * 86_400.0;
    let (sk_sig, sk_dig, sk_date) = signer.sign_headers(
        "POST",
        VALIDATE_URL,
        nonce_body,
        old_time,
        None,
        "ed25519",
        SIGNED_HEADERS,
    );
    assert!(verifier
        .verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sk_sig),
            digest_header: Some(&sk_dig),
            date_header: Some(&sk_date),
            body: nonce_body,
            expected_nonce: Some(4242),
            now_epoch_secs: None,
        })
        .is_ok());
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sk_sig),
            digest_header: Some(&sk_dig),
            date_header: Some(&sk_date),
            body: nonce_body,
            expected_nonce: Some(99),
            now_epoch_secs: None,
        }),
        Err(VerificationFailure::NonceMismatch)
    );

    // 11. Nonce-less refused without trusted instant; missing nonce refused when expected.
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: None,
        }),
        Err(VerificationFailure::FreshnessUnverifiable)
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: Some(7),
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::NonceMismatch)
    );

    // 12. Wrong request target, unexpected host, missing digest/date, malformed sig header.
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some("https://api.keygen.sh/v1/accounts/account-1/licenses/other"),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::SignatureMismatch)
    );
    let evil_url = "https://evil.example.com/v1/validate";
    let (e_sig, e_dig, e_date) = signer.sign_headers(
        "POST",
        evil_url,
        body,
        BASE_NOW,
        None,
        "ed25519",
        SIGNED_HEADERS,
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(evil_url),
            signature_header: Some(&e_sig),
            digest_header: Some(&e_dig),
            date_header: Some(&e_date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::UnexpectedHost(
            "evil.example.com".into()
        ))
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: None,
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::MissingDigestHeader)
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: None,
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::MissingDateHeader)
    );
    assert_eq!(
        verifier.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some("keyid=account-1 algorithm=ed25519"),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::MalformedSignatureHeader)
    );

    // 13. Pinned production key decodes (64 hex / 32 bytes) & rejects foreign key; invalid key fails closed.
    assert_eq!(ACCOUNT_PUBLIC_KEY_HEX.len(), 64);
    let production = LicenseResponseVerifier::new(
        ACCOUNT_ID,
        ACCOUNT_PUBLIC_KEY_HEX,
        EXPECTED_HOST,
        DEFAULT_FRESHNESS_TOLERANCE_SECS,
    );
    assert!(production.is_configured());
    assert_eq!(
        production.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::SignatureMismatch)
    );

    let unconfigured = LicenseResponseVerifier::new(
        ACCOUNT_ID,
        "not-a-valid-ed25519-key",
        EXPECTED_HOST,
        DEFAULT_FRESHNESS_TOLERANCE_SECS,
    );
    assert!(!unconfigured.is_configured());
    assert_eq!(
        unconfigured.verify_response(&ResponseVerificationInput {
            method: Some("POST"),
            url: Some(VALIDATE_URL),
            signature_header: Some(&sig),
            digest_header: Some(&dig),
            date_header: Some(&date),
            body,
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        }),
        Err(VerificationFailure::VerifyKeyNotConfigured)
    );

    // 14. Nonces are unique and within JS safe integer range.
    let nonces: HashSet<i64> = (0..64).map(|_| make_nonce()).collect();
    assert_eq!(nonces.len(), 64);
    assert!(nonces.iter().all(|&n| n > 0 && n <= 9_007_199_254_740_991));

    // 15. Stored receipt tamper checks & request_target with query.
    let genuine = signer.receipt(r#"{"meta":{"valid":false}}"#, BASE_NOW);
    assert_eq!(
        verifier.verify_stored_receipt(
            &LicenseValidationReceipt {
                body: br#"{"meta":{"valid":true}}"#.to_vec(),
                date: genuine.date.clone(),
                signature: genuine.signature.clone(),
            },
            "POST",
            VALIDATE_URL
        ),
        Err(VerificationFailure::SignatureMismatch)
    );
    let genuine_valid = signer.receipt(r#"{"meta":{"valid":true}}"#, BASE_NOW);
    assert_eq!(
        verifier.verify_stored_receipt(
            &LicenseValidationReceipt {
                body: genuine_valid.body.clone(),
                date: TestSigner::http_date(BASE_NOW + 86_400.0),
                signature: genuine_valid.signature.clone(),
            },
            "POST",
            VALIDATE_URL
        ),
        Err(VerificationFailure::SignatureMismatch)
    );
    assert_eq!(
        verifier.verify_stored_receipt(
            &genuine_valid,
            "POST",
            "https://api.keygen.sh/v1/accounts/account-1/machines"
        ),
        Err(VerificationFailure::SignatureMismatch)
    );
    let foreign_receipt = attacker.receipt(r#"{"meta":{"valid":true}}"#, BASE_NOW);
    assert_eq!(
        verifier.verify_stored_receipt(&foreign_receipt, "POST", VALIDATE_URL),
        Err(VerificationFailure::SignatureMismatch)
    );
    let query_url = "https://api.keygen.sh/v1/machines?limit=100";
    let (q_sig, q_dig, q_date) = signer.sign_headers(
        "GET",
        query_url,
        b"{}",
        BASE_NOW,
        None,
        "ed25519",
        SIGNED_HEADERS,
    );
    let q_ev = verifier
        .verify_response(&ResponseVerificationInput {
            method: Some("GET"),
            url: Some(query_url),
            signature_header: Some(&q_sig),
            digest_header: Some(&q_dig),
            date_header: Some(&q_date),
            body: b"{}",
            expected_nonce: None,
            now_epoch_secs: Some(BASE_NOW),
        })
        .unwrap();
    assert_eq!(q_ev.request_target(), "get /v1/machines?limit=100");
}
