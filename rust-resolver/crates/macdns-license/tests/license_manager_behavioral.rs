// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Behavioral test suite for [`macdns_license::manager::LicenseManager`].
//!
//! Covers machine reactivation, seat limits, conflict recovery, signed receipt
//! rotation, offline 72 h grace, fail-closed latches, admission journals,
//! pending deactivation, trusted-clock rollback/replay/skew, trial adoption,
//! concurrency gates, retry recovery, hardware-identity unavailability, 1.x
//! upgrade compatibility, periodic timers, and request/read budgets.

use macdns_config::base64;
use macdns_license::budget;
use macdns_license::client::{
    BoxFuture, KeygenHttpRequest, KeygenHttpResponse, KeygenHttpTransport,
};
use macdns_license::fail_closed::{self, GRACE_PERIOD_SECS};
use macdns_license::fingerprint::{self, HardwareIdentityReading, Serial};
use macdns_license::manager::{LicenseActivationResult, LicenseEngineConfig, LicenseManager};
use macdns_license::models::{
    LicenseAdmissionJournalEntry, LicenseFailClosedReason, LicenseFailClosedState, LicenseState,
    LicenseStatus, LicenseTrustedTimeMark, LicenseValidationReceipt,
};
use macdns_license::store::{
    AdmissionJournalLoadResult, FailClosedStateLoadResult, LicenseStateFileStore,
};
use macdns_license::verifier::{
    self, compute_digest, parse_http_date, parse_iso8601_date, ACCOUNT_ID, EXPECTED_HOST,
    PRODUCT_ID, SIGNED_HEADERS, TRIAL_POLICY_ID,
};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::runtime::Handle;
use tokio::sync::Notify;

// MARK: - Constants & Canonical Payloads

/// Deterministic base Unix timestamp (exact integer seconds: 2025-06-15T17:46:40Z).
const BASE_NOW: f64 = 1_750_000_000.0;
/// `2030-01-01T00:00:00Z` in Unix seconds.
const EXPIRY_2030: f64 = 1_893_456_000.0;
const TEST_FINGERPRINT: &str = "test-fingerprint";
const TEST_TRIAL_TOKEN: &str = "test-trial-token";

const VALID_PAID_ANSWER_BODY: &str = r#"{"meta":{"valid":true,"code":"VALID","scope":{"fingerprint":"test-fingerprint","product":"b2ace9b9-0a7e-43ca-8866-be62d6ec80e0"}},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#;
const DONOR_PAID_ANSWER_BODY: &str = r#"{"meta":{"valid":true,"code":"VALID","scope":{"fingerprint":"donor-fingerprint","product":"b2ace9b9-0a7e-43ca-8866-be62d6ec80e0"}},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#;
const VALID_PAID_VALIDATION_BODY: &str = r#"{"meta":{"valid":true,"code":"VALID"},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#;
const RENEWED_PAID_VALIDATION_BODY: &str = r#"{"meta":{"valid":true,"code":"VALID"},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2031-01-01T00:00:00Z"}}}"#;
const NO_MACHINE_VALIDATION_BODY: &str = r#"{"meta":{"valid":false,"code":"NO_MACHINE"},"data":{"id":"license-1","attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#;
const SUSPENDED_PAID_VALIDATION_BODY: &str = r#"{"meta":{"valid":false,"code":"SUSPENDED"},"data":{"id":"license-1","attributes":{"key":"paid-key"}}}"#;
const EXPIRED_PAID_VALIDATION_BODY: &str = r#"{"meta":{"valid":false,"code":"EXPIRED"},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2020-01-01T00:00:00Z"}}}"#;
const LIVE_TRIAL_LOOKUP_BODY: &str = r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"test-fingerprint","expiry":"2030-01-01T00:00:00Z"}}}"#;
const ENDED_TRIAL_LOOKUP_BODY: &str = r#"{"meta":{"valid":false,"code":"EXPIRED"},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"test-fingerprint","expiry":"2020-01-01T00:00:00Z"}}}"#;
const DONOR_TRIAL_LOOKUP_BODY: &str = r#"{"meta":{"valid":false,"code":"NO_MACHINES"},"data":{"id":"donor-trial","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"donor-fingerprint","expiry":"2030-01-01T00:00:00Z"}}}"#;
const UNKNOWN_TRIAL_LOOKUP_BODY: &str =
    r#"{"meta":{"valid":false,"code":"NOT_FOUND"},"data":null}"#;
const TRIAL_CREATED_BODY: &str = r#"{"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"test-fingerprint","expiry":"2030-01-01T00:00:00Z"}}}"#;
const KEY_TAKEN_BODY: &str = r#"{"errors":[{"title":"Unprocessable resource","detail":"has already been taken","code":"KEY_TAKEN","source":{"pointer":"/data/attributes/key"}}]}"#;
const MACHINE_LIMIT_BODY: &str = r#"{"errors":[{"title":"Unprocessable resource","detail":"machine count has exceeded maximum allowed for license (2)","code":"MACHINE_LIMIT_EXCEEDED","source":{"pointer":"/data"}}]}"#;
const FINGERPRINT_TAKEN_BODY: &str = r#"{"errors":[{"title":"Unprocessable resource","detail":"has already been taken","code":"FINGERPRINT_TAKEN","source":{"pointer":"/data/attributes/fingerprint"}}]}"#;
const UNKNOWN_MACHINE_REJECTION_BODY: &str = r#"{"errors":[{"title":"Unprocessable resource","detail":"is invalid","code":"NAME_INVALID","source":{"pointer":"/data/attributes/name"}}]}"#;

// MARK: - Reusable Test Helpers

/// Formats Unix epoch seconds into an RFC 7231 IMF-fixdate string accepted by
/// [`macdns_license::verifier::parse_http_date`].
fn format_http_date(unix_secs: f64) -> String {
    let secs = unix_secs.floor() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let dow = (days + 4).rem_euclid(7) as usize;
    let dow_str = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][dow];

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    let month_str = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];

    let formatted =
        format!("{dow_str}, {day:02} {month_str} {year:04} {hour:02}:{minute:02}:{second:02} GMT");
    debug_assert_eq!(parse_http_date(&formatted), Some(secs as f64));
    formatted
}

fn sha256_lower_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hash = digest::digest(&digest::SHA256, input);
    let mut out = String::with_capacity(64);
    for &b in hash.as_ref() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_trial_lookup(req: &KeygenHttpRequest) -> bool {
    req.url.ends_with("/licenses/actions/validate-key")
}

fn is_trial_create(req: &KeygenHttpRequest) -> bool {
    req.method == "POST" && req.url.ends_with("/licenses")
}

fn url_path(url: &str) -> &str {
    let after_scheme = url.find("://").map(|i| &url[i + 3..]).unwrap_or(url);
    let path_and_query = after_scheme
        .find('/')
        .map(|i| &after_scheme[i..])
        .unwrap_or("/");
    path_and_query.split('?').next().unwrap_or(path_and_query)
}

fn request_target(method: &str, url: &str) -> String {
    let after_scheme = url.find("://").map(|i| &url[i + 3..]).unwrap_or(url);
    let path_and_query = after_scheme
        .find('/')
        .map(|i| &after_scheme[i..])
        .unwrap_or("/");
    format!("{} {path_and_query}", method.to_ascii_lowercase())
}

fn request_header<'a>(req: &'a KeygenHttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn request_json(req: &KeygenHttpRequest) -> Option<Value> {
    let body = req.body.as_ref()?;
    serde_json::from_slice(body).ok()
}

/// Ed25519 Keygen response signer matching [`macdns_license::verifier`].
struct TestKeygenSigner {
    account_id: String,
    expected_host: String,
    keypair: Ed25519KeyPair,
    public_key_hex: String,
}

impl TestKeygenSigner {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 keypair");
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
        let public_key_hex: String = keypair
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Self {
            account_id: ACCOUNT_ID.to_string(),
            expected_host: EXPECTED_HOST.to_string(),
            keypair,
            public_key_hex,
        }
    }

    fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    fn echoing_request_meta(req: &KeygenHttpRequest, body: &[u8]) -> Vec<u8> {
        let Some(req_val) = request_json(req) else {
            return body.to_vec();
        };
        let Ok(mut resp_val) = serde_json::from_slice::<Value>(body) else {
            return body.to_vec();
        };
        if let Some(req_meta) = req_val.get("meta").and_then(Value::as_object) {
            if let Some(nonce) = req_meta.get("nonce").cloned() {
                if let Some(resp_obj) = resp_val.as_object_mut() {
                    let meta = resp_obj
                        .entry("meta")
                        .or_insert_with(|| Value::Object(serde_json::Map::new()));
                    if let Some(meta_obj) = meta.as_object_mut() {
                        meta_obj.insert("nonce".to_string(), nonce);
                        if let Some(scope) = req_meta.get("scope").cloned() {
                            meta_obj.insert("scope".to_string(), scope);
                        }
                    }
                }
                return serde_json::to_vec(&resp_val).unwrap_or_else(|_| body.to_vec());
            }
        }
        if req.method == "POST" && url_path(&req.url).ends_with("/machines") {
            if let (Some(req_data), Some(resp_data)) = (
                req_val.get("data").and_then(Value::as_object),
                resp_val.get_mut("data").and_then(Value::as_object_mut),
            ) {
                if let Some(fp) = req_data
                    .get("attributes")
                    .and_then(Value::as_object)
                    .and_then(|a| a.get("fingerprint"))
                    .cloned()
                {
                    let attrs = resp_data
                        .entry("attributes")
                        .or_insert_with(|| Value::Object(serde_json::Map::new()));
                    if let Some(attrs_obj) = attrs.as_object_mut() {
                        attrs_obj.entry("fingerprint").or_insert(fp);
                    }
                }
                if let Some(lic) = req_data
                    .get("relationships")
                    .and_then(Value::as_object)
                    .and_then(|r| r.get("license"))
                    .cloned()
                {
                    let rels = resp_data
                        .entry("relationships")
                        .or_insert_with(|| Value::Object(serde_json::Map::new()));
                    if let Some(rels_obj) = rels.as_object_mut() {
                        rels_obj.entry("license").or_insert(lic);
                    }
                }
                return serde_json::to_vec(&resp_val).unwrap_or_else(|_| body.to_vec());
            }
        }
        body.to_vec()
    }

    /// Signs a response after echoing `meta.nonce`, `meta.scope`, and `POST /machines`
    /// attributes/relationships, matching real Keygen behavior.
    fn sign_response(
        &self,
        req: &KeygenHttpRequest,
        status_code: u16,
        body: &str,
        date_unix: f64,
    ) -> KeygenHttpResponse {
        let payload = Self::echoing_request_meta(req, body.as_bytes());
        self.sign_raw_response(req, status_code, payload, date_unix)
    }

    /// Signs `body` verbatim without mutating `meta` or `data`.
    fn sign_raw_response(
        &self,
        req: &KeygenHttpRequest,
        status_code: u16,
        body: Vec<u8>,
        date_unix: f64,
    ) -> KeygenHttpResponse {
        let target = request_target(&req.method, &req.url);
        let date_header = format_http_date(date_unix);
        let digest = compute_digest(&body);
        let signing_string = format!(
            "(request-target): {target}\nhost: {}\ndate: {date_header}\ndigest: {digest}",
            self.expected_host
        );
        let sig = self.keypair.sign(signing_string.as_bytes());
        let sig_b64 = base64::encode(sig.as_ref());
        let sig_header = format!(
            r#"keyid="{}", algorithm="ed25519", headers="{SIGNED_HEADERS}", signature="{sig_b64}""#,
            self.account_id
        );
        let mut headers = HashMap::new();
        headers.insert(
            "content-type".to_string(),
            "application/vnd.api+json".to_string(),
        );
        headers.insert("date".to_string(), date_header);
        headers.insert("digest".to_string(), digest);
        headers.insert("keygen-signature".to_string(), sig_header);
        KeygenHttpResponse {
            status_code,
            headers,
            body,
        }
    }

    fn unsigned_response(status_code: u16, body: &str) -> KeygenHttpResponse {
        let mut headers = HashMap::new();
        headers.insert(
            "content-type".to_string(),
            "application/vnd.api+json".to_string(),
        );
        KeygenHttpResponse {
            status_code,
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    fn receipt(&self, body: &str, date_unix: f64) -> LicenseValidationReceipt {
        let req = KeygenHttpRequest {
            method: "POST".to_string(),
            url: format!(
                "https://{}/v1/accounts/{}/licenses/actions/validate-key",
                self.expected_host, self.account_id
            ),
            headers: Vec::new(),
            body: None,
            timeout: Duration::from_secs(10),
        };
        let signed = self.sign_raw_response(&req, 200, body.as_bytes().to_vec(), date_unix);
        let date = signed.header("date").unwrap_or_default().to_string();
        let signature = signed
            .header("keygen-signature")
            .unwrap_or_default()
            .to_string();
        LicenseValidationReceipt {
            body: signed.body,
            date,
            signature,
        }
    }

    fn trial_creation_response(
        &self,
        req: &KeygenHttpRequest,
        date_unix: f64,
    ) -> KeygenHttpResponse {
        if is_trial_lookup(req) {
            self.sign_response(req, 200, UNKNOWN_TRIAL_LOOKUP_BODY, date_unix)
        } else {
            self.sign_response(req, 201, TRIAL_CREATED_BODY, date_unix)
        }
    }
}

type AsyncTransportHandler = dyn Fn(KeygenHttpRequest) -> BoxFuture<'static, Result<KeygenHttpResponse, String>>
    + Send
    + Sync;

/// Pluggable mock transport supporting request recording, swappable handlers,
/// async barriers/gates, and simulated transport failures.
struct MockKeygenTransport {
    handler: Mutex<Arc<AsyncTransportHandler>>,
    recorded: Mutex<Vec<KeygenHttpRequest>>,
    count: AtomicUsize,
}

impl MockKeygenTransport {
    fn new_offline() -> Arc<Self> {
        Arc::new(Self {
            handler: Mutex::new(Arc::new(|_| {
                Box::pin(async { Err("network offline".to_string()) })
            })),
            recorded: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
        })
    }

    fn set_sync_handler<F>(&self, f: F)
    where
        F: Fn(KeygenHttpRequest) -> Result<KeygenHttpResponse, String> + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        *self.handler.lock().unwrap() = Arc::new(move |req| {
            let f = Arc::clone(&f);
            Box::pin(async move { (f)(req) })
        });
    }

    fn set_async_handler<F>(&self, f: F)
    where
        F: Fn(KeygenHttpRequest) -> BoxFuture<'static, Result<KeygenHttpResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        *self.handler.lock().unwrap() = Arc::new(f);
    }

    fn set_offline(&self) {
        self.set_sync_handler(|_| Err("network offline".to_string()));
    }

    fn request_count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    fn recorded_requests(&self) -> Vec<KeygenHttpRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl KeygenHttpTransport for MockKeygenTransport {
    fn send<'a>(
        &'a self,
        request: KeygenHttpRequest,
    ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.recorded.lock().unwrap().push(request.clone());
        let handler = Arc::clone(&self.handler.lock().unwrap());
        Box::pin(async move { (handler)(request).await })
    }
}

#[derive(Clone)]
struct FakeWallClock {
    now: Arc<Mutex<f64>>,
}

impl FakeWallClock {
    fn new(initial: f64) -> Self {
        Self {
            now: Arc::new(Mutex::new(initial)),
        }
    }

    fn provider(&self) -> Arc<dyn Fn() -> f64 + Send + Sync> {
        let now = Arc::clone(&self.now);
        Arc::new(move || *now.lock().unwrap())
    }
}

#[derive(Clone)]
struct FakeMonoClock {
    now: Arc<Mutex<f64>>,
}

impl FakeMonoClock {
    fn new(initial: f64) -> Self {
        Self {
            now: Arc::new(Mutex::new(initial)),
        }
    }

    fn provider(&self) -> Arc<dyn Fn() -> f64 + Send + Sync> {
        let now = Arc::clone(&self.now);
        Arc::new(move || *now.lock().unwrap())
    }
}

#[derive(Clone)]
struct FakeFingerprint {
    value: Arc<Mutex<Option<String>>>,
    reads: Arc<AtomicUsize>,
}

impl FakeFingerprint {
    fn new(initial: Option<&str>) -> Self {
        Self {
            value: Arc::new(Mutex::new(initial.map(str::to_string))),
            reads: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set(&self, val: Option<&str>) {
        *self.value.lock().unwrap() = val.map(str::to_string);
    }

    fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn provider(&self) -> Arc<dyn Fn() -> Option<String> + Send + Sync> {
        let value = Arc::clone(&self.value);
        let reads = Arc::clone(&self.reads);
        Arc::new(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            value.lock().unwrap().clone()
        })
    }
}

fn instant_retry_sleep() -> Arc<dyn Fn(f64) + Send + Sync> {
    Arc::new(|_| {})
}

type StatusHook = Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>;

/// Captures status-change callbacks and supports attaching a custom observer
/// at any point in a test.
#[derive(Clone)]
struct StatusCallbackRecorder {
    events: Arc<Mutex<Vec<(LicenseStatus, bool)>>>,
    hook: Arc<Mutex<Option<StatusHook>>>,
    notified: Arc<Notify>,
}

impl StatusCallbackRecorder {
    fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
            hook: Arc::new(Mutex::new(None)),
            notified: Arc::new(Notify::new()),
        }
    }

    fn set_hook<F>(&self, f: F)
    where
        F: Fn(LicenseStatus, bool) + Send + Sync + 'static,
    {
        *self.hook.lock().unwrap() = Some(Arc::new(f));
    }

    fn events(&self) -> Vec<(LicenseStatus, bool)> {
        self.events.lock().unwrap().clone()
    }

    fn callback(&self) -> StatusHook {
        let events = Arc::clone(&self.events);
        let hook = Arc::clone(&self.hook);
        let notified = Arc::clone(&self.notified);
        Arc::new(move |status, allowed| {
            events.lock().unwrap().push((status, allowed));
            let maybe_hook = hook.lock().unwrap().clone();
            if let Some(h) = maybe_hook {
                h(status, allowed);
            }
            notified.notify_waiters();
        })
    }
}

#[cfg(unix)]
struct DirPermissionGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl DirPermissionGuard {
    fn lock_readonly(path: &Path) -> Self {
        set_dir_mode(path, 0o500);
        Self {
            path: path.to_path_buf(),
        }
    }

    fn restore_on_drop(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    fn restore(&self) {
        set_dir_mode(&self.path, 0o700);
    }
}

#[cfg(unix)]
impl Drop for DirPermissionGuard {
    fn drop(&mut self) {
        set_dir_mode(&self.path, 0o700);
    }
}

#[cfg(unix)]
fn set_dir_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

struct TestHarness {
    dir: TempDir,
    license_path: PathBuf,
    store: LicenseStateFileStore,
    signer: Arc<TestKeygenSigner>,
    transport: Arc<MockKeygenTransport>,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonoClock,
    fingerprint: FakeFingerprint,
    callbacks: StatusCallbackRecorder,
    manager: LicenseManager,
    trial_token: Option<String>,
    retry_max_attempts: Option<usize>,
    validation_wait_timeout_secs: f64,
    retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>>,
}

struct HarnessOptions {
    initial_state: Option<LicenseState>,
    wall_now: f64,
    fingerprint: Option<String>,
    trial_token: Option<String>,
    retry_max_attempts: Option<usize>,
    validation_wait_timeout_secs: f64,
    retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>>,
    use_default_production_key: bool,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            initial_state: None,
            wall_now: BASE_NOW,
            fingerprint: Some(TEST_FINGERPRINT.to_string()),
            trial_token: Some(TEST_TRIAL_TOKEN.to_string()),
            retry_max_attempts: Some(0),
            validation_wait_timeout_secs: 30.0,
            retry_sleep: Some(instant_retry_sleep()),
            use_default_production_key: false,
        }
    }
}

impl TestHarness {
    fn new(opts: HarnessOptions) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let license_path = dir.path().join("license.json");
        let store = LicenseStateFileStore::new(&license_path);
        let signer = Arc::new(TestKeygenSigner::new());
        if let Some(state) = opts.initial_state {
            assert!(store.save(&state), "seed initial license.json");
        }
        let transport = MockKeygenTransport::new_offline();
        let wall_clock = FakeWallClock::new(opts.wall_now);
        let mono_clock = FakeMonoClock::new(0.0);
        let fingerprint = FakeFingerprint::new(opts.fingerprint.as_deref());
        let callbacks = StatusCallbackRecorder::new();

        let public_key_hex = if opts.use_default_production_key {
            verifier::ACCOUNT_PUBLIC_KEY_HEX.to_string()
        } else {
            signer.public_key_hex().to_string()
        };

        let cfg = Self::build_config(
            &license_path,
            &public_key_hex,
            opts.trial_token.clone(),
            opts.retry_max_attempts,
            opts.validation_wait_timeout_secs,
        );

        let manager = LicenseManager::new(
            cfg,
            Arc::clone(&transport) as Arc<dyn KeygenHttpTransport>,
            wall_clock.provider(),
            mono_clock.provider(),
            fingerprint.provider(),
            Some(callbacks.callback()),
            opts.retry_sleep.clone(),
        );

        Self {
            dir,
            license_path,
            store,
            signer,
            transport,
            wall_clock,
            mono_clock,
            fingerprint,
            callbacks,
            manager,
            trial_token: opts.trial_token,
            retry_max_attempts: opts.retry_max_attempts,
            validation_wait_timeout_secs: opts.validation_wait_timeout_secs,
            retry_sleep: opts.retry_sleep,
        }
    }

    fn build_config(
        license_path: &Path,
        public_key_hex: &str,
        trial_token: Option<String>,
        retry_max_attempts: Option<usize>,
        validation_wait_timeout_secs: f64,
    ) -> LicenseEngineConfig {
        LicenseEngineConfig {
            license_path: license_path.display().to_string(),
            account_id: ACCOUNT_ID.to_string(),
            trial_policy_id: TRIAL_POLICY_ID.to_string(),
            product_id: PRODUCT_ID.to_string(),
            public_key_hex: public_key_hex.to_string(),
            expected_host: EXPECTED_HOST.to_string(),
            base_url_override: None,
            request_timeout_secs: budget::PER_REQUEST_SECS,
            trial_token,
            retry_base_delay_secs: 0.0,
            retry_multiplier: 1.0,
            retry_max_delay_secs: 0.0,
            retry_max_attempts,
            validation_wait_timeout_secs,
            machine_name: "Test Mac".to_string(),
            username: "tester".to_string(),
            hostname: "test.local".to_string(),
        }
    }

    /// Creates a fresh [`LicenseManager`] pointed at the same disk directory,
    /// simulating an Agent restart.
    fn restart_manager(&self) -> LicenseManager {
        let cfg = Self::build_config(
            &self.license_path,
            self.signer.public_key_hex(),
            self.trial_token.clone(),
            self.retry_max_attempts,
            self.validation_wait_timeout_secs,
        );
        LicenseManager::new(
            cfg,
            Arc::clone(&self.transport) as Arc<dyn KeygenHttpTransport>,
            self.wall_clock.provider(),
            self.mono_clock.provider(),
            self.fingerprint.provider(),
            Some(self.callbacks.callback()),
            self.retry_sleep.clone(),
        )
    }

    fn paid_state(&self, last_validated_at: f64) -> LicenseState {
        LicenseState {
            license_key: Some("paid-key".to_string()),
            license_id: Some("license-1".to_string()),
            machine_id: Some("machine-old".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(EXPIRY_2030),
            last_validated_at: Some(last_validated_at),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
            validation_receipt: Some(
                self.signer
                    .receipt(VALID_PAID_ANSWER_BODY, last_validated_at),
            ),
        }
    }

    fn active_trial_state(&self, last_validated_at: f64) -> LicenseState {
        LicenseState {
            license_key: None,
            license_id: Some("trial-1".to_string()),
            machine_id: None,
            status: LicenseStatus::Trial,
            expires_at: Some(EXPIRY_2030),
            last_validated_at: Some(last_validated_at),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
            validation_receipt: Some(
                self.signer
                    .receipt(LIVE_TRIAL_LOOKUP_BODY, last_validated_at),
            ),
        }
    }

    fn with_paid_state(last_validated_at: f64) -> Self {
        let h = Self::new(HarnessOptions::default());
        let state = h.paid_state(last_validated_at);
        assert!(h.store.save(&state));
        h
    }

    fn with_trial_state(last_validated_at: f64) -> Self {
        let h = Self::new(HarnessOptions::default());
        let state = h.active_trial_state(last_validated_at);
        assert!(h.store.save(&state));
        h
    }

    fn saved_state(&self) -> LicenseState {
        let bytes = std::fs::read(&self.license_path).expect("read license.json");
        serde_json::from_slice(&bytes).expect("decode LicenseState")
    }

    fn is_fail_closed_engaged(&self) -> bool {
        matches!(
            self.store.load_fail_closed_state(),
            FailClosedStateLoadResult::Loaded(_)
        )
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.manager.shutdown();
    }
}

// ============================================================================
// Theme 1: Machine reactivation, machine limit & 409/422 conflicts
// ============================================================================

#[tokio::test]
async fn recurring_validation_reactivates_missing_machine() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    let activated = Arc::new(AtomicBool::new(false));
    let activated_c = Arc::clone(&activated);
    h.transport
        .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
            ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                let body = if activated_c.load(Ordering::SeqCst) {
                    VALID_PAID_VALIDATION_BODY
                } else {
                    NO_MACHINE_VALIDATION_BODY
                };
                Ok(signer.sign_response(&req, 200, body, BASE_NOW))
            }
            ("POST", p) if p.ends_with("/machines") => {
                activated_c.store(true, Ordering::SeqCst);
                Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-new"}}"#, BASE_NOW))
            }
            _ => Err("unexpected request".to_string()),
        });

    let allowed = h.manager.ensure_valid_license().await;

    assert!(allowed);
    let saved = h.saved_state();
    assert_eq!(saved.machine_id.as_deref(), Some("machine-new"));
    assert_eq!(saved.machine_reactivation_pending, Some(false));
    assert_eq!(saved.status, LicenseStatus::Valid);
}

#[tokio::test]
async fn reactivation_callback_observes_persisted_machine() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    let validations = Arc::new(AtomicUsize::new(0));
    let validations_c = Arc::clone(&validations);
    h.transport
        .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
            ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                let n = validations_c.fetch_add(1, Ordering::SeqCst) + 1;
                let body = if n == 2 {
                    NO_MACHINE_VALIDATION_BODY
                } else {
                    VALID_PAID_VALIDATION_BODY
                };
                Ok(signer.sign_response(&req, 200, body, BASE_NOW))
            }
            ("POST", p) if p.ends_with("/machines") => {
                Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-new"}}"#, BASE_NOW))
            }
            _ => Err("unexpected request".to_string()),
        });

    assert!(h.manager.ensure_valid_license().await);

    let observed_machine = Arc::new(Mutex::new(None::<String>));
    let observed_c = Arc::clone(&observed_machine);
    let license_path = h.license_path.clone();
    h.callbacks.set_hook(move |_, _| {
        let bytes = std::fs::read(&license_path).expect("read saved state in callback");
        let saved: LicenseState = serde_json::from_slice(&bytes).expect("decode state");
        *observed_c.lock().unwrap() = saved.machine_id;
    });

    assert!(h.manager.ensure_valid_license().await);
    assert_eq!(
        observed_machine.lock().unwrap().as_deref(),
        Some("machine-new")
    );
}

/// The validation after the new seat may still answer `NO_MACHINE` (Keygen has
/// not caught up). That answer asks for the seat that was just created, so the
/// seat stands: service is restored, the new machine is persisted before the
/// status callback runs, and the reactivation is no longer pending.
#[tokio::test]
async fn reactivation_stands_when_post_seat_validation_still_reports_no_machine() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    let validations = Arc::new(AtomicUsize::new(0));
    let validations_c = Arc::clone(&validations);
    let machine_posts = Arc::new(AtomicUsize::new(0));
    let machine_posts_c = Arc::clone(&machine_posts);
    h.transport
        .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
            ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                let body = if validations_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    VALID_PAID_VALIDATION_BODY
                } else {
                    NO_MACHINE_VALIDATION_BODY
                };
                Ok(signer.sign_response(&req, 200, body, BASE_NOW))
            }
            ("POST", p) if p.ends_with("/machines") => {
                machine_posts_c.fetch_add(1, Ordering::SeqCst);
                Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-new"}}"#, BASE_NOW))
            }
            _ => Err("unexpected request".to_string()),
        });

    assert!(h.manager.ensure_valid_license().await);
    assert_eq!(machine_posts.load(Ordering::SeqCst), 0);

    let observed_machine = Arc::new(Mutex::new(None::<String>));
    let observed_c = Arc::clone(&observed_machine);
    let license_path = h.license_path.clone();
    h.callbacks.set_hook(move |_, _| {
        let bytes = std::fs::read(&license_path).expect("read saved state in callback");
        let saved: LicenseState = serde_json::from_slice(&bytes).expect("decode state");
        *observed_c.lock().unwrap() = saved.machine_id;
    });

    assert!(h.manager.ensure_valid_license().await);
    assert_eq!(machine_posts.load(Ordering::SeqCst), 1);
    assert_eq!(validations.load(Ordering::SeqCst), 3);
    assert_eq!(
        observed_machine.lock().unwrap().as_deref(),
        Some("machine-new")
    );
    let saved = h.saved_state();
    assert_eq!(saved.machine_id.as_deref(), Some("machine-new"));
    assert_eq!(saved.machine_reactivation_pending, Some(false));
    assert_eq!(saved.status, LicenseStatus::Valid);
    assert!(h.manager.is_service_allowed().await);
}

#[tokio::test]
async fn machine_limit_blocks_service_and_activate_reads_numeric_limit() {
    // 1. Recurring validation hitting MACHINE_LIMIT_EXCEEDED persists invalid & pending.
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    h.transport
        .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
            ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
            }
            ("POST", p) if p.ends_with("/machines") => {
                Ok(signer.sign_response(&req, 422, MACHINE_LIMIT_BODY, BASE_NOW))
            }
            _ => Err("unexpected request".to_string()),
        });

    assert!(!h.manager.ensure_valid_license().await);
    let saved = h.saved_state();
    assert_eq!(saved.machine_id, None);
    assert_eq!(saved.machine_reactivation_pending, Some(true));
    assert_eq!(saved.status, LicenseStatus::Invalid);

    // 2. Fresh activation parses the trailing numeric limit (3) from MACHINE_LIMIT_EXCEEDED.
    let h2 = TestHarness::new(HarnessOptions {
        initial_state: Some(LicenseState::default()),
        ..Default::default()
    });
    let signer2 = Arc::clone(&h2.signer);
    h2.transport.set_sync_handler(move |req| {
        if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
            return Ok(signer2.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
        }
        Ok(signer2.sign_response(
            &req,
            422,
            r#"{"errors":[{"title":"Unprocessable resource","detail":"machine count has exceeded maximum allowed for license (3)","code":"MACHINE_LIMIT_EXCEEDED","source":{"pointer":"/data"}}]}"#,
            BASE_NOW,
        ))
    });

    let result = h2.manager.activate_license("paid-key").await;
    assert_eq!(result, LicenseActivationResult::MachineLimit(3));
}

#[tokio::test]
async fn machine_activation_transport_failure_is_not_covered_by_grace() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
            return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
        }
        Err("not connected to internet".to_string())
    });

    assert!(!h.manager.ensure_valid_license().await);
    assert!(!h.manager.is_service_allowed().await);
    let saved = h.saved_state();
    assert_eq!(saved.machine_id, None);
    assert_eq!(saved.machine_reactivation_pending, Some(true));
    assert_eq!(saved.status, LicenseStatus::Valid);
}

#[tokio::test]
async fn conflict_422_and_409_recover_existing_machine_or_stay_pending_when_empty() {
    // 1. 422 FINGERPRINT_TAKEN -> GET /machines returns machine-existing.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, 422, FINGERPRINT_TAKEN_BODY, BASE_NOW))
                }
                ("GET", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                    &req,
                    200,
                    r#"{"data":[{"id":"machine-existing"}]}"#,
                    BASE_NOW,
                )),
                _ => Err("unexpected request".to_string()),
            });

        assert!(h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.machine_id.as_deref(), Some("machine-existing"));
        assert_eq!(saved.machine_reactivation_pending, Some(false));
        assert_eq!(saved.status, LicenseStatus::Valid);
    }

    // 2. 409 conflict with source.pointer must NOT persist the pointer as machineId.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                    &req,
                    409,
                    r#"{"errors":[{"source":{"pointer":"/data/attributes/fingerprint"}}]}"#,
                    BASE_NOW,
                )),
                ("GET", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                    &req,
                    200,
                    r#"{"data":[{"id":"machine-existing"}]}"#,
                    BASE_NOW,
                )),
                _ => Err("unexpected request".to_string()),
            });

        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(
            h.saved_state().machine_id.as_deref(),
            Some("machine-existing")
        );
    }

    // 3. 409 and 422 followed by empty GET /machines [] is not a verdict: denied, keeps pending.
    for conflict_status in [409_u16, 422] {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/machines") => {
                    let body = if conflict_status == 422 {
                        FINGERPRINT_TAKEN_BODY
                    } else {
                        r#"{"errors":[]}"#
                    };
                    Ok(signer.sign_response(&req, conflict_status, body, BASE_NOW))
                }
                ("GET", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, 200, r#"{"data":[]}"#, BASE_NOW))
                }
                _ => Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW)),
            });

        assert!(
            !h.manager.ensure_valid_license().await,
            "status {conflict_status}"
        );
        let saved = h.saved_state();
        assert_eq!(
            saved.status,
            LicenseStatus::Valid,
            "status {conflict_status}"
        );
        assert_eq!(
            saved.machine_reactivation_pending,
            Some(true),
            "status {conflict_status}"
        );
    }
}

#[tokio::test]
async fn existing_machine_lookup_transport_and_transient_http_errors_deny_without_invalidating() {
    // 1. Transport error on GET /machines inside grace.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, 422, FINGERPRINT_TAKEN_BODY, BASE_NOW))
                }
                ("GET", p) if p.ends_with("/machines") => {
                    Err("not connected to internet".to_string())
                }
                _ => Err("unexpected request".to_string()),
            });

        assert!(!h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.machine_id, None);
        assert_eq!(saved.machine_reactivation_pending, Some(true));
        assert_eq!(saved.status, LicenseStatus::Valid);
    }

    // 2. Transient HTTP 408/429/500/503/599 on GET /machines inside grace.
    for status_code in [408_u16, 429, 500, 503, 599] {
        let last_validated = BASE_NOW - 60.0;
        let h = TestHarness::with_paid_state(last_validated);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                    &req,
                    409,
                    r#"{"errors":[{"detail":"Machine already exists"}]}"#,
                    BASE_NOW,
                )),
                ("GET", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, status_code, "", BASE_NOW))
                }
                _ => Err("unexpected request".to_string()),
            });

        assert!(
            !h.manager.ensure_valid_license().await,
            "HTTP {status_code} must not admit a machine without a seat"
        );
        let saved = h.saved_state();
        assert_eq!(saved.machine_id, None);
        assert_eq!(saved.machine_reactivation_pending, Some(true));
        assert_eq!(saved.status, LicenseStatus::Valid);
        assert_eq!(saved.last_validated_at, Some(last_validated));
    }

    // 3. Transient HTTP 503 outside grace keeps status=valid (not invalid).
    {
        let last_validated = BASE_NOW - 73.0 * 3600.0;
        let h = TestHarness::with_paid_state(last_validated);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                    &req,
                    409,
                    r#"{"errors":[{"detail":"Machine already exists"}]}"#,
                    BASE_NOW,
                )),
                ("GET", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, 503, "", BASE_NOW))
                }
                _ => Err("unexpected request".to_string()),
            });

        assert!(!h.manager.ensure_valid_license().await);
        let info = h.manager.get_license_info().await;
        assert!(!info.is_service_allowed);
        assert_eq!(info.status, LicenseStatus::Valid);
        let saved = h.saved_state();
        assert_eq!(saved.machine_id, None);
        assert_eq!(saved.machine_reactivation_pending, Some(true));
        assert_eq!(saved.status, LicenseStatus::Valid);
        assert_eq!(saved.last_validated_at, Some(last_validated));
    }
}

#[tokio::test]
async fn perpetual_validation_clears_old_expiry() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        Ok(signer.sign_response(
            &req,
            200,
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
            BASE_NOW,
        ))
    });

    assert!(h.manager.ensure_valid_license().await);
    assert_eq!(h.saved_state().expires_at, None);
}

#[tokio::test]
async fn reactivation_intent_persisted_before_machine_post_and_failure_guards() {
    // 1. Reactivation intent is on disk BEFORE POST /machines is sent.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        let license_path = h.license_path.clone();
        let observed = Arc::new(AtomicBool::new(false));
        let observed_c = Arc::clone(&observed);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => {
                    let bytes = std::fs::read(&license_path).expect("read pending state");
                    let persisted: LicenseState =
                        serde_json::from_slice(&bytes).expect("decode pending state");
                    assert_eq!(persisted.machine_id, None);
                    assert_eq!(persisted.machine_reactivation_pending, Some(true));
                    observed_c.store(true, Ordering::SeqCst);
                    Ok(signer.sign_response(
                        &req,
                        201,
                        r#"{"data":{"id":"machine-new"}}"#,
                        BASE_NOW,
                    ))
                }
                _ => Err("unexpected request".to_string()),
            });

        assert!(h.manager.ensure_valid_license().await);
        assert!(observed.load(Ordering::SeqCst));
    }

    // 2. Intent persistence failure prevents POST /machines from ever being sent.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        std::fs::remove_file(&h.license_path).unwrap();
        std::fs::create_dir(&h.license_path).unwrap();
        let signer = Arc::clone(&h.signer);
        let machine_posts = Arc::new(AtomicUsize::new(0));
        let machine_posts_c = Arc::clone(&machine_posts);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
                return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
            }
            if url_path(&req.url).ends_with("/machines") {
                machine_posts_c.fetch_add(1, Ordering::SeqCst);
            }
            Err("unexpected request".to_string())
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(machine_posts.load(Ordering::SeqCst), 0);
        assert!(!h.manager.is_service_allowed().await);
    }

    // 3. Reactivation persistence failure (dir becomes 0o500 inside POST /machines)
    //    contacts Keygen, denies service, and keeps service denied after restart.
    #[cfg(unix)]
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let journal_path = h.store.admission_journal_path();
        h.manager.initialize().await;
        // Keep the directory writable until POST /machines runs so the admission journal
        // and reactivation intent persist and Keygen is actually contacted.
        let guard = DirPermissionGuard::restore_on_drop(h.dir.path());
        let dir_path = h.dir.path().to_path_buf();
        let signer = Arc::clone(&h.signer);
        let machine_posts = Arc::new(AtomicUsize::new(0));
        let machine_posts_c = Arc::clone(&machine_posts);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => {
                    machine_posts_c.fetch_add(1, Ordering::SeqCst);
                    set_dir_mode(&dir_path, 0o500);
                    Ok(signer.sign_response(
                        &req,
                        201,
                        r#"{"data":{"id":"machine-new"}}"#,
                        BASE_NOW,
                    ))
                }
                _ => Err("unexpected request".to_string()),
            });

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(machine_posts.load(Ordering::SeqCst), 1);
        assert!(!h.manager.is_service_allowed().await);
        assert!(h
            .callbacks
            .events()
            .contains(&(LicenseStatus::Valid, false)));
        guard.restore();

        let saved = h.saved_state();
        assert_eq!(saved.machine_id, None);
        assert_eq!(saved.machine_reactivation_pending, Some(true));
        assert!(journal_path.exists());

        h.transport.set_offline();
        let restarted = h.restart_manager();
        assert!(!restarted.is_service_allowed().await);
        assert!(!restarted.ensure_valid_license().await);
        assert!(!restarted.is_service_allowed().await);
        restarted.shutdown();
    }
}

#[tokio::test]
async fn pending_reactivation_denied_until_resumed_even_after_valid_response() {
    // 1. machineReactivationPending=true on disk is not admitted before resume attempt.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let mut pending = h.paid_state(BASE_NOW);
        pending.machine_id = None;
        pending.machine_reactivation_pending = Some(true);
        assert!(h.store.save(&pending));

        let info = h.manager.get_license_info().await;
        assert!(!info.is_service_allowed);
    }

    // 2. Restart resumes pending reactivation even when validate-key returns valid: true.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
                return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
            }
            Err("not connected to internet".to_string())
        });

        assert!(!h.manager.ensure_valid_license().await);
        let pending = h.saved_state();
        assert_eq!(pending.machine_id, None);
        assert_eq!(pending.machine_reactivation_pending, Some(true));

        let restarted = h.restart_manager();
        let signer2 = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => Ok(signer2
                    .sign_response(
                        &req,
                        200,
                        r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#,
                        BASE_NOW,
                    )),
                ("POST", p) if p.ends_with("/machines") => Ok(signer2.sign_response(
                    &req,
                    201,
                    r#"{"data":{"id":"machine-restarted"}}"#,
                    BASE_NOW,
                )),
                _ => Err("unexpected request".to_string()),
            }
        });

        assert!(restarted.ensure_valid_license().await);
        let completed = h.saved_state();
        assert_eq!(completed.machine_id.as_deref(), Some("machine-restarted"));
        assert_eq!(completed.machine_reactivation_pending, Some(false));
        restarted.shutdown();
    }
}

#[tokio::test]
async fn unrecognized_422_machine_rejection_leaves_trial_untouched_and_preserves_paid_license() {
    // 1. Activation during active trial fails without overwriting trial.
    {
        let h = TestHarness::with_trial_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
                return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
            }
            Ok(signer.sign_response(&req, 422, UNKNOWN_MACHINE_REJECTION_BODY, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert!(matches!(result, LicenseActivationResult::Error(_)));
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Trial);
        assert_eq!(saved.license_key, None);
    }

    // 2. Reactivation of a paid license stays pending instead of marking invalid.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
                return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
            }
            Ok(signer.sign_response(&req, 422, UNKNOWN_MACHINE_REJECTION_BODY, BASE_NOW))
        });

        assert!(!h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Valid);
        assert_eq!(saved.machine_reactivation_pending, Some(true));
    }
}

// ============================================================================
// Theme 2: Signed receipt rotation, post-activation validation & expiry provenance
// ============================================================================

#[tokio::test]
async fn paid_validation_fresh_trial_and_activation_each_store_receipt_for_offline_start() {
    // 1. Paid validation stores a signed receipt when the file previously had none.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let mut without_receipt = h.paid_state(BASE_NOW);
        without_receipt.validation_receipt = None;
        assert!(h.store.save(&without_receipt));

        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(&req, 200, VALID_PAID_VALIDATION_BODY, BASE_NOW))
        });

        assert!(h.manager.ensure_valid_license().await);
        assert!(h.saved_state().validation_receipt.is_some());

        h.transport.set_offline();
        let restarted = h.restart_manager();
        assert!(restarted.ensure_valid_license().await);
        restarted.shutdown();
    }

    // 2. Fresh trial stores a signed receipt via its post-create lookup.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        let created = Arc::new(AtomicUsize::new(0));
        let created_c = Arc::clone(&created);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                created_c.fetch_add(1, Ordering::SeqCst);
                return Ok(signer.trial_creation_response(&req, BASE_NOW));
            }
            let body = if created_c.load(Ordering::SeqCst) == 0 {
                UNKNOWN_TRIAL_LOOKUP_BODY
            } else {
                LIVE_TRIAL_LOOKUP_BODY
            };
            Ok(signer.sign_response(&req, 200, body, BASE_NOW))
        });

        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(created.load(Ordering::SeqCst), 1);
        assert!(h.saved_state().validation_receipt.is_some());

        h.transport.set_offline();
        let restarted = h.restart_manager();
        assert!(restarted.ensure_valid_license().await);
        restarted.shutdown();
    }

    // 3. Paid activation stores a signed receipt via post-seat validate-key.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        let activated = Arc::new(AtomicUsize::new(0));
        let activated_c = Arc::clone(&activated);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/machines") {
                activated_c.fetch_add(1, Ordering::SeqCst);
                return Ok(signer.sign_response(
                    &req,
                    201,
                    r#"{"data":{"id":"machine-1"}}"#,
                    BASE_NOW,
                ));
            }
            let body = if activated_c.load(Ordering::SeqCst) == 0 {
                NO_MACHINE_VALIDATION_BODY
            } else {
                VALID_PAID_VALIDATION_BODY
            };
            Ok(signer.sign_response(&req, 200, body, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert!(matches!(result, LicenseActivationResult::Success(_)));
        assert!(h.saved_state().validation_receipt.is_some());

        h.transport.set_offline();
        let restarted = h.restart_manager();
        assert!(restarted.ensure_valid_license().await);
        restarted.shutdown();
    }
}

#[tokio::test]
async fn expiry_provenance_matrix_comes_from_post_seat_validation() {
    let renewed_expiry = parse_iso8601_date("2031-01-01T00:00:00Z").expect("parse 2031");
    for seat_exists in [false, true] {
        for reactivation in [false, true] {
            let label = format!("seat_exists={seat_exists}, reactivation={reactivation}");
            let h = if reactivation {
                TestHarness::with_paid_state(BASE_NOW)
            } else {
                TestHarness::new(HarnessOptions::default())
            };
            let signer = Arc::clone(&h.signer);
            let activated = Arc::new(AtomicUsize::new(0));
            let activated_c = Arc::clone(&activated);
            h.transport.set_sync_handler(move |req| {
                match (req.method.as_str(), url_path(&req.url)) {
                    ("POST", p) if p.ends_with("/machines") => {
                        activated_c.fetch_add(1, Ordering::SeqCst);
                        if seat_exists {
                            Ok(signer.sign_response(&req, 422, FINGERPRINT_TAKEN_BODY, BASE_NOW))
                        } else {
                            Ok(signer.sign_response(
                                &req,
                                201,
                                r#"{"data":{"id":"machine-1"}}"#,
                                BASE_NOW,
                            ))
                        }
                    }
                    ("GET", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                        &req,
                        200,
                        r#"{"data":[{"id":"machine-1"}]}"#,
                        BASE_NOW,
                    )),
                    _ => {
                        let body = if activated_c.load(Ordering::SeqCst) == 0 {
                            NO_MACHINE_VALIDATION_BODY
                        } else {
                            RENEWED_PAID_VALIDATION_BODY
                        };
                        Ok(signer.sign_response(&req, 200, body, BASE_NOW))
                    }
                }
            });

            if reactivation {
                assert!(h.manager.ensure_valid_license().await, "{label}");
            } else {
                let res = h.manager.activate_license("paid-key").await;
                let expected = if seat_exists {
                    LicenseActivationResult::AlreadyActivated
                } else {
                    LicenseActivationResult::Success("License activated successfully".to_string())
                };
                assert_eq!(res, expected, "{label}");
            }

            assert_eq!(activated.load(Ordering::SeqCst), 1, "{label}");
            assert_eq!(h.saved_state().expires_at, Some(renewed_expiry), "{label}");
        }
    }
}

#[tokio::test]
async fn activating_running_key_retains_first_receipt_when_second_validation_times_out() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    let validations = Arc::new(AtomicUsize::new(0));
    let validations_c = Arc::clone(&validations);
    h.transport
        .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
            ("POST", p) if p.ends_with("/machines") => {
                Ok(signer.sign_response(&req, 422, FINGERPRINT_TAKEN_BODY, BASE_NOW))
            }
            ("GET", p) if p.ends_with("/machines") => {
                Ok(signer.sign_response(&req, 200, r#"{"data":[{"id":"machine-old"}]}"#, BASE_NOW))
            }
            _ => {
                let n = validations_c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok(signer.sign_response(&req, 200, VALID_PAID_ANSWER_BODY, BASE_NOW))
                } else {
                    Err("request timed out".to_string())
                }
            }
        });

    let result = h.manager.activate_license("paid-key").await;
    assert_eq!(result, LicenseActivationResult::AlreadyActivated);
    assert_eq!(validations.load(Ordering::SeqCst), 2);
    assert!(h.saved_state().validation_receipt.is_some());

    h.transport.set_offline();
    let restarted = h.restart_manager();
    assert!(restarted.ensure_valid_license().await);
    restarted.shutdown();
}

#[tokio::test]
async fn post_machine_create_and_post_trial_create_rejections_decide_verdict() {
    // 1. Post-reactivation validate-key SUSPENDED blocks paid service (invalid).
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let signer = Arc::clone(&h.signer);
        let activated = Arc::new(AtomicUsize::new(0));
        let activated_c = Arc::clone(&activated);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/machines") {
                activated_c.fetch_add(1, Ordering::SeqCst);
                return Ok(signer.sign_response(
                    &req,
                    201,
                    r#"{"data":{"id":"machine-new"}}"#,
                    BASE_NOW,
                ));
            }
            let body = if activated_c.load(Ordering::SeqCst) == 0 {
                NO_MACHINE_VALIDATION_BODY
            } else {
                SUSPENDED_PAID_VALIDATION_BODY
            };
            Ok(signer.sign_response(&req, 200, body, BASE_NOW))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.manager.is_service_allowed().await);
        assert_eq!(activated.load(Ordering::SeqCst), 1);
        assert_eq!(h.saved_state().status, LicenseStatus::Invalid);
    }

    // 2. Post-activation validate-key EXPIRED fails activation and keeps active trial.
    {
        let h = TestHarness::with_trial_state(BASE_NOW);
        h.manager.initialize().await;
        let signer = Arc::clone(&h.signer);
        let activated = Arc::new(AtomicUsize::new(0));
        let activated_c = Arc::clone(&activated);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/machines") {
                activated_c.fetch_add(1, Ordering::SeqCst);
                return Ok(signer.sign_response(
                    &req,
                    201,
                    r#"{"data":{"id":"machine-1"}}"#,
                    BASE_NOW,
                ));
            }
            let body = if activated_c.load(Ordering::SeqCst) == 0 {
                NO_MACHINE_VALIDATION_BODY
            } else {
                EXPIRED_PAID_VALIDATION_BODY
            };
            Ok(signer.sign_response(&req, 200, body, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert_eq!(
            result,
            LicenseActivationResult::Error("License has expired".to_string())
        );
        assert_eq!(activated.load(Ordering::SeqCst), 1);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Trial);
        assert_eq!(saved.license_key, None);
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
    }

    // 3. Fresh trial whose post-create lookup returns EXPIRED persists trialExpired + licenseId.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        let created = Arc::new(AtomicUsize::new(0));
        let created_c = Arc::clone(&created);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                created_c.fetch_add(1, Ordering::SeqCst);
                return Ok(signer.trial_creation_response(&req, BASE_NOW));
            }
            let body = if created_c.load(Ordering::SeqCst) == 0 {
                UNKNOWN_TRIAL_LOOKUP_BODY
            } else {
                ENDED_TRIAL_LOOKUP_BODY
            };
            Ok(signer.sign_response(&req, 200, body, BASE_NOW))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(created.load(Ordering::SeqCst), 1);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::TrialExpired);
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
    }
}

#[tokio::test]
async fn online_suspended_replaces_receipt_blocking_manual_status_edit_offline() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        Ok(signer.sign_response(&req, 200, SUSPENDED_PAID_VALIDATION_BODY, BASE_NOW))
    });

    assert!(!h.manager.ensure_valid_license().await);
    let mut edited = h.saved_state();
    assert_eq!(edited.status, LicenseStatus::Invalid);
    edited.status = LicenseStatus::Valid;
    assert!(h.store.save(&edited));

    h.transport.set_offline();
    let restarted = h.restart_manager();
    assert!(!restarted.ensure_valid_license().await);
    restarted.shutdown();
}

// ============================================================================
// Theme 3: Offline 72h grace, receipt tampering & default verifier
// ============================================================================

#[tokio::test]
async fn expired_grace_blocks_scheduled_validation_and_online_recovery_restores() {
    let expired_grace = BASE_NOW - 73.0 * 3600.0;
    let h = TestHarness::with_paid_state(expired_grace);
    let signer = Arc::clone(&h.signer);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    h.transport.set_sync_handler(move |req| {
        let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            return Err("not connected to internet".to_string());
        }
        Ok(signer.sign_response(
            &req,
            200,
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
            BASE_NOW,
        ))
    });
    h.manager.initialize().await;

    let blocked_info = h.manager.validate_license().await;
    assert!(!blocked_info.is_service_allowed);
    assert_eq!(h.callbacks.events().last().map(|e| e.1), Some(false));

    let restored_info = h.manager.validate_license().await;
    assert!(restored_info.is_service_allowed);
    assert_eq!(h.callbacks.events().last().map(|e| e.1), Some(true));
}

#[tokio::test]
async fn missing_foreign_tampered_and_backdated_receipts_deny_offline_grace() {
    // 1. Missing receipt (paid & trial) gets no offline grace.
    let missing_cases = [
        LicenseState {
            license_key: Some("paid-key".to_string()),
            license_id: Some("license-1".to_string()),
            machine_id: Some("machine-old".to_string()),
            status: LicenseStatus::Valid,
            last_validated_at: Some(BASE_NOW),
            ..LicenseState::default()
        },
        LicenseState {
            license_id: Some("trial-1".to_string()),
            status: LicenseStatus::Trial,
            last_validated_at: Some(BASE_NOW),
            ..LicenseState::default()
        },
    ];
    for state in missing_cases {
        let status = state.status;
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(state),
            ..Default::default()
        });
        assert!(
            !h.manager.ensure_valid_license().await,
            "missing receipt {status:?}"
        );
    }

    // 2. Foreign-fingerprint receipt (paid & trial) gets no offline grace.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let mut paid = h.paid_state(BASE_NOW);
        paid.validation_receipt = Some(h.signer.receipt(DONOR_PAID_ANSWER_BODY, BASE_NOW));
        assert!(h.store.save(&paid));
        assert!(!h.manager.ensure_valid_license().await);
    }
    {
        let h = TestHarness::new(HarnessOptions::default());
        let mut trial = h.active_trial_state(BASE_NOW);
        trial.validation_receipt = Some(h.signer.receipt(DONOR_TRIAL_LOOKUP_BODY, BASE_NOW));
        assert!(h.store.save(&trial));
        assert!(!h.manager.ensure_valid_license().await);
    }

    // 3. Tampered lastValidatedAt cannot extend a 73h-old signed receipt.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let mut state = h.paid_state(BASE_NOW - 73.0 * 3600.0);
        state.last_validated_at = Some(BASE_NOW);
        assert!(h.store.save(&state));
        assert!(!h.manager.ensure_valid_license().await);
    }

    // 4. Wall clock backdated behind signed receipt without .trusted-time blocks grace.
    {
        let signed_at = BASE_NOW;
        let h = TestHarness::new(HarnessOptions {
            wall_now: signed_at - 86_400.0,
            ..Default::default()
        });
        let mut state = h.paid_state(signed_at);
        state.last_validated_at = Some(signed_at - 2.0 * 86_400.0);
        assert!(h.store.save(&state));
        assert!(!h.manager.ensure_valid_license().await);
    }
}

#[tokio::test]
async fn default_production_verifier_rejects_foreign_signature_end_to_end() {
    let h = TestHarness::new(HarnessOptions {
        fingerprint: Some("test-fp".to_string()),
        trial_token: None,
        use_default_production_key: true,
        ..Default::default()
    });
    let foreign_signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        let body = format!(
            r#"{{"meta":{{"valid":true,"code":"VALID"}},"data":{{"id":"lic-1","attributes":{{"key":"test-fp","expiry":"2099-01-01T00:00:00Z"}},"relationships":{{"policy":{{"data":{{"id":"{TRIAL_POLICY_ID}"}}}}}}}}}}"#
        );
        Ok(foreign_signer.sign_response(&req, 200, &body, BASE_NOW))
    });

    let allowed = h.manager.ensure_valid_license().await;
    assert!(h.transport.request_count() >= 1);
    assert!(
        !allowed,
        "Production default pinned key must reject foreign Ed25519 signatures"
    );
    assert!(!h.manager.cached_service_allowed());
}

// ============================================================================
// Theme 4: Fail-closed latch, admission journal & persistence failures
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn activation_and_policy_persistence_failures_preserve_state_notify_and_latch() {
    // 1. Activation persistence failure notifies fail-closed and preserves original license.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let guard = DirPermissionGuard::lock_readonly(h.dir.path());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => Ok(signer
                    .sign_response(
                        &req,
                        200,
                        r#"{"meta":{"valid":true},"data":{"id":"license-new","attributes":{"expiry":"2030-01-01T00:00:00Z"}}}"#,
                        BASE_NOW,
                    )),
                ("POST", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-new"}}"#, BASE_NOW))
                }
                _ => Err("unexpected request".to_string()),
            }
        });

        let result = h.manager.activate_license("new-key").await;
        assert!(matches!(result, LicenseActivationResult::Error(_)));
        assert!(h
            .callbacks
            .events()
            .contains(&(LicenseStatus::Valid, false)));
        guard.restore();
        let saved = h.saved_state();
        assert_eq!(saved.license_key.as_deref(), Some("paid-key"));
        assert_eq!(saved.machine_id.as_deref(), Some("machine-old"));
    }

    // 2. Policy persistence failure rolls back state and notifies fail-closed.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let guard = DirPermissionGuard::lock_readonly(h.dir.path());
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                    Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
                }
                ("POST", p) if p.ends_with("/machines") => {
                    Ok(signer.sign_response(&req, 422, MACHINE_LIMIT_BODY, BASE_NOW))
                }
                _ => Err("unexpected request".to_string()),
            });

        assert!(!h.manager.ensure_valid_license().await);
        assert!(h
            .callbacks
            .events()
            .contains(&(LicenseStatus::Valid, false)));
        let info = h.manager.get_license_info().await;
        assert_eq!(info.status, LicenseStatus::Valid);
        assert!(!info.is_service_allowed);
        guard.restore();
        assert_eq!(h.saved_state().status, LicenseStatus::Valid);
    }

    // 3. Persistence failure latch cannot be reopened by offline grace.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let guard = DirPermissionGuard::lock_readonly(h.dir.path());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                BASE_NOW,
            ))
        });

        assert!(!h.manager.ensure_valid_license().await);

        guard.restore();
        h.transport.set_offline();
        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.manager.is_service_allowed().await);
    }
}

/// A seat lost while the license directory refuses writes cannot be reclaimed:
/// nothing is sent, the denial is reported with the license still `valid`, and
/// the stored machine stays untouched.
#[cfg(unix)]
#[tokio::test]
async fn reactivation_with_unwritable_license_directory_reports_denial_and_keeps_machine() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    h.manager.initialize().await;
    let guard = DirPermissionGuard::lock_readonly(h.dir.path());
    let signer = Arc::clone(&h.signer);
    h.transport
        .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
            ("POST", p) if p.ends_with("/licenses/actions/validate-key") => {
                Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW))
            }
            ("POST", p) if p.ends_with("/machines") => {
                Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-new"}}"#, BASE_NOW))
            }
            _ => Err("unexpected request".to_string()),
        });

    assert!(!h.manager.ensure_valid_license().await);
    assert!(!h.manager.is_service_allowed().await);
    assert_eq!(h.transport.request_count(), 0);
    assert_eq!(h.callbacks.events(), vec![(LicenseStatus::Valid, false)]);
    guard.restore();
    let saved = h.saved_state();
    assert_eq!(saved.machine_id.as_deref(), Some("machine-old"));
    assert_eq!(saved.machine_reactivation_pending, Some(false));
    assert_eq!(saved.status, LicenseStatus::Valid);
}

#[cfg(unix)]
#[tokio::test]
async fn trial_persistence_failure_leaves_no_license_file_and_denies() {
    let h = TestHarness::new(HarnessOptions::default());
    let guard = DirPermissionGuard::lock_readonly(h.dir.path());
    let signer = Arc::clone(&h.signer);
    h.transport
        .set_sync_handler(move |req| Ok(signer.trial_creation_response(&req, BASE_NOW)));

    assert!(!h.manager.ensure_valid_license().await);
    assert!(h
        .callbacks
        .events()
        .contains(&(LicenseStatus::Unknown, false)));
    guard.restore();
    assert!(!h.license_path.exists());
}

#[tokio::test]
async fn initialize_restores_durable_fail_closed_latch() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    assert!(h.store.save_fail_closed_state(&LicenseFailClosedState {
        reason: LicenseFailClosedReason::NetworkGraceExpired,
        engaged_at: Some(BASE_NOW),
    }));

    let restarted = h.restart_manager();
    restarted.initialize().await;
    assert!(!restarted.is_service_allowed().await);
    restarted.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn paid_and_trial_validation_journals_survive_mid_request_readonly_and_unarmable_sends_zero()
{
    // 1. Paid validation journal survives dir becoming 0o500 mid-request across restart.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let journal_path = h.store.admission_journal_path();
        h.manager.initialize().await;
        let dir_path = h.dir.path().to_path_buf();
        let signer = Arc::clone(&h.signer);
        let journal_path_c = journal_path.clone();
        h.transport.set_sync_handler(move |req| {
            assert!(journal_path_c.exists());
            set_dir_mode(&dir_path, 0o500);
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                BASE_NOW,
            ))
        });

        let initial_allowed = h.manager.ensure_valid_license().await;
        set_dir_mode(h.dir.path(), 0o700);
        assert!(!initial_allowed);
        assert!(journal_path.exists());

        h.transport.set_offline();
        let restarted = h.restart_manager();
        assert!(!restarted.ensure_valid_license().await);
        assert!(!restarted.is_service_allowed().await);
        assert!(journal_path.exists());
        restarted.shutdown();
    }

    // 2. Trial validation journal survives dir becoming 0o500 mid-request across restart.
    {
        let h = TestHarness::with_trial_state(BASE_NOW);
        let journal_path = h.store.admission_journal_path();
        h.manager.initialize().await;
        let dir_path = h.dir.path().to_path_buf();
        let signer = Arc::clone(&h.signer);
        let journal_path_c = journal_path.clone();
        h.transport.set_sync_handler(move |req| {
            assert!(url_path(&req.url).ends_with("/licenses/actions/validate-key"));
            assert!(journal_path_c.exists());
            set_dir_mode(&dir_path, 0o500);
            Ok(signer.sign_response(&req, 200, ENDED_TRIAL_LOOKUP_BODY, BASE_NOW))
        });

        let initial_allowed = h.manager.ensure_valid_license().await;
        set_dir_mode(h.dir.path(), 0o700);
        assert!(!initial_allowed);
        assert!(journal_path.exists());

        h.transport.set_offline();
        let restarted = h.restart_manager();
        assert!(!restarted.ensure_valid_license().await);
        assert!(!restarted.is_service_allowed().await);
        assert!(journal_path.exists());
        restarted.shutdown();
    }

    // 3. Unarmable journal sends zero HTTP requests for both paid and trial licenses.
    for is_paid in [true, false] {
        let h = if is_paid {
            TestHarness::with_paid_state(BASE_NOW)
        } else {
            TestHarness::with_trial_state(BASE_NOW)
        };
        h.manager.initialize().await;
        let guard = DirPermissionGuard::lock_readonly(h.dir.path());

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 0);
        assert!(!h.manager.is_service_allowed().await);
        guard.restore();
    }
}

#[tokio::test]
async fn unclearable_fail_closed_latch_keeps_online_valid_fail_closed() {
    let h = TestHarness::with_paid_state(BASE_NOW);
    std::fs::create_dir(h.store.fail_closed_path()).unwrap();
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        Ok(signer.sign_response(
            &req,
            200,
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
            BASE_NOW,
        ))
    });

    let restarted = h.restart_manager();
    assert!(!restarted.ensure_valid_license().await);
    assert!(!restarted.is_service_allowed().await);
    restarted.shutdown();
}

#[tokio::test]
async fn response_provenance_unsigned_empty_state_and_4xx_statuses() {
    // 1. Unsigned SUSPENDED cannot alter durable status and falls back to bounded grace.
    {
        let last_validated = BASE_NOW - 60.0;
        let h = TestHarness::with_paid_state(last_validated);
        h.transport.set_sync_handler(|_| {
            Ok(TestKeygenSigner::unsigned_response(
                200,
                r#"{"meta":{"valid":false,"code":"SUSPENDED"},"data":{"id":"license-1"}}"#,
            ))
        });

        assert!(h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Valid);
        assert_eq!(saved.last_validated_at, Some(last_validated));
    }

    // 2. Unsigned VALID cannot clear the fail-closed latch.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        assert!(h.store.save_fail_closed_state(&LicenseFailClosedState {
            reason: LicenseFailClosedReason::NetworkGraceExpired,
            engaged_at: Some(BASE_NOW),
        }));
        h.transport.set_sync_handler(|_| {
            Ok(TestKeygenSigner::unsigned_response(
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
            ))
        });

        let restarted = h.restart_manager();
        assert!(!restarted.ensure_valid_license().await);
        assert!(!restarted.is_service_allowed().await);
        assert!(h.is_fail_closed_engaged());
        restarted.shutdown();
    }

    // 3. Signed VALID clears the fail-closed latch.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        assert!(h.store.save_fail_closed_state(&LicenseFailClosedState {
            reason: LicenseFailClosedReason::NetworkGraceExpired,
            engaged_at: Some(BASE_NOW),
        }));
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                BASE_NOW,
            ))
        });

        let restarted = h.restart_manager();
        assert!(restarted.ensure_valid_license().await);
        assert!(!h.is_fail_closed_engaged());
        restarted.shutdown();
    }

    // 4. Empty state + stateLoadFailed latch stays latched offline.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState::default()),
            ..Default::default()
        });
        assert!(h.store.save_fail_closed_state(&LicenseFailClosedState {
            reason: LicenseFailClosedReason::StateLoadFailed,
            engaged_at: Some(BASE_NOW),
        }));

        let restarted = h.restart_manager();
        assert!(!restarted.ensure_valid_license().await);
        assert!(h.is_fail_closed_engaged());
        restarted.shutdown();
    }

    // 5. Signed HTTP 401/403/404/407 do not persist a terminal verdict.
    for status_code in [401_u16, 403, 404, 407] {
        let last_validated = BASE_NOW - 60.0;
        let h = TestHarness::with_paid_state(last_validated);
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| Ok(signer.sign_response(&req, status_code, "", BASE_NOW)));

        assert!(
            h.manager.ensure_valid_license().await,
            "HTTP {status_code} must stay within grace"
        );
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Valid, "HTTP {status_code}");
        assert_eq!(saved.last_validated_at, Some(last_validated));
    }
}

// ============================================================================
// Theme 5: Pending deactivation
// ============================================================================

#[tokio::test]
async fn pending_deactivation_delete_404_transitions_to_trial_expired() {
    let h = TestHarness::new(HarnessOptions::default());
    let mut pending = h.paid_state(BASE_NOW);
    pending.status = LicenseStatus::Invalid;
    pending.deactivation_pending = Some(true);
    assert!(h.store.save(&pending));

    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        if req.method != "DELETE" {
            return Err(format!("expected DELETE, got {}", req.method));
        }
        Ok(signer.sign_response(&req, 404, "", BASE_NOW))
    });

    assert!(!h.manager.ensure_valid_license().await);
    let saved = h.saved_state();
    assert_eq!(saved.deactivation_pending, Some(false));
    assert_eq!(saved.license_key, None);
    assert_eq!(saved.machine_id, None);
    assert_eq!(saved.status, LicenseStatus::TrialExpired);
}

#[cfg(unix)]
#[tokio::test]
async fn pending_deactivation_final_persistence_failure_keeps_durable_pending_state() {
    let h = TestHarness::new(HarnessOptions::default());
    let mut pending = h.paid_state(BASE_NOW);
    pending.status = LicenseStatus::Invalid;
    pending.deactivation_pending = Some(true);
    assert!(h.store.save(&pending));
    h.manager.initialize().await;

    let dir_path = h.dir.path().to_path_buf();
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        if req.method != "DELETE" {
            return Err("expected DELETE".to_string());
        }
        set_dir_mode(&dir_path, 0o500);
        Ok(signer.sign_response(&req, 204, "", BASE_NOW))
    });

    let allowed = h.manager.ensure_valid_license().await;
    let info = h.manager.get_license_info().await;
    set_dir_mode(h.dir.path(), 0o700);

    assert!(!allowed);
    assert_eq!(h.transport.request_count(), 1);
    let saved = h.saved_state();
    assert_eq!(saved.deactivation_pending, Some(true));
    assert_eq!(saved.machine_id.as_deref(), Some("machine-old"));
    assert_eq!(saved.status, LicenseStatus::Invalid);
    assert_eq!(
        info.block_reason,
        fail_closed::block_reason_message(
            Some(LicenseFailClosedReason::StatePersistenceFailed),
            true,
            true,
            false,
            false,
            false,
        )
    );
}

#[tokio::test]
async fn pending_deactivation_delete_204_clears_machine_identity_unavailable_reason() {
    let h = TestHarness::new(HarnessOptions {
        fingerprint: None,
        ..Default::default()
    });
    let expired_grace = BASE_NOW - 73.0 * 3600.0;
    assert!(h.store.save(&h.paid_state(expired_grace)));

    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        if req.method != "DELETE" {
            return Err("expected DELETE".to_string());
        }
        Ok(signer.sign_response(&req, 204, "", BASE_NOW))
    });

    assert!(!h.manager.ensure_valid_license().await);
    let blocked = h.manager.get_license_info().await;
    assert_eq!(
        blocked.block_reason,
        fail_closed::block_reason_message(None, true, true, false, true, false)
    );

    let mut pending = h.paid_state(BASE_NOW);
    pending.status = LicenseStatus::Invalid;
    pending.deactivation_pending = Some(true);
    assert!(h.store.save(&pending));

    assert!(!h.manager.ensure_valid_license().await);
    let info = h.manager.get_license_info().await;
    assert_eq!(h.saved_state().deactivation_pending, Some(false));
    assert_eq!(info.block_reason, None);
}

// ============================================================================
// Theme 6: Trusted clock, rollback, replay & 10-minute skew
// ============================================================================

#[tokio::test]
async fn clock_rollback_replayed_trial_lookup_and_unpersistable_trusted_time_fail_closed() {
    // 1. Wall clock rolled back -30d vs .trusted-time blocks offline grace without invalidating.
    {
        let real_now = BASE_NOW;
        let h = TestHarness::new(HarnessOptions {
            wall_now: real_now - 30.0 * 86_400.0,
            ..Default::default()
        });
        assert!(h.store.save(&h.paid_state(real_now - 60.0)));
        assert!(h.store.save_trusted_time_mark(&LicenseTrustedTimeMark {
            server_time: real_now
        }));

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.saved_state().status, LicenseStatus::Valid);
    }

    // 2. Replayed trial lookup with wrong nonce under rolled-back clock stays latched.
    {
        let captured_at = BASE_NOW;
        let h = TestHarness::with_trial_state(captured_at - 60.0);
        assert!(h.store.save_trusted_time_mark(&LicenseTrustedTimeMark {
            server_time: captured_at + 30.0 * 86_400.0,
        }));
        assert!(h.store.save_fail_closed_state(&LicenseFailClosedState {
            reason: LicenseFailClosedReason::NetworkGraceExpired,
            engaged_at: Some(captured_at),
        }));

        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            let recorded = br#"{"meta":{"valid":false,"code":"NO_MACHINES","nonce":1},"data":{"id":"trial-1","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"test-fingerprint","expiry":"2030-01-01T00:00:00Z"}}}"#.to_vec();
            Ok(signer.sign_raw_response(&req, 200, recorded, captured_at))
        });

        let restarted = h.restart_manager();
        assert!(!restarted.ensure_valid_license().await);
        assert!(!restarted.is_service_allowed().await);
        assert!(h.is_fail_closed_engaged());
        restarted.shutdown();
    }

    // 3. Unpersistable .trusted-time (directory) keeps fail-closed latch engaged.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        assert!(h.store.save_fail_closed_state(&LicenseFailClosedState {
            reason: LicenseFailClosedReason::NetworkGraceExpired,
            engaged_at: Some(BASE_NOW),
        }));
        std::fs::create_dir(h.store.trusted_time_path()).unwrap();

        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                BASE_NOW,
            ))
        });

        let restarted = h.restart_manager();
        assert!(!restarted.ensure_valid_license().await);
        assert!(!restarted.is_service_allowed().await);
        assert!(h.is_fail_closed_engaged());
        restarted.shutdown();
    }
}

#[tokio::test]
async fn local_clock_skew_ten_minutes_succeeds_for_trial_and_paid_activation() {
    // 1. Fresh trial registration with local wall clock +/- 600s off server time.
    for skew in [600.0_f64, -600.0] {
        let h = TestHarness::new(HarnessOptions {
            wall_now: BASE_NOW + skew,
            ..Default::default()
        });
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| Ok(signer.trial_creation_response(&req, BASE_NOW)));

        assert!(h.manager.ensure_valid_license().await, "skew {skew}");
        assert_eq!(h.saved_state().status, LicenseStatus::Trial);
    }

    // 2. Paid activation (including nonce-less POST /machines 201) with local clock -600s off.
    {
        let h = TestHarness::new(HarnessOptions {
            wall_now: BASE_NOW - 600.0,
            ..Default::default()
        });
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/licenses/actions/validate-key") {
                return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
            }
            assert!(url_path(&req.url).ends_with("/machines"));
            Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-1"}}"#, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert!(matches!(result, LicenseActivationResult::Success(_)));
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Valid);
        assert_eq!(saved.machine_id.as_deref(), Some("machine-1"));
    }
}

// ============================================================================
// Theme 7: Trial lifecycle, adoption, build token & refresh
// ============================================================================

#[tokio::test]
async fn trial_transient_failure_empty_state_resume_damaged_offline_and_grace() {
    // 1. Transient failures retry without persisting attempt state.
    {
        let h = TestHarness::new(HarnessOptions::default());
        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.license_path.exists());

        h.transport
            .set_sync_handler(|_| Err("bad server response".to_string()));
        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 2);
        assert!(!h.license_path.exists());
    }

    // 2. Empty LicenseState on disk resumes 3-step trial registration (lookup, create, lookup).
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState::default()),
            ..Default::default()
        });
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| Ok(signer.trial_creation_response(&req, BASE_NOW)));

        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 3);
        let saved = h.saved_state();
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
        assert_eq!(saved.status, LicenseStatus::Trial);
    }

    // 3. Damaged invalid trial state without licenseId stays untouched while offline.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState {
                status: LicenseStatus::Invalid,
                ..LicenseState::default()
            }),
            ..Default::default()
        });
        assert!(!h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.license_id, None);
        assert_eq!(saved.status, LicenseStatus::Invalid);
        assert_eq!(saved.last_validated_at, None);
    }

    // 4. Active trial falls back to offline grace on lookup transport failure.
    {
        let h = TestHarness::with_trial_state(BASE_NOW);
        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 1);
        assert_eq!(h.saved_state().status, LicenseStatus::Trial);
    }
}

#[tokio::test]
async fn trial_validation_is_one_nonce_bound_post_and_persists_server_time() {
    let h = TestHarness::with_trial_state(BASE_NOW - 60.0);
    let server_time = BASE_NOW;
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        assert_eq!(req.method, "POST");
        assert!(url_path(&req.url).ends_with("/licenses/actions/validate-key"));
        assert_eq!(request_header(&req, "Authorization"), None);
        let body = request_json(&req).expect("JSON body");
        let meta = body["meta"].as_object().expect("meta object");
        assert!(meta.get("nonce").and_then(Value::as_i64).is_some());
        assert_eq!(
            meta.get("key").and_then(Value::as_str),
            Some(TEST_FINGERPRINT)
        );
        let scope = meta["scope"].as_object().expect("scope object");
        assert_eq!(
            scope.get("policy").and_then(Value::as_str),
            Some(TRIAL_POLICY_ID)
        );
        assert_eq!(scope.get("fingerprint"), None);
        Ok(signer.sign_response(&req, 200, LIVE_TRIAL_LOOKUP_BODY, server_time))
    });

    assert!(h.manager.ensure_valid_license().await);
    let _ = h.manager.validate_license().await;

    assert_eq!(h.transport.request_count(), 2);
    let saved = h.saved_state();
    assert_eq!(saved.status, LicenseStatus::Trial);
    assert_eq!(saved.last_validated_at, Some(server_time));
}

#[tokio::test]
async fn trial_adoption_key_taken_reinstall_ended_foreign_and_unrecognized_422() {
    // 1. KEY_TAKEN adopts the trial Keygen already holds.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        let lookups = Arc::new(AtomicUsize::new(0));
        let lookups_c = Arc::clone(&lookups);
        h.transport.set_sync_handler(move |req| {
            if is_trial_lookup(&req) {
                let n = lookups_c.fetch_add(1, Ordering::SeqCst) + 1;
                let body = if n == 1 {
                    UNKNOWN_TRIAL_LOOKUP_BODY
                } else {
                    LIVE_TRIAL_LOOKUP_BODY
                };
                return Ok(signer.sign_response(&req, 200, body, BASE_NOW));
            }
            assert!(is_trial_create(&req));
            Ok(signer.sign_response(&req, 422, KEY_TAKEN_BODY, BASE_NOW))
        });

        assert!(h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Trial);
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
        assert_eq!(saved.expires_at, Some(EXPIRY_2030));
    }

    // 2. Reinstall during active trial adopts it without sending a create.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            assert!(is_trial_lookup(&req), "no trial create allowed");
            Ok(signer.sign_response(&req, 200, LIVE_TRIAL_LOOKUP_BODY, BASE_NOW))
        });

        assert!(h.manager.ensure_valid_license().await);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Trial);
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
    }

    // 3. Ended trial persists trialExpired + licenseId with zero creates across repeated starts.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        let creates = Arc::new(AtomicUsize::new(0));
        let creates_c = Arc::clone(&creates);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                creates_c.fetch_add(1, Ordering::SeqCst);
            }
            Ok(signer.sign_response(&req, 200, ENDED_TRIAL_LOOKUP_BODY, BASE_NOW))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(creates.load(Ordering::SeqCst), 0);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::TrialExpired);
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
    }

    // 4. Foreign-fingerprint trial lookup persists nothing and sends 0 creates.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        let creates = Arc::new(AtomicUsize::new(0));
        let creates_c = Arc::clone(&creates);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                creates_c.fetch_add(1, Ordering::SeqCst);
            }
            Ok(signer.sign_response(&req, 200, DONOR_TRIAL_LOOKUP_BODY, BASE_NOW))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(creates.load(Ordering::SeqCst), 0);
        assert!(!h.license_path.exists());
    }

    // 5. Trial created for a foreign fingerprint persists nothing.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if is_trial_lookup(&req) {
                return Ok(signer.sign_response(&req, 200, UNKNOWN_TRIAL_LOOKUP_BODY, BASE_NOW));
            }
            Ok(signer.sign_response(
                &req,
                201,
                r#"{"data":{"id":"donor-trial","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"donor-fingerprint","expiry":"2030-01-01T00:00:00Z"}}}"#,
                BASE_NOW,
            ))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.license_path.exists());
    }

    // 6. Unrecognized 422 (KEY_TOO_SHORT) persists nothing.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if is_trial_lookup(&req) {
                return Ok(signer.sign_response(&req, 200, UNKNOWN_TRIAL_LOOKUP_BODY, BASE_NOW));
            }
            Ok(signer.sign_response(
                &req,
                422,
                r#"{"errors":[{"title":"Unprocessable resource","detail":"key is too short","code":"KEY_TOO_SHORT","source":{"pointer":"/data/attributes/key"}}]}"#,
                BASE_NOW,
            ))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.license_path.exists());
    }

    // 7. KEY_TAKEN followed by NOT_FOUND lookup persists nothing.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if is_trial_lookup(&req) {
                return Ok(signer.sign_response(&req, 200, UNKNOWN_TRIAL_LOOKUP_BODY, BASE_NOW));
            }
            Ok(signer.sign_response(&req, 422, KEY_TAKEN_BODY, BASE_NOW))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert!(!h.license_path.exists());
    }
}

#[tokio::test]
async fn trial_deleted_on_server_reregisters_and_disarms_journal() {
    let h = TestHarness::with_trial_state(BASE_NOW);
    let signer = Arc::clone(&h.signer);
    h.transport.set_sync_handler(move |req| {
        if is_trial_lookup(&req) {
            return Ok(signer.sign_response(&req, 200, UNKNOWN_TRIAL_LOOKUP_BODY, BASE_NOW));
        }
        Ok(signer.sign_response(
            &req,
            201,
            r#"{"data":{"id":"trial-2","relationships":{"policy":{"data":{"type":"policies","id":"f84203af-417a-4337-9153-2124fdcc2ca8"}}},"attributes":{"key":"test-fingerprint","expiry":"2030-01-01T00:00:00Z"}}}"#,
            BASE_NOW,
        ))
    });

    assert!(h.manager.ensure_valid_license().await);
    let saved = h.saved_state();
    assert_eq!(saved.status, LicenseStatus::Trial);
    assert_eq!(saved.license_id.as_deref(), Some("trial-2"));
    assert!(matches!(
        h.store.load_admission_journal(),
        AdmissionJournalLoadResult::Missing
    ));
}

#[tokio::test]
async fn refresh_registers_trial_sends_build_token_and_clears_interrupted_journal() {
    // 1. validate_license() on empty state registers trial and sends Authorization: Bearer token.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState::default()),
            ..Default::default()
        });
        let signer = Arc::clone(&h.signer);
        let create_auth = Arc::new(Mutex::new(None::<String>));
        let create_auth_c = Arc::clone(&create_auth);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                *create_auth_c.lock().unwrap() =
                    request_header(&req, "Authorization").map(str::to_string);
            }
            Ok(signer.trial_creation_response(&req, BASE_NOW))
        });

        let info = h.manager.validate_license().await;
        assert_eq!(info.status, LicenseStatus::Trial);
        assert!(info.is_service_allowed);
        assert_eq!(h.saved_state().status, LicenseStatus::Trial);
        assert_eq!(
            create_auth.lock().unwrap().as_deref(),
            Some("Bearer test-trial-token")
        );
    }

    // 2. trial_token = None sends 0 creates and never starts a trial.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState::default()),
            trial_token: None,
            ..Default::default()
        });
        let signer = Arc::clone(&h.signer);
        let creates = Arc::new(AtomicUsize::new(0));
        let creates_c = Arc::clone(&creates);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                creates_c.fetch_add(1, Ordering::SeqCst);
            }
            Ok(signer.trial_creation_response(&req, BASE_NOW))
        });

        let info = h.manager.validate_license().await;
        assert_eq!(creates.load(Ordering::SeqCst), 0);
        assert_ne!(info.status, LicenseStatus::Trial);
        assert!(!info.is_service_allowed);
    }

    // 3. Verified trial adoption finishes an interrupted operation and clears the journal.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState::default()),
            ..Default::default()
        });
        assert!(h
            .store
            .save_admission_journal(&LicenseAdmissionJournalEntry { armed_at: BASE_NOW }));
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(&req, 200, LIVE_TRIAL_LOOKUP_BODY, BASE_NOW))
        });

        let blocked = h.manager.get_license_info().await;
        assert_eq!(
            blocked.block_reason,
            fail_closed::block_reason_message(
                Some(LicenseFailClosedReason::StatePersistenceFailed),
                true,
                true,
                true,
                false,
                false,
            )
        );

        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(h.saved_state().status, LicenseStatus::Trial);
        assert!(!h.store.admission_journal_path().exists());
    }
}

// ============================================================================
// Theme 8: Concurrency, gate sharing, wait timeout & reentrancy
// ============================================================================

#[tokio::test]
async fn initialize_leaves_missing_file_absent_and_get_license_info_implicitly_initializes() {
    // 1. initialize() does not create license.json when absent.
    {
        let h = TestHarness::new(HarnessOptions::default());
        h.manager.initialize().await;
        assert!(!h.license_path.exists());
    }

    // 2. get_license_info() implicitly initializes and loads persisted state.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        let info = h.manager.get_license_info().await;
        assert_eq!(info.status, LicenseStatus::Valid);
        assert_eq!(info.license_key.as_deref(), Some("paid-key"));
        assert!(info.is_service_allowed);
    }
}

#[tokio::test]
async fn concurrent_ensure_and_manual_validation_share_single_gate() {
    // 1. Two concurrent ensure_valid_license() share one request and reuse expired-grace denial.
    {
        let h = TestHarness::with_paid_state(BASE_NOW - 73.0 * 3600.0);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        h.transport.set_async_handler(move |_| {
            let entered = Arc::clone(&entered_c);
            let release = Arc::clone(&release_c);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Err("not connected to internet".to_string())
            })
        });

        let m1 = h.manager.clone();
        let t1 = tokio::spawn(async move { m1.ensure_valid_license().await });
        entered.notified().await;

        let m2 = h.manager.clone();
        let t2 = tokio::spawn(async move { m2.ensure_valid_license().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_one();

        assert!(!t1.await.unwrap());
        assert!(!t2.await.unwrap());
        assert_eq!(h.transport.request_count(), 1);
    }

    // 2. validate_license() and ensure_valid_license() share the same gate.
    {
        let h = TestHarness::with_paid_state(BASE_NOW - 73.0 * 3600.0);
        h.manager.initialize().await;
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        let calls_c = Arc::clone(&calls);
        let signer = Arc::clone(&h.signer);
        h.transport.set_async_handler(move |req| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            let entered = Arc::clone(&entered_c);
            let release = Arc::clone(&release_c);
            let signer = Arc::clone(&signer);
            Box::pin(async move {
                if n == 1 {
                    entered.notify_one();
                    release.notified().await;
                    return Err("not connected to internet".to_string());
                }
                Ok(signer.sign_response(
                    &req,
                    200,
                    r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                    BASE_NOW,
                ))
            })
        });

        let m1 = h.manager.clone();
        let manual = tokio::spawn(async move { m1.validate_license().await });
        entered.notified().await;

        let m2 = h.manager.clone();
        let ensure = tokio::spawn(async move { m2.ensure_valid_license().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_one();

        assert!(!manual.await.unwrap().is_service_allowed);
        assert!(!ensure.await.unwrap());
        assert_eq!(h.transport.request_count(), 1);
    }
}

#[tokio::test]
async fn activation_does_not_race_validation_and_wait_timeout_fails_closed() {
    // 1. activate_license() during validate_license() returns Error without issuing a 2nd request.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        h.transport.set_async_handler(move |_| {
            let entered = Arc::clone(&entered_c);
            let release = Arc::clone(&release_c);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Err("not connected to internet".to_string())
            })
        });

        let m1 = h.manager.clone();
        let validation = tokio::spawn(async move { m1.validate_license().await });
        entered.notified().await;

        let activation = h.manager.activate_license("new-key").await;
        release.notify_one();
        let _ = validation.await.unwrap();

        assert!(matches!(activation, LicenseActivationResult::Error(_)));
        assert_eq!(h.transport.request_count(), 1);
    }

    // 2. Waiting past validation_wait_timeout fails closed.
    {
        let h = TestHarness::new(HarnessOptions {
            validation_wait_timeout_secs: 0.05,
            ..Default::default()
        });
        assert!(h.store.save(&h.paid_state(BASE_NOW)));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        h.transport.set_async_handler(move |_| {
            let entered = Arc::clone(&entered_c);
            let release = Arc::clone(&release_c);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Err("not connected to internet".to_string())
            })
        });

        let m1 = h.manager.clone();
        let first = tokio::spawn(async move { m1.ensure_valid_license().await });
        entered.notified().await;

        let timed_out = h.manager.ensure_valid_license().await;
        release.notify_one();
        let _ = first.await.unwrap();

        assert!(!timed_out);
        assert_eq!(h.transport.request_count(), 1);
    }
}

#[tokio::test]
async fn early_exit_releases_gate_and_callback_can_reenter_without_deadlock() {
    // 1. Early exit on unarmable journal releases the single-flight gate.
    #[cfg(unix)]
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let guard = DirPermissionGuard::lock_readonly(h.dir.path());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                BASE_NOW,
            ))
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 0);

        guard.restore();
        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 1);
    }

    // 2. Reentrant ensure_valid_license() spawned from on_status_change completes without deadlock.
    {
        let h = TestHarness::new(HarnessOptions {
            validation_wait_timeout_secs: 0.2,
            ..Default::default()
        });
        assert!(h.store.save(&h.paid_state(BASE_NOW)));
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
                BASE_NOW,
            ))
        });

        let rt = Handle::current();
        let mgr = h.manager.clone();
        let restored_ok = Arc::new(AtomicBool::new(false));
        let restored_done = Arc::new(Notify::new());
        let restored_ok_c = Arc::clone(&restored_ok);
        let restored_done_c = Arc::clone(&restored_done);
        h.callbacks.set_hook(move |_, allowed| {
            if !allowed {
                return;
            }
            let mgr = mgr.clone();
            let restored_ok = Arc::clone(&restored_ok_c);
            let restored_done = Arc::clone(&restored_done_c);
            rt.spawn(async move {
                let ok = mgr.ensure_valid_license().await;
                restored_ok.store(ok, Ordering::SeqCst);
                restored_done.notify_one();
            });
        });

        let _ = h.manager.validate_license().await;
        tokio::time::timeout(Duration::from_secs(2), restored_done.notified())
            .await
            .expect("reentrant callback ensure_valid_license must not deadlock");
        assert!(restored_ok.load(Ordering::SeqCst));
    }
}

// ============================================================================
// Theme 9: Retry loop recovery & offline grace status reports
// ============================================================================

#[tokio::test]
async fn offline_startup_outside_grace_retries_and_recovers() {
    let h = TestHarness::new(HarnessOptions {
        retry_max_attempts: Some(3),
        ..Default::default()
    });
    assert!(h.store.save(&h.paid_state(BASE_NOW - 73.0 * 3600.0)));
    let signer = Arc::clone(&h.signer);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    h.transport.set_sync_handler(move |req| {
        if calls_c.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err("not connected to internet".to_string());
        }
        Ok(signer.sign_response(
            &req,
            200,
            r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{}}}"#,
            BASE_NOW,
        ))
    });

    assert!(!h.manager.ensure_valid_license().await);
    h.manager.wait_for_pending_retry().await;

    assert!(h.manager.is_service_allowed().await);
    assert!(h.transport.request_count() > 1);
}

#[tokio::test]
async fn offline_trial_retry_survives_concurrent_failed_activation_holding_gate() {
    // Synchronize deterministically:
    // 1. Initial ensure_valid_license fails offline and arms retry; retry sleep #1 waits for activation to hold the gate.
    // 2. activate_license("paid-key") acquires the gate and pauses in transport; we wake retry sleep #1.
    // 3. Retry sees gate busy, rearms, and enters retry sleep #2 -> releases activation, which fails offline.
    // 4. Online flag turns true; retry sleep #2 returns and registers the trial.
    struct SyncGate {
        mu: Mutex<(bool, bool, usize)>, // (activation_holding, activation_done, sleep_calls)
        cv: Condvar,
    }
    let gate = Arc::new(SyncGate {
        mu: Mutex::new((false, false, 0)),
        cv: Condvar::new(),
    });
    let release_activation = Arc::new(Notify::new());
    let gate_sleep = Arc::clone(&gate);
    let release_act_sleep = Arc::clone(&release_activation);

    let h = TestHarness::new(HarnessOptions {
        retry_max_attempts: Some(5),
        retry_sleep: Some(Arc::new(move |_| {
            let mut st = gate_sleep.mu.lock().unwrap();
            st.2 += 1;
            let call = st.2;
            if call == 1 {
                while !st.0 {
                    st = gate_sleep.cv.wait(st).unwrap();
                }
            } else {
                // Retry attempt #1 already hit the busy gate and rearmed; let activation finish.
                release_act_sleep.notify_one();
                while !st.1 {
                    st = gate_sleep.cv.wait(st).unwrap();
                }
            }
        })),
        ..Default::default()
    });

    let signer = Arc::clone(&h.signer);
    let activation_started = Arc::new(AtomicBool::new(false));
    let online = Arc::new(AtomicBool::new(false));
    let activation_started_c = Arc::clone(&activation_started);
    let online_c = Arc::clone(&online);
    let gate_t = Arc::clone(&gate);
    let release_act_t = Arc::clone(&release_activation);
    h.transport.set_async_handler(move |req| {
        let signer = Arc::clone(&signer);
        let activation_started = Arc::clone(&activation_started_c);
        let online = Arc::clone(&online_c);
        let gate = Arc::clone(&gate_t);
        let release_act = Arc::clone(&release_act_t);
        Box::pin(async move {
            if activation_started.load(Ordering::SeqCst) && !online.load(Ordering::SeqCst) {
                {
                    let mut st = gate.mu.lock().unwrap();
                    st.0 = true;
                    gate.cv.notify_all();
                }
                release_act.notified().await;
                online.store(true, Ordering::SeqCst);
                return Err("request timed out".to_string());
            }
            if !online.load(Ordering::SeqCst) {
                return Err("not connected to internet".to_string());
            }
            Ok(signer.trial_creation_response(&req, BASE_NOW))
        })
    });

    assert!(!h.manager.ensure_valid_license().await);

    activation_started.store(true, Ordering::SeqCst);
    let activation = h.manager.activate_license("paid-key").await;
    assert!(matches!(
        activation,
        LicenseActivationResult::NetworkError(_)
    ));
    {
        let mut st = gate.mu.lock().unwrap();
        st.1 = true;
        gate.cv.notify_all();
    }

    h.manager.wait_for_pending_retry().await;
    assert!(h.manager.is_service_allowed().await);
    assert_eq!(h.saved_state().status, LicenseStatus::Trial);
}

#[tokio::test]
async fn skipped_validation_arms_retry_and_disk_write_recovery_clears_latch() {
    // 1. validate_license() skipped during active activate_license() arms a retry that runs after.
    {
        let activation_done = Arc::new((Mutex::new(false), Condvar::new()));
        let act_done_sleep = Arc::clone(&activation_done);
        let h = TestHarness::new(HarnessOptions {
            retry_max_attempts: Some(3),
            retry_sleep: Some(Arc::new(move |_| {
                let (mu, cv) = &*act_done_sleep;
                let mut done = mu.lock().unwrap();
                while !*done {
                    done = cv.wait(done).unwrap();
                }
            })),
            ..Default::default()
        });
        assert!(h.store.save(&h.paid_state(BASE_NOW)));
        h.manager.initialize().await;

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        let calls_c = Arc::clone(&calls);
        let signer = Arc::clone(&h.signer);
        h.transport.set_async_handler(move |req| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
            let entered = Arc::clone(&entered_c);
            let release = Arc::clone(&release_c);
            let signer = Arc::clone(&signer);
            Box::pin(async move {
                if n == 1 {
                    entered.notify_one();
                    release.notified().await;
                    return Err("not connected to internet".to_string());
                }
                Ok(signer.sign_response(&req, 200, VALID_PAID_ANSWER_BODY, BASE_NOW))
            })
        });

        let m = h.manager.clone();
        let act_task = tokio::spawn(async move { m.activate_license("other-key").await });
        entered.notified().await;

        let _ = h.manager.validate_license().await;
        release.notify_one();
        let _ = act_task.await.unwrap();
        {
            let (mu, cv) = &*activation_done;
            *mu.lock().unwrap() = true;
            cv.notify_all();
        }
        h.manager.wait_for_pending_retry().await;

        assert!(
            h.transport.request_count() > 1,
            "skipped validation must run on retry"
        );
    }

    // 2. Disk write recovery clears the persistence-failure latch via retry.
    #[cfg(unix)]
    {
        let disk_fixed = Arc::new((Mutex::new(false), Condvar::new()));
        let disk_fixed_sleep = Arc::clone(&disk_fixed);
        let h = TestHarness::new(HarnessOptions {
            retry_max_attempts: Some(3),
            retry_sleep: Some(Arc::new(move |_| {
                let (mu, cv) = &*disk_fixed_sleep;
                let mut fixed = mu.lock().unwrap();
                while !*fixed {
                    fixed = cv.wait(fixed).unwrap();
                }
            })),
            ..Default::default()
        });
        assert!(h.store.save(&h.paid_state(BASE_NOW)));
        h.manager.initialize().await;
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(&req, 200, VALID_PAID_ANSWER_BODY, BASE_NOW))
        });

        let guard = DirPermissionGuard::lock_readonly(h.dir.path());
        let allowed_while_readonly = h.manager.ensure_valid_license().await;
        guard.restore();
        {
            let (mu, cv) = &*disk_fixed;
            *mu.lock().unwrap() = true;
            cv.notify_all();
        }
        h.manager.wait_for_pending_retry().await;

        assert!(!allowed_while_readonly);
        assert!(h.manager.is_service_allowed().await);
    }
}

#[tokio::test]
async fn retry_landing_in_offline_grace_and_repeated_outages_notify_allowed() {
    // 1. Single outage recovering into offline grace fires on_status_change(_, true).
    {
        let step = Arc::new(AtomicUsize::new(0));
        let step_sleep = Arc::clone(&step);
        let step_fp = Arc::clone(&step);

        let dir = TempDir::new().unwrap();
        let license_path = dir.path().join("license.json");
        let store = LicenseStateFileStore::new(&license_path);
        let signer = TestKeygenSigner::new();
        let state = LicenseState {
            license_key: Some("paid-key".to_string()),
            license_id: Some("license-1".to_string()),
            machine_id: Some("machine-old".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(EXPIRY_2030),
            last_validated_at: Some(BASE_NOW),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
            validation_receipt: Some(signer.receipt(VALID_PAID_ANSWER_BODY, BASE_NOW)),
        };
        assert!(store.save(&state));

        let allowed_reports = Arc::new(AtomicUsize::new(0));
        let allowed_reports_c = Arc::clone(&allowed_reports);
        let cfg = TestHarness::build_config(
            &license_path,
            signer.public_key_hex(),
            Some(TEST_TRIAL_TOKEN.to_string()),
            Some(3),
            30.0,
        );
        let manager = LicenseManager::new(
            cfg,
            MockKeygenTransport::new_offline(),
            Arc::new(|| BASE_NOW),
            Arc::new(|| 0.0),
            Arc::new(move || {
                (step_fp.load(Ordering::SeqCst) > 0).then(|| TEST_FINGERPRINT.to_string())
            }),
            Some(Arc::new(move |_, allowed| {
                if allowed {
                    allowed_reports_c.fetch_add(1, Ordering::SeqCst);
                }
            })),
            Some(Arc::new(move |_| {
                step_sleep.fetch_add(1, Ordering::SeqCst);
            })),
        );

        assert!(!manager.ensure_valid_license().await);
        manager.wait_for_pending_retry().await;
        assert!(manager.is_service_allowed().await);
        assert_eq!(allowed_reports.load(Ordering::SeqCst), 1);
        manager.shutdown();
    }

    // 2. Repeated outages recovering into offline grace each fire on_status_change(_, true).
    {
        let step = Arc::new(AtomicUsize::new(0));
        let step_sleep = Arc::clone(&step);
        let step_fp = Arc::clone(&step);

        let dir = TempDir::new().unwrap();
        let license_path = dir.path().join("license.json");
        let store = LicenseStateFileStore::new(&license_path);
        let signer = TestKeygenSigner::new();
        let state = LicenseState {
            license_key: Some("paid-key".to_string()),
            license_id: Some("license-1".to_string()),
            machine_id: Some("machine-old".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(EXPIRY_2030),
            last_validated_at: Some(BASE_NOW),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
            validation_receipt: Some(signer.receipt(VALID_PAID_ANSWER_BODY, BASE_NOW)),
        };
        assert!(store.save(&state));

        let allowed_reports = Arc::new(AtomicUsize::new(0));
        let allowed_reports_c = Arc::clone(&allowed_reports);
        let cfg = TestHarness::build_config(
            &license_path,
            signer.public_key_hex(),
            Some(TEST_TRIAL_TOKEN.to_string()),
            Some(3),
            30.0,
        );
        let manager = LicenseManager::new(
            cfg,
            MockKeygenTransport::new_offline(),
            Arc::new(|| BASE_NOW),
            Arc::new(|| 0.0),
            Arc::new(move || {
                (!step_fp.load(Ordering::SeqCst).is_multiple_of(2))
                    .then(|| TEST_FINGERPRINT.to_string())
            }),
            Some(Arc::new(move |_, allowed| {
                if allowed {
                    allowed_reports_c.fetch_add(1, Ordering::SeqCst);
                }
            })),
            Some(Arc::new(move |_| {
                step_sleep.fetch_add(1, Ordering::SeqCst);
            })),
        );

        for outage in 1..=2 {
            assert!(!manager.ensure_valid_license().await, "outage {outage}");
            manager.wait_for_pending_retry().await;
            assert!(manager.is_service_allowed().await, "outage {outage}");
            assert_eq!(allowed_reports.load(Ordering::SeqCst), outage);
            step.fetch_add(1, Ordering::SeqCst);
        }
        manager.shutdown();
    }
}

// ============================================================================
// Theme 10: Hardware identity unavailability, 1.x upgrade & block reasons
// ============================================================================

#[tokio::test]
async fn stored_machine_fingerprint_is_ignored_and_omitted_on_save() {
    let h = TestHarness::new(HarnessOptions::default());
    std::fs::write(
        &h.license_path,
        br#"{"status":"unknown","machineFingerprint":"forged","machineFingerprintVersion":1}"#,
    )
    .unwrap();

    let signer = Arc::clone(&h.signer);
    let sent_keys = Arc::new(Mutex::new(Vec::<String>::new()));
    let sent_keys_c = Arc::clone(&sent_keys);
    h.transport.set_sync_handler(move |req| {
        if let Some(key) =
            request_json(&req).and_then(|v| v["meta"]["key"].as_str().map(str::to_string))
        {
            sent_keys_c.lock().unwrap().push(key);
        }
        Ok(signer.sign_response(&req, 200, LIVE_TRIAL_LOOKUP_BODY, BASE_NOW))
    });

    assert!(h.manager.ensure_valid_license().await);
    assert_eq!(
        *sent_keys.lock().unwrap(),
        vec![TEST_FINGERPRINT.to_string()]
    );
    let raw: Value = serde_json::from_slice(&std::fs::read(&h.license_path).unwrap()).unwrap();
    assert!(raw.get("machineFingerprint").is_none());
    assert!(raw.get("machineFingerprintVersion").is_none());
}

#[tokio::test]
async fn missing_fingerprint_denies_fresh_install_grace_and_pending_reactivation() {
    // 1. Fresh install with fp=None sends 0 requests, persists nothing, reports reason.
    {
        let h = TestHarness::new(HarnessOptions {
            fingerprint: None,
            ..Default::default()
        });
        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 0);
        assert!(!h.license_path.exists());
        let info = h.manager.get_license_info().await;
        assert_eq!(
            info.block_reason,
            fail_closed::block_reason_message(None, true, false, false, true, false)
        );
    }

    // 2. Paid & trial in offline grace with fp=None send 0 requests, preserve receipt, and recover once readable.
    for is_paid in [true, false] {
        let h = TestHarness::new(HarnessOptions {
            fingerprint: None,
            ..Default::default()
        });
        let initial = if is_paid {
            h.paid_state(BASE_NOW)
        } else {
            h.active_trial_state(BASE_NOW)
        };
        assert!(h.store.save(&initial));

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 0);
        let info = h.manager.get_license_info().await;
        assert_eq!(
            info.block_reason,
            fail_closed::block_reason_message(None, true, true, false, true, false)
        );
        let saved = h.saved_state();
        assert_eq!(saved.status, initial.status);
        assert_eq!(saved.validation_receipt, initial.validation_receipt);

        // Hardware readable again: runs offline on the preserved receipt.
        h.fingerprint.set(Some(TEST_FINGERPRINT));
        assert!(h.manager.ensure_valid_license().await);
    }

    // 3. Pending reactivation with fp=None sends 0 requests and stays blocked.
    {
        let h = TestHarness::new(HarnessOptions {
            fingerprint: None,
            ..Default::default()
        });
        let mut pending = h.paid_state(BASE_NOW);
        pending.machine_reactivation_pending = Some(true);
        assert!(h.store.save(&pending));

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.transport.request_count(), 0);
    }
}

#[tokio::test]
async fn version_one_trial_and_paid_json_upgrade_keeps_identity_without_recreating() {
    let expected_v1_fp =
        sha256_lower_hex(b"8F2C1A9E-0B3D-5E7F-9A1B-2C3D4E5F6A7B|C02XG0FDJGH5|MacBookPro16,1");
    let computed_v1_fp = fingerprint::fingerprint(&HardwareIdentityReading {
        platform_uuid: "8F2C1A9E-0B3D-5E7F-9A1B-2C3D4E5F6A7B".to_string(),
        serial: Serial::Present("C02XG0FDJGH5".to_string()),
        model_identifier: "MacBookPro16,1".to_string(),
    })
    .expect("compute v1 fingerprint");
    assert_eq!(computed_v1_fp, expected_v1_fp);

    // 1. 1.x trial JSON upgrades and keeps trial-1 with 0 creates.
    {
        let h = TestHarness::new(HarnessOptions {
            fingerprint: Some(computed_v1_fp.clone()),
            ..Default::default()
        });
        std::fs::write(
            &h.license_path,
            br#"{
              "expiresAt" : 915148800,
              "lastValidatedAt" : 782000000,
              "licenseId" : "trial-1",
              "status" : "trial"
            }"#,
        )
        .unwrap();

        let signer = Arc::clone(&h.signer);
        let v1_fp = expected_v1_fp.clone();
        let creates = Arc::new(AtomicUsize::new(0));
        let creates_c = Arc::clone(&creates);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                creates_c.fetch_add(1, Ordering::SeqCst);
            }
            let body = format!(
                r#"{{"meta":{{"valid":false,"code":"NO_MACHINES"}},"data":{{"id":"trial-1","relationships":{{"policy":{{"data":{{"type":"policies","id":"{TRIAL_POLICY_ID}"}}}}}},"attributes":{{"key":"{v1_fp}","expiry":"2030-01-01T00:00:00Z"}}}}}}"#
            );
            Ok(signer.sign_response(&req, 200, &body, BASE_NOW))
        });

        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(creates.load(Ordering::SeqCst), 0);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Trial);
        assert_eq!(saved.license_id.as_deref(), Some("trial-1"));
    }

    // 2. 1.x paid JSON upgrades and validates its existing seat without posting /machines.
    {
        let h = TestHarness::new(HarnessOptions {
            fingerprint: Some(computed_v1_fp.clone()),
            ..Default::default()
        });
        std::fs::write(
            &h.license_path,
            br#"{
              "expiresAt" : 915148800,
              "lastValidatedAt" : 782000000,
              "licenseId" : "license-1",
              "licenseKey" : "paid-key",
              "machineId" : "machine-1",
              "status" : "valid"
            }"#,
        )
        .unwrap();

        let signer = Arc::clone(&h.signer);
        let machine_requests = Arc::new(AtomicUsize::new(0));
        let machine_requests_c = Arc::clone(&machine_requests);
        let sent_fps = Arc::new(Mutex::new(Vec::<String>::new()));
        let sent_fps_c = Arc::clone(&sent_fps);
        h.transport.set_sync_handler(move |req| {
            if url_path(&req.url).ends_with("/machines") {
                machine_requests_c.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(fp) = request_json(&req)
                .and_then(|v| v["meta"]["scope"]["fingerprint"].as_str().map(str::to_string))
            {
                sent_fps_c.lock().unwrap().push(fp);
            }
            Ok(signer.sign_response(
                &req,
                200,
                r#"{"meta":{"valid":true},"data":{"id":"license-1","attributes":{"key":"paid-key","expiry":"2030-01-01T00:00:00Z"}}}"#,
                BASE_NOW,
            ))
        });

        assert!(h.manager.ensure_valid_license().await);
        assert_eq!(machine_requests.load(Ordering::SeqCst), 0);
        assert_eq!(*sent_fps.lock().unwrap(), vec![expected_v1_fp]);
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Valid);
        assert_eq!(saved.machine_id.as_deref(), Some("machine-1"));
    }
}

#[tokio::test]
async fn block_reasons_for_unanswered_ended_trial_corrupt_and_removed_file() {
    let unanswered_msg =
        fail_closed::block_reason_message(None, true, true, false, false, true).expect("msg");

    // 1. Unanswered check on paid without receipt & fresh install reports checkUnanswered.
    for has_paid_file in [true, false] {
        let h = TestHarness::new(HarnessOptions::default());
        if has_paid_file {
            let mut state = h.paid_state(BASE_NOW);
            state.validation_receipt = None;
            assert!(h.store.save(&state));
        }

        let before = h.manager.get_license_info().await;
        let allowed = h.manager.ensure_valid_license().await;
        let after = h.manager.get_license_info().await;

        assert_eq!(before.block_reason, None);
        assert!(!allowed);
        assert_eq!(after.block_reason.as_deref(), Some(unanswered_msg.as_str()));
    }

    // 2. Unanswered check of an ended trial gives no connection advice.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState {
                license_id: Some("trial-1".to_string()),
                status: LicenseStatus::TrialExpired,
                ..LicenseState::default()
            }),
            ..Default::default()
        });

        assert!(!h.manager.ensure_valid_license().await);
        assert_eq!(h.manager.get_license_info().await.block_reason, None);
    }

    // 3. Corrupt license.json reports stateLoadFailed, and removing it switches to licenseFileExists=false.
    {
        let h = TestHarness::new(HarnessOptions::default());
        std::fs::write(&h.license_path, b"{ not json").unwrap();

        let corrupt_info = h.manager.get_license_info().await;
        assert!(!corrupt_info.is_service_allowed);
        assert_eq!(
            corrupt_info.block_reason,
            fail_closed::block_reason_message(
                Some(LicenseFailClosedReason::StateLoadFailed),
                true,
                true,
                false,
                false,
                false,
            )
        );

        std::fs::remove_file(&h.license_path).unwrap();
        let removed_info = h.manager.get_license_info().await;
        assert_eq!(
            removed_info.block_reason,
            fail_closed::block_reason_message(
                Some(LicenseFailClosedReason::StateLoadFailed),
                true,
                false,
                false,
                false,
                false,
            )
        );
    }
}

// ============================================================================
// Theme 11: Rejected activation keys & periodic validation timer
// ============================================================================

#[tokio::test]
async fn rejected_candidate_keys_leave_trial_paid_and_trial_expired_untouched() {
    let cases = [
        (
            "active trial + EXPIRED candidate",
            LicenseStatus::Trial,
            r#"{"meta":{"valid":false,"code":"EXPIRED"},"data":{"id":"license-2","attributes":{"expiry":"2020-01-01T00:00:00Z"}}}"#,
            "License has expired",
        ),
        (
            "valid paid + SUSPENDED candidate",
            LicenseStatus::Valid,
            r#"{"meta":{"valid":false,"code":"SUSPENDED"},"data":{"id":"license-2"}}"#,
            "License has been suspended",
        ),
        (
            "trialExpired + EXPIRED candidate",
            LicenseStatus::TrialExpired,
            r#"{"meta":{"valid":false,"code":"EXPIRED"},"data":{"id":"license-2"}}"#,
            "License has expired",
        ),
    ];

    for (label, initial_kind, validation_body, expected_message) in cases {
        let h = TestHarness::new(HarnessOptions::default());
        let initial_state = match initial_kind {
            LicenseStatus::Trial => h.active_trial_state(BASE_NOW),
            LicenseStatus::Valid => h.paid_state(BASE_NOW),
            LicenseStatus::TrialExpired => LicenseState {
                license_id: Some("trial-1".to_string()),
                status: LicenseStatus::TrialExpired,
                ..LicenseState::default()
            },
            _ => unreachable!(),
        };
        assert!(h.store.save(&initial_state));
        h.manager.initialize().await;

        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            assert!(url_path(&req.url).ends_with("/licenses/actions/validate-key"));
            Ok(signer.sign_response(&req, 200, validation_body, BASE_NOW))
        });

        let result = h.manager.activate_license("rejected-key").await;
        assert_eq!(
            result,
            LicenseActivationResult::Error(expected_message.to_string()),
            "{label}"
        );
        let saved = h.saved_state();
        assert_eq!(saved.license_key, initial_state.license_key, "{label}");
        assert_eq!(saved.license_id, initial_state.license_id, "{label}");
        assert_eq!(saved.machine_id, initial_state.machine_id, "{label}");
        assert_eq!(saved.status, initial_state.status, "{label}");
        assert_eq!(
            saved.last_validated_at, initial_state.last_validated_at,
            "{label}"
        );
        assert!(!h.store.admission_journal_path().exists(), "{label}");
    }
}

#[tokio::test]
async fn reentering_installed_paid_key_when_suspended_or_expired_applies_verdict() {
    // 1. SUSPENDED installed key revokes license, notifies, and disarms journal.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(&req, 200, SUSPENDED_PAID_VALIDATION_BODY, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert_eq!(
            result,
            LicenseActivationResult::Error("License has been suspended".to_string())
        );
        assert!(h
            .callbacks
            .events()
            .contains(&(LicenseStatus::Invalid, false)));
        let saved = h.saved_state();
        assert_eq!(saved.status, LicenseStatus::Invalid);
        assert_eq!(saved.license_key.as_deref(), Some("paid-key"));
        assert!(!h.manager.is_service_allowed().await);
        assert!(!h.store.admission_journal_path().exists());
    }

    // 2. EXPIRED installed key expires license and disarms journal.
    {
        let h = TestHarness::with_paid_state(BASE_NOW);
        h.manager.initialize().await;
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            Ok(signer.sign_response(&req, 200, EXPIRED_PAID_VALIDATION_BODY, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert_eq!(
            result,
            LicenseActivationResult::Error("License has expired".to_string())
        );
        assert_eq!(h.saved_state().status, LicenseStatus::Expired);
        assert!(!h.store.admission_journal_path().exists());
    }
}

#[tokio::test]
async fn validation_timer_respects_services_running_and_grace_deadline() {
    // 1. Fresh trial created with services stopped schedules no validation.
    {
        let h = TestHarness::new(HarnessOptions {
            initial_state: Some(LicenseState::default()),
            ..Default::default()
        });
        let signer = Arc::clone(&h.signer);
        h.transport
            .set_sync_handler(move |req| Ok(signer.trial_creation_response(&req, BASE_NOW)));

        let info = h.manager.validate_license().await;
        assert_eq!(info.status, LicenseStatus::Trial);
        assert!(info.is_service_allowed);
        assert!(!h.manager.is_validation_scheduled());
    }

    // 2. Paid activation with services stopped schedules no validation.
    {
        let h = TestHarness::new(HarnessOptions::default());
        let signer = Arc::clone(&h.signer);
        h.transport.set_sync_handler(move |req| {
            if is_trial_lookup(&req) {
                return Ok(signer.sign_response(&req, 200, NO_MACHINE_VALIDATION_BODY, BASE_NOW));
            }
            Ok(signer.sign_response(&req, 201, r#"{"data":{"id":"machine-1"}}"#, BASE_NOW))
        });

        let result = h.manager.activate_license("paid-key").await;
        assert!(matches!(result, LicenseActivationResult::Success(_)));
        assert_eq!(h.saved_state().status, LicenseStatus::Valid);
        assert!(!h.manager.is_validation_scheduled());
    }

    // 3. Rapid start-then-stop leaves no validation scheduled.
    {
        let h = TestHarness::with_trial_state(BASE_NOW);
        h.manager.set_services_running(true);
        h.manager.set_services_running(false);
        assert!(!h.manager.is_validation_scheduled());
    }

    // 4. Starting services after offline grace validation arms timer for grace deadline (not 2h).
    {
        let grace_ends_soon = BASE_NOW - GRACE_PERIOD_SECS + 1.0;
        let h = TestHarness::with_paid_state(grace_ends_soon);
        let timer_fired = Arc::new(Notify::new());
        let timer_fired_c = Arc::clone(&timer_fired);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        h.transport.set_sync_handler(move |_| {
            if calls_c.fetch_add(1, Ordering::SeqCst) >= 1 {
                timer_fired_c.notify_one();
            }
            Err("not connected to internet".to_string())
        });

        assert!(h.manager.ensure_valid_license().await);
        let requests_before = h.transport.request_count();
        h.manager.set_services_running(true);

        tokio::time::timeout(Duration::from_secs(5), timer_fired.notified())
            .await
            .expect("grace deadline must fire validation well before 2h interval");
        h.manager.set_services_running(false);
        assert!(h.transport.request_count() > requests_before);
    }
}

// ============================================================================
// Theme 12: Request budget & local work invariant
// ============================================================================

#[tokio::test]
async fn no_license_operation_exceeds_request_or_hardware_read_budget() {
    let req_budget = budget::MAX_REQUESTS_PER_OPERATION;
    let read_budget = budget::MAX_REQUESTS_PER_OPERATION + 1;

    // Trial chains: new trial, key-taken trial, stored-trial-gone.
    for (has_active_trial, key_taken, label) in [
        (false, false, "new trial"),
        (false, true, "key-taken trial"),
        (true, false, "stored-trial-gone"),
    ] {
        let h = if has_active_trial {
            TestHarness::with_trial_state(BASE_NOW)
        } else {
            TestHarness::new(HarnessOptions::default())
        };
        let signer = Arc::clone(&h.signer);
        let created = Arc::new(AtomicUsize::new(0));
        let created_c = Arc::clone(&created);
        h.transport.set_sync_handler(move |req| {
            if is_trial_create(&req) {
                created_c.fetch_add(1, Ordering::SeqCst);
                return if key_taken {
                    Ok(signer.sign_response(&req, 422, KEY_TAKEN_BODY, BASE_NOW))
                } else {
                    Ok(signer.trial_creation_response(&req, BASE_NOW))
                };
            }
            let body = if created_c.load(Ordering::SeqCst) == 0 {
                UNKNOWN_TRIAL_LOOKUP_BODY
            } else {
                LIVE_TRIAL_LOOKUP_BODY
            };
            Ok(signer.sign_response(&req, 200, body, BASE_NOW))
        });

        assert!(h.manager.ensure_valid_license().await, "{label}");
        assert!(
            h.transport.request_count() <= req_budget,
            "{label}: {} requests > {req_budget}",
            h.transport.request_count()
        );
        assert!(
            h.fingerprint.read_count() <= read_budget,
            "{label}: {} reads > {read_budget}",
            h.fingerprint.read_count()
        );
    }

    // Paid chains: paid activation existing seat, paid reactivation existing seat.
    for reactivation in [false, true] {
        let label = if reactivation {
            "paid reactivation existing seat"
        } else {
            "paid activation existing seat"
        };
        let h = if reactivation {
            TestHarness::with_paid_state(BASE_NOW)
        } else {
            TestHarness::new(HarnessOptions::default())
        };
        let signer = Arc::clone(&h.signer);
        let activated = Arc::new(AtomicUsize::new(0));
        let activated_c = Arc::clone(&activated);
        h.transport
            .set_sync_handler(move |req| match (req.method.as_str(), url_path(&req.url)) {
                ("POST", p) if p.ends_with("/machines") => {
                    activated_c.fetch_add(1, Ordering::SeqCst);
                    Ok(signer.sign_response(&req, 422, FINGERPRINT_TAKEN_BODY, BASE_NOW))
                }
                ("GET", p) if p.ends_with("/machines") => Ok(signer.sign_response(
                    &req,
                    200,
                    r#"{"data":[{"id":"machine-1"}]}"#,
                    BASE_NOW,
                )),
                _ => {
                    let body = if activated_c.load(Ordering::SeqCst) == 0 {
                        NO_MACHINE_VALIDATION_BODY
                    } else {
                        VALID_PAID_VALIDATION_BODY
                    };
                    Ok(signer.sign_response(&req, 200, body, BASE_NOW))
                }
            });

        if reactivation {
            assert!(h.manager.ensure_valid_license().await, "{label}");
        } else {
            assert_eq!(
                h.manager.activate_license("paid-key").await,
                LicenseActivationResult::AlreadyActivated,
                "{label}"
            );
        }

        assert!(
            h.transport.request_count() <= req_budget,
            "{label}: {} requests > {req_budget}",
            h.transport.request_count()
        );
        assert!(
            h.fingerprint.read_count() <= read_budget,
            "{label}: {} reads > {read_budget}",
            h.fingerprint.read_count()
        );
        assert!(!h.transport.recorded_requests().is_empty());
    }
}

#[test]
fn local_work_covers_slowest_hardware_reads() {
    let slowest_read = ((fingerprint::SERIAL_ABSENCE_SAMPLES - 1) as f64)
        * fingerprint::SERIAL_ABSENCE_SAMPLE_INTERVAL_SECS;
    assert!(
        budget::LOCAL_WORK_SECS > ((budget::MAX_REQUESTS_PER_OPERATION + 1) as f64) * slowest_read,
        "LOCAL_WORK_SECS ({}) must exceed (MAX_REQUESTS_PER_OPERATION + 1) * slowest_read",
        budget::LOCAL_WORK_SECS
    );
}
