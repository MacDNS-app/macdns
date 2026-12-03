// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Real loopback TCP HTTP/1.1 + Ed25519 end-to-end acceptance tests for
//! `macdns-license`, porting `Fatia20LicenseAcceptanceTests.swift`.
//!
//! Exercises `LicenseManager` wired to `ReqwestKeygenTransport` over real
//! loopback TCP sockets with deterministic `ring::signature::Ed25519KeyPair`
//! signing, isolated temporary directories, and `abi::eval_json_bytes` App
//! fallback interoperability.

#[path = "support/reqwest_transport.rs"]
mod reqwest_transport;

use macdns_config::base64;
use macdns_license::abi;
use macdns_license::budget;
use macdns_license::manager::{LicenseActivationResult, LicenseEngineConfig, LicenseManager};
use macdns_license::models::{
    LicenseAdmissionJournalEntry, LicenseFailClosedReason, LicenseFailClosedState, LicenseInfo,
    LicenseState, LicenseStatus,
};
use macdns_license::store::LicenseStateFileStore;
use macdns_license::verifier;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use reqwest_transport::ReqwestKeygenTransport;

const TEST_TRIAL_TOKEN: &str = "test-trial-token";
const DEFAULT_FINGERPRINT: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const T0: f64 = 1_800_000_000.0;
const EXPIRY_2030_ISO: &str = "2030-01-01T00:00:00Z";
const EXPIRY_2030_UNIX: f64 = 1_893_456_000.0;

// MARK: - Loopback HTTP/1.1 Test Server & Ed25519 Signer

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

enum ServerAction {
    Reply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        delay: Option<Duration>,
    },
    ResetConnection,
}

type RequestHandler = Arc<dyn Fn(&RecordedRequest) -> ServerAction + Send + Sync>;

struct LoopbackServer {
    port: u16,
    handler: Arc<Mutex<RequestHandler>>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    accept_task: JoinHandle<()>,
}

impl LoopbackServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> ServerAction + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback HTTP listener");
        let port = listener.local_addr().expect("local addr").port();
        let handler_slot: Arc<Mutex<RequestHandler>> = Arc::new(Mutex::new(Arc::new(handler)));
        let recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));

        let accept_handler = Arc::clone(&handler_slot);
        let accept_recorded = Arc::clone(&recorded);
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = Arc::clone(&accept_handler);
                let r = Arc::clone(&accept_recorded);
                tokio::spawn(async move {
                    handle_connection(stream, h, r).await;
                });
            }
        });

        Self {
            port,
            handler: handler_slot,
            recorded,
            accept_task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn set_handler<F>(&self, handler: F)
    where
        F: Fn(&RecordedRequest) -> ServerAction + Send + Sync + 'static,
    {
        *self.handler.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(handler);
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn reset_recorded_requests(&self) {
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    handler_slot: Arc<Mutex<RequestHandler>>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) {
    let Some(request) = read_http_request(&mut stream).await else {
        return;
    };
    recorded
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(request.clone());

    let handler = Arc::clone(&handler_slot.lock().unwrap_or_else(|p| p.into_inner()));
    let action = handler(&request);

    match action {
        ServerAction::ResetConnection => {
            // Drop the socket without writing a response to simulate connection reset / offline.
        }
        ServerAction::Reply {
            status,
            headers,
            body,
            delay,
        } => {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            let mut raw = format!("HTTP/1.1 {status} {}\r\n", status_reason(status)).into_bytes();
            for (name, value) in headers {
                raw.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
            }
            raw.extend_from_slice(
                format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            raw.extend_from_slice(&body);
            let _ = stream.write_all(&raw).await;
            let _ = stream.shutdown().await;
        }
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 1024 * 1024 {
            return None;
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Some(RecordedRequest {
        method,
        path,
        headers,
        body,
    })
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

struct LoopbackSigner {
    account_id: String,
    expected_host: String,
    key_pair: Ed25519KeyPair,
    public_key_hex: String,
}

impl LoopbackSigner {
    fn from_seed(seed: [u8; 32]) -> Arc<Self> {
        let key_pair =
            Ed25519KeyPair::from_seed_unchecked(&seed).expect("deterministic ed25519 keypair");
        let public_key_hex: String = key_pair
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Arc::new(Self {
            account_id: verifier::ACCOUNT_ID.to_string(),
            expected_host: verifier::EXPECTED_HOST.to_string(),
            key_pair,
            public_key_hex,
        })
    }

    fn sign_reply(
        &self,
        method: &str,
        path: &str,
        date_epoch_secs: f64,
        body: Vec<u8>,
        status: u16,
    ) -> ServerAction {
        let headers = self.signed_headers(method, path, date_epoch_secs, &body);
        ServerAction::Reply {
            status,
            headers,
            body,
            delay: None,
        }
    }

    fn sign_delayed_reply(
        &self,
        method: &str,
        path: &str,
        date_epoch_secs: f64,
        body: Vec<u8>,
        status: u16,
        delay: Duration,
    ) -> ServerAction {
        let headers = self.signed_headers(method, path, date_epoch_secs, &body);
        ServerAction::Reply {
            status,
            headers,
            body,
            delay: Some(delay),
        }
    }

    fn signed_headers(
        &self,
        method: &str,
        path: &str,
        date_epoch_secs: f64,
        body: &[u8],
    ) -> Vec<(String, String)> {
        let date_hdr = http_date(date_epoch_secs);
        let digest_hdr = verifier::compute_digest(body);
        let target = format!("{} {path}", method.to_ascii_lowercase());
        let signing_string = format!(
            "(request-target): {target}\nhost: {}\ndate: {date_hdr}\ndigest: {digest_hdr}",
            self.expected_host
        );
        let sig = self.key_pair.sign(signing_string.as_bytes());
        let sig_b64 = base64::encode(sig.as_ref());
        let sig_hdr = format!(
            "keyid=\"{}\", algorithm=\"ed25519\", signature=\"{sig_b64}\", headers=\"{}\"",
            self.account_id,
            verifier::SIGNED_HEADERS
        );
        vec![
            (
                "Content-Type".to_string(),
                "application/vnd.api+json".to_string(),
            ),
            ("Date".to_string(), date_hdr),
            ("Digest".to_string(), digest_hdr),
            ("Keygen-Signature".to_string(), sig_hdr),
        ]
    }
}

fn http_date(epoch_secs: f64) -> String {
    let secs = epoch_secs.floor() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let dow = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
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

// MARK: - Manager & Payload Helpers

#[allow(clippy::too_many_arguments)]
fn make_manager(
    server: &LoopbackServer,
    license_path: &Path,
    signer: &LoopbackSigner,
    fingerprint: &str,
    wall_now: f64,
    mono_now: f64,
    request_timeout_secs: f64,
) -> LicenseManager {
    let config = LicenseEngineConfig {
        license_path: license_path.to_string_lossy().into_owned(),
        account_id: verifier::ACCOUNT_ID.to_string(),
        trial_policy_id: verifier::TRIAL_POLICY_ID.to_string(),
        product_id: verifier::PRODUCT_ID.to_string(),
        public_key_hex: signer.public_key_hex.clone(),
        expected_host: verifier::EXPECTED_HOST.to_string(),
        base_url_override: Some(server.base_url()),
        request_timeout_secs,
        trial_token: Some(TEST_TRIAL_TOKEN.to_string()),
        retry_base_delay_secs: 0.0,
        retry_multiplier: 1.0,
        retry_max_delay_secs: 0.0,
        retry_max_attempts: Some(0),
        validation_wait_timeout_secs: 10.0,
        machine_name: "Test Mac".to_string(),
        username: "tester".to_string(),
        hostname: "test.local".to_string(),
    };
    let transport = ReqwestKeygenTransport::new(
        Duration::from_secs_f64(request_timeout_secs.max(0.1)),
        config.base_url_override.clone(),
        config.expected_host.clone(),
    )
    .expect("construct ReqwestKeygenTransport");
    let fp = fingerprint.to_string();
    LicenseManager::from_config_with_platform_hooks(
        config,
        Arc::new(move || wall_now),
        Arc::new(move || mono_now),
        Arc::new(move || Some(fp.clone())),
        None,
        None,
        Arc::new(transport),
        None,
    )
}

fn extract_nonce(body: &[u8]) -> i64 {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("meta")?.get("nonce")?.as_i64())
        .unwrap_or(0)
}

fn trial_lookup_not_found_body(nonce: i64) -> Vec<u8> {
    format!(r#"{{"meta":{{"valid":false,"code":"NOT_FOUND","nonce":{nonce}}},"data":null}}"#)
        .into_bytes()
}

fn trial_create_body(license_id: &str, fingerprint: &str, expiry: &str) -> Vec<u8> {
    format!(
        r#"{{"data":{{"id":"{license_id}","relationships":{{"policy":{{"data":{{"type":"policies","id":"{}"}}}}}},"attributes":{{"key":"{fingerprint}","expiry":"{expiry}"}}}}}}"#,
        verifier::TRIAL_POLICY_ID
    )
    .into_bytes()
}

fn trial_lookup_active_body(
    license_id: &str,
    fingerprint: &str,
    expiry: &str,
    nonce: i64,
) -> Vec<u8> {
    format!(
        r#"{{"meta":{{"valid":false,"code":"NO_MACHINES","nonce":{nonce}}},"data":{{"id":"{license_id}","relationships":{{"policy":{{"data":{{"type":"policies","id":"{}"}}}}}},"attributes":{{"key":"{fingerprint}","expiry":"{expiry}"}}}}}}"#,
        verifier::TRIAL_POLICY_ID
    )
    .into_bytes()
}

fn paid_valid_body(
    license_id: &str,
    key: &str,
    fingerprint: &str,
    expiry: &str,
    nonce: i64,
) -> Vec<u8> {
    format!(
        r#"{{"meta":{{"valid":true,"code":"VALID","nonce":{nonce},"scope":{{"fingerprint":"{fingerprint}","product":"{}"}}}},"data":{{"id":"{license_id}","attributes":{{"key":"{key}","expiry":"{expiry}"}}}}}}"#,
        verifier::PRODUCT_ID
    )
    .into_bytes()
}

fn paid_no_machine_body(
    license_id: &str,
    key: &str,
    fingerprint: &str,
    expiry: &str,
    nonce: i64,
) -> Vec<u8> {
    format!(
        r#"{{"meta":{{"valid":false,"code":"NO_MACHINE","nonce":{nonce},"scope":{{"fingerprint":"{fingerprint}","product":"{}"}}}},"data":{{"id":"{license_id}","attributes":{{"key":"{key}","expiry":"{expiry}"}}}}}}"#,
        verifier::PRODUCT_ID
    )
    .into_bytes()
}

fn read_saved_state(path: &Path) -> LicenseState {
    let bytes = std::fs::read(path).expect("read license.json");
    serde_json::from_slice(&bytes).expect("decode LicenseState")
}

fn posix_permissions(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("stat file")
        .permissions()
        .mode()
        & 0o777
}

fn copy_license_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create target dir");
    for entry in std::fs::read_dir(src).expect("read seed dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            let name = entry.file_name();
            if name.to_string_lossy().ends_with(".lock") {
                continue;
            }
            std::fs::copy(&path, dst.join(name)).expect("copy seeded license file");
        }
    }
}

struct AbiFallbackResult {
    info: Option<LicenseInfo>,
    failure_description: Option<String>,
}

fn eval_app_fallback_abi(path: &Path, now_epoch_secs: f64) -> AbiFallbackResult {
    let req = json!({
        "op": "app_fallback_load_path",
        "path": path.to_string_lossy(),
        "now_epoch_secs": now_epoch_secs,
    })
    .to_string();
    let raw = abi::eval_json_bytes(Some(req.as_bytes()));
    let envelope: Value = serde_json::from_str(&raw).expect("parse ABI envelope");
    assert_eq!(envelope["ok"], Value::Bool(true), "ABI call failed: {raw}");
    let data = &envelope["data"];
    let has_info = data["has_info"].as_bool().expect("has_info bool");
    let info = if has_info {
        let b64 = data["info_json_b64"].as_str().expect("info_json_b64 str");
        let bytes = base64::decode(b64).expect("decode info_json_b64");
        Some(serde_json::from_slice::<LicenseInfo>(&bytes).expect("decode LicenseInfo"))
    } else {
        assert!(data["info_json_b64"].is_null());
        None
    };
    let failure_description = data["failure_description"].as_str().map(str::to_owned);
    AbiFallbackResult {
        info,
        failure_description,
    }
}

// MARK: - 1. Fresh Install Trial Creation

#[tokio::test]
async fn fresh_install_trial_creation_end_to_end() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);
    let signer = LoopbackSigner::from_seed([0x11; 32]);
    let trial_created = Arc::new(AtomicBool::new(false));
    let saw_trial_auth_header = Arc::new(AtomicBool::new(false));
    let saw_expected_host = Arc::new(AtomicBool::new(false));

    let signer_h = Arc::clone(&signer);
    let created_h = Arc::clone(&trial_created);
    let auth_h = Arc::clone(&saw_trial_auth_header);
    let host_h = Arc::clone(&saw_expected_host);

    let server = LoopbackServer::start(move |request| {
        if request.header("host") == Some(verifier::EXPECTED_HOST) {
            host_h.store(true, Ordering::Release);
        }
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = if created_h.load(Ordering::Acquire) {
                trial_lookup_active_body("trial-1", DEFAULT_FINGERPRINT, EXPIRY_2030_ISO, nonce)
            } else {
                trial_lookup_not_found_body(nonce)
            };
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/licenses") {
            if request.header("authorization") == Some(&format!("Bearer {TEST_TRIAL_TOKEN}")) {
                auth_h.store(true, Ordering::Release);
            }
            created_h.store(true, Ordering::Release);
            let body = trial_create_body("trial-1", DEFAULT_FINGERPRINT, EXPIRY_2030_ISO);
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 201);
        }
        ServerAction::ResetConnection
    })
    .await;

    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );

    let allowed = manager.ensure_valid_license().await;
    let info = manager.get_license_info().await;

    assert!(allowed);
    assert!(saw_trial_auth_header.load(Ordering::Acquire));
    assert!(saw_expected_host.load(Ordering::Acquire));
    assert_eq!(info.status, LicenseStatus::Trial);
    assert!(info.is_service_allowed);
    assert!(
        server.recorded_requests().len() <= budget::MAX_REQUESTS_PER_OPERATION,
        "fresh-install trial flow exceeded request budget"
    );

    assert!(license_path.exists());
    assert!(store.trusted_time_path().exists());
    assert!(!store.fail_closed_path().exists());
    assert!(!store.admission_journal_path().exists());
    assert_eq!(posix_permissions(&license_path), 0o600);
    assert_eq!(posix_permissions(&store.trusted_time_path()), 0o600);

    let fallback = eval_app_fallback_abi(&license_path, T0);
    assert_eq!(
        fallback.info.as_ref().map(|i| i.status),
        Some(LicenseStatus::Trial)
    );
    assert_eq!(
        fallback.info.as_ref().map(|i| i.is_service_allowed),
        Some(true)
    );
    assert!(fallback.failure_description.is_none());

    manager.shutdown();
}

// MARK: - 2. Fresh Install Offline Fails Closed and Recovers

#[tokio::test]
async fn fresh_install_offline_fails_closed_and_recovers_on_signed_trial() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);
    let signer = LoopbackSigner::from_seed([0x12; 32]);

    let server = LoopbackServer::start(|_| ServerAction::ResetConnection).await;
    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );

    let offline_allowed = manager.ensure_valid_license().await;
    let offline_service_allowed = manager.is_service_allowed().await;
    let offline_info = manager.get_license_info().await;

    assert!(!offline_allowed);
    assert!(!offline_service_allowed);
    assert!(!manager.cached_service_allowed());
    assert_eq!(offline_info.status, LicenseStatus::Unknown);
    assert!(!offline_info.is_service_allowed);
    assert!(
        !license_path.exists(),
        "Offline fresh install must not persist unverified state or grant fake grace"
    );

    // Bring loopback Keygen server online with a signed trial flow.
    let trial_created = Arc::new(AtomicBool::new(false));
    let signer_h = Arc::clone(&signer);
    let created_h = Arc::clone(&trial_created);
    server.set_handler(move |request| {
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = if created_h.load(Ordering::Acquire) {
                trial_lookup_active_body(
                    "trial-recovered",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                )
            } else {
                trial_lookup_not_found_body(nonce)
            };
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/licenses") {
            created_h.store(true, Ordering::Release);
            let body = trial_create_body("trial-recovered", DEFAULT_FINGERPRINT, EXPIRY_2030_ISO);
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 201);
        }
        ServerAction::ResetConnection
    });

    let recovered_allowed = manager.ensure_valid_license().await;
    let recovered_info = manager.get_license_info().await;

    assert!(recovered_allowed);
    assert_eq!(recovered_info.status, LicenseStatus::Trial);
    assert!(recovered_info.is_service_allowed);
    assert!(license_path.exists());
    assert!(store.trusted_time_path().exists());

    manager.shutdown();
}

// MARK: - 3. Paid Activation & MACHINE_LIMIT_EXCEEDED Stale-Machine Reactivation

#[tokio::test]
async fn paid_activation_and_machine_limit_stale_machine_reactivation_within_budget() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let signer = LoopbackSigner::from_seed([0x13; 32]);

    // Phase 1: Paid activation (NO_MACHINE -> POST /machines 201 -> validate-key VALID).
    let activated = Arc::new(AtomicBool::new(false));
    let signer_p1 = Arc::clone(&signer);
    let activated_p1 = Arc::clone(&activated);
    let server = LoopbackServer::start(move |request| {
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = if activated_p1.load(Ordering::Acquire) {
                paid_valid_body(
                    "lic-paid-1",
                    "PAID-KEY-001",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                )
            } else {
                paid_no_machine_body(
                    "lic-paid-1",
                    "PAID-KEY-001",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                )
            };
            return signer_p1.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/machines") {
            activated_p1.store(true, Ordering::Release);
            let body = format!(
                r#"{{"data":{{"id":"machine-paid-1","attributes":{{"fingerprint":"{DEFAULT_FINGERPRINT}"}},"relationships":{{"license":{{"data":{{"type":"licenses","id":"lic-paid-1"}}}}}}}}}}"#
            )
            .into_bytes();
            return signer_p1.sign_reply(&request.method, &request.path, T0, body, 201);
        }
        ServerAction::ResetConnection
    })
    .await;

    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );

    let activation_result = manager.activate_license("PAID-KEY-001").await;
    assert!(
        matches!(activation_result, LicenseActivationResult::Success(_)),
        "Expected paid activation success, got {activation_result:?}"
    );
    assert!(server.recorded_requests().len() <= budget::MAX_REQUESTS_PER_OPERATION);

    let saved_after_activation = read_saved_state(&license_path);
    assert_eq!(saved_after_activation.status, LicenseStatus::Valid);
    assert_eq!(
        saved_after_activation.license_key.as_deref(),
        Some("PAID-KEY-001")
    );
    assert_eq!(
        saved_after_activation.machine_id.as_deref(),
        Some("machine-paid-1")
    );
    assert!(saved_after_activation.validation_receipt.is_some());

    // Phase 2: MACHINE_LIMIT_EXCEEDED during validation reactivation blocks service.
    server.reset_recorded_requests();
    let signer_p2 = Arc::clone(&signer);
    server.set_handler(move |request| {
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = paid_no_machine_body(
                "lic-paid-1",
                "PAID-KEY-001",
                DEFAULT_FINGERPRINT,
                EXPIRY_2030_ISO,
                nonce,
            );
            return signer_p2.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/machines") {
            let body = br#"{"errors":[{"title":"Unprocessable resource","detail":"machine count has exceeded maximum allowed for license (2)","code":"MACHINE_LIMIT_EXCEEDED","source":{"pointer":"/data"}}]}"#.to_vec();
            return signer_p2.sign_reply(&request.method, &request.path, T0, body, 422);
        }
        ServerAction::ResetConnection
    });

    let blocked_at_limit = manager.ensure_valid_license().await;
    assert!(!blocked_at_limit);
    assert!(server.recorded_requests().len() <= budget::MAX_REQUESTS_PER_OPERATION);
    let saved_at_limit = read_saved_state(&license_path);
    assert_eq!(saved_at_limit.status, LicenseStatus::Invalid);
    assert!(saved_at_limit.machine_id.is_none());
    assert_eq!(saved_at_limit.machine_reactivation_pending, Some(true));

    // Phase 3: Stale-machine reactivation via FINGERPRINT_TAKEN -> GET /machines -> validate-key.
    server.reset_recorded_requests();
    let seat_reclaimed = Arc::new(AtomicBool::new(false));
    let signer_p3 = Arc::clone(&signer);
    let reclaimed_p3 = Arc::clone(&seat_reclaimed);
    server.set_handler(move |request| {
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = if reclaimed_p3.load(Ordering::Acquire) {
                paid_valid_body(
                    "lic-paid-1",
                    "PAID-KEY-001",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                )
            } else {
                paid_no_machine_body(
                    "lic-paid-1",
                    "PAID-KEY-001",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                )
            };
            return signer_p3.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/machines") {
            let body = br#"{"errors":[{"title":"Unprocessable resource","detail":"has already been taken","code":"FINGERPRINT_TAKEN","source":{"pointer":"/data/attributes/fingerprint"}}]}"#.to_vec();
            return signer_p3.sign_reply(&request.method, &request.path, T0, body, 422);
        }
        if request.method == "GET" && request.path.contains("/machines?") {
            reclaimed_p3.store(true, Ordering::Release);
            let body = br#"{"data":[{"id":"machine-reclaimed"}]}"#.to_vec();
            return signer_p3.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        ServerAction::ResetConnection
    });

    let reactivated = manager.ensure_valid_license().await;
    assert!(reactivated);
    assert_eq!(
        server.recorded_requests().len(),
        budget::MAX_REQUESTS_PER_OPERATION
    );
    let saved_after_reactivation = read_saved_state(&license_path);
    assert_eq!(saved_after_reactivation.status, LicenseStatus::Valid);
    assert_eq!(
        saved_after_reactivation.machine_id.as_deref(),
        Some("machine-reclaimed")
    );
    assert_eq!(
        saved_after_reactivation.machine_reactivation_pending,
        Some(false)
    );
    assert!(saved_after_reactivation.validation_receipt.is_some());

    manager.shutdown();
}

// MARK: - 4. 72h Offline Grace Strictly from Verified Receipt Across Restart

#[tokio::test]
async fn offline_grace_enforced_strictly_from_verified_receipt_across_restart() {
    let root = TempDir::new().expect("temp root");
    let seed_dir = root.path().join("seed");
    std::fs::create_dir_all(&seed_dir).expect("create seed dir");
    let seed_license_path = seed_dir.join("license.json");
    let signer = LoopbackSigner::from_seed([0x14; 32]);

    let signer_h = Arc::clone(&signer);
    let server = LoopbackServer::start(move |request| {
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = paid_valid_body(
                "lic-grace-1",
                "GRACE-KEY-001",
                DEFAULT_FINGERPRINT,
                EXPIRY_2030_ISO,
                nonce,
            );
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/machines") {
            let body = format!(
                r#"{{"data":{{"id":"machine-grace-1","attributes":{{"fingerprint":"{DEFAULT_FINGERPRINT}"}},"relationships":{{"license":{{"data":{{"type":"licenses","id":"lic-grace-1"}}}}}}}}}}"#
            )
            .into_bytes();
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 201);
        }
        ServerAction::ResetConnection
    })
    .await;

    let initial_manager = make_manager(
        &server,
        &seed_license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );
    let activation = initial_manager.activate_license("GRACE-KEY-001").await;
    assert!(
        matches!(activation, LicenseActivationResult::Success(_)),
        "Expected activation success, got {activation:?}"
    );
    initial_manager.shutdown();

    // Go completely offline for all restart checks.
    server.set_handler(|_| ServerAction::ResetConnection);

    // Case A: Fresh manager at +71h with matching fingerprint -> allowed.
    let dir_71h = root.path().join("plus-71h");
    copy_license_dir(&seed_dir, &dir_71h);
    let manager_71h = make_manager(
        &server,
        &dir_71h.join("license.json"),
        &signer,
        DEFAULT_FINGERPRINT,
        T0 + 71.0 * 3_600.0,
        100.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(manager_71h.ensure_valid_license().await);
    assert!(manager_71h.is_service_allowed().await);
    manager_71h.shutdown();

    // Case B: Fresh manager at +73h with matching fingerprint -> denied and latched.
    let dir_73h = root.path().join("plus-73h");
    copy_license_dir(&seed_dir, &dir_73h);
    let license_73h = dir_73h.join("license.json");
    let manager_73h = make_manager(
        &server,
        &license_73h,
        &signer,
        DEFAULT_FINGERPRINT,
        T0 + 73.0 * 3_600.0,
        100.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(!manager_73h.ensure_valid_license().await);
    assert!(!manager_73h.is_service_allowed().await);
    assert!(LicenseStateFileStore::new(&license_73h)
        .fail_closed_path()
        .exists());
    manager_73h.shutdown();

    // Case C: Fresh manager at +10h with mismatched fingerprint -> denied.
    let dir_mismatch = root.path().join("mismatch-10h");
    copy_license_dir(&seed_dir, &dir_mismatch);
    let manager_mismatch = make_manager(
        &server,
        &dir_mismatch.join("license.json"),
        &signer,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        T0 + 10.0 * 3_600.0,
        100.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(!manager_mismatch.ensure_valid_license().await);
    assert!(!manager_mismatch.is_service_allowed().await);
    manager_mismatch.shutdown();

    // Case D: Fresh manager at +73h AFTER user edits expiresAt & lastValidatedAt +10y -> denied & latched.
    let dir_tampered = root.path().join("tampered-73h");
    copy_license_dir(&seed_dir, &dir_tampered);
    let tampered_license_path = dir_tampered.join("license.json");
    let mut tampered_state = read_saved_state(&tampered_license_path);
    let ten_years_later = T0 + 10.0 * 365.0 * 24.0 * 3_600.0;
    tampered_state.expires_at = Some(ten_years_later);
    tampered_state.last_validated_at = Some(ten_years_later);
    let tampered_bytes = serde_json::to_vec(&tampered_state).expect("encode tampered state");
    std::fs::write(&tampered_license_path, tampered_bytes).expect("write tampered license.json");

    let manager_tampered = make_manager(
        &server,
        &tampered_license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0 + 73.0 * 3_600.0,
        100.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(!manager_tampered.ensure_valid_license().await);
    assert!(!manager_tampered.is_service_allowed().await);
    assert!(LicenseStateFileStore::new(&tampered_license_path)
        .fail_closed_path()
        .exists());
    manager_tampered.shutdown();
}

// MARK: - 5. Wall-Clock Rollback Across Restart

#[tokio::test]
async fn wall_clock_rollback_across_restart_denied_offline_and_recovers_online_with_nonce() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let signer = LoopbackSigner::from_seed([0x15; 32]);

    let signer_h = Arc::clone(&signer);
    let server = LoopbackServer::start(move |request| {
        if request.method == "POST" && request.path.ends_with("/licenses/actions/validate-key") {
            let nonce = extract_nonce(&request.body);
            let body = paid_valid_body(
                "lic-clock-1",
                "CLOCK-KEY-001",
                DEFAULT_FINGERPRINT,
                EXPIRY_2030_ISO,
                nonce,
            );
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 200);
        }
        if request.method == "POST" && request.path.ends_with("/machines") {
            let body = format!(
                r#"{{"data":{{"id":"machine-clock-1","attributes":{{"fingerprint":"{DEFAULT_FINGERPRINT}"}},"relationships":{{"license":{{"data":{{"type":"licenses","id":"lic-clock-1"}}}}}}}}}}"#
            )
            .into_bytes();
            return signer_h.sign_reply(&request.method, &request.path, T0, body, 201);
        }
        ServerAction::ResetConnection
    })
    .await;

    let initial_manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );
    let activation = initial_manager.activate_license("CLOCK-KEY-001").await;
    assert!(
        matches!(activation, LicenseActivationResult::Success(_)),
        "Expected activation success, got {activation:?}"
    );
    initial_manager.shutdown();

    // Restart with wall clock rolled back by 1 hour while offline.
    server.set_handler(|_| ServerAction::ResetConnection);
    let restarted_manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0 - 3_600.0,
        50.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(!restarted_manager.ensure_valid_license().await);
    assert!(!restarted_manager.is_service_allowed().await);

    // Online signed validate-key with matching nonce anchors trusted clock and recovers.
    let signer_online = Arc::clone(&signer);
    let server_time_online = T0 + 60.0;
    server.set_handler(move |request| {
        let nonce = extract_nonce(&request.body);
        let body = paid_valid_body(
            "lic-clock-1",
            "CLOCK-KEY-001",
            DEFAULT_FINGERPRINT,
            EXPIRY_2030_ISO,
            nonce,
        );
        signer_online.sign_reply(
            &request.method,
            &request.path,
            server_time_online,
            body,
            200,
        )
    });

    let online_allowed = restarted_manager.ensure_valid_license().await;
    let online_info = restarted_manager.get_license_info().await;
    assert!(online_allowed);
    assert_eq!(online_info.status, LicenseStatus::Valid);
    assert!(online_info.is_service_allowed);

    restarted_manager.shutdown();
}

// MARK: - 6. Forged / Tampered Keygen Responses Keep Fail-Closed Latch Engaged

#[tokio::test]
async fn forged_or_tampered_keygen_responses_rejected_and_keep_fail_closed_latch_engaged() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);
    let real_signer = LoopbackSigner::from_seed([0x16; 32]);
    let rogue_signer = LoopbackSigner::from_seed([0x99; 32]);

    let seeded = LicenseState {
        license_key: Some("PAID-KEY-FORGE".to_string()),
        license_id: Some("lic-forge-1".to_string()),
        machine_id: Some("machine-forge-1".to_string()),
        status: LicenseStatus::Valid,
        expires_at: Some(EXPIRY_2030_UNIX),
        last_validated_at: Some(T0),
        ..LicenseState::default()
    };
    assert!(store.save(&seeded));
    assert!(store.save_fail_closed_state(&LicenseFailClosedState {
        reason: LicenseFailClosedReason::NetworkGraceExpired,
        engaged_at: Some(T0),
    }));

    #[derive(Clone, Copy, Debug)]
    enum AttackMode {
        BadSignature,
        TamperedBody,
        WrongNonce,
        Genuine,
    }
    let mode = Arc::new(Mutex::new(AttackMode::BadSignature));

    let real_h = Arc::clone(&real_signer);
    let rogue_h = Arc::clone(&rogue_signer);
    let mode_h = Arc::clone(&mode);
    let server = LoopbackServer::start(move |request| {
        let nonce = extract_nonce(&request.body);
        let current = *mode_h.lock().unwrap_or_else(|p| p.into_inner());
        match current {
            AttackMode::BadSignature => {
                let body = paid_valid_body(
                    "lic-forge-1",
                    "PAID-KEY-FORGE",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                );
                rogue_h.sign_reply(&request.method, &request.path, T0, body, 200)
            }
            AttackMode::TamperedBody => {
                let body = paid_valid_body(
                    "lic-forge-1",
                    "PAID-KEY-FORGE",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                );
                let headers = real_h.signed_headers(&request.method, &request.path, T0, &body);
                let mut tampered = body;
                tampered.push(b' ');
                ServerAction::Reply {
                    status: 200,
                    headers,
                    body: tampered,
                    delay: None,
                }
            }
            AttackMode::WrongNonce => {
                let body = paid_valid_body(
                    "lic-forge-1",
                    "PAID-KEY-FORGE",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce.wrapping_add(1),
                );
                real_h.sign_reply(&request.method, &request.path, T0, body, 200)
            }
            AttackMode::Genuine => {
                let body = paid_valid_body(
                    "lic-forge-1",
                    "PAID-KEY-FORGE",
                    DEFAULT_FINGERPRINT,
                    EXPIRY_2030_ISO,
                    nonce,
                );
                real_h.sign_reply(&request.method, &request.path, T0, body, 200)
            }
        }
    })
    .await;

    let manager = make_manager(
        &server,
        &license_path,
        &real_signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );

    for attack in [
        AttackMode::BadSignature,
        AttackMode::TamperedBody,
        AttackMode::WrongNonce,
    ] {
        *mode.lock().unwrap_or_else(|p| p.into_inner()) = attack;
        assert!(
            !manager.ensure_valid_license().await,
            "Attack {attack:?} must be rejected"
        );
        assert!(
            !manager.is_service_allowed().await,
            "Attack {attack:?} must keep service blocked"
        );
        assert!(
            store.fail_closed_path().exists(),
            "Attack {attack:?} must keep fail-closed latch engaged"
        );
    }

    // Genuine signed response with matching nonce clears the latch.
    *mode.lock().unwrap_or_else(|p| p.into_inner()) = AttackMode::Genuine;
    assert!(manager.ensure_valid_license().await);
    assert!(manager.is_service_allowed().await);
    assert!(!store.fail_closed_path().exists());

    manager.shutdown();
}

// MARK: - 7. Corrupt license.json & Symlink Refusal

#[tokio::test]
async fn corrupt_license_file_and_symlink_fail_closed_and_leave_external_file_untouched() {
    let signer = LoopbackSigner::from_seed([0x17; 32]);
    let server = LoopbackServer::start(|_| ServerAction::ResetConnection).await;

    // Part A: Corrupt license.json fails closed on both Agent and App fallback.
    let corrupt_dir = TempDir::new().expect("corrupt temp dir");
    let corrupt_license_path = corrupt_dir.path().join("license.json");
    let corrupt_store = LicenseStateFileStore::new(&corrupt_license_path);
    std::fs::write(&corrupt_license_path, b"{ corrupt json").expect("write corrupt license.json");

    let corrupt_manager = make_manager(
        &server,
        &corrupt_license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(!corrupt_manager.ensure_valid_license().await);
    assert!(!corrupt_manager.is_service_allowed().await);
    assert!(
        server.recorded_requests().is_empty(),
        "Corrupt license.json must not fall back to fresh-install trial creation"
    );
    assert!(corrupt_store.fail_closed_path().exists());

    let corrupt_fallback = eval_app_fallback_abi(&corrupt_license_path, T0);
    assert_eq!(
        corrupt_fallback.info.as_ref().map(|i| i.status),
        Some(LicenseStatus::Unknown)
    );
    assert_eq!(
        corrupt_fallback.info.as_ref().map(|i| i.is_service_allowed),
        Some(false)
    );
    assert!(corrupt_fallback.failure_description.is_some());
    corrupt_manager.shutdown();

    // Part B: Symlink planted at license.json pointing outside temp dir is refused
    // and leaves the external target file byte-for-byte untouched.
    let symlink_dir = TempDir::new().expect("symlink temp dir");
    let external_dir = TempDir::new().expect("external temp dir");
    let external_file = external_dir.path().join("external-sentinel.txt");
    let sentinel_text = "EXTERNAL-SENTINEL-UNTOUCHED";
    std::fs::write(&external_file, sentinel_text).expect("write external sentinel");

    let symlink_license_path = symlink_dir.path().join("license.json");
    let symlink_store = LicenseStateFileStore::new(&symlink_license_path);
    symlink(&external_file, &symlink_license_path).expect("create symlink");

    let symlink_manager = make_manager(
        &server,
        &symlink_license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(!symlink_manager.ensure_valid_license().await);
    assert!(!symlink_manager.is_service_allowed().await);
    assert!(
        server.recorded_requests().is_empty(),
        "Symlink license.json must not contact Keygen"
    );
    assert!(symlink_store.fail_closed_path().exists());

    let symlink_fallback = eval_app_fallback_abi(&symlink_license_path, T0);
    assert_eq!(
        symlink_fallback.info.as_ref().map(|i| i.is_service_allowed),
        Some(false)
    );
    assert!(symlink_fallback.failure_description.is_some());
    assert_eq!(
        std::fs::read_to_string(&external_file).expect("read external sentinel"),
        sentinel_text,
        "External target of planted symlink must remain untouched"
    );
    symlink_manager.shutdown();
}

// MARK: - 8. Per-Request Timeout Enforcement

#[tokio::test]
async fn per_request_timeout_enforcement_fails_cleanly_without_hanging() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let signer = LoopbackSigner::from_seed([0x18; 32]);

    let signer_h = Arc::clone(&signer);
    let server = LoopbackServer::start(move |request| {
        let nonce = extract_nonce(&request.body);
        let body =
            trial_lookup_active_body("trial-slow", DEFAULT_FINGERPRINT, EXPIRY_2030_ISO, nonce);
        signer_h.sign_delayed_reply(
            &request.method,
            &request.path,
            T0,
            body,
            200,
            Duration::from_millis(2_500),
        )
    })
    .await;

    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        0.35,
    );

    let started = Instant::now();
    let allowed = manager.ensure_valid_license().await;
    let elapsed = started.elapsed();

    assert!(!allowed);
    assert!(
        elapsed < Duration::from_secs(2),
        "Slow response exceeding request timeout must fail cleanly without hanging (took {elapsed:?})"
    );
    assert!(!manager.is_service_allowed().await);

    manager.shutdown();
}

// MARK: - 9. Periodic Validation Lifecycle & Rapid Toggling

#[tokio::test]
async fn periodic_validation_lifecycle_and_rapid_toggling() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    let signer = LoopbackSigner::from_seed([0x19; 32]);

    let signer_h = Arc::clone(&signer);
    let server = LoopbackServer::start(move |request| {
        let nonce = extract_nonce(&request.body);
        let body =
            trial_lookup_active_body("trial-timer-1", DEFAULT_FINGERPRINT, EXPIRY_2030_ISO, nonce);
        signer_h.sign_reply(&request.method, &request.path, T0, body, 200)
    })
    .await;

    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );

    assert!(manager.ensure_valid_license().await);
    assert!(
        !manager.is_validation_scheduled(),
        "Periodic validation must not arm while services are stopped"
    );

    manager.set_services_running(true);
    assert!(manager.is_validation_scheduled());

    manager.set_services_running(false);
    assert!(!manager.is_validation_scheduled());

    // Rapid toggling ending with false must leave no validation timer scheduled.
    for _ in 0..20 {
        manager.set_services_running(true);
        manager.set_services_running(false);
    }
    assert!(!manager.is_validation_scheduled());

    manager.shutdown();
}

// MARK: - 10. App Fallback Interoperability Across Sidecars

#[tokio::test]
async fn app_license_info_file_fallback_interoperability() {
    let dir = TempDir::new().expect("temp dir");

    // 1. Missing support directory -> fresh install (no info, no failure).
    let missing_support_path = dir.path().join("not-yet-created").join("license.json");
    let fresh_outcome = eval_app_fallback_abi(&missing_support_path, T0);
    assert!(fresh_outcome.info.is_none());
    assert!(fresh_outcome.failure_description.is_none());

    // 2. Active license persisted by real LicenseManager -> allowed.
    let license_path = dir.path().join("license.json");
    let store = LicenseStateFileStore::new(&license_path);
    let signer = LoopbackSigner::from_seed([0x1A; 32]);

    let signer_h = Arc::clone(&signer);
    let server = LoopbackServer::start(move |request| {
        let nonce = extract_nonce(&request.body);
        let body = trial_lookup_active_body(
            "trial-interop-1",
            DEFAULT_FINGERPRINT,
            EXPIRY_2030_ISO,
            nonce,
        );
        signer_h.sign_reply(&request.method, &request.path, T0, body, 200)
    })
    .await;

    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );
    assert!(manager.ensure_valid_license().await);

    let active_outcome = eval_app_fallback_abi(&license_path, T0);
    assert_eq!(
        active_outcome.info.as_ref().map(|i| i.status),
        Some(LicenseStatus::Trial)
    );
    assert_eq!(
        active_outcome.info.as_ref().map(|i| i.is_service_allowed),
        Some(true)
    );
    assert!(active_outcome.failure_description.is_none());

    // 3. .fail-closed sidecar blocks App fallback.
    assert!(store.save_fail_closed_state(&LicenseFailClosedState {
        reason: LicenseFailClosedReason::NetworkGraceExpired,
        engaged_at: Some(T0),
    }));
    let fail_closed_outcome = eval_app_fallback_abi(&license_path, T0);
    assert_eq!(
        fail_closed_outcome
            .info
            .as_ref()
            .map(|i| i.is_service_allowed),
        Some(false)
    );
    assert!(fail_closed_outcome.failure_description.is_some());
    assert!(store.clear_fail_closed_state());

    // 4. .admission-journal sidecar blocks App fallback.
    assert!(store.save_admission_journal(&LicenseAdmissionJournalEntry { armed_at: T0 }));
    let journal_outcome = eval_app_fallback_abi(&license_path, T0);
    assert_eq!(
        journal_outcome.info.as_ref().map(|i| i.is_service_allowed),
        Some(false)
    );
    assert!(journal_outcome.failure_description.is_some());

    manager.shutdown();
}

// MARK: - 11. Dangling license.json Symlink Fails Closed with Zero Keygen Requests

#[tokio::test]
async fn dangling_license_symlink_fails_closed_with_zero_keygen_requests() {
    let dir = TempDir::new().expect("temp dir");
    let license_path = dir.path().join("license.json");
    symlink(dir.path().join("nonexistent-target.json"), &license_path)
        .expect("create dangling symlink");

    let signer = LoopbackSigner::from_seed([0x1B; 32]);
    let server = LoopbackServer::start(|_| ServerAction::ResetConnection).await;
    let manager = make_manager(
        &server,
        &license_path,
        &signer,
        DEFAULT_FINGERPRINT,
        T0,
        1_000.0,
        budget::PER_REQUEST_SECS,
    );

    manager.initialize().await;
    assert!(!manager.ensure_valid_license().await);
    assert!(!manager.cached_service_allowed());
    assert!(
        server.recorded_requests().is_empty(),
        "Dangling license.json symlink must fail closed without contacting Keygen"
    );

    manager.shutdown();
}
