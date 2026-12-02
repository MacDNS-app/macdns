// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Cross-process `flock` CAS serialization tests ported from
//! `StateFileCrossProcessCASTests.swift`.
//!
//! `state.json.lock` excludes writers across processes: while `AgentEngine::save_full_config`
//! holds the lock across a backend bounce with its accepted document on disk, a
//! second OS process runs `macdns_config`'s `cas_save_app_fallback` on the same
//! file. The child process must block on `state.json.lock` until the Agent's
//! transaction ends, then lose its CAS against the consumed revision whether the
//! save committed or the bounce failed and rolled back.

use macdns_agent::engine::{AgentEngine, AgentEngineConfig};
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::traits::{
    AgentClock, AgentPlatformHost, AgentResolverBackend, AllowlistListError,
    AllowlistResolverBackend, BlocklistResolverBackend, DarwinNotificationKind,
    ProxyControlStateReport, ResolverLifecycleState, ResolverOptions, ResolverStatsSnapshot,
    SessionBlocklistApplyResult, SessionBlocklistUpdateResult,
};
use macdns_config::abi::{self as config_abi, AbiPart};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const SNAPSHOT_OP: &str = "policy_build_runtime_snapshot";
const MARKER: &str = "cas-marker.example";

const DRIVER_STATE_FILE_KEY: &str = "MACDNS_CROSS_PROCESS_CAS_STATE_FILE";
const DRIVER_EXPECTED_REVISION_KEY: &str = "MACDNS_CROSS_PROCESS_CAS_EXPECTED_REVISION";
const DRIVER_READY_FILE_KEY: &str = "MACDNS_CROSS_PROCESS_CAS_READY_FILE";
const DRIVER_RESULT_FILE_KEY: &str = "MACDNS_CROSS_PROCESS_CAS_RESULT_FILE";

/// Serializes cross-process save tests so prepared transactions never contend on `MAX_HELD`.
static CROSS_PROCESS_LOCK: Mutex<()> = Mutex::new(());

fn run_cas_app_fallback(state_path: &Path, expected_revision: i64, timestamp: f64) -> Option<i64> {
    let meta = json!({
        "op": "cas_save_app_fallback",
        "state_path": state_path.to_str().expect("UTF-8 state path"),
        "expected_revision": expected_revision,
        "timestamp": timestamp,
        "preserve_persisted_blocklist_last_updated": true,
    })
    .to_string();
    let doc1 = r#"{"logRepliesEnabled":true}"#;
    let raw = config_abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        AbiPart::Bytes(doc1.as_bytes()),
        AbiPart::Absent,
    )
    .expect("store_json must answer");
    let envelope: Value = serde_json::from_str(&raw).expect("valid JSON envelope");
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    if envelope["data"]["status"].as_str() == Some("written") {
        envelope["data"]["revision"].as_i64()
    } else {
        None
    }
}

/// Child-process driver invoked by the two cross-process tests below. Passes
/// trivially when executed normally by `cargo test`.
#[test]
fn subprocess_fallback_cas_driver() {
    let (Ok(state_path), Ok(expected_str), Ok(ready_path), Ok(result_path)) = (
        std::env::var(DRIVER_STATE_FILE_KEY),
        std::env::var(DRIVER_EXPECTED_REVISION_KEY),
        std::env::var(DRIVER_READY_FILE_KEY),
        std::env::var(DRIVER_RESULT_FILE_KEY),
    ) else {
        return;
    };
    let expected: i64 = expected_str.parse().expect("valid expected revision");
    let state_file = PathBuf::from(state_path);

    // Signal readiness before attempting the first CAS so the parent's hold
    // time measures the lock wait rather than process startup.
    std::fs::write(&ready_path, b"").expect("write ready signal");

    let first = run_cas_app_fallback(&state_file, expected, 900_000_000.0);
    // Same edit rebased onto the revision the Agent consumed: only the revision
    // differs, so a refused first attempt was a conflict.
    let rebased = run_cas_app_fallback(&state_file, expected + 1, 900_000_001.0);

    let result = json!({
        "first": first,
        "rebased": rebased,
    })
    .to_string();
    let tmp_path = format!("{result_path}.tmp");
    std::fs::write(&tmp_path, result.as_bytes()).expect("write tmp result");
    std::fs::rename(&tmp_path, &result_path).expect("rename result");
}

struct FixedClock;
impl AgentClock for FixedClock {
    fn now_unix_secs(&self) -> f64 {
        1_700_000_000.0
    }
}

struct BounceResolver {
    lifecycle: Mutex<ResolverLifecycleState>,
    session_gen: AtomicU64,
    reject_caa: AtomicBool,
}

impl BounceResolver {
    fn new(reject_caa: bool) -> Self {
        Self {
            lifecycle: Mutex::new(ResolverLifecycleState::Stopped),
            session_gen: AtomicU64::new(0),
            reject_caa: AtomicBool::new(reject_caa),
        }
    }
}

impl BlocklistResolverBackend for BounceResolver {
    fn is_running(&self) -> bool {
        *self.lifecycle.lock().unwrap() == ResolverLifecycleState::Serving
    }
    fn lifecycle_state(&self) -> ResolverLifecycleState {
        *self.lifecycle.lock().unwrap()
    }
    fn current_session_generation(&self) -> u64 {
        self.session_gen.load(Ordering::SeqCst)
    }
    fn configure_blocklist(&self, _: &str, _: Option<&str>, _: u64) -> SessionBlocklistApplyResult {
        SessionBlocklistApplyResult::Applied
    }
    fn reload_blocklist(
        &self,
        _: Option<&str>,
        _: Option<&str>,
        _: u64,
    ) -> SessionBlocklistApplyResult {
        SessionBlocklistApplyResult::Applied
    }
    fn force_blocklist_update(&self, _: u64) -> SessionBlocklistUpdateResult {
        SessionBlocklistUpdateResult::Unchanged
    }
}

impl AllowlistResolverBackend for BounceResolver {
    fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
        Ok(Vec::new())
    }
    fn replace_allowed_domains(&self, _: &[String]) -> bool {
        true
    }
}

impl AgentResolverBackend for BounceResolver {
    fn start(&self, _: u16, _: &ResolverOptions) -> Result<(), String> {
        self.session_gen.fetch_add(1, Ordering::SeqCst);
        *self.lifecycle.lock().unwrap() = ResolverLifecycleState::Serving;
        Ok(())
    }
    fn stop(&self, _: bool, _: Option<u64>) -> bool {
        *self.lifecycle.lock().unwrap() = ResolverLifecycleState::Stopped;
        self.session_gen.store(0, Ordering::SeqCst);
        true
    }
    fn wait_until_stopped(&self, _: u64) -> bool {
        *self.lifecycle.lock().unwrap() = ResolverLifecycleState::Stopped;
        true
    }
    fn can_apply_resolver_options(&self, _: &ResolverOptions) -> bool {
        true
    }
    fn update_resolver_options(&self, _: &ResolverOptions) -> bool {
        true
    }
    fn apply_policy_snapshot(&self, snapshot: &[u8]) -> Result<(), String> {
        if self.reject_caa.load(Ordering::SeqCst)
            && std::str::from_utf8(snapshot).is_ok_and(|s| s.contains("caa.example"))
        {
            return Err("hickory refused unparsable CAA record".to_owned());
        }
        Ok(())
    }
    fn disable_forwarding(&self) -> bool {
        true
    }
    fn set_proxy_bypass_requested(&self, _: bool) -> bool {
        true
    }
    fn start_blocklist_scheduler(&self, _: u64) -> bool {
        true
    }
    fn configure_history(&self, _: bool, _: u32, _: u32, _: u32) -> bool {
        true
    }
    fn query_history(&self, _: &str) -> Result<String, String> {
        Ok("{}".to_owned())
    }
    fn clear_history(&self) -> bool {
        true
    }
    fn flush_cache(&self) -> bool {
        true
    }
    fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot> {
        None
    }
    fn start_maintenance_timer(&self) {}
    fn stop_maintenance_timer(&self) {}
}

struct SecondProcess {
    state_file: PathBuf,
    expected_revision: i64,
    ready_file: PathBuf,
    result_file: PathBuf,
    child: Option<Child>,
    ready_while_held: Option<bool>,
    finished_while_held: Option<bool>,
}

impl SecondProcess {
    fn new(work_dir: &Path, state_file: PathBuf, expected_revision: i64) -> Self {
        Self {
            state_file,
            expected_revision,
            ready_file: work_dir.join("ready"),
            result_file: work_dir.join("result.json"),
            child: None,
            ready_while_held: None,
            finished_while_held: None,
        }
    }

    /// Runs on the Agent's save thread while `state.json.lock` is held.
    fn launch_and_wait_while_lock_is_held(&mut self) {
        let exe = std::env::current_exe().expect("current test binary path");
        let child = Command::new(exe)
            .args(["--exact", "subprocess_fallback_cas_driver", "--nocapture"])
            .env(DRIVER_STATE_FILE_KEY, &self.state_file)
            .env(
                DRIVER_EXPECTED_REVISION_KEY,
                self.expected_revision.to_string(),
            )
            .env(DRIVER_READY_FILE_KEY, &self.ready_file)
            .env(DRIVER_RESULT_FILE_KEY, &self.result_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child CAS process");
        self.child = Some(child);

        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.ready_file.exists() && Instant::now() < deadline {
            if let Some(child) = self.child.as_mut() {
                if child.try_wait().ok().flatten().is_some() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.ready_while_held = Some(self.ready_file.exists());

        // An unblocked CAS takes milliseconds; still running after 400 ms proves
        // the child is blocked on `state.json.lock`.
        std::thread::sleep(Duration::from_millis(400));
        let exited = self
            .child
            .as_mut()
            .and_then(|c| c.try_wait().ok().flatten())
            .is_some();
        self.finished_while_held = Some(self.result_file.exists() || exited);
    }

    fn finish(mut self) -> (Option<i64>, Option<i64>) {
        let child = self
            .child
            .take()
            .expect("second process must have been launched while lock was held");
        let output = child.wait_with_output().expect("wait for second process");
        assert!(
            output.status.success(),
            "second process failed ({:?}):\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let raw = std::fs::read_to_string(&self.result_file).expect("read child result.json");
        let parsed: Value = serde_json::from_str(&raw).expect("valid child JSON");
        (parsed["first"].as_i64(), parsed["rebased"].as_i64())
    }
}

impl Drop for SecondProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct LockHoldHost {
    dir: PathBuf,
    state_file: PathBuf,
    armed: AtomicBool,
    holds: AtomicU64,
    on_hold: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl LockHoldHost {
    fn new(dir: PathBuf, state_file: PathBuf) -> Self {
        Self {
            dir,
            state_file,
            armed: AtomicBool::new(false),
            holds: AtomicU64::new(0),
            on_hold: Mutex::new(None),
        }
    }
}

impl AgentPlatformHost for LockHoldHost {
    fn ensure_directories_exist(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(self.dir.join("blocklists")).map_err(|e| e.to_string())?;
        Ok(())
    }
    fn start_network_monitor(&self, _: u64) -> bool {
        true
    }
    fn stop_network_monitor(&self) {}
    fn start_wake_monitor(&self, _: u64) {}
    fn stop_wake_monitor(&self) {}
    fn is_network_connected(&self) -> bool {
        true
    }
    fn proxy_control_ensure_session(&self) {}
    fn proxy_control_disconnect(&self) {}
    fn proxy_control_state_report(&self, _: u64) -> ProxyControlStateReport {
        ProxyControlStateReport::default()
    }
    fn post_darwin_notification(&self, _: DarwinNotificationKind) {}
    fn license_cached_service_allowed(&self) -> bool {
        true
    }
    fn license_set_services_running(&self, _: bool) {}

    fn config_validate_override(
        &self,
        meta: &[u8],
        doc1: Option<&[u8]>,
        doc2: Option<&[u8]>,
    ) -> Option<Result<String, String>> {
        let op = serde_json::from_slice::<Value>(meta)
            .ok()
            .and_then(|v| v["op"].as_str().map(str::to_owned))
            .unwrap_or_default();
        if op == SNAPSHOT_OP
            && doc1
                .and_then(|d| std::str::from_utf8(d).ok())
                .is_some_and(|s| s.contains(MARKER))
            && std::fs::read_to_string(&self.state_file)
                .ok()
                .is_some_and(|disk| disk.contains(MARKER))
            && self.armed.swap(false, Ordering::SeqCst)
        {
            self.holds.fetch_add(1, Ordering::SeqCst);
            if let Some(cb) = self.on_hold.lock().unwrap().take() {
                cb();
            }
        }
        Some(
            config_abi::validate_json(
                AbiPart::Bytes(meta),
                doc1.map_or(AbiPart::Absent, AbiPart::Bytes),
                doc2.map_or(AbiPart::Absent, AbiPart::Bytes),
            )
            .map_err(|e| e.to_string()),
        )
    }
}

fn override_entry(index: usize, domain: &str, qtype: &str, value: &str) -> Value {
    json!({
        "id": format!("0F1C0001-0000-4000-8000-{index:012}"),
        "domain": domain,
        "qtype": qtype,
        "value": value,
        "enabled": true,
    })
}

fn candidate_payload(revision: i64, with_unparsable_caa: bool) -> Vec<u8> {
    let mut overrides = vec![
        override_entry(1, "host.example", "A", "10.1.0.1"),
        override_entry(2, MARKER, "A", "10.1.9.1"),
    ];
    if with_unparsable_caa {
        overrides.push(override_entry(3, "caa.example", "CAA", "bogus"));
    }
    json!({
        "configRevision": revision,
        "dnssecEnabled": true,
        "dnsOverrides": overrides,
        "customZones": [],
    })
    .to_string()
    .into_bytes()
}

fn setup_bounce_engine(
    reject_caa: bool,
) -> (TempDir, TempDir, Arc<LockHoldHost>, Arc<AgentEngine>) {
    let state_dir = TempDir::new().unwrap();
    let child_dir = TempDir::new().unwrap();
    let state_file = state_dir.path().join("state.json");

    let initial = json!({
        "schemaVersion": 1,
        "configRevision": 1,
        "isEnabled": true,
        "dnssecEnabled": false,
        "logRepliesEnabled": false,
        "dnsOverrides": [override_entry(1, "host.example", "A", "10.1.0.1")],
        "customZones": [],
    });
    std::fs::write(&state_file, serde_json::to_string_pretty(&initial).unwrap()).unwrap();

    let host = Arc::new(LockHoldHost::new(
        state_dir.path().to_path_buf(),
        state_file.clone(),
    ));
    let resolver = Arc::new(BounceResolver::new(reject_caa));
    let config = AgentEngineConfig::new(
        state_file,
        state_dir.path().join("blocklist_settings.json"),
        state_dir
            .path()
            .join("blocklists")
            .to_string_lossy()
            .into_owned(),
    );
    let engine = Arc::new(AgentEngine::new(
        config,
        resolver as Arc<dyn AgentResolverBackend>,
        Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
        Arc::new(FixedClock),
        NetworkReadyGate::already_ready(),
        None,
        None,
    ));
    assert!(engine.start_services(true, None, None, false));
    host.armed.store(true, Ordering::SeqCst);
    (state_dir, child_dir, host, engine)
}

#[test]
fn second_process_cas_waits_for_a_successful_agent_save() {
    let _guard = CROSS_PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_state_dir, child_dir, host, engine) = setup_bounce_engine(false);
    let revision = 1i64;

    let child_box = Arc::new(Mutex::new(Some(SecondProcess::new(
        child_dir.path(),
        engine.state_file().to_path_buf(),
        revision,
    ))));
    {
        let child_box = Arc::clone(&child_box);
        *host.on_hold.lock().unwrap() = Some(Box::new(move || {
            child_box
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .launch_and_wait_while_lock_is_held();
        }));
    }

    let resp = engine.save_full_config(&candidate_payload(revision, false));
    assert_eq!(
        resp,
        macdns_agent::traits::FullConfigSaveResponse::committed(revision + 1)
    );

    let child = child_box.lock().unwrap().take().unwrap();
    let ready_while_held = child.ready_while_held;
    let finished_while_held = child.finished_while_held;
    let (first, rebased) = child.finish();

    assert_eq!(host.holds.load(Ordering::SeqCst), 1);
    assert_eq!(ready_while_held, Some(true));
    assert_eq!(
        finished_while_held,
        Some(false),
        "second process must wait on state.json.lock until Agent transaction ends"
    );
    assert_eq!(
        first, None,
        "CAS on the revision consumed by Agent must conflict"
    );
    assert_eq!(rebased, Some(revision + 2));

    let after: Value =
        serde_json::from_str(&std::fs::read_to_string(engine.state_file()).unwrap()).unwrap();
    assert_eq!(after["configRevision"], json!(revision + 2));
    assert_eq!(
        after["dnssecEnabled"],
        json!(true),
        "Agent's committed save must survive the second writer"
    );
    assert_eq!(after["logRepliesEnabled"], json!(true));
}

#[test]
fn second_process_cas_waits_for_a_failed_bounce_to_roll_back() {
    let _guard = CROSS_PROCESS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_state_dir, child_dir, host, engine) = setup_bounce_engine(true);
    let revision = 1i64;

    let child_box = Arc::new(Mutex::new(Some(SecondProcess::new(
        child_dir.path(),
        engine.state_file().to_path_buf(),
        revision,
    ))));
    {
        let child_box = Arc::clone(&child_box);
        *host.on_hold.lock().unwrap() = Some(Box::new(move || {
            child_box
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .launch_and_wait_while_lock_is_held();
        }));
    }

    let resp = engine.save_full_config(&candidate_payload(revision, true));
    assert_eq!(
        resp,
        macdns_agent::traits::FullConfigSaveResponse::rejected(
            macdns_agent::traits::FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(revision + 1)
        )
    );

    let child = child_box.lock().unwrap().take().unwrap();
    let ready_while_held = child.ready_while_held;
    let finished_while_held = child.finished_while_held;
    let (first, rebased) = child.finish();

    assert_eq!(host.holds.load(Ordering::SeqCst), 1);
    assert_eq!(ready_while_held, Some(true));
    assert_eq!(
        finished_while_held,
        Some(false),
        "second process must wait on state.json.lock until failed bounce finishes rolling back"
    );
    assert_eq!(
        first, None,
        "CAS on the revision consumed by rollback must conflict"
    );
    assert_eq!(rebased, Some(revision + 2));

    let after_text = std::fs::read_to_string(engine.state_file()).unwrap();
    assert!(!after_text.contains("caa.example"));
    let after: Value = serde_json::from_str(&after_text).unwrap();
    assert_eq!(after["configRevision"], json!(revision + 2));
    assert_eq!(
        after["dnssecEnabled"],
        json!(false),
        "the rolled-back document must be the one rebased by the second writer"
    );
    assert_eq!(after["logRepliesEnabled"], json!(true));
}
