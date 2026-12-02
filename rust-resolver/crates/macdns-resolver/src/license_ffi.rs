// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! C-ABI bridge for the `macdns_license` policy, storage, and engine crate.
//!
//! Exports the pure-JSON policy evaluator (`dns_license_eval_json` /
//! `dns_license_free_json`) and the persistent in-process license manager
//! engine (`dns_license_engine_create` / `dns_license_engine_destroy` /
//! `dns_license_engine_command_json`). Every export catches panics and returns
//! a sentinel so unwinding never crosses the C boundary.

use crate::http_transport_ffi::{FfiKeygenHttpTransport, PlatformHttpTransportCallback};
use macdns_license::client::KeygenHttpTransport;
use macdns_license::manager::{
    license_status_code, system_wall_clock_secs, LicenseEngineConfig, LicenseManager,
};
use macdns_license::models::LicenseStatus;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const MAX_HARDWARE_META_BYTES: usize = 1_048_576;
const FINGERPRINT_BUF_LEN: usize = 256;

/// Callback invoked by the license engine when status or service allowance changes.
///
/// Arguments: `(callback_ctx, status_code, allowed)`.
/// - `status_code`: `0` = `trial`, `1` = `trialExpired`, `2` = `valid`,
///   `3` = `expired`, `4` = `invalid`, `5` = `unknown`.
/// - `allowed`: `0` = denied, `1` = allowed.
pub type LicenseStatusCallback = extern "C" fn(u64, c_int, c_int);

/// Callback providing wall or monotonic clock readings in seconds.
pub type LicenseClockCallback = extern "C" fn(u64) -> f64;

/// Callback writing the UTF-8 hardware fingerprint into `buf[..len]` and
/// returning the written byte length (`>= 0`), or `-1` when unavailable.
pub type LicenseFingerprintCallback = extern "C" fn(u64, *mut u8, usize) -> c_int;

/// Optional callback invoked between license retry attempts (`(ctx, delay_secs)`).
/// Used by tests injecting deterministic retry sleep hooks; production passes NULL
/// so Rust uses native `tokio::time::sleep`.
pub type LicenseRetrySleepCallback = extern "C" fn(u64, f64);

/// Persistent lightweight Tokio runtime dedicated to license management.
/// Independent of `dns_init`/`dns_shutdown` so license validation, activation,
/// and retries continue across resolver restarts.
static LICENSE_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static NEXT_ENGINE_HANDLE: AtomicU64 = AtomicU64::new(1);
static LICENSE_ENGINES: OnceLock<Mutex<HashMap<u64, LicenseManager>>> = OnceLock::new();

pub(crate) fn license_runtime() -> &'static tokio::runtime::Runtime {
    LICENSE_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("macdns-license")
            .build()
            .expect("failed to build macdns-license tokio runtime")
    })
}

fn license_engines() -> &'static Mutex<HashMap<u64, LicenseManager>> {
    LICENSE_ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn allocate_engine_handle() -> u64 {
    loop {
        let id = NEXT_ENGINE_HANDLE.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

#[cfg(unix)]
pub(crate) fn native_monotonic_secs() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for `clock_gettime`.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
        (ts.tv_sec as f64) + (ts.tv_nsec as f64) * 1e-9
    } else {
        0.0
    }
}

#[cfg(not(unix))]
pub(crate) fn native_monotonic_secs() -> f64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs_f64()
}

pub(crate) fn native_fingerprint_provider() -> Arc<dyn Fn() -> Option<String> + Send + Sync> {
    Arc::new(|| {
        #[cfg(target_os = "macos")]
        {
            use macdns_license::fingerprint::{
                resolve, HardwareIdentitySource, MachineIdentityResolution,
            };
            match resolve(
                || crate::license_hardware_macos::MacosHardwareIdentitySource.read(),
                |secs| std::thread::sleep(Duration::from_secs_f64(secs)),
            ) {
                MachineIdentityResolution::Fingerprint(fp) => Some(fp),
                MachineIdentityResolution::Unreadable | MachineIdentityResolution::Unstable => None,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    })
}

pub(crate) fn native_host_metadata_provider(
) -> Option<Arc<dyn Fn() -> macdns_license::client::MachineHostMetadata + Send + Sync>> {
    #[cfg(target_os = "macos")]
    {
        Some(Arc::new(crate::license_hardware_macos::read_host_metadata))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn build_fingerprint_provider(
    ctx: u64,
    fingerprint_cb: Option<LicenseFingerprintCallback>,
) -> Arc<dyn Fn() -> Option<String> + Send + Sync> {
    if let Some(cb) = fingerprint_cb {
        return Arc::new(move || {
            let mut buf = [0u8; FINGERPRINT_BUF_LEN];
            let n = cb(ctx, buf.as_mut_ptr(), buf.len());
            if n < 0 {
                return None;
            }
            let written = usize::try_from(n).ok()?;
            if written > buf.len() {
                return None;
            }
            let fp = std::str::from_utf8(&buf[..written]).ok()?.to_owned();
            if fp.is_empty() {
                None
            } else {
                Some(fp)
            }
        });
    }

    native_fingerprint_provider()
}

fn engine_error_envelope(code: &str, message: impl Into<String>) -> String {
    json!({
        "ok": false,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
    .to_string()
}

fn eval_engine_command(handle: u64, input: Option<&[u8]>) -> String {
    let Some(bytes) = input else {
        return engine_error_envelope("null_input", "command is required");
    };
    if bytes.len() > MAX_HARDWARE_META_BYTES {
        return engine_error_envelope(
            "payload_too_large",
            format!("command exceeds {MAX_HARDWARE_META_BYTES} bytes"),
        );
    }
    if bytes.contains(&0) {
        return engine_error_envelope("invalid_argument", "command contains a raw 0x00 byte");
    }

    let engine = if handle == 0 {
        None
    } else {
        license_engines()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&handle)
            .cloned()
    };
    let Some(engine) = engine else {
        return engine_error_envelope(
            "invalid_argument",
            format!("unknown license engine handle {handle}"),
        );
    };

    let _guard = license_runtime().enter();
    if let Some(sync_reply) = engine.try_execute_sync_command_json(bytes) {
        return sync_reply;
    }
    drop(_guard);
    license_runtime().block_on(engine.execute_command_json(bytes))
}

fn eval_license_json_bytes(input: Option<&[u8]>) -> String {
    if let Some(bytes) = input {
        if let Some(answer) = try_eval_hardware_read_macos(bytes) {
            return answer;
        }
    }
    macdns_license::abi::eval_json_bytes(input)
}

fn try_eval_hardware_read_macos(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_HARDWARE_META_BYTES {
        return None;
    }
    let Value::Object(map) = serde_json::from_slice::<Value>(bytes).ok()? else {
        return None;
    };
    if map.get("op").and_then(Value::as_str) != Some("hardware_read_macos") {
        return None;
    }
    if map.len() != 1 {
        return Some(
            json!({
                "ok": false,
                "error": {
                    "code": "invalid_argument",
                    "message": "hardware_read_macos accepts no additional arguments"
                }
            })
            .to_string(),
        );
    }

    #[cfg(target_os = "macos")]
    let data = {
        use macdns_license::fingerprint::HardwareIdentitySource;
        match crate::license_hardware_macos::MacosHardwareIdentitySource.read() {
            Some(reading) => {
                let fingerprint = macdns_license::fingerprint::fingerprint(&reading);
                let serial = match &reading.serial {
                    macdns_license::fingerprint::Serial::Present(value) => Some(value.as_str()),
                    macdns_license::fingerprint::Serial::Absent => None,
                };
                json!({
                    "readable": true,
                    "platform_uuid": reading.platform_uuid,
                    "serial": serial,
                    "model_identifier": reading.model_identifier,
                    "fingerprint": fingerprint,
                })
            }
            None => json!({
                "readable": false,
                "platform_uuid": null,
                "serial": null,
                "model_identifier": null,
                "fingerprint": null,
            }),
        }
    };

    #[cfg(not(target_os = "macos"))]
    let data = json!({
        "readable": false,
        "platform_uuid": null,
        "serial": null,
        "model_identifier": null,
        "fingerprint": null,
    });

    Some(json!({ "ok": true, "data": data }).to_string())
}

/// Evaluates one licensing policy, storage, or macOS hardware identity op
/// (`macdns_license::abi` and `hardware_read_macos`).
///
/// `meta_ptr` / `meta_len` carry the UTF-8 JSON `{"op": ...}` request object.
/// Answers `{"ok": true, "data": ...}` or, for an invalid request,
/// `{"ok": false, "error": {"code", "message"}}`. The caller owns the returned
/// string and must release it through `dns_license_free_json`. NULL is
/// returned only on panic or when the serialized answer contains an interior
/// NUL byte.
///
/// # Safety
/// When `meta_ptr` is non-NULL and `meta_len > 0`, `meta_ptr` must be valid
/// for reads of `meta_len` bytes for the duration of the call. The bytes need
/// no NUL terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_license_eval_json(
    meta_ptr: *const u8,
    meta_len: usize,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let input = if meta_ptr.is_null() {
            None
        } else if meta_len == 0 {
            Some(&[][..])
        } else {
            // SAFETY: caller contract guarantees `meta_ptr` is valid for reads
            // of `meta_len` bytes for the duration of this call.
            Some(unsafe { std::slice::from_raw_parts(meta_ptr, meta_len) })
        };
        let json = eval_license_json_bytes(input);
        CString::new(json)
            .map_err(|_| log::error!("dns_license_eval_json: answer contains a NUL byte"))
            .ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_license_eval_json: panic");
            std::ptr::null_mut()
        }
    }
}

/// Releases a string returned by `dns_license_eval_json` or
/// `dns_license_engine_command_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by
/// `dns_license_eval_json` or `dns_license_engine_command_json` and not yet
/// released. Passing any other value is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_license_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees `ptr` came from `CString::into_raw`.
        drop(unsafe { CString::from_raw(ptr) });
    }))
    .map_err(|_| log::error!("dns_license_free_json: panic"));
}

/// Creates a new in-process license manager engine instance bound to the
/// persistent `macdns-license` Tokio runtime.
///
/// `config_ptr` / `config_len` carry the UTF-8 JSON configuration object.
/// Optional callbacks override status observation, wall/monotonic clocks, and
/// hardware fingerprint resolution (used by tests; production passes NULL for
/// clock and fingerprint callbacks to use native sources).
///
/// Returns a non-zero opaque handle ID on success, or `0` on invalid input,
/// HTTP transport init failure, or panic.
///
/// # Safety
/// When `config_ptr` is non-NULL and `config_len > 0`, `config_ptr` must be
/// valid for reads of `config_len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn dns_license_engine_create(
    callback_ctx: u64,
    config_ptr: *const u8,
    config_len: usize,
    status_cb: Option<LicenseStatusCallback>,
    wall_clock_cb: Option<LicenseClockCallback>,
    mono_clock_cb: Option<LicenseClockCallback>,
    fingerprint_cb: Option<LicenseFingerprintCallback>,
    retry_sleep_cb: Option<LicenseRetrySleepCallback>,
    http_transport_cb: Option<PlatformHttpTransportCallback>,
) -> u64 {
    catch_unwind(AssertUnwindSafe(|| -> u64 {
        if config_ptr.is_null() || config_len == 0 || config_len > MAX_HARDWARE_META_BYTES {
            log::warn!("dns_license_engine_create: invalid config pointer or length");
            return 0;
        }
        // SAFETY: caller contract guarantees `config_ptr` is valid for reads
        // of `config_len` bytes for the duration of this call.
        let bytes = unsafe { std::slice::from_raw_parts(config_ptr, config_len) };
        let engine_config: LicenseEngineConfig = match serde_json::from_slice(bytes) {
            Ok(cfg) => cfg,
            Err(error) => {
                log::warn!("dns_license_engine_create: invalid config JSON: {error}");
                return 0;
            }
        };
        if engine_config.license_path.is_empty()
            || !engine_config.request_timeout_secs.is_finite()
            || engine_config.request_timeout_secs <= 0.0
            || !engine_config.retry_base_delay_secs.is_finite()
            || engine_config.retry_base_delay_secs < 0.0
            || !engine_config.retry_multiplier.is_finite()
            || engine_config.retry_multiplier < 0.0
            || !engine_config.retry_max_delay_secs.is_finite()
            || engine_config.retry_max_delay_secs < 0.0
            || !engine_config.validation_wait_timeout_secs.is_finite()
            || engine_config.validation_wait_timeout_secs < 0.0
        {
            log::warn!("dns_license_engine_create: invalid config values");
            return 0;
        }

        let wall_clock: Arc<dyn Fn() -> f64 + Send + Sync> = match wall_clock_cb {
            Some(cb) => Arc::new(move || cb(callback_ctx)),
            None => Arc::new(system_wall_clock_secs),
        };
        let mono_clock: Arc<dyn Fn() -> f64 + Send + Sync> = match mono_clock_cb {
            Some(cb) => Arc::new(move || cb(callback_ctx)),
            None => Arc::new(native_monotonic_secs),
        };
        let fingerprint_provider = build_fingerprint_provider(callback_ctx, fingerprint_cb);
        let on_status_change: Option<Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>> = status_cb
            .map(|cb| {
                Arc::new(move |status: LicenseStatus, allowed: bool| {
                    cb(
                        callback_ctx,
                        c_int::from(license_status_code(status)),
                        c_int::from(allowed),
                    );
                }) as Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>
            });

        let retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>> = retry_sleep_cb.map(|cb| {
            Arc::new(move |delay_secs: f64| cb(callback_ctx, delay_secs))
                as Arc<dyn Fn(f64) + Send + Sync>
        });

        let expected_host = if engine_config.expected_host.is_empty() {
            macdns_license::verifier::EXPECTED_HOST.to_string()
        } else {
            engine_config.expected_host.clone()
        };
        let transport: Option<Arc<dyn KeygenHttpTransport>> = http_transport_cb.map(|cb| {
            Arc::new(FfiKeygenHttpTransport::new(
                callback_ctx,
                cb,
                engine_config.base_url_override.clone(),
                expected_host,
            )) as Arc<dyn KeygenHttpTransport>
        });
        let host_metadata_provider = native_host_metadata_provider();

        // Build within the persistent Tokio runtime context so tasks always see
        // the right runtime handle.
        let _guard = license_runtime().enter();
        let engine = match LicenseManager::from_config_with_platform_hooks(
            engine_config,
            wall_clock,
            mono_clock,
            fingerprint_provider,
            on_status_change,
            retry_sleep,
            transport,
            host_metadata_provider,
        ) {
            Ok(engine) => engine,
            Err(error) => {
                log::error!("dns_license_engine_create: engine init failed: {error}");
                return 0;
            }
        };
        let handle = allocate_engine_handle();
        license_engines()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(handle, engine);
        handle
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_license_engine_create: panic");
        0
    })
}

/// Destroys a license engine handle previously created by
/// `dns_license_engine_create` and cancels its background tasks.
/// Returns `1` on success, `0` when the handle is unknown or on panic.
#[no_mangle]
pub extern "C" fn dns_license_engine_destroy(handle: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if handle == 0 {
            return 0;
        }
        let removed = license_engines()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&handle);
        match removed {
            Some(engine) => {
                engine.shutdown();
                1
            }
            None => 0,
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_license_engine_destroy: panic");
        0
    })
}

/// Executes one JSON command against a license engine created by
/// `dns_license_engine_create`.
///
/// `cmd_ptr` / `cmd_len` carry the UTF-8 JSON `{"op": ...}` command object.
/// Answers `{"ok": true, "data": ...}` or `{"ok": false, "error": {"code", "message"}}`.
/// The caller owns the returned string and must release it through
/// `dns_license_free_json`. NULL is returned only on panic or when the
/// serialized answer contains an interior NUL byte.
///
/// # Safety
/// When `cmd_ptr` is non-NULL and `cmd_len > 0`, `cmd_ptr` must be valid
/// for reads of `cmd_len` bytes for the duration of the call. The bytes need
/// no NUL terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_license_engine_command_json(
    handle: u64,
    cmd_ptr: *const u8,
    cmd_len: usize,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let input = if cmd_ptr.is_null() {
            None
        } else if cmd_len == 0 {
            Some(&[][..])
        } else {
            // SAFETY: caller contract guarantees `cmd_ptr` is valid for reads
            // of `cmd_len` bytes for the duration of this call.
            Some(unsafe { std::slice::from_raw_parts(cmd_ptr, cmd_len) })
        };
        let json = eval_engine_command(handle, input);
        CString::new(json)
            .map_err(|_| log::error!("dns_license_engine_command_json: answer contains a NUL byte"))
            .ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_license_engine_command_json: panic");
            std::ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{dns_license_eval_json, dns_license_free_json};
    use serde_json::{json, Value};
    use std::ffi::CStr;

    fn call_raw(ptr: *const u8, len: usize) -> Option<Value> {
        // SAFETY: tests pass NULL, a live slice, or a zero-length pointer.
        let raw = unsafe { dns_license_eval_json(ptr, len) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: non-NULL result is a NUL-terminated UTF-8 string owned by the export.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("answer is UTF-8")
            .to_owned();
        // SAFETY: `raw` came from `dns_license_eval_json` and is freed once.
        unsafe { dns_license_free_json(raw) };
        Some(serde_json::from_str(&text).expect("answer is JSON"))
    }

    fn call_bytes(bytes: &[u8]) -> Value {
        call_raw(bytes.as_ptr(), bytes.len()).expect("envelope, not NULL")
    }

    #[test]
    fn null_ptr_returns_null_input_error() {
        for len in [0, 4] {
            let answer = call_raw(std::ptr::null(), len).expect("envelope, not NULL");
            assert_eq!(answer["ok"], json!(false), "{answer}");
            assert_eq!(answer["error"]["code"], json!("null_input"), "{answer}");
        }
    }

    #[test]
    fn invalid_utf8_returns_invalid_utf8_error() {
        let answer = call_bytes(b"{\"op\":\"\xff\"}");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_utf8"), "{answer}");
    }

    #[test]
    fn unknown_op_returns_unknown_op_error() {
        let answer = call_bytes(br#"{"op":"no_such_op"}"#);
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("unknown_op"), "{answer}");
    }

    #[test]
    fn request_budget_constants_round_trips_through_ffi() {
        let answer = call_bytes(br#"{"op":"request_budget_constants"}"#);
        assert_eq!(answer["ok"], json!(true), "{answer}");
        assert!(answer["data"]["per_request_secs"].is_number(), "{answer}");
        assert!(
            answer["data"]["max_requests_per_operation"].is_i64(),
            "{answer}"
        );
        assert!(answer["data"]["local_work_secs"].is_number(), "{answer}");
        assert!(answer["data"]["operation_secs"].is_number(), "{answer}");
    }

    #[test]
    fn hardware_read_macos_round_trips_through_ffi() {
        let answer = call_bytes(br#"{"op":"hardware_read_macos"}"#);
        assert_eq!(answer["ok"], json!(true), "{answer}");
        if cfg!(target_os = "macos") {
            assert_eq!(answer["data"]["readable"], json!(true), "{answer}");
            let fp = answer["data"]["fingerprint"]
                .as_str()
                .expect("fingerprint string");
            assert_eq!(fp.len(), 64);
            assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        } else {
            assert_eq!(answer["data"]["readable"], json!(false), "{answer}");
        }

        let extra = call_bytes(br#"{"op":"hardware_read_macos","extra":1}"#);
        assert_eq!(extra["ok"], json!(false), "{extra}");
        assert_eq!(extra["error"]["code"], json!("invalid_argument"), "{extra}");
    }

    #[test]
    fn free_accepts_null() {
        // SAFETY: NULL is documented as a no-op.
        unsafe { dns_license_free_json(std::ptr::null_mut()) };
    }

    #[test]
    fn engine_lifecycle_and_sync_commands_round_trip() {
        use super::{
            dns_license_engine_command_json, dns_license_engine_create, dns_license_engine_destroy,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = json!({
            "license_path": dir.path().join("license.json").display().to_string(),
            "account_id": "acct-test",
            "trial_policy_id": "trial-pol",
            "product_id": "prod-1",
            "public_key_hex": "0000000000000000000000000000000000000000000000000000000000000000",
            "expected_host": "api.keygen.sh",
            "request_timeout_secs": 5.0,
            "retry_base_delay_secs": 0.01,
            "retry_multiplier": 1.0,
            "retry_max_delay_secs": 0.01,
            "validation_wait_timeout_secs": 1.0,
            "machine_name": "Test Mac",
            "username": "tester",
            "hostname": "test.local",
        })
        .to_string();

        // SAFETY: `cfg` bytes live for the call.
        let handle = unsafe {
            dns_license_engine_create(
                1,
                cfg.as_ptr(),
                cfg.len(),
                None,
                None,
                None,
                None,
                None,
                None,
            )
        };
        assert_ne!(handle, 0);

        let send = |cmd: &str| -> Value {
            // SAFETY: `cmd` bytes live for the call.
            let raw = unsafe { dns_license_engine_command_json(handle, cmd.as_ptr(), cmd.len()) };
            assert!(!raw.is_null());
            // SAFETY: non-NULL C string returned by export.
            let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
            // SAFETY: owned by export, freed once.
            unsafe { dns_license_free_json(raw) };
            serde_json::from_str(&text).unwrap()
        };

        assert_eq!(
            send(r#"{"op":"cached_service_allowed"}"#)["data"]["allowed"],
            json!(false)
        );
        assert_eq!(
            send(r#"{"op":"is_validation_scheduled"}"#)["data"]["scheduled"],
            json!(false)
        );
        assert_eq!(
            send(r#"{"op":"set_services_running","running":true}"#)["ok"],
            json!(true)
        );
        assert_eq!(
            send(r#"{"op":"is_validation_scheduled"}"#)["data"]["scheduled"],
            json!(true)
        );
        assert_eq!(
            send(r#"{"op":"set_services_running","running":false}"#)["ok"],
            json!(true)
        );
        assert_eq!(
            send(r#"{"op":"is_validation_scheduled"}"#)["data"]["scheduled"],
            json!(false)
        );

        assert_eq!(dns_license_engine_destroy(handle), 1);
        assert_eq!(dns_license_engine_destroy(handle), 0);

        let after_destroy = send(r#"{"op":"cached_service_allowed"}"#);
        assert_eq!(after_destroy["ok"], json!(false));
        assert_eq!(after_destroy["error"]["code"], json!("invalid_argument"));
    }
}
