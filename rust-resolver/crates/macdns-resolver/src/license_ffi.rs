// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! C-ABI bridge for the `macdns_license` policy and storage evaluator.
//!
//! Exports the pure-JSON evaluator (`dns_license_eval_json` /
//! `dns_license_free_json`) used by the App's file fallback and shared helpers,
//! and hosts the persistent `macdns-license` Tokio runtime and native macOS
//! hardware/clock providers used by `agent_ffi`. Every export catches panics
//! and returns a sentinel so unwinding never crosses the C boundary.

use serde_json::{json, Value};
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const MAX_HARDWARE_META_BYTES: usize = 1_048_576;

/// Persistent lightweight Tokio runtime dedicated to license management.
/// Independent of `dns_init_in_process`/`dns_shutdown` so license validation, activation,
/// and retries continue across resolver restarts.
static LICENSE_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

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

/// Releases a string returned by `dns_license_eval_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by
/// `dns_license_eval_json` and not yet released. Passing any other value is
/// undefined behaviour.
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
}
