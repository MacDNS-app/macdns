// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! C-ABI bridge for the `macdns_captive` policy evaluator.
//!
//! Exports the pure-JSON policy evaluator (`dns_captive_eval_json` /
//! `dns_captive_free_json`) used by the App and hosts the persistent
//! `macdns-captive` Tokio runtime shared with `agent_ffi`. Every export
//! catches panics and returns a sentinel so unwinding never crosses the C
//! boundary.

use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;
#[cfg(test)]
use std::sync::RwLock;

/// Persistent lightweight Tokio runtime dedicated to captive portal detection.
/// Independent of `dns_init_in_process`/`dns_shutdown` so detection continues while the
/// resolver is stopped during approved full bypass.
static CAPTIVE_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

#[cfg(test)]
static TEST_PROBE_URL: OnceLock<RwLock<Option<String>>> = OnceLock::new();

pub(crate) fn captive_runtime() -> &'static tokio::runtime::Runtime {
    CAPTIVE_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("macdns-captive")
            .build()
            .expect("failed to build macdns-captive tokio runtime")
    })
}

#[cfg(test)]
fn test_probe_url_slot() -> &'static RwLock<Option<String>> {
    TEST_PROBE_URL.get_or_init(|| RwLock::new(None))
}

#[cfg(test)]
pub(crate) fn current_test_probe_url() -> Option<String> {
    test_probe_url_slot()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

#[cfg(test)]
pub(crate) fn set_test_probe_url(url: Option<String>) {
    *test_probe_url_slot()
        .write()
        .unwrap_or_else(|p| p.into_inner()) = url;
}

/// Evaluates one captive-portal policy op (`macdns_captive::abi`).
///
/// `meta_ptr` / `meta_len` carry the UTF-8 JSON `{"op": ...}` request object.
/// Answers `{"ok": true, "data": ...}` or, for an invalid request,
/// `{"ok": false, "error": {"code", "message"}}`. The caller owns the returned
/// string and must release it through `dns_captive_free_json`. NULL is
/// returned only on panic or when the serialized answer contains an interior
/// NUL byte.
///
/// # Safety
/// When `meta_ptr` is non-NULL and `meta_len > 0`, it must be valid for reads
/// of `meta_len` bytes for the duration of this call. The bytes need no NUL
/// terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_captive_eval_json(
    meta_ptr: *const u8,
    meta_len: usize,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let meta = if meta_ptr.is_null() {
            None
        } else if meta_len == 0 {
            Some(&[][..])
        } else {
            // SAFETY: caller contract guarantees `meta_ptr` is valid for reads
            // of `meta_len` bytes for the duration of this call.
            Some(unsafe { std::slice::from_raw_parts(meta_ptr, meta_len) })
        };
        let json = macdns_captive::abi::eval_json_bytes(meta);
        CString::new(json)
            .map_err(|_| log::error!("dns_captive_eval_json: answer contains a NUL byte"))
            .ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_captive_eval_json: panic");
            std::ptr::null_mut()
        }
    }
}

/// Releases a string returned by `dns_captive_eval_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by
/// `dns_captive_eval_json` and not yet released. Passing any other value is
/// undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_captive_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees `ptr` came from `CString::into_raw`.
        drop(unsafe { CString::from_raw(ptr) });
    }))
    .map_err(|_| log::error!("dns_captive_free_json: panic"));
}

#[cfg(test)]
mod tests {
    use super::{dns_captive_eval_json, dns_captive_free_json};
    use serde_json::{json, Value};
    use std::ffi::CStr;

    const DANGLING: *const u8 = std::ptr::NonNull::<u8>::dangling().as_ptr();

    fn call_raw(ptr: *const u8, len: usize) -> Option<Value> {
        // SAFETY: tests pass NULL, a live slice, or a zero-length pointer.
        let raw = unsafe { dns_captive_eval_json(ptr, len) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: non-NULL result is a NUL-terminated UTF-8 string owned by the export.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("answer is UTF-8")
            .to_owned();
        // SAFETY: `raw` came from `dns_captive_eval_json` and is freed once.
        unsafe { dns_captive_free_json(raw) };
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
    fn non_null_empty_bytes_returns_invalid_json_error() {
        let answer = call_raw(DANGLING, 0).expect("envelope, not NULL");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_json"), "{answer}");
    }

    #[test]
    fn invalid_utf8_returns_invalid_utf8_error() {
        let answer = call_bytes(b"{\"op\":\"\xff\"}");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_utf8"), "{answer}");
    }

    #[test]
    fn invalid_json_returns_invalid_json_error() {
        let answer = call_bytes(b"{not json");
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("invalid_json"), "{answer}");
    }

    #[test]
    fn unknown_op_returns_unknown_op_error() {
        let answer = call_bytes(br#"{"op":"no_such_op"}"#);
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(answer["error"]["code"], json!("unknown_op"), "{answer}");
    }

    #[test]
    fn compatibility_mode_round_trips_through_ffi() {
        let meta = br#"{"op":"compatibility_mode_from_flags","full_bypass_active":false,"forwarding":true}"#;
        let answer = call_bytes(meta);
        assert_eq!(
            answer,
            json!({"ok": true, "data": {"mode": "scoped_forwarding"}})
        );
    }

    #[test]
    fn fixture_only_ops_are_not_served() {
        let meta = br#"{"op":"connectivity_decide","http":"normal","direct_doh":"not_run","network_dns":"not_run","resolver":"unavailable"}"#;
        let answer = call_bytes(meta);
        assert_eq!(answer["error"]["code"], json!("unknown_op"), "{answer}");
    }

    #[test]
    fn free_accepts_null() {
        // SAFETY: NULL is documented as a no-op.
        unsafe { dns_captive_free_json(std::ptr::null_mut()) };
    }
}
