// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Live macOS system proxy resolver using `CFNetwork` (`CFNetworkCopySystemProxySettings`,
//! `CFNetworkCopyProxiesForURL`, and PAC execution via `CFNetworkExecuteProxyAutoConfigurationURL`
//! / `CFNetworkExecuteProxyAutoConfigurationScript`).
//!
//! Resolves per-request routes so network transitions, macOS exception lists,
//! HTTP/HTTPS/SOCKS5 proxies, and PAC scripts take effect immediately without
//! restarting the Agent. When macOS configures explicit proxy entries or a PAC
//! policy that produces no usable route (and no `DIRECT`), resolution fails
//! closed instead of bypassing the proxy with `Direct`.

use macdns_config::address::is_loopback_url;
use std::time::Duration;

/// Resolved proxy route candidate in failover priority order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacosProxyRoute {
    Direct,
    /// HTTP, HTTPS-tunnel, or SOCKS5h proxy URI (`http://...`, `socks5h://...`).
    Proxy(String),
}

const MAX_PROXY_ROUTES: usize = 8;

#[cfg(target_os = "macos")]
mod imp {
    use super::{is_loopback_url, MacosProxyRoute, MAX_PROXY_ROUTES};
    use std::ffi::{c_char, c_void};
    use std::ptr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFURLRef = *const c_void;
    type CFErrorRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFIndex = isize;
    type CFTypeID = usize;
    type CFStringEncoding = u32;
    type CFNumberType = isize;
    type CFTimeInterval = f64;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: CFNumberType = 4;

    type CFProxyAutoConfigurationResultCallback =
        extern "C" fn(client: *mut c_void, proxy_list: CFArrayRef, error: CFErrorRef);

    #[repr(C)]
    struct CFStreamClientContext {
        version: CFIndex,
        info: *mut c_void,
        retain: Option<extern "C" fn(*mut c_void) -> *mut c_void>,
        release: Option<extern "C" fn(*mut c_void)>,
        copy_description: Option<extern "C" fn(*mut c_void) -> CFStringRef>,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: CFStringEncoding,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetTypeID() -> CFTypeID;
        fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(
            length: CFIndex,
            encoding: CFStringEncoding,
        ) -> CFIndex;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: CFStringEncoding,
        ) -> u8;

        fn CFURLCreateWithBytes(
            allocator: CFAllocatorRef,
            url_bytes: *const u8,
            length: CFIndex,
            encoding: CFStringEncoding,
            base_url: CFURLRef,
        ) -> CFURLRef;
        fn CFURLGetTypeID() -> CFTypeID;

        fn CFArrayGetTypeID() -> CFTypeID;
        fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;

        fn CFDictionaryGetTypeID() -> CFTypeID;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;

        fn CFNumberGetTypeID() -> CFTypeID;
        fn CFNumberGetValue(
            number: CFNumberRef,
            the_type: CFNumberType,
            value_ptr: *mut c_void,
        ) -> u8;

        fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
        fn CFEqual(cf1: CFTypeRef, cf2: CFTypeRef) -> u8;
        fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);

        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRunInMode(
            mode: CFStringRef,
            seconds: CFTimeInterval,
            return_after_source_handled: u8,
        ) -> i32;
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
        fn CFErrorGetDomain(err: CFErrorRef) -> CFStringRef;
        fn CFErrorGetCode(err: CFErrorRef) -> CFIndex;
    }

    #[link(name = "CFNetwork", kind = "framework")]
    extern "C" {
        fn CFNetworkCopySystemProxySettings() -> CFDictionaryRef;
        fn CFNetworkCopyProxiesForURL(url: CFURLRef, proxy_settings: CFDictionaryRef)
            -> CFArrayRef;
        fn CFNetworkExecuteProxyAutoConfigurationURL(
            proxy_auto_config_url: CFURLRef,
            target_url: CFURLRef,
            cb: CFProxyAutoConfigurationResultCallback,
            client_context: *mut CFStreamClientContext,
        ) -> CFRunLoopSourceRef;
        fn CFNetworkExecuteProxyAutoConfigurationScript(
            proxy_auto_configuration_script: CFStringRef,
            target_url: CFURLRef,
            cb: CFProxyAutoConfigurationResultCallback,
            client_context: *mut CFStreamClientContext,
        ) -> CFRunLoopSourceRef;

        static kCFProxyTypeKey: CFStringRef;
        static kCFProxyHostNameKey: CFStringRef;
        static kCFProxyPortNumberKey: CFStringRef;
        static kCFProxyUsernameKey: CFStringRef;
        static kCFProxyPasswordKey: CFStringRef;
        static kCFProxyAutoConfigurationURLKey: CFStringRef;
        static kCFProxyAutoConfigurationJavaScriptKey: CFStringRef;

        static kCFProxyTypeNone: CFStringRef;
        static kCFProxyTypeHTTP: CFStringRef;
        static kCFProxyTypeHTTPS: CFStringRef;
        static kCFProxyTypeSOCKS: CFStringRef;
        static kCFProxyTypeAutoConfigurationURL: CFStringRef;
        static kCFProxyTypeAutoConfigurationJavaScript: CFStringRef;
    }

    struct CfGuard(CFTypeRef);

    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned retained CoreFoundation object.
                unsafe {
                    CFRelease(self.0);
                }
            }
        }
    }

    struct PacCallbackState {
        routes: Option<Result<Vec<MacosProxyRoute>, String>>,
        run_loop: Option<usize>,
    }

    extern "C" fn pac_context_retain(info: *mut c_void) -> *mut c_void {
        if info.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `info` was created via `Arc::into_raw` on `Arc<Mutex<PacCallbackState>>`.
        unsafe {
            Arc::increment_strong_count(info as *const Mutex<PacCallbackState>);
        }
        info
    }

    extern "C" fn pac_context_release(info: *mut c_void) {
        if info.is_null() {
            return;
        }
        // SAFETY: Matches `Arc::into_raw` / `pac_context_retain`.
        unsafe {
            Arc::decrement_strong_count(info as *const Mutex<PacCallbackState>);
        }
    }

    extern "C" fn pac_result_callback(
        client: *mut c_void,
        proxy_list: CFArrayRef,
        error: CFErrorRef,
    ) {
        if client.is_null() {
            return;
        }
        let outcome = if !error.is_null() {
            // SAFETY: `error` is a valid CFErrorRef for the duration of the callback.
            let (domain, code) = unsafe {
                let d = cf_string_to_string(CFErrorGetDomain(error) as CFTypeRef)
                    .unwrap_or_else(|| "unknown".to_string());
                let c = CFErrorGetCode(error);
                (d, c)
            };
            log::debug!("PAC resolution failed: domain={domain} code={code}");
            Err("Configured PAC proxy could not be resolved".to_string())
        } else if !proxy_list.is_null() {
            let parsed = parse_static_proxy_array(proxy_list);
            if parsed.is_empty() {
                Err("Configured PAC proxy returned no usable routes".to_string())
            } else {
                Ok(parsed)
            }
        } else {
            Err("Configured PAC proxy returned no routes".to_string())
        };

        // SAFETY: `client` stays valid for the duration of the callback because
        // `CFStreamClientContext` holds a strong `Arc` reference until CFNetwork
        // invokes `pac_context_release`.
        let state = unsafe { &*(client as *const Mutex<PacCallbackState>) };
        let run_loop_addr = {
            let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
            guard.routes = Some(outcome);
            guard.run_loop
        };
        if let Some(addr) = run_loop_addr {
            // SAFETY: `addr` was retained as a `CFRunLoopRef` until `run_pac_source` exits.
            unsafe {
                CFRunLoopStop(addr as CFRunLoopRef);
            }
        }
    }

    fn cf_string_from_str(s: &str) -> Option<CfGuard> {
        let len = CFIndex::try_from(s.len()).ok()?;
        // SAFETY: `s.as_ptr()` is valid for `len` UTF-8 bytes.
        let ptr = unsafe {
            CFStringCreateWithBytes(ptr::null(), s.as_ptr(), len, K_CF_STRING_ENCODING_UTF8, 0)
        };
        if ptr.is_null() {
            None
        } else {
            Some(CfGuard(ptr))
        }
    }

    fn cf_url_from_str(url: &str) -> Option<CfGuard> {
        let len = CFIndex::try_from(url.len()).ok()?;
        // SAFETY: `url.as_ptr()` is valid for `len` UTF-8 bytes.
        let ptr = unsafe {
            CFURLCreateWithBytes(
                ptr::null(),
                url.as_ptr(),
                len,
                K_CF_STRING_ENCODING_UTF8,
                ptr::null(),
            )
        };
        if ptr.is_null() {
            None
        } else {
            Some(CfGuard(ptr))
        }
    }

    fn cf_string_to_string(value: CFTypeRef) -> Option<String> {
        if value.is_null() {
            return None;
        }
        // SAFETY: `value` is a non-NULL CF object.
        if unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
            return None;
        }
        let cf_str = value as CFStringRef;
        // SAFETY: Verified to be a CFStringRef.
        let len = unsafe { CFStringGetLength(cf_str) };
        if len < 0 {
            return None;
        }
        // SAFETY: Verified to be a CFStringRef.
        let max_size = unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
        if max_size < 0 {
            return None;
        }
        let cap = usize::try_from(max_size).ok()?.checked_add(1)?;
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` has capacity `cap` >= 1.
        let ok = unsafe {
            CFStringGetCString(
                cf_str,
                buf.as_mut_ptr().cast::<c_char>(),
                CFIndex::try_from(cap).ok()?,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..nul].to_vec()).ok()
    }

    fn cf_number_to_u16(value: CFTypeRef) -> Option<u16> {
        if value.is_null() {
            return None;
        }
        // SAFETY: `value` is a non-NULL CF object.
        if unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
            return None;
        }
        let mut num: i64 = 0;
        // SAFETY: Verified CFNumberRef and `num` matches `K_CF_NUMBER_SINT64_TYPE`.
        let ok = unsafe {
            CFNumberGetValue(
                value as CFNumberRef,
                K_CF_NUMBER_SINT64_TYPE,
                (&mut num as *mut i64).cast::<c_void>(),
            )
        };
        if ok == 0 || !(1..=65535).contains(&num) {
            return None;
        }
        u16::try_from(num).ok()
    }

    fn cf_equal(a: CFTypeRef, b: CFTypeRef) -> bool {
        if a.is_null() || b.is_null() {
            return false;
        }
        // SAFETY: Both arguments are non-NULL CF objects.
        unsafe { CFEqual(a, b) != 0 }
    }

    fn percent_encode_userinfo(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for byte in raw.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(byte as char);
            } else {
                out.push('%');
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0F) as usize] as char);
            }
        }
        out
    }

    fn build_proxy_uri(
        scheme: &str,
        host: &str,
        port: u16,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Option<String> {
        let trimmed = host.trim();
        if trimmed.is_empty()
            || trimmed.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'@' | b'/' | b'?' | b'#')
            })
        {
            return None;
        }
        let formatted_host = if trimmed.contains(':') && !trimmed.starts_with('[') {
            format!("[{trimmed}]")
        } else {
            trimmed.to_string()
        };
        let auth = match (username, password) {
            (Some(u), Some(p)) if !u.is_empty() => format!(
                "{}:{}@",
                percent_encode_userinfo(u),
                percent_encode_userinfo(p)
            ),
            (Some(u), None) if !u.is_empty() => format!("{}@", percent_encode_userinfo(u)),
            _ => String::new(),
        };
        Some(format!("{scheme}://{auth}{formatted_host}:{port}"))
    }

    fn push_route(out: &mut Vec<MacosProxyRoute>, route: MacosProxyRoute) {
        if out.len() >= MAX_PROXY_ROUTES {
            return;
        }
        if out.last() != Some(&route) {
            out.push(route);
        }
    }

    fn parse_static_proxy_entry(dict: CFDictionaryRef) -> Option<MacosProxyRoute> {
        if dict.is_null() {
            return None;
        }
        // SAFETY: `dict` is a non-NULL CF object.
        if unsafe { CFGetTypeID(dict) != CFDictionaryGetTypeID() } {
            return None;
        }
        // SAFETY: `kCFProxyTypeKey` and type constants are immutable CFNetwork globals.
        let proxy_type = unsafe { CFDictionaryGetValue(dict, kCFProxyTypeKey) };
        if proxy_type.is_null() {
            return None;
        }
        // SAFETY: Immutable CFNetwork globals.
        unsafe {
            if cf_equal(proxy_type, kCFProxyTypeNone) {
                return Some(MacosProxyRoute::Direct);
            }
            let scheme = if cf_equal(proxy_type, kCFProxyTypeHTTP)
                || cf_equal(proxy_type, kCFProxyTypeHTTPS)
            {
                "http"
            } else if cf_equal(proxy_type, kCFProxyTypeSOCKS) {
                "socks5h"
            } else {
                return None;
            };
            let host = cf_string_to_string(CFDictionaryGetValue(dict, kCFProxyHostNameKey))?;
            let port = cf_number_to_u16(CFDictionaryGetValue(dict, kCFProxyPortNumberKey))?;
            let username = cf_string_to_string(CFDictionaryGetValue(dict, kCFProxyUsernameKey));
            let password = cf_string_to_string(CFDictionaryGetValue(dict, kCFProxyPasswordKey));
            let uri = build_proxy_uri(
                scheme,
                &host,
                port,
                username.as_deref(),
                password.as_deref(),
            )?;
            Some(MacosProxyRoute::Proxy(uri))
        }
    }

    fn parse_static_proxy_array(array: CFArrayRef) -> Vec<MacosProxyRoute> {
        if array.is_null() {
            return Vec::new();
        }
        // SAFETY: `array` is a non-NULL CF object.
        if unsafe { CFGetTypeID(array) != CFArrayGetTypeID() } {
            return Vec::new();
        }
        // SAFETY: Verified CFArrayRef.
        let count = unsafe { CFArrayGetCount(array) };
        let mut routes = Vec::new();
        for idx in 0..count {
            if routes.len() >= MAX_PROXY_ROUTES {
                break;
            }
            // SAFETY: `0 <= idx < count`.
            let entry = unsafe { CFArrayGetValueAtIndex(array, idx) };
            if let Some(route) = parse_static_proxy_entry(entry) {
                push_route(&mut routes, route);
            }
        }
        routes
    }

    fn run_pac_source(
        create_source: impl FnOnce(&mut CFStreamClientContext) -> CFRunLoopSourceRef,
        timeout: Duration,
    ) -> Result<Vec<MacosProxyRoute>, String> {
        if timeout.is_zero() {
            return Err("Request timed out".to_string());
        }
        let Some(mode) = cf_string_from_str("app.macdns.pac.resolve") else {
            return Err("Configured PAC proxy could not be initialized".to_string());
        };

        // SAFETY: Current thread always owns a valid CFRunLoop.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        if run_loop.is_null() {
            return Err("Configured PAC proxy could not be initialized".to_string());
        }
        // Retain the run loop across the PAC execution so the callback pointer stays valid.
        // SAFETY: `run_loop` is non-NULL.
        unsafe {
            CFRetain(run_loop as CFTypeRef);
        }
        let _run_loop_guard = CfGuard(run_loop as CFTypeRef);

        let state = Arc::new(Mutex::new(PacCallbackState {
            routes: None,
            run_loop: Some(run_loop as usize),
        }));
        let raw_state = Arc::into_raw(Arc::clone(&state)) as *mut c_void;

        let mut context = CFStreamClientContext {
            version: 0,
            info: raw_state,
            retain: Some(pac_context_retain),
            release: Some(pac_context_release),
            copy_description: None,
        };

        let source = create_source(&mut context);
        // Drop the local raw ownership now that `create_source` either retained it
        // (via `pac_context_retain`) or failed and returned NULL.
        // SAFETY: Matches `Arc::into_raw` above.
        unsafe {
            Arc::decrement_strong_count(raw_state as *const Mutex<PacCallbackState>);
        }
        if source.is_null() {
            return Err("Configured PAC proxy could not be executed".to_string());
        }
        let _source_guard = CfGuard(source as CFTypeRef);

        let deadline = Instant::now() + timeout;
        // SAFETY: Valid mode string on current thread's run loop.
        unsafe {
            CFRunLoopAddSource(run_loop, source, mode.0 as CFStringRef);
        }

        loop {
            let done = state
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .routes
                .is_some();
            if done {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            // SAFETY: Valid mode string on current thread's run loop.
            unsafe {
                CFRunLoopRunInMode(mode.0 as CFStringRef, remaining.as_secs_f64(), 1);
            }
        }

        // Prevent a late callback (after timeout) from touching our run loop, then detach.
        {
            let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
            guard.run_loop = None;
        }
        // SAFETY: Detach and invalidate before dropping `_source_guard`.
        unsafe {
            CFRunLoopRemoveSource(run_loop, source, mode.0 as CFStringRef);
            CFRunLoopSourceInvalidate(source);
        }

        let result = state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .routes
            .take()
            .unwrap_or_else(|| Err("Request timed out".to_string()));
        result
    }

    #[cfg(test)]
    pub fn resolve_pac_script_sync(
        script: &str,
        target_url: &str,
        timeout: Duration,
    ) -> Result<Vec<MacosProxyRoute>, String> {
        let Some(cf_script) = cf_string_from_str(script) else {
            return Err("Invalid PAC script".to_string());
        };
        let Some(cf_target) = cf_url_from_str(target_url) else {
            return Err("Invalid target URL".to_string());
        };
        run_pac_source(
            |ctx| {
                // SAFETY: Valid CFString, CFURL, callback, and CFStreamClientContext.
                unsafe {
                    CFNetworkExecuteProxyAutoConfigurationScript(
                        cf_script.0 as CFStringRef,
                        cf_target.0 as CFURLRef,
                        pac_result_callback,
                        ctx,
                    )
                }
            },
            timeout,
        )
    }

    #[cfg(test)]
    pub fn resolve_pac_url_sync(
        pac_url: &str,
        target_url: &str,
        timeout: Duration,
    ) -> Result<Vec<MacosProxyRoute>, String> {
        let Some(cf_pac_url) = cf_url_from_str(pac_url) else {
            return Err("Invalid PAC URL".to_string());
        };
        let Some(cf_target) = cf_url_from_str(target_url) else {
            return Err("Invalid target URL".to_string());
        };
        run_pac_source(
            |ctx| {
                // SAFETY: Valid CFURLs, callback, and CFStreamClientContext.
                unsafe {
                    CFNetworkExecuteProxyAutoConfigurationURL(
                        cf_pac_url.0 as CFURLRef,
                        cf_target.0 as CFURLRef,
                        pac_result_callback,
                        ctx,
                    )
                }
            },
            timeout,
        )
    }

    pub fn resolve_system_proxies_sync(
        url: &str,
        timeout: Duration,
    ) -> Result<Vec<MacosProxyRoute>, String> {
        if is_loopback_url(url) {
            return Ok(vec![MacosProxyRoute::Direct]);
        }
        let deadline = Instant::now() + timeout;
        // SAFETY: Takes no arguments; returns retained CFDictionaryRef or NULL.
        let settings_ptr = unsafe { CFNetworkCopySystemProxySettings() };
        if settings_ptr.is_null() {
            return Ok(vec![MacosProxyRoute::Direct]);
        }
        let _settings_guard = CfGuard(settings_ptr as CFTypeRef);

        let Some(cf_url) = cf_url_from_str(url) else {
            return Err("Invalid URL for system proxy lookup".to_string());
        };
        // SAFETY: `cf_url` and `settings_ptr` are valid non-NULL CF objects.
        let proxies_ptr = unsafe { CFNetworkCopyProxiesForURL(cf_url.0 as CFURLRef, settings_ptr) };
        if proxies_ptr.is_null() {
            return Ok(vec![MacosProxyRoute::Direct]);
        }
        let _proxies_guard = CfGuard(proxies_ptr as CFTypeRef);

        // SAFETY: Verified non-NULL CFArray returned by CFNetworkCopyProxiesForURL.
        let count = unsafe { CFArrayGetCount(proxies_ptr) };
        if count <= 0 {
            return Ok(vec![MacosProxyRoute::Direct]);
        }

        let mut routes = Vec::new();
        let mut last_error: Option<String> = None;

        for idx in 0..count {
            if routes.len() >= MAX_PROXY_ROUTES {
                break;
            }
            // SAFETY: `0 <= idx < count`.
            let entry = unsafe { CFArrayGetValueAtIndex(proxies_ptr, idx) };
            if entry.is_null() || unsafe { CFGetTypeID(entry) != CFDictionaryGetTypeID() } {
                continue;
            }
            let dict = entry as CFDictionaryRef;
            // SAFETY: Immutable CFNetwork globals.
            let proxy_type = unsafe { CFDictionaryGetValue(dict, kCFProxyTypeKey) };
            if proxy_type.is_null() {
                continue;
            }

            if let Some(static_route) = parse_static_proxy_entry(dict) {
                push_route(&mut routes, static_route);
                continue;
            }

            // SAFETY: Immutable CFNetwork globals.
            let is_pac_url = unsafe { cf_equal(proxy_type, kCFProxyTypeAutoConfigurationURL) };
            let is_pac_js =
                unsafe { cf_equal(proxy_type, kCFProxyTypeAutoConfigurationJavaScript) };

            if is_pac_url {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    last_error = Some("Request timed out".to_string());
                    break;
                }
                // SAFETY: Valid dictionary and immutable global key.
                let pac_url_val =
                    unsafe { CFDictionaryGetValue(dict, kCFProxyAutoConfigurationURLKey) };
                if !pac_url_val.is_null() && unsafe { CFGetTypeID(pac_url_val) == CFURLGetTypeID() }
                {
                    match run_pac_source(
                        |ctx| {
                            // SAFETY: Valid CFURLs and context.
                            unsafe {
                                CFNetworkExecuteProxyAutoConfigurationURL(
                                    pac_url_val as CFURLRef,
                                    cf_url.0 as CFURLRef,
                                    pac_result_callback,
                                    ctx,
                                )
                            }
                        },
                        remaining,
                    ) {
                        Ok(pac_routes) => {
                            for route in pac_routes {
                                push_route(&mut routes, route);
                            }
                        }
                        Err(err) => last_error = Some(err),
                    }
                }
            } else if is_pac_js {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    last_error = Some("Request timed out".to_string());
                    break;
                }
                // SAFETY: Valid dictionary and immutable global key.
                let pac_js_val =
                    unsafe { CFDictionaryGetValue(dict, kCFProxyAutoConfigurationJavaScriptKey) };
                if !pac_js_val.is_null()
                    && unsafe { CFGetTypeID(pac_js_val) == CFStringGetTypeID() }
                {
                    match run_pac_source(
                        |ctx| {
                            // SAFETY: Valid CFString, CFURL, and context.
                            unsafe {
                                CFNetworkExecuteProxyAutoConfigurationScript(
                                    pac_js_val as CFStringRef,
                                    cf_url.0 as CFURLRef,
                                    pac_result_callback,
                                    ctx,
                                )
                            }
                        },
                        remaining,
                    ) {
                        Ok(pac_routes) => {
                            for route in pac_routes {
                                push_route(&mut routes, route);
                            }
                        }
                        Err(err) => last_error = Some(err),
                    }
                }
            }
        }

        if routes.is_empty() {
            return Err(
                last_error.unwrap_or_else(|| "Configured system proxy cannot be used".to_string())
            );
        }
        Ok(routes)
    }
}

/// Resolves the live macOS system proxy route list (including exceptions,
/// HTTP/HTTPS/SOCKS5 proxies, and PAC) for `url` within `timeout`, never
/// blocking Tokio worker threads.
pub async fn resolve_system_proxies(
    url: &str,
    timeout: Duration,
) -> Result<Vec<MacosProxyRoute>, String> {
    if is_loopback_url(url) {
        return Ok(vec![MacosProxyRoute::Direct]);
    }
    #[cfg(target_os = "macos")]
    {
        let owned_url = url.to_string();
        let handle = tokio::task::spawn_blocking(move || {
            imp::resolve_system_proxies_sync(&owned_url, timeout)
        });
        match tokio::time::timeout(timeout, handle).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("System proxy resolution failed".to_string()),
            Err(_) => Err("Request timed out".to_string()),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = timeout;
        Ok(vec![MacosProxyRoute::Direct])
    }
}

/// Adapter wiring macOS `CFNetwork` dynamic proxy resolution into `macdns-license`.
pub struct MacosLicenseProxyResolver;

impl macdns_license::client::SystemProxyResolver for MacosLicenseProxyResolver {
    fn resolve_routes<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> macdns_license::client::BoxFuture<
        'a,
        Result<Vec<macdns_license::client::ProxyRoute>, String>,
    > {
        Box::pin(async move {
            resolve_system_proxies(url, timeout).await.map(|routes| {
                routes
                    .into_iter()
                    .map(|route| match route {
                        MacosProxyRoute::Direct => macdns_license::client::ProxyRoute::Direct,
                        MacosProxyRoute::Proxy(uri) => {
                            macdns_license::client::ProxyRoute::Proxy(uri)
                        }
                    })
                    .collect()
            })
        })
    }
}

/// Adapter wiring macOS `CFNetwork` dynamic proxy resolution into `macdns-captive`.
pub struct MacosCaptiveProxyResolver;

impl macdns_captive::http_probe::SystemProxyResolver for MacosCaptiveProxyResolver {
    fn resolve_routes<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Vec<macdns_captive::http_probe::ProxyRoute>, String>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            resolve_system_proxies(url, timeout).await.map(|routes| {
                routes
                    .into_iter()
                    .map(|route| match route {
                        MacosProxyRoute::Direct => macdns_captive::http_probe::ProxyRoute::Direct,
                        MacosProxyRoute::Proxy(uri) => {
                            macdns_captive::http_probe::ProxyRoute::Proxy(uri)
                        }
                    })
                    .collect()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_detection_matches_ipv4_ipv6_and_localhost() {
        assert!(is_loopback_url("http://127.0.0.1:8080/v1/test"));
        assert!(is_loopback_url("http://[::1]:8080/v1/test"));
        assert!(is_loopback_url("https://localhost/v1/test"));
        assert!(is_loopback_url("https://sub.LOCALHOST./v1/test"));
        assert!(!is_loopback_url("https://api.keygen.sh/v1/accounts"));
        assert!(!is_loopback_url(
            "http://captive.apple.com/hotspot-detect.html"
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_cfnetwork_pac_script_evaluates_http_socks_and_direct_failover() {
        let pac = r#"
            function FindProxyForURL(url, host) {
                if (host === "api.keygen.sh") {
                    return "PROXY 127.0.0.1:8888; DIRECT";
                }
                if (host === "socks-only.example") {
                    return "SOCKS 127.0.0.1:1080";
                }
                if (host === "socks-then-direct.example") {
                    return "SOCKS 127.0.0.1:1080; DIRECT";
                }
                return "DIRECT";
            }
        "#;
        let routes = imp::resolve_pac_script_sync(
            pac,
            "https://api.keygen.sh/v1/accounts/test",
            Duration::from_secs(3),
        )
        .expect("HTTP PAC");
        assert_eq!(
            routes,
            vec![
                MacosProxyRoute::Proxy("http://127.0.0.1:8888".to_string()),
                MacosProxyRoute::Direct,
            ]
        );

        let socks_only = imp::resolve_pac_script_sync(
            pac,
            "https://socks-only.example/v1/accounts/test",
            Duration::from_secs(3),
        )
        .expect("SOCKS-only PAC must preserve mandatory SOCKS route");
        assert_eq!(
            socks_only,
            vec![MacosProxyRoute::Proxy(
                "socks5h://127.0.0.1:1080".to_string()
            )]
        );

        let socks_failover = imp::resolve_pac_script_sync(
            pac,
            "https://socks-then-direct.example/v1/accounts/test",
            Duration::from_secs(3),
        )
        .expect("SOCKS5 failover PAC");
        assert_eq!(
            socks_failover,
            vec![
                MacosProxyRoute::Proxy("socks5h://127.0.0.1:1080".to_string()),
                MacosProxyRoute::Direct,
            ]
        );

        let direct_routes =
            imp::resolve_pac_script_sync(pac, "https://example.com/", Duration::from_secs(3))
                .expect("direct PAC");
        assert_eq!(direct_routes, vec![MacosProxyRoute::Direct]);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_cfnetwork_pac_url_fetches_and_evaluates_local_pac_file() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback PAC server");
        let addr = listener.local_addr().expect("PAC server addr");
        let pac_body =
            "function FindProxyForURL(url, host) { return 'PROXY 127.0.0.1:9443; DIRECT'; }";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac_body.len(),
            pac_body
        );

        tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let resp = response.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let Ok(n) = socket.read(&mut req_buf).await else {
                        return;
                    };
                    // macOS CFNetwork may probe HTTPS first (TLS ClientHello 0x16) before falling
                    // back to cleartext HTTP for an `http://` PAC URL.
                    if n > 0 && req_buf[..n].starts_with(b"GET ") {
                        let _ = socket.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });

        let pac_url = format!("http://{addr}/proxy.pac");
        let routes = tokio::task::spawn_blocking(move || {
            imp::resolve_pac_url_sync(
                &pac_url,
                "https://api.keygen.sh/v1/accounts/test",
                Duration::from_secs(5),
            )
        })
        .await
        .expect("spawn_blocking")
        .expect("PAC URL must resolve");

        assert_eq!(
            routes,
            vec![
                MacosProxyRoute::Proxy("http://127.0.0.1:9443".to_string()),
                MacosProxyRoute::Direct,
            ]
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_cfnetwork_unreachable_pac_url_fails_closed_instead_of_direct() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dead");
        let dead_port = dead.local_addr().expect("dead addr").port();
        drop(dead);

        let pac_url = format!("http://127.0.0.1:{dead_port}/missing.pac");
        let result = tokio::task::spawn_blocking(move || {
            imp::resolve_pac_url_sync(
                &pac_url,
                "https://api.keygen.sh/v1/accounts/test",
                Duration::from_secs(3),
            )
        })
        .await
        .expect("spawn_blocking");

        assert!(
            result.is_err(),
            "unreachable mandatory PAC URL must fail closed, got {result:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_live_system_proxy_query_bypasses_loopback() {
        let loopback = resolve_system_proxies("http://127.0.0.1:1/test", Duration::from_secs(2))
            .await
            .expect("loopback must always resolve to Direct");
        assert_eq!(loopback, vec![MacosProxyRoute::Direct]);

        // Live query against api.keygen.sh must either return valid routes or an explicit error,
        // never an empty Ok(vec![]).
        match resolve_system_proxies("https://api.keygen.sh/v1/accounts", Duration::from_secs(3))
            .await
        {
            Ok(routes) => assert!(!routes.is_empty()),
            Err(err) => assert!(!err.is_empty()),
        }
    }
}
