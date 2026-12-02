// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! macOS hardware identity reader (`IOPlatformExpertDevice` + `sysctlbyname("hw.model")`).
//!
//! Mirrors `LicenseManager.readHardwareIdentity()` byte-for-byte so the derived
//! 1.x machine fingerprint matches existing trials and seats.

use macdns_license::fingerprint::{HardwareIdentityReading, HardwareIdentitySource, Serial};
use std::ffi::{c_char, c_void, CStr};
use std::ptr;

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFIndex = isize;
type CFTypeID = usize;
type CFStringEncoding = u32;

type IoObjectT = u32;
type IoServiceT = IoObjectT;
type IoRegistryEntryT = IoObjectT;
type MachPortT = u32;
type KernReturnT = i32;

const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
const K_IO_MAIN_PORT_DEFAULT: MachPortT = 0;
const KERN_SUCCESS: KernReturnT = 0;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    fn IOServiceGetMatchingService(
        main_port: MachPortT,
        matching: CFMutableDictionaryRef,
    ) -> IoServiceT;
    fn IORegistryEntryCreateCFProperties(
        entry: IoRegistryEntryT,
        properties: *mut CFMutableDictionaryRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> KernReturnT;
    fn IOObjectRelease(object: IoObjectT) -> KernReturnT;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const c_char,
        encoding: CFStringEncoding,
    ) -> CFStringRef;
    fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
    fn CFStringGetTypeID() -> CFTypeID;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: CFStringEncoding) -> CFIndex;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: CFStringEncoding,
    ) -> u8;
    fn CFRelease(cf: CFTypeRef);
}

struct IoObjectGuard(IoObjectT);

impl Drop for IoObjectGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is a retained IOKit handle owned by this guard.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }
}

struct CfGuard(CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a retained CoreFoundation object owned by this guard.
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

/// Reads a single snapshot of `IOPlatformExpertDevice` properties and `hw.model`.
///
/// Taking all registry properties in one `IORegistryEntryCreateCFProperties`
/// call distinguishes a failed registry read (`None`) from a valid read where
/// `IOPlatformSerialNumber` is absent or not a string (`Serial::Absent`).
pub fn read_hardware_identity() -> Option<HardwareIdentityReading> {
    // SAFETY: `c"IOPlatformExpertDevice"` is a static NUL-terminated ASCII string.
    let matching = unsafe { IOServiceMatching(c"IOPlatformExpertDevice".as_ptr()) };
    if matching.is_null() {
        return None;
    }

    // SAFETY: `matching` is a non-NULL dictionary returned by `IOServiceMatching`;
    // `IOServiceGetMatchingService` consumes one reference to it even on failure.
    let service = unsafe { IOServiceGetMatchingService(K_IO_MAIN_PORT_DEFAULT, matching) };
    if service == 0 {
        return None;
    }
    let _service_guard = IoObjectGuard(service);

    let mut properties: CFMutableDictionaryRef = ptr::null_mut();
    // SAFETY: `service` is a valid IOKit registry entry and `properties` is a valid out-pointer.
    let kr = unsafe { IORegistryEntryCreateCFProperties(service, &mut properties, ptr::null(), 0) };
    if kr != KERN_SUCCESS || properties.is_null() {
        return None;
    }
    let _properties_guard = CfGuard(properties.cast_const());

    let platform_uuid = match read_cf_dict_string(properties.cast_const(), c"IOPlatformUUID") {
        CfStringLookup::Present(value) if !value.is_empty() => value,
        _ => return None,
    };

    let model_identifier = read_model_identifier()?;
    if model_identifier.is_empty() {
        return None;
    }

    let serial = match read_cf_dict_string(properties.cast_const(), c"IOPlatformSerialNumber") {
        CfStringLookup::Present(value) => Serial::Present(value),
        CfStringLookup::Absent => Serial::Absent,
        // A present CFString that could not be converted is a read failure, not
        // proof that this Mac has no serial number.
        CfStringLookup::ReadFailed => return None,
    };

    Some(HardwareIdentityReading {
        platform_uuid,
        serial,
        model_identifier,
    })
}

enum CfStringLookup {
    Present(String),
    Absent,
    ReadFailed,
}

fn read_cf_dict_string(dict: CFDictionaryRef, key: &CStr) -> CfStringLookup {
    // SAFETY: `key` is a valid NUL-terminated UTF-8 C string.
    let cf_key =
        unsafe { CFStringCreateWithCString(ptr::null(), key.as_ptr(), K_CF_STRING_ENCODING_UTF8) };
    if cf_key.is_null() {
        return CfStringLookup::ReadFailed;
    }
    let _key_guard = CfGuard(cf_key);

    // SAFETY: `dict` is a valid CFDictionaryRef and `cf_key` is a valid CFStringRef.
    // `CFDictionaryGetValue` follows the Get rule (borrowed reference; do not release).
    let raw_val = unsafe { CFDictionaryGetValue(dict, cf_key) };
    if raw_val.is_null() {
        return CfStringLookup::Absent;
    }

    // SAFETY: `raw_val` is a non-NULL CoreFoundation object borrowed from `dict`.
    let is_string = unsafe { CFGetTypeID(raw_val) == CFStringGetTypeID() };
    if !is_string {
        return CfStringLookup::Absent;
    }

    match cf_string_to_rust(raw_val) {
        Some(value) => CfStringLookup::Present(value),
        None => CfStringLookup::ReadFailed,
    }
}

fn cf_string_to_rust(cf_str: CFStringRef) -> Option<String> {
    // SAFETY: caller verified `cf_str` is a non-NULL `CFStringRef`.
    let length = unsafe { CFStringGetLength(cf_str) };
    if length < 0 {
        return None;
    }

    // SAFETY: `length >= 0` and `K_CF_STRING_ENCODING_UTF8` is a valid encoding.
    let max_size = unsafe { CFStringGetMaximumSizeForEncoding(length, K_CF_STRING_ENCODING_UTF8) };
    if max_size < 0 {
        return None;
    }

    let buf_len = usize::try_from(max_size).ok()?.checked_add(1)?;
    let buf_len_cf = CFIndex::try_from(buf_len).ok()?;
    let mut buf = vec![0u8; buf_len];

    // SAFETY: `buf` is writable for `buf_len_cf` bytes and `cf_str` is a valid `CFStringRef`.
    let ok = unsafe {
        CFStringGetCString(
            cf_str,
            buf.as_mut_ptr().cast::<c_char>(),
            buf_len_cf,
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if ok == 0 {
        return None;
    }

    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..nul_pos]).ok().map(str::to_owned)
}

fn read_model_identifier() -> Option<String> {
    let name = c"hw.model";
    let mut size: libc::size_t = 0;
    // SAFETY: standard `sysctlbyname` size query with a NUL-terminated name.
    if unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    } != 0
        || size == 0
    {
        return None;
    }

    let mut buf = vec![0u8; size];
    // SAFETY: `buf` is valid for writes of `size` bytes.
    if unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }

    let slice = &buf[..size.min(buf.len())];
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let model = std::str::from_utf8(&slice[..nul_pos]).ok()?.to_owned();
    if model.is_empty() {
        return None;
    }
    Some(model)
}

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCDynamicStoreCopyComputerName(
        store: *const c_void,
        name_encoding: *mut CFStringEncoding,
    ) -> CFStringRef;
}

/// Reads computer name, username, and hostname lazily for Keygen machine
/// activation and trial registration, avoiding `Host.current()` main-thread
/// stalls during Agent startup.
pub fn read_host_metadata() -> macdns_license::client::MachineHostMetadata {
    let machine_name = read_computer_name().unwrap_or_else(|| "Mac".to_string());
    let hostname = read_hostname();
    let username = read_username();
    macdns_license::client::MachineHostMetadata {
        machine_name,
        username,
        hostname,
    }
}

fn read_computer_name() -> Option<String> {
    // SAFETY: Passing NULL requests a temporary SystemConfiguration session.
    let ptr = unsafe { SCDynamicStoreCopyComputerName(ptr::null(), ptr::null_mut()) };
    if ptr.is_null() {
        return None;
    }
    let _guard = CfGuard(ptr);
    let name = cf_string_to_rust(ptr)?;
    let trimmed = name.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast::<c_char>(), buf.len()) } == 0 {
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if let Ok(name) = std::str::from_utf8(&buf[..nul]) {
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    String::new()
}

fn read_username() -> String {
    // SAFETY: `geteuid` and `getpwuid_r` operate on stack-local buffers.
    unsafe {
        let uid = libc::geteuid();
        let mut pwd = std::mem::zeroed::<libc::passwd>();
        let mut result: *mut libc::passwd = ptr::null_mut();
        let mut buf = vec![0u8; 4096];
        if libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
            &mut result,
        ) == 0
            && !result.is_null()
            && !pwd.pw_name.is_null()
        {
            if let Ok(name) = CStr::from_ptr(pwd.pw_name).to_str() {
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
    }
    std::env::var("USER").unwrap_or_default()
}

/// Live macOS hardware identity source backed by IOKit and `sysctlbyname`.
pub struct MacosHardwareIdentitySource;

impl HardwareIdentitySource for MacosHardwareIdentitySource {
    fn read(&self) -> Option<HardwareIdentityReading> {
        read_hardware_identity()
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::{read_hardware_identity, read_host_metadata, MacosHardwareIdentitySource};
    use macdns_license::client::{
        BoxFuture, KeygenHttpRequest, KeygenHttpResponse, KeygenHttpTransport,
    };
    use macdns_license::fingerprint::{fingerprint, HardwareIdentitySource, Serial};
    use macdns_license::manager::{LicenseEngineConfig, LicenseManager};
    use macdns_license::verifier;
    use ring::digest;
    use serde_json::Value;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    fn parse_ioreg_string_property(output: &str, key: &str) -> Option<String> {
        let prefix = format!("\"{key}\" = \"");
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(&prefix) {
                if let Some(value) = rest.strip_suffix('"') {
                    return Some(value.to_string());
                }
            }
        }
        None
    }

    fn reference_v1_sha256(platform_uuid: &str, serial: Option<&str>, model: &str) -> String {
        let mut components = vec![platform_uuid];
        if let Some(serial) = serial {
            components.push(serial);
        }
        components.push(model);
        let joined = components.join("|");
        digest::digest(&digest::SHA256, joined.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    struct RecordingOfflineTransport {
        observed_meta_keys: Arc<Mutex<Vec<String>>>,
    }

    impl KeygenHttpTransport for RecordingOfflineTransport {
        fn send<'a>(
            &'a self,
            request: KeygenHttpRequest,
        ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
            let observed = Arc::clone(&self.observed_meta_keys);
            Box::pin(async move {
                if let Some(body) = request.body.as_deref() {
                    if let Ok(json) = serde_json::from_slice::<Value>(body) {
                        if let Some(key) = json
                            .get("meta")
                            .and_then(|meta| meta.get("key"))
                            .and_then(Value::as_str)
                        {
                            observed
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .push(key.to_string());
                        }
                    }
                }
                Err("Simulated offline transport".to_string())
            })
        }
    }

    #[test]
    fn live_macos_hardware_identity_produces_valid_fingerprint() {
        let reading = read_hardware_identity().expect("live macOS must expose hardware identity");
        assert!(!reading.platform_uuid.is_empty());
        assert!(!reading.model_identifier.is_empty());

        let computed =
            fingerprint(&reading).expect("live hardware reading must yield a fingerprint");
        assert_eq!(computed.len(), 64);
        assert!(computed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let from_source = MacosHardwareIdentitySource
            .read()
            .expect("source read must succeed");
        assert_eq!(fingerprint(&from_source), Some(computed));
    }

    #[test]
    fn live_macos_host_metadata_populates_machine_name_username_and_hostname() {
        let meta = read_host_metadata();
        assert!(!meta.machine_name.is_empty());
        assert!(!meta.username.is_empty());
        assert!(!meta.hostname.is_empty());
    }

    #[test]
    fn macos_hardware_identity_matches_ioreg_and_sysctl_byte_for_byte() {
        let ioreg_output = Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .expect("run ioreg");
        assert!(ioreg_output.status.success(), "ioreg exited with error");
        let ioreg_stdout = String::from_utf8(ioreg_output.stdout).expect("ioreg UTF-8");

        let sysctl_output = Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.model"])
            .output()
            .expect("run sysctl");
        assert!(sysctl_output.status.success(), "sysctl exited with error");
        let expected_model = String::from_utf8(sysctl_output.stdout)
            .expect("sysctl UTF-8")
            .trim_end_matches(['\r', '\n'])
            .to_string();

        let expected_uuid = parse_ioreg_string_property(&ioreg_stdout, "IOPlatformUUID")
            .expect("ioreg must report IOPlatformUUID");
        let expected_serial = parse_ioreg_string_property(&ioreg_stdout, "IOPlatformSerialNumber");
        assert!(!expected_uuid.is_empty());
        assert!(!expected_model.is_empty());

        let reading = MacosHardwareIdentitySource
            .read()
            .expect("MacosHardwareIdentitySource must read live hardware identity");
        assert_eq!(reading.platform_uuid, expected_uuid);
        assert_eq!(
            reading.serial,
            match expected_serial.as_deref() {
                Some(serial) => Serial::Present(serial.to_string()),
                None => Serial::Absent,
            }
        );
        assert_eq!(reading.model_identifier, expected_model);

        let expected_fp =
            reference_v1_sha256(&expected_uuid, expected_serial.as_deref(), &expected_model);
        let computed_fp =
            fingerprint(&reading).expect("fingerprint must derive from live Mac hardware");
        assert_eq!(computed_fp.len(), 64);
        assert!(computed_fp
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(
            computed_fp, expected_fp,
            "Rust v1 hardware fingerprint must match ioreg + sysctl byte-for-byte"
        );
    }

    #[tokio::test]
    async fn live_macos_hardware_fingerprint_reaches_keygen_wire_payload() {
        let reading = MacosHardwareIdentitySource
            .read()
            .expect("live macOS must expose hardware identity");
        let serial_opt = match &reading.serial {
            Serial::Present(s) => Some(s.as_str()),
            Serial::Absent => None,
        };
        let expected_fp = reference_v1_sha256(
            &reading.platform_uuid,
            serial_opt,
            &reading.model_identifier,
        );
        assert_eq!(fingerprint(&reading).as_deref(), Some(expected_fp.as_str()));

        let dir = TempDir::new().expect("temp dir");
        let license_path = dir.path().join("license.json");
        let observed_meta_keys = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(RecordingOfflineTransport {
            observed_meta_keys: Arc::clone(&observed_meta_keys),
        });

        let config = LicenseEngineConfig {
            license_path: license_path.to_string_lossy().into_owned(),
            account_id: verifier::ACCOUNT_ID.to_string(),
            trial_policy_id: verifier::TRIAL_POLICY_ID.to_string(),
            product_id: verifier::PRODUCT_ID.to_string(),
            public_key_hex: verifier::ACCOUNT_PUBLIC_KEY_HEX.to_string(),
            expected_host: verifier::EXPECTED_HOST.to_string(),
            base_url_override: None,
            request_timeout_secs: 5.0,
            trial_token: Some("test-trial-token".to_string()),
            retry_base_delay_secs: 0.0,
            retry_multiplier: 1.0,
            retry_max_delay_secs: 0.0,
            retry_max_attempts: Some(0),
            validation_wait_timeout_secs: 5.0,
            machine_name: "Test Mac".to_string(),
            username: "tester".to_string(),
            hostname: "test.local".to_string(),
        };

        let manager = LicenseManager::new(
            config,
            transport,
            Arc::new(|| 1_800_000_000.0),
            Arc::new(|| 1_000.0),
            crate::license_ffi::native_fingerprint_provider(),
            None,
            None,
        );

        let allowed = manager.ensure_valid_license().await;
        assert!(!allowed);

        let recorded = observed_meta_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        assert_eq!(
            recorded.first().map(String::as_str),
            Some(expected_fp.as_str()),
            "validate-key meta.key must carry the exact live macOS v1 SHA-256 fingerprint"
        );

        manager.shutdown();
    }
}
