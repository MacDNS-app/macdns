# J21 — the FFI contract between the agent and libmacdns_resolver.dylib.
#
# The shared fixture's lib.rs calls `catch_ffi_panic` without defining it and
# hands no owned C string across the boundary, so it carries neither of J21's
# subjects. Each case lays them down first: the panic helper, an owned-C-string
# producer with its matching free function, its Swift binding, and
# `CoreJSONExport`, the one Swift helper every binding goes through. They live here rather than in the shared fixture so this case
# owns the shapes it asserts on, and so no other case has to stay compatible
# with them.

RUSTLIB=rust-resolver/crates/macdns-resolver/src/lib.rs
RESOLVER=Sources/MacDNSAgent/Services/ResolverModule.swift
HELPER=Sources/Shared/CoreJSONExport.swift

# j21_add_rust — appends a heredoc of Rust to the fixture crate.
j21_add_rust() {
    cat >>"$W/$RUSTLIB"
}

# j21_begin <case-name> — a fixture that satisfies J21 in full.
j21_begin() {
    begin "$1"
    j21_add_rust <<'RUST'

fn catch_ffi_panic(operation: impl FnOnce() -> c_int) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)).unwrap_or(0)
}

/// Returns a heap-allocated NUL-terminated JSON array of allowlisted domains.
/// The caller owns the pointer and must release it through `dns_allowlist_free_json`.
/// Returns NULL on any error.
#[no_mangle]
pub extern "C" fn dns_allowlist_list() -> *mut c_char {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<CString> {
        CString::new("[]").ok()
    }));
    match result {
        Ok(Some(cs)) => cs.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_allowlist_list: panic");
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `ptr` must be either NULL or a pointer previously returned by
/// `dns_allowlist_list`. Passing any other value is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_allowlist_free_json(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        let _ = unsafe { CString::from_raw(ptr) };
    }))
    .map_err(|_| log::error!("dns_allowlist_free_json: panic"));
}
RUST
    put "$RESOLVER" 'import Foundation'
    cat >>"$W/$RESOLVER" <<'SWIFT'

/// Stand-in for the agent's binding of an export through the shared helper.
final class ResolverModule {
    typealias DnsAllowlistListFn = @convention(c) () -> UnsafeMutablePointer<CChar>?

    func listAllowedDomains(dylib: CoreDylib) -> Result<Data, ConfigBindingsError> {
        CoreSymbols.bind(from: dylib) { core throws(ConfigBindingsError) in
            try CoreJSONExport<DnsAllowlistListFn>(
                call: core.sym("dns_allowlist_list"),
                release: core.sym("dns_allowlist_free_json")
            )
        }
        .flatMap { $0.callAndRelease { $0() } }
    }
}
SWIFT
    mkdir -p "$(dirname "$W/$HELPER")"
    cat >"$W/$HELPER" <<'SWIFT'
import Foundation

public typealias CoreJSONFreeFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void

/// Releases the export's answer in a `defer` on every path.
public struct CoreJSONExport<Call> {
    private let call: Call
    private let release: CoreJSONFreeFn

    public init(call: Call, release: CoreJSONFreeFn) {
        self.call = call
        self.release = release
    }

    public func callAndRelease(_ invoke: (Call) -> UnsafeMutablePointer<CChar>?) -> Result<Data, ConfigBindingsError> {
        guard let answer = invoke(call) else {
            return .failure(.noAnswer)
        }
        defer { release(answer) }
        return .success(Data(bytes: answer, count: strlen(answer)))
    }
}
SWIFT
}

# j21_duplicate_binding <rel> — add a separate binding of the same export.
j21_duplicate_binding() {
    sed -e 's/ResolverModule/OtherResolverModule/g' \
        "$W/$RESOLVER" >"$WORK/other-binding.swift"
    mkdir -p "$(dirname "$W/$1")"
    cat "$WORK/other-binding.swift" >>"$W/$1"
}

# --- green -------------------------------------------------------------------

j21_begin "J21 is green on a compliant FFI surface"
expect J21 ok

# The rule reads the sentinel off the method chain applied to catch_unwind, not
# off any `unwrap_or` in the body. Without that, an export doing ordinary
# saturating arithmetic — which production's dns_snapshot_cache does — would be
# reported for a sentinel it never claimed.
j21_begin "J21 does not mistake unrelated arithmetic for the panic path"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_count_entries(n: usize) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        c_int::try_from(n).unwrap_or(c_int::MAX)
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_count_entries: panic");
        -1
    })
}
RUST
expect J21 ok

# A status code returned from inside the guarded closure is the export's own
# protocol, not the panic path. Production's SNAPSHOT_TIMED_OUT (-2) is exactly
# this shape.
j21_begin "J21 leaves an in-band status code from inside the guard alone"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_snapshot_cache() -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| SNAPSHOT_TIMED_OUT))
        .unwrap_or_else(|_| {
            log::error!("dns_snapshot_cache: panic");
            -1
        })
}
RUST
expect J21 ok

# --- panic guard and sentinel ------------------------------------------------

j21_begin "J21 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'must catch panics and return a sentinel'
expect J21 fail "no longer in AGENTS.md"

j21_begin "J21 catches an export with no panic guard at all"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_unguarded(flag: c_int) -> c_int {
    if flag == 0 {
        return 0;
    }
    1
}
RUST
expect J21 fail "dns_unguarded: no panic guard"

j21_begin "J21 catches an integer export whose panic path returns success"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_wrong_int_sentinel() -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| 1)).unwrap_or_else(|_| {
        log::error!("dns_wrong_int_sentinel: panic");
        1
    })
}
RUST
expect J21 fail "dns_wrong_int_sentinel: panic path yields"

j21_begin "J21 catches a pointer export whose panic path is not NULL"
j21_add_rust <<'RUST'

/// Caller must release the result through `dns_allowlist_free_json`.
#[no_mangle]
pub extern "C" fn dns_wrong_ptr_sentinel() -> *mut c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| std::ptr::null_mut()))
        .unwrap_or_else(|_| 1 as *mut c_char)
}
RUST
expect J21 fail "not a NULL pointer sentinel"

j21_begin "J21 catches a guard that re-raises the panic"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_reraises() {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {})).unwrap()
}
RUST
expect J21 fail "re-raises the panic instead of returning a sentinel"

j21_begin "J21 catches an integer export that discards the guard result"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_discards_result() -> c_int {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| 1));
    1
}
RUST
expect J21 fail "the catch_unwind result is discarded"

j21_begin "J21 catches a wrapper delegating to an unguarded function"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_bad_wrapper() {
    let _ = dns_plain_helper(0);
}

fn dns_plain_helper(_v: c_int) -> c_int {
    0
}
RUST
expect J21 fail "which is not a panic-guarded export"

j21_begin "J21 refuses a return type whose sentinel it cannot judge"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_returns_bool() -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| true)).unwrap_or(false)
}
RUST
expect J21 fail "unsupported FFI return type"

# --- CString ownership -------------------------------------------------------

j21_begin "J21 catches an owned allocation escaping a non-pointer export"
j21_add_rust <<'RUST'

#[no_mangle]
pub extern "C" fn dns_leaks_cstring() -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _escaped = CString::new("leak").unwrap().into_raw();
        1
    }))
    .unwrap_or(0)
}
RUST
expect J21 fail "leaks an owned allocation"

j21_begin "J21 catches a reclaimer that is not the matching free function"
j21_add_rust <<'RUST'

/// # Safety
/// `ptr` must come from `dns_allowlist_list`.
#[no_mangle]
pub unsafe extern "C" fn dns_release_json(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = unsafe { CString::from_raw(ptr) };
    }));
}
RUST
expect J21 fail "is not a dns_*_free_* export"

j21_begin "J21 catches a free function that frees nothing"
j21_add_rust <<'RUST'

#[no_mangle]
pub unsafe extern "C" fn dns_allowlist_free_stats(_ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {}));
}
RUST
expect J21 fail "never calls CString::from_raw"

j21_begin "J21 catches a producer that does not declare its reclaimer"
swap "$RUSTLIB" 'must release it through' '/// The caller owns the pointer.'
expect J21 fail "does not name the dns_*_free_* function"

# --- Swift bindings ----------------------------------------------------------

j21_begin "J21 rejects a producer kept as a property"
add "$RESOLVER" 'final class Leak { private var fnList: DnsAllowlistListFn?; func bind() { fnList = sym("dns_allowlist_list") } }'
expect J21 fail "fnList is bound as a property; bind dns_allowlist_list through CoreJSONExport"

j21_begin "J21 rejects a free function kept as a property"
add "$RESOLVER" 'final class Leak { private var fnFree: CoreJSONFreeFn?; func bind() { fnFree = sym("dns_allowlist_free_json") } }'
expect J21 fail "fnFree is bound as a property; bind dns_allowlist_list through CoreJSONExport"

j21_begin "J21 rejects a typed let property binding"
add "$RESOLVER" 'let fnList: DnsAllowlistListFn? = sym("dns_allowlist_list")'
expect J21 fail "fnList is bound as a property"

j21_begin "J21 accepts multiple helper bindings in one file"
j21_duplicate_binding "$RESOLVER"
expect J21 ok

OTHER_RESOLVER=Sources/MacDNSAgent/Services/ZDuplicateBinding.swift

j21_begin "J21 accepts helper bindings in separate files"
j21_duplicate_binding "$OTHER_RESOLVER"
expect J21 ok

j21_begin "J21 checks a second helper binding in a separate file"
j21_duplicate_binding "$OTHER_RESOLVER"
swap "$OTHER_RESOLVER" 'release: core.sym(' '                release: core.sym("dns_unrelated_release")'
expect J21 fail "ZDuplicateBinding.swift:"

j21_begin "J21 does not accept a commented-out release"
swap "$RESOLVER" 'release: core.sym(' '                // release: core.sym("dns_allowlist_free_json")'
expect J21 fail "binds dns_allowlist_list without release"

# --- positive anchors --------------------------------------------------------
#
# A rule that passes because its subject disappeared is a rule nobody is running.

j21_begin "J21 fails when Swift stops calling the producer"
unlink "$RESOLVER"
expect J21 fail "dns_allowlist_list returns an owned C string but no CoreJSONExport binding calls it"

j21_begin "J21 fails when the owned-C-string hand-off disappears"
swap "$RUSTLIB" 'Ok(Some(cs)) => cs.into_raw(),' '        Ok(Some(_cs)) => std::ptr::null_mut(),'
expect J21 fail "has lost its subject"

j21_begin "J21 fails when the export scanner stops matching the crate"
put "$RUSTLIB" 'fn main() {}'
expect J21 fail "no longer matches the crate"

# --- macdns-config pure-rlib guard -------------------------------------------

CONFIGLIB=rust-resolver/crates/macdns-config/src/lib.rs

j21_write_config_rust() {
    mkdir -p "$(dirname "$W/$CONFIGLIB")"
    cat >"$W/$CONFIGLIB"
}

j21_begin "J21 allows comments and strings mentioning extern \"C\" in macdns-config"
j21_write_config_rust <<'RUST'
//! Pure-Rust rlib with zero `extern "C"` or `#[no_mangle]` exports.
/* Block comment: /* nested */ extern "C" fn not_real() {}
   #[no_mangle]
   #[unsafe(
       no_mangle
   )] */
pub fn note() -> &'static str {
    let _q = '"';
    let _dash = '—';
    let _raw = r#"pub extern
"C" fn not_real() {}
#[unsafe(
    no_mangle
)]"#;
    "macdns-config forbids extern \"C\" and #[no_mangle]"
}
RUST
expect J21 ok

j21_begin "J21 forbids extern \"C\" inside rust-resolver/crates/macdns-config/src"
j21_write_config_rust <<'RUST'
pub extern "C" fn dns_config_leak() -> i32 {
    0
}
RUST
expect J21 fail "extern \"C\" is forbidden in macdns-config"

j21_begin "J21 forbids multiline extern \"C\" inside rust-resolver/crates/macdns-config/src"
j21_write_config_rust <<'RUST'
pub extern
"C" fn broken() {}
RUST
expect J21 fail "extern \"C\" is forbidden in macdns-config"

j21_begin "J21 forbids multiline extern \"C-unwind\" with comment inside rust-resolver/crates/macdns-config/src"
j21_write_config_rust <<'RUST'
extern /* abi on next line */
"C-unwind" fn broken_unwind() {}
RUST
expect J21 fail "extern \"C\" is forbidden in macdns-config"

j21_begin "J21 forbids extern \"C\" block at column 1 inside rust-resolver/crates/macdns-config/src"
j21_write_config_rust <<'RUST'
extern "C" {
    fn hidden_symbol();
}
RUST
expect J21 fail "extern \"C\" is forbidden in macdns-config"

j21_begin "J21 forbids #[no_mangle] inside rust-resolver/crates/macdns-config/src"
j21_write_config_rust <<'RUST'
#[no_mangle]
pub fn dns_config_no_mangle() -> i32 {
    0
}
RUST
expect J21 fail "#[no_mangle] is forbidden in macdns-config"

j21_begin "J21 forbids #[unsafe(no_mangle)] across lines inside rust-resolver/crates/macdns-config/src"
j21_write_config_rust <<'RUST'
#[unsafe(
    no_mangle
)]
pub fn dns_config_unsafe_no_mangle() -> i32 {
    0
}
RUST
expect J21 fail "#[no_mangle] is forbidden in macdns-config"

# --- test-hooks exports ------------------------------------------------------

j21_begin "J21 accepts dns_test_* export under #[cfg(feature = \"test-hooks\")] with catch_unwind (cfg above no_mangle)"
j21_add_rust <<'RUST'

#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_set_shutdown_deadline_ms(ms: u64) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ms;
        1
    }))
    .unwrap_or(-1)
}
RUST
expect J21 ok

j21_begin "J21 accepts dns_test_* export under #[cfg(feature = \"test-hooks\")] with catch_unwind (cfg below no_mangle)"
j21_add_rust <<'RUST'

#[no_mangle]
#[cfg(feature = "test-hooks")]
pub extern "C" fn dns_test_set_history_flush_delay_ms(ms: u64) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ms;
        1
    }))
    .unwrap_or(-1)
}
RUST
expect J21 ok

j21_begin "J21 catches dns_test_* export under #[cfg(feature = \"test-hooks\")] without catch_unwind (cfg above no_mangle)"
j21_add_rust <<'RUST'

#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_unguarded_above() -> c_int {
    1
}
RUST
expect J21 fail "dns_test_unguarded_above: no panic guard"

j21_begin "J21 catches dns_test_* export under #[cfg(feature = \"test-hooks\")] without catch_unwind (cfg below no_mangle)"
j21_add_rust <<'RUST'

#[no_mangle]
#[cfg(feature = "test-hooks")]
pub extern "C" fn dns_test_unguarded_below() -> c_int {
    1
}
RUST
expect J21 fail "dns_test_unguarded_below: no panic guard"

# --- Rust 2024 #[unsafe(no_mangle)] exports ----------------------------------

j21_begin "J21 accepts catch_unwind-guarded #[unsafe(no_mangle)] exports"
j21_add_rust <<'RUST'

#[unsafe(no_mangle)]
pub extern "C" fn dns_unsafe_guarded() -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| 1)).unwrap_or(-1)
}

#[ unsafe ( no_mangle ) ]
pub extern "C" fn dns_unsafe_spaced_guarded() -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| 1)).unwrap_or(0)
}

#[cfg(feature = "test-hooks")]
#[unsafe(
    no_mangle
)]
pub extern "C" fn dns_test_unsafe_multiline_guarded(ms: u64) -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ms;
        1
    }))
    .unwrap_or(-1)
}
RUST
expect J21 ok

j21_begin "J21 preserves doc comments and CString ownership across multiline #[unsafe(no_mangle)]"
cp "$W/$RUSTLIB" "$WORK/before"
awk '/^#\[no_mangle\]$/ && !done {
    print "#[unsafe("
    print "    no_mangle"
    print ")]"
    done = 1
    next
} { print }' "$WORK/before" >"$W/$RUSTLIB"
_changed "$RUSTLIB" '#[no_mangle]'
expect J21 ok

j21_begin "J21 catches unguarded #[unsafe(no_mangle)] dns_test_* export (cfg above)"
j21_add_rust <<'RUST'

#[cfg(feature = "test-hooks")]
#[unsafe(no_mangle)]
pub extern "C" fn dns_test_unsafe_unguarded_above() -> c_int {
    1
}
RUST
expect J21 fail "dns_test_unsafe_unguarded_above: no panic guard"

j21_begin "J21 catches unguarded #[unsafe(no_mangle)] dns_test_* export (cfg below)"
j21_add_rust <<'RUST'

#[unsafe(no_mangle)]
#[cfg(feature = "test-hooks")]
pub extern "C" fn dns_test_unsafe_unguarded_below() -> c_int {
    1
}
RUST
expect J21 fail "dns_test_unsafe_unguarded_below: no panic guard"

j21_begin "J21 catches unguarded #[ unsafe ( no_mangle ) ] export with whitespace"
j21_add_rust <<'RUST'

#[ unsafe ( no_mangle ) ]
pub extern "C" fn dns_unsafe_spaced_unguarded() -> c_int {
    1
}
RUST
expect J21 fail "dns_unsafe_spaced_unguarded: no panic guard"

j21_begin "J21 catches unguarded multiline #[unsafe(no_mangle)] export"
j21_add_rust <<'RUST'

#[unsafe(
    no_mangle
)]
pub extern "C" fn dns_unsafe_multiline_unguarded() -> c_int {
    1
}
RUST
expect J21 fail "dns_unsafe_multiline_unguarded: no panic guard"

j21_begin "J21 catches #[unsafe(no_mangle)] export with wrong panic sentinel"
j21_add_rust <<'RUST'

#[unsafe(no_mangle)]
pub extern "C" fn dns_unsafe_wrong_sentinel() -> c_int {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| 1)).unwrap_or(1)
}
RUST
expect J21 fail "dns_unsafe_wrong_sentinel: panic path yields"

# --- an Agent binding kept as properties -------------------------------------
#
# The shape the Agent used before it moved onto CoreJSONExport: the export and
# its free function held as struct properties and called through a receiver.

CONFIG_BRIDGE=Sources/MacDNSAgent/Services/ConfigBridge.swift

j21_add_config_ffi() {
    j21_add_rust <<'RUST'

/// Validates a JSON config document.
/// The caller owns the pointer and must release it through `dns_config_free_json`.
#[no_mangle]
pub extern "C" fn dns_config_validate_json() -> *mut c_char {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<CString> {
        CString::new("{}").ok()
    }));
    match result {
        Ok(Some(cs)) => cs.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// # Safety
/// `ptr` must be NULL or returned by `dns_config_validate_json`.
#[no_mangle]
pub unsafe extern "C" fn dns_config_free_json(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        let _ = unsafe { CString::from_raw(ptr) };
    }));
}
RUST
    mkdir -p "$(dirname "$W/$CONFIG_BRIDGE")"
    cat >"$W/$CONFIG_BRIDGE" <<'SWIFT'
import Foundation

struct ConfigBindings {
    typealias DnsConfigValidateJsonFn = @convention(c) () -> UnsafeMutablePointer<CChar>?
    typealias DnsConfigFreeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void

    let fnConfigValidateJson: DnsConfigValidateJsonFn
    let fnConfigFreeJson: DnsConfigFreeJsonFn

    static func load() -> ConfigBindings? {
        guard let handle = CoreDylib.shared.loadHandle() else { return nil }
        func sym<T>(_ name: String) -> T? {
            guard let p = dlsym(handle, name) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }
        guard
            let fnConfigValidateJson: DnsConfigValidateJsonFn = sym("dns_config_validate_json"),
            let fnConfigFreeJson: DnsConfigFreeJsonFn = sym("dns_config_free_json")
        else {
            return nil
        }
        return ConfigBindings(
            fnConfigValidateJson: fnConfigValidateJson,
            fnConfigFreeJson: fnConfigFreeJson
        )
    }
}

enum ConfigBridge {
    static func validateDirect() -> String? {
        guard let bindings = ConfigBindings.load() else { return nil }
        guard let ptr = bindings.fnConfigValidateJson() else { return nil }
        defer { bindings.fnConfigFreeJson(ptr) }
        return String(cString: ptr)
    }

    static func validateViaAlias() -> String? {
        guard let bindings = ConfigBindings.load() else { return nil }
        let validate = bindings.fnConfigValidateJson
        let free = bindings.fnConfigFreeJson
        guard let ptr = validate() else { return nil }
        defer { free(ptr) }
        return String(cString: ptr)
    }
}
SWIFT
}

j21_begin "J21 rejects an Agent binding kept as properties"
j21_add_config_ffi
expect J21 fail "fnConfigValidateJson is bound as a property; bind dns_config_validate_json through CoreJSONExport"

# --- CoreJSONExport ----------------------------------------------------------

SHARED_BINDINGS=Sources/Shared/ConfigBindings.swift

# j21_add_helper_binding — the config producer bound through the helper.
j21_add_helper_binding() {
    j21_add_config_ffi
    rm -f "$W/$CONFIG_BRIDGE"
    cat >"$W/$SHARED_BINDINGS" <<'SWIFT'
import Foundation

enum ConfigBindings {
    typealias DnsConfigValidateJsonFn = @convention(c) () -> UnsafeMutablePointer<CChar>?

    static func validate(dylib: CoreDylib) -> Result<Data, ConfigBindingsError> {
        CoreSymbols.bind(from: dylib) { core throws(ConfigBindingsError) in
            try CoreJSONExport<DnsConfigValidateJsonFn>(
                call: core.sym("dns_config_validate_json"),
                release: core.sym("dns_config_free_json")
            )
        }
        .flatMap { $0.callAndRelease { $0() } }
    }
}
SWIFT
}

j21_begin "J21 accepts a Shared binding through CoreJSONExport"
j21_add_helper_binding
expect J21 ok

j21_begin "J21 accepts a CoreJSONExport binding on one line"
j21_add_helper_binding
cp "$W/$SHARED_BINDINGS" "$WORK/before"
awk 'index($0, "call: core.sym(") { print "            call: core.sym(\"dns_config_validate_json\"), release: core.sym(\"dns_config_free_json\")"; next }
     index($0, "release: core.sym(") { next }
     { print }' "$WORK/before" >"$W/$SHARED_BINDINGS"
_changed "$SHARED_BINDINGS" 'release: core.sym('
expect J21 ok

j21_begin "J21 rejects a Shared binding kept as a property"
j21_add_config_ffi
mkdir -p "$W/Sources/Shared"
mv "$W/$CONFIG_BRIDGE" "$W/$SHARED_BINDINGS"
expect J21 fail "ConfigBindings.swift"

j21_begin "J21 rejects a CoreJSONExport releasing through another free function"
j21_add_helper_binding
swap "$SHARED_BINDINGS" 'release: core.sym(' '                release: core.sym("dns_allowlist_free_json")'
expect J21 fail "releases dns_config_validate_json through dns_allowlist_free_json instead of dns_config_free_json"

j21_begin "J21 rejects a CoreJSONExport without its free function"
j21_add_helper_binding
drop "$SHARED_BINDINGS" 'release: core.sym('
expect J21 fail "binds dns_config_validate_json without release"

j21_begin "J21 rejects a producer bound outside CoreJSONExport"
j21_add_helper_binding
add "$SHARED_BINDINGS" 'let raw: DnsConfigValidateJsonFn = try core.sym("dns_config_validate_json")'
expect J21 fail "unsupported sym binding for dns_config_validate_json"

j21_begin "J21 rejects a CoreJSONExport symbol on the next line"
j21_add_helper_binding
cp "$W/$SHARED_BINDINGS" "$WORK/before"
awk 'index($0, "call: core.sym(") {
    print "                call: core.sym("
    print "                    \"dns_config_validate_json\"),"
    next
} { print }' "$WORK/before" >"$W/$SHARED_BINDINGS"
_changed "$SHARED_BINDINGS" 'call: core.sym("dns_config_validate_json"),'
expect J21 fail "with the literal on the same line"

j21_begin "J21 rejects a callAndRelease closure that does more than forward"
j21_add_helper_binding
swap "$SHARED_BINDINGS" '.flatMap { $0.callAndRelease' '        .flatMap { $0.callAndRelease { fn in _ = fn(); return fn() } }'
expect J21 fail "callAndRelease must be called as"

j21_begin "J21 fails when CoreJSONExport no longer releases in a defer"
drop "$HELPER" 'defer { release(answer) }'
expect J21 fail "does not release the export's result"

j21_begin "J21 fails when a statement separates the NULL check from the release"
swap "$HELPER" 'defer { release(answer) }' '        let length = strlen(answer)\n        defer { release(answer) }'
expect J21 fail "the statement after the NULL check of invoke(call) must be"

j21_begin "J21 fails when CoreJSONExport releases twice"
swap "$HELPER" 'return .success(Data(' '        release(answer); return .success(Data(bytes: answer, count: strlen(answer)))'
expect J21 fail "outside the shapes this rule proves"

j21_begin "J21 fails when CoreJSONExport exposes its export"
swap "$HELPER" 'private let call: Call' '    let call: Call'
expect J21 fail "must hold its export and free function as"

j21_begin "J21 fails when the helper file reaches the export elsewhere"
add "$HELPER" 'extension CoreJSONExport { func leak() -> Call { call } }'
expect J21 fail "outside the shapes this rule proves"

j21_begin "J21 fails when CoreJSONExport frees with free()"
swap "$HELPER" 'defer { release(answer) }' '        defer { free(answer) }'
expect J21 fail "free()/deallocate()"

j21_begin "J21 fails when CoreJSONExport is renamed"
swap "$HELPER" 'struct CoreJSONExport<Call>' 'struct ExportCall<Call> {'
expect J21 fail "the J21 helper rule has lost its subject"

j21_begin "J21 fails when the CoreJSONExport file is gone"
unlink "$HELPER"
expect J21 fail "expected file is missing"

# --- engine ------------------------------------------------------------------
#
# Both halves run through lint_awk, so a crashed scanner must surface as an
# internal error rather than as findings invented from its empty output.
j21_begin "J21 reports a crashed scanner as an error, never as a finding"
broken=$(clone_lint broken-awk-j21)
printf '\nfunction il_reserved(s, close) { return s }\n' >>"$broken/lib/awklib.awk"
expect_in "$broken" J21 error "scanner failed" "FAIL"
