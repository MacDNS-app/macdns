# J20 — the resolver dylib is opened once per process lifetime in CoreDylib.swift
# and never released.
#
# The shared fixture has no dlopen at all, so every case lays down its own
# compliant loader first: CoreDylib in Sources/Shared/CoreDylib.swift owning the
# cached-handle property, the idempotence guard, and the single `dlopen`, plus
# ResolverModule in Sources/MacDNSAgent delegating to CoreDylib and doing `dlsym`
# lookups without touching the handle in `stop()`. The shared fixture already
# provides Sources/MacDNS so all three targets are present on every case.
#
# NOTE for whoever edits this file: three of J18's RED cases originally passed
# green because the violating call sat alone in a one-line function and the
# delegating-wrapper shape legitimately absorbed it — the rule was right and the
# cases were wrong. Write violating code the way it would really be written.

COREDYLIB=Sources/Shared/CoreDylib.swift
RESOLVER=Sources/MacDNSAgent/Services/ResolverModule.swift
APPFILE=Sources/MacDNS/ViewModels/AppViewModel.swift

j20_write() {
    mkdir -p "$(dirname "$W/$1")"
    cat >"$W/$1"
}

j20_append() {
    cat >>"$W/$1"
}

j20_begin() {
    begin "$1"

    j20_write "$COREDYLIB" <<'SWIFT'
import Darwin
import Foundation

public final class CoreDylib {
    public static let shared = CoreDylib()

    private let lock = NSLock()
    private var handle: UnsafeMutableRawPointer?

    private init() {}

    /// Opens the resolver dylib once per process lifetime. `RTLD_NODELETE` is
    /// omitted because we never `dlclose`: the handle lives until process exit.
    public func loadHandle() -> UnsafeMutableRawPointer? {
        lock.lock()
        defer { lock.unlock() }
        return loadHandleLocked(path: PathResolver.resolverDylib)
    }

    private func loadHandleLocked(path: String) -> UnsafeMutableRawPointer? {
        guard handle == nil else {
            return handle
        }
        guard let h = dlopen(path, RTLD_LAZY | RTLD_LOCAL) else {
            let errMsg = dlerror().map { String(cString: $0) } ?? "unknown"
            _ = "dlopen failed: \(errMsg)"
            return nil
        }
        handle = h
        return h
    }
}
SWIFT

    j20_write "$RESOLVER" <<'SWIFT'
import Foundation

final class ResolverModule {
    static let shared = ResolverModule()

    typealias DnsIntFn = @convention(c) () -> Int32

    private var fnInit: DnsIntFn?
    private var fnShutdown: DnsIntFn?
    private var started = false

    private init() {}

    private func load() -> Bool {
        guard let h = CoreDylib.shared.loadHandle() else { return false }
        func sym<T>(_ name: String) -> T? {
            guard let p = dlsym(h, name) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }
        fnInit = sym("dns_init")
        fnShutdown = sym("dns_shutdown")
        return fnInit != nil && fnShutdown != nil
    }

    func start() -> Bool {
        guard load() else { return false }
        started = true
        return fnInit?() == 1
    }

    /// Tears down tasks and the Tokio runtime. The handle is untouched: a later
    /// `start()` reuses it.
    func stop() {
        guard started else { return }
        _ = fnShutdown?()
        started = false
    }
}
SWIFT
}

# --- green -------------------------------------------------------------------

j20_begin "J20 is green on a CoreDylib loader that opens once and never releases"
expect J20 ok

# The real loader logs "dlopen failed: …" on the failure path and documents in a
# comment that it never dlcloses. Both would be false positives without the
# decomment/string-blanking pass, so pin them.
j20_begin "J20 does not count dlopen or dlclose named in a comment or a log line"
j20_append "$RESOLVER" <<'SWIFT'

extension ResolverModule {
    func reportLoadFailure(path: String) {
        // Recovery is a restart: we never call dlclose(handle) to retry a load.
        AgentLogger.shared.error("dlopen(\(path)) failed; the resolver is unavailable")
    }
}
SWIFT
expect J20 ok

# Adding FFI entrypoints means more `dlsym`, which is exactly what an open
# handle is for. This rule must never make new exports look like a violation.
j20_begin "J20 stays green when new FFI symbols are looked up on the open handle"
j20_append "$RESOLVER" <<'SWIFT'

extension ResolverModule {
    func bindStatsSymbols() {
        guard let h = CoreDylib.shared.loadHandle() else { return }
        fnStats = unsafeBitCast(dlsym(h, "dns_get_stats"), to: DnsIntFn.self)
        fnStatsFree = unsafeBitCast(dlsym(h, "dns_stats_free"), to: DnsIntFn.self)
        fnFilteringDegraded = unsafeBitCast(dlsym(h, "dns_filtering_degraded_count"), to: DnsIntFn.self)
    }
}
SWIFT
expect J20 ok

# --- the invariant text ------------------------------------------------------

j20_begin "J20 fails when the invariant leaves AGENTS.md"
drop AGENTS.md 'loaded once per agent lifetime'
expect J20 fail "no longer in AGENTS.md"

# --- opened once in CoreDylib.swift ------------------------------------------

j20_begin "J20 catches a second dlopen in CoreDylib.swift"
j20_append "$COREDYLIB" <<'SWIFT'

extension CoreDylib {
    func loadFallback() -> Bool {
        guard handle == nil else { return true }
        guard let h = dlopen("/usr/local/lib/libmacdns_resolver.dylib", RTLD_LAZY) else {
            return false
        }
        handle = h
        return true
    }
}
SWIFT
expect J20 fail "call site 2 of 2"

j20_begin "J20 catches a second dlopen placed in the App target"
j20_append "$APPFILE" <<'SWIFT'

extension AppViewModel {
    func probeResolverLibrary() -> Bool {
        guard let h = dlopen("/Applications/MacDNS.app/Contents/Frameworks/libmacdns_resolver.dylib", RTLD_LAZY) else {
            return false
        }
        return h != nil
    }
}
SWIFT
expect J20 fail "call site 2 of 2"

j20_begin "J20 catches a second dlopen placed in the Agent target"
j20_append "$RESOLVER" <<'SWIFT'

extension ResolverModule {
    func loadDirectly() -> Bool {
        guard let h = dlopen(PathResolver.resolverDylib, RTLD_LAZY) else {
            return false
        }
        return h != nil
    }
}
SWIFT
expect J20 fail "call site 2 of 2"

j20_begin "J20 catches a sole dlopen outside Sources/Shared/CoreDylib.swift"
unlink "$COREDYLIB"
j20_write "$RESOLVER" <<'SWIFT'
import Foundation

final class ResolverModule {
    private var handle: UnsafeMutableRawPointer?

    private func load() -> Bool {
        guard handle == nil else {
            return true
        }
        guard let h = dlopen(PathResolver.resolverDylib, RTLD_LAZY | RTLD_LOCAL) else {
            return false
        }
        handle = h
        return true
    }
}
SWIFT
expect J20 fail "must live only in Sources/Shared/CoreDylib.swift"

j20_begin "J20 catches the loader losing its dlopen entirely"
swap "$COREDYLIB" 'guard let h = dlopen(path, RTLD_LAZY | RTLD_LOCAL) else {' \
    '        guard let h = PathResolver.preloadedHandle(path) else {'
expect J20 fail "no \`dlopen\` call across Shared, MacDNSAgent and MacDNS"

# --- the handle outlives the call --------------------------------------------

j20_begin "J20 catches a handle that is not a stored property"
swap "$COREDYLIB" 'private var handle: UnsafeMutableRawPointer?' \
    '    private var handleWasRemoved = true'
expect J20 fail "not a \`var\` property outliving the call"

# The binding is followed, not pattern-matched by name: storing the result in a
# local is reported as the local it is, with the reason it does not survive.
j20_begin "J20 catches a handle parked in a local that dies with the call"
swap "$COREDYLIB" '        handle = h' '        let cached = h'
expect J20 fail "stored in \`cached\`, which is not a \`var\` property outliving the call"

j20_begin "J20 refuses a dlopen result binding it cannot follow"
swap "$COREDYLIB" 'guard let h = dlopen(path, RTLD_LAZY | RTLD_LOCAL) else {' \
    '        guard let h = CoreDylib.wrapHandle(dlopen(path, RTLD_LAZY)) else {'
expect J20 fail "unrecognised \`dlopen\` result binding"

# --- the idempotence guard ---------------------------------------------------

j20_begin "J20 catches a loader that lost its handle-nil guard"
swap "$COREDYLIB" 'guard handle == nil else {' '        if path.isEmpty {'
expect J20 fail "is not preceded by a \`guard handle == nil\` early exit in loadHandleLocked()"

# A test on the handle that does not visibly exit is not a guard. It is reported
# as unrecognised rather than accepted — J20 will not assume control flow it
# cannot see.
j20_begin "J20 refuses a handle test that does not exit early"
swap "$COREDYLIB" 'guard handle == nil else {' '        if handle != nil {'
swap "$COREDYLIB" '            return handle' '            _ = "already loaded"'
expect J20 fail "unrecognised \`handle\` nil-guard shape"

# --- never released ----------------------------------------------------------

j20_begin "J20 catches a dlclose in Sources/Shared"
j20_append "$COREDYLIB" <<'SWIFT'

extension CoreDylib {
    func unloadLibrary() {
        if let h = handle {
            dlclose(h)
        }
    }
}
SWIFT
expect J20 fail "\`dlclose\` is forbidden across Shared, MacDNSAgent and MacDNS"

j20_begin "J20 catches a dlclose in Sources/MacDNS"
j20_append "$APPFILE" <<'SWIFT'

extension AppViewModel {
    func closeResolverLibrary() {
        if let h = CoreDylib.shared.loadHandle() {
            dlclose(h)
        }
    }
}
SWIFT
expect J20 fail "\`dlclose\` is forbidden across Shared, MacDNSAgent and MacDNS"

j20_begin "J20 catches a dlclose in Sources/MacDNSAgent"
j20_append "$RESOLVER" <<'SWIFT'

extension ResolverModule {
    func unloadLibrary() {
        if let h = CoreDylib.shared.loadHandle() {
            dlclose(h)
        }
    }
}
SWIFT
expect J20 fail "\`dlclose\` is forbidden across Shared, MacDNSAgent and MacDNS"

j20_begin "J20 catches a teardown path that clears the handle"
j20_append "$COREDYLIB" <<'SWIFT'

extension CoreDylib {
    func stopAndUnload() {
        handle = nil
    }
}
SWIFT
expect J20 fail "\`stop()\` tears down tasks and the Tokio runtime but leaves the handle intact"

# The property is what is protected, not a method called `stop`. Clearing the
# handle from anywhere defeats the idempotence guard just as thoroughly, so the
# rule does not need the method to keep its name to keep enforcing.
j20_begin "J20 catches the handle being cleared outside any stop method"
j20_append "$COREDYLIB" <<'SWIFT'

extension CoreDylib {
    func recycle() {
        handle = nil
    }
}
SWIFT
expect J20 fail "\`handle\` is cleared in recycle()"

# --- engine ------------------------------------------------------------------

j20_begin "J20 reports a crashed scanner as an error, never as a finding"
broken=$(clone_lint broken-awk-j20)
printf '\nfunction il_reserved(s, close) { return s }\n' >>"$broken/lib/awklib.awk"
expect_in "$broken" J20 error "scanner failed" "FAIL"
