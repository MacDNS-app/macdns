// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

// ## In-process dylib contract
//
// The Rust `AgentEngine` drives the resolver in-process (`AgentBindings`).
// This module binds only what the Agent's Swift code calls directly: the
// resolver's log and DNS event callbacks, the proxy-control session install
// and clear, and the lifecycle reads.
//
// - `CoreDylib.shared` is the sole owner of the dylib handle. `dlopen` runs at
//   most once per process lifetime and the handle is never `dlclose`d, so
//   resolved symbol pointers stay valid for the whole process.
// - The function pointers are written once, under `stateLock`, before
//   `bindingsLoaded` is set, and never change afterwards.
// - Every `@convention(c)` closure handed to the dylib is non-capturing and
//   reaches only global singletons. Rust invokes them from its own threads,
//   and a capture would need a heap trampoline the Rust side cannot free.
// - rust-resolver builds with the Cargo default `panic = unwind`, and every
//   `#[no_mangle] extern "C"` entry wraps its body in
//   `catch_unwind(AssertUnwindSafe(...))`, returning a sentinel (`0` / `-1` /
//   `NULL`) on panic instead of aborting the agent.
// - The shipped dylib must be signed with the agent's Developer ID identity
//   and `--options runtime` (hardened runtime) so it can load into the
//   notarized agent binary.

import Darwin
import Foundation
import Shared

private typealias DnsLifecycleStateFn = @convention(c) () -> Int32
private typealias DnsIsReadyFn = @convention(c) () -> Int32
private typealias DnsConfigureProxyControlFn =
    @convention(c) (UnsafePointer<UInt8>, Int, UnsafePointer<UInt8>, Int) -> Int32
private typealias DnsClearProxyControlFn = @convention(c) () -> Int32
private typealias BlockedSampledCCallback =
    @convention(c) (
        UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>, UInt64
    ) -> Void
private typealias DnsSetBlockedSampledCbFn = @convention(c) (BlockedSampledCCallback?) -> Int32
private typealias QueryCCallback =
    @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>) -> Void
private typealias ReplyCCallback =
    @convention(c) (
        UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>, UInt32,
        UnsafePointer<CChar>, UnsafePointer<CChar>
    ) -> Void
private typealias ServfailCCallback =
    @convention(c) (
        UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>
    ) -> Void
private typealias DnsSetQueryCbFn = @convention(c) (QueryCCallback) -> Void
private typealias DnsSetReplyCbFn = @convention(c) (ReplyCCallback) -> Void
private typealias DnsSetServfailCbFn = @convention(c) (ServfailCCallback) -> Void
private typealias LogCCallback =
    @convention(c) (Int32, UnsafePointer<CChar>, UnsafePointer<CChar>) -> Void
private typealias DnsSetLogCbFn = @convention(c) (LogCCallback) -> Int32

final class ResolverModule {
    static let shared = ResolverModule()

    /// Set only by tests, before `ensureCallbacksRegistered()` registers the
    /// callbacks. Without a sink the registered callbacks write straight to
    /// `AgentLogger.shared`, so production callbacks never take this lock:
    /// the resolver logs synchronously, including from a stop bound to a
    /// deadline.
    private static let callbackSinkLock = NSLock()
    private static var callbackSinkOverride: ResolverCallbackSink?

    /// Routes every resolver callback to `sink` once the next
    /// `ensureCallbacksRegistered()` re-registers them. `nil` restores
    /// `AgentLogger`, again from the next registration.
    static func setCallbackSinkForTesting(_ sink: ResolverCallbackSink?) {
        callbackSinkLock.withLock { callbackSinkOverride = sink }
    }

    private static func installedCallbackSink() -> ResolverCallbackSink {
        callbackSinkLock.withLock { callbackSinkOverride } ?? AgentLogger.shared
    }

    private var bindingsLoaded = false
    private var fnLifecycleState: DnsLifecycleStateFn?
    private var fnIsReady: DnsIsReadyFn?
    private var fnConfigureProxyControl: DnsConfigureProxyControlFn?
    private var fnClearProxyControl: DnsClearProxyControlFn?
    private var fnSetBlockedSampledCallback: DnsSetBlockedSampledCbFn?
    private var fnSetQueryCallback: DnsSetQueryCbFn?
    private var fnSetReplyCallback: DnsSetReplyCbFn?
    private var fnSetServfailCallback: DnsSetServfailCbFn?
    private var fnSetLogCallback: DnsSetLogCbFn?

    /// Guards `bindingsLoaded` and the writes of the function pointers.
    private let stateLock = NSLock()

    // MARK: - Lifecycle

    /// Idempotent. Delegates `dlopen` to `CoreDylib.shared` and atomically
    /// publishes resolved function pointers under `stateLock`.
    private func load() -> Bool {
        let alreadyLoaded: Bool? = stateLock.withLock {
            guard bindingsLoaded else { return nil }
            return requiredSymbolsBoundLocked()
        }
        if let alreadyLoaded {
            return alreadyLoaded
        }

        let loadedHandle: UnsafeMutableRawPointer
        switch CoreDylib.shared.ensureLoaded() {
        case .success(let h):
            loadedHandle = h
        case .failure(let error):
            AgentLogger.shared.error("resolver dylib load failed: \(error.localizedDescription)")
            return false
        }

        func sym<T>(_ name: String) -> T? {
            guard let p = dlsym(loadedHandle, name) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }

        var shouldRegisterLog = false
        let valid: Bool = stateLock.withLock {
            if bindingsLoaded {
                return requiredSymbolsBoundLocked()
            }

            fnLifecycleState = sym("dns_lifecycle_state")
            fnIsReady = sym("dns_is_ready")
            fnConfigureProxyControl = sym("dns_configure_proxy_control")
            fnClearProxyControl = sym("dns_clear_proxy_control")
            fnSetBlockedSampledCallback = sym("dns_set_blocked_sampled_callback")
            fnSetQueryCallback = sym("dns_set_query_callback")
            fnSetReplyCallback = sym("dns_set_reply_callback")
            fnSetServfailCallback = sym("dns_set_servfail_callback")
            fnSetLogCallback = sym("dns_set_log_callback")

            bindingsLoaded = true
            let ok = requiredSymbolsBoundLocked()
            shouldRegisterLog = ok
            return ok
        }

        guard valid else {
            AgentLogger.shared.error(
                "resolver: missing required symbols; keeping dylib loaded until agent restart"
            )
            return false
        }
        if shouldRegisterLog {
            registerLogCallback()
            if let loadedPath = CoreDylib.shared.currentLoadedPath {
                AgentLogger.shared.info("resolver dylib loaded from \(loadedPath)")
            }
        }
        return true
    }

    private func requiredSymbolsBoundLocked() -> Bool {
        fnLifecycleState != nil
            && fnIsReady != nil
            && fnConfigureProxyControl != nil
            && fnClearProxyControl != nil
    }

    /// Ensures the dylib is loaded and every log and DNS event callback is
    /// registered before Rust-owned `AgentEngine` lifecycle operations start
    /// the resolver.
    func ensureCallbacksRegistered() {
        guard load() else { return }
        registerLogCallback()
        registerEventCallbacks()
        _ = AgentBindings.ensureHttpTransportRegistered()
    }

    /// Routes Rust `log::{error,warn,info,debug,trace}!` output into os.log.
    /// Without this the dylib's stderr is discarded (LaunchAgent plist has no
    /// StandardErrorPath), leaving hickory/provider failures invisible.
    ///
    /// The resolver calls this synchronously on its own threads, including a
    /// stop bound to a deadline, so it must return promptly and must not block
    /// or take locks the resolver may wait on. The production callback only
    /// writes to `os.Logger`.
    private func registerLogCallback() {
        guard let fn = fnSetLogCallback else {
            AgentLogger.shared.warning(
                "resolver: dns_set_log_callback symbol missing — Rust log lines will stay in dylib stderr")
            return
        }
        let live: LogCCallback = { level, target, message in
            ResolverModule.writeLogLine(level: level, target: target, message: message, to: AgentLogger.shared)
        }
        let testing: LogCCallback = { level, target, message in
            ResolverModule.writeLogLine(
                level: level, target: target, message: message, to: ResolverModule.installedCallbackSink())
        }
        if fn(Self.isCallbackSinkInstalled ? testing : live) != 1 {
            AgentLogger.shared.error(
                "resolver: dns_set_log_callback reported failure — Rust log pipeline is inactive")
        }
    }

    /// QUERY and REPLY run on the listener task, SERVFAIL on the query path
    /// and BLOCKED on the resolver's telemetry thread, behind a bounded queue.
    /// The resolver already applied the BLOCKED log budget, so every call
    /// writes its line. Blocked counts live in the stats and the lookup
    /// history, which the budget never touches.
    private func registerEventCallbacks() {
        let query: QueryCCallback
        let reply: ReplyCCallback
        let servfail: ServfailCCallback
        let blocked: BlockedSampledCCallback
        if Self.isCallbackSinkInstalled {
            query = { ResolverModule.writeQuery($0, $1, to: ResolverModule.installedCallbackSink()) }
            reply = { ResolverModule.writeReply($0, $1, $2, $3, $4, $5, to: ResolverModule.installedCallbackSink()) }
            servfail = { ResolverModule.writeServfail($0, $1, $2, to: ResolverModule.installedCallbackSink()) }
            blocked = { ResolverModule.writeBlocked($0, $1, $2, $3, to: ResolverModule.installedCallbackSink()) }
        } else {
            query = { ResolverModule.writeQuery($0, $1, to: AgentLogger.shared) }
            reply = { ResolverModule.writeReply($0, $1, $2, $3, $4, $5, to: AgentLogger.shared) }
            servfail = { ResolverModule.writeServfail($0, $1, $2, to: AgentLogger.shared) }
            blocked = { ResolverModule.writeBlocked($0, $1, $2, $3, to: AgentLogger.shared) }
        }
        fnSetQueryCallback?(query)
        fnSetReplyCallback?(reply)
        fnSetServfailCallback?(servfail)
        if let fn = fnSetBlockedSampledCallback, fn(blocked) != 1 {
            AgentLogger.shared.error(
                "resolver: dns_set_blocked_sampled_callback reported failure — BLOCKED lines will not be logged")
        }
    }

    private static var isCallbackSinkInstalled: Bool {
        callbackSinkLock.withLock { callbackSinkOverride != nil }
    }

    /// Level mapping mirrors `log_hooks::LogCallback`: 0=Error, 1=Warn,
    /// 2=Info, 3=Debug, 4=Trace, 5=Notice. Trace collapses to debug because
    /// `os.Logger` has no trace tier. License info lines are raised to notice
    /// so license transitions survive in `log show`.
    private static func writeLogLine<Sink: ResolverCallbackSink>(
        level: Int32,
        target: UnsafePointer<CChar>,
        message: UnsafePointer<CChar>,
        to sink: Sink
    ) {
        let targetStr = String(cString: target)
        let line = "[\(targetStr)] \(String(cString: message))"
        switch level {
        case 0: sink.error(line)
        case 1: sink.warning(line)
        case 2:
            if targetStr.hasPrefix("macdns_license") {
                sink.notice(line)
            } else {
                sink.info(line)
            }
        case 3, 4: sink.debug(line)
        case 5: sink.notice(line)
        default: sink.info(line)
        }
    }

    private static func writeQuery<Sink: ResolverCallbackSink>(
        _ domain: UnsafePointer<CChar>,
        _ qtype: UnsafePointer<CChar>,
        to sink: Sink
    ) {
        sink.dnsQuery(domain: String(cString: domain), qtype: String(cString: qtype))
    }

    private static func writeReply<Sink: ResolverCallbackSink>(
        _ domain: UnsafePointer<CChar>,
        _ qtype: UnsafePointer<CChar>,
        _ rcode: UnsafePointer<CChar>,
        _ answers: UInt32,
        _ provider: UnsafePointer<CChar>,
        _ data: UnsafePointer<CChar>,
        to sink: Sink
    ) {
        sink.dnsReply(
            domain: String(cString: domain),
            qtype: String(cString: qtype),
            rcode: String(cString: rcode),
            answers: answers,
            provider: String(cString: provider),
            data: String(cString: data)
        )
    }

    private static func writeServfail<Sink: ResolverCallbackSink>(
        _ domain: UnsafePointer<CChar>,
        _ qtype: UnsafePointer<CChar>,
        _ reason: UnsafePointer<CChar>,
        to sink: Sink
    ) {
        sink.dnsServfail(
            domain: String(cString: domain), qtype: String(cString: qtype), reason: String(cString: reason))
    }

    /// A non-zero `suppressedBefore` is the loss the budget reported, logged
    /// first so `log show` reads in order.
    private static func writeBlocked<Sink: ResolverCallbackSink>(
        _ domain: UnsafePointer<CChar>,
        _ rule: UnsafePointer<CChar>,
        _ category: UnsafePointer<CChar>,
        _ suppressedBefore: UInt64,
        to sink: Sink
    ) {
        if suppressedBefore > 0 {
            sink.info("blocked telemetry: \(suppressedBefore) BLOCKED line(s) suppressed by the log budget")
        }
        sink.dnsBlocked(
            domain: String(cString: domain), rule: String(cString: rule), category: String(cString: category))
    }

    static func remainingMilliseconds(until deadline: DispatchTime) -> UInt64 {
        let now = DispatchTime.now().uptimeNanoseconds
        let target = deadline.uptimeNanoseconds
        guard target > now else { return 0 }
        return (target - now) / 1_000_000
    }

    /// `true` unless the resolver reports it is serving, initializing or
    /// draining. A dylib that never loaded, or whose symbols could not be
    /// bound, has no resolver to run. A lifecycle read that panicked (`-1`)
    /// is not reported as stopped.
    func isStopped() -> Bool {
        let lifecycleState: DnsLifecycleStateFn?
        if let fn = stateLock.withLock({ fnLifecycleState }) {
            lifecycleState = fn
        } else if CoreDylib.shared.currentLoadedPath != nil, load() {
            lifecycleState = stateLock.withLock { fnLifecycleState }
        } else {
            return true
        }
        return lifecycleState?() == 0
    }

    func isRunning() -> Bool { (fnIsReady?() ?? 0) == 1 }

    func configureProxyControl(sessionID: Data, key: Data) -> Bool {
        guard load(), let fnConfigureProxyControl,
            sessionID.count == 16, key.count == 32
        else { return false }
        return sessionID.withUnsafeBytes { sidBuf in
            key.withUnsafeBytes { keyBuf in
                fnConfigureProxyControl(
                    sidBuf.bindMemory(to: UInt8.self).baseAddress!, 16,
                    keyBuf.bindMemory(to: UInt8.self).baseAddress!, 32) == 1
            }
        }
    }

    func clearProxyControl() -> Bool {
        guard load(), let fnClearProxyControl else { return false }
        return fnClearProxyControl() == 1
    }
}
