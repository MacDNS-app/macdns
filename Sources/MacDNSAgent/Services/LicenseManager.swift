// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

// MARK: - FFI Callback Registry

private final class FingerprintCallbackBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?

    func set(_ newValue: String?) {
        lock.withLock { value = newValue }
    }

    func get() -> String? {
        lock.withLock { value }
    }
}

private final class SleepTaskFlag: @unchecked Sendable {
    // Guarded exclusively by LicenseEngineCallbackRegistry.lock.
    var finished = false
}

private final class EngineHandleBox: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: UInt64 = 0
    private var destroyed = false

    func ensureHandle(_ create: () -> UInt64) -> UInt64 {
        lock.withLock {
            if destroyed {
                return 0
            }
            if handle != 0 {
                return handle
            }
            let created = create()
            if created != 0 {
                handle = created
            }
            return handle
        }
    }

    func takeForDestroy() -> UInt64 {
        lock.withLock {
            destroyed = true
            let current = handle
            handle = 0
            return current
        }
    }
}

private final class LicenseEngineCallbackRegistry: @unchecked Sendable {
    enum HttpSessionMode {
        case unregistered
        case production
        case injected(URLSession)
    }

    struct Entry {
        var onStatusChange: ((LicenseStatus, Bool) -> Void)?
        let wallClock: (@Sendable () -> Date)?
        let monotonicClock: (@Sendable () -> TimeInterval)?
        let fingerprintProvider: (@Sendable () async -> String?)?
        let retrySleep: (@Sendable (TimeInterval) async -> Void)?
        let injectedSession: URLSession?
        var activeSleepTasks: [UUID: Task<Void, Never>] = [:]
        var activeHttpSessions: [UUID: URLSession] = [:]
    }

    static let shared = LicenseEngineCallbackRegistry()

    private let lock = NSLock()
    private var nextID: UInt64 = 1
    private var entries: [UInt64: Entry] = [:]

    func register(
        wallClock: (@Sendable () -> Date)?,
        monotonicClock: (@Sendable () -> TimeInterval)?,
        fingerprintProvider: (@Sendable () async -> String?)?,
        retrySleep: (@Sendable (TimeInterval) async -> Void)?,
        injectedSession: URLSession?
    ) -> UInt64 {
        lock.withLock {
            let id = nextID
            nextID &+= 1
            if nextID == 0 { nextID = 1 }
            entries[id] = Entry(
                onStatusChange: nil,
                wallClock: wallClock,
                monotonicClock: monotonicClock,
                fingerprintProvider: fingerprintProvider,
                retrySleep: retrySleep,
                injectedSession: injectedSession
            )
            return id
        }
    }

    func unregister(_ id: UInt64) {
        let (tasksToCancel, sessionsToCancel): ([Task<Void, Never>], [URLSession]) = lock.withLock {
            guard let removed = entries.removeValue(forKey: id) else { return ([], []) }
            return (
                Array(removed.activeSleepTasks.values),
                Array(removed.activeHttpSessions.values)
            )
        }
        for task in tasksToCancel {
            task.cancel()
        }
        for session in sessionsToCancel {
            session.invalidateAndCancel()
        }
    }

    func httpSessionMode(for id: UInt64) -> HttpSessionMode {
        lock.withLock {
            guard let entry = entries[id] else { return .unregistered }
            if let session = entry.injectedSession {
                return .injected(session)
            }
            return .production
        }
    }

    func trackHttpSession(_ session: URLSession, token: UUID, for id: UInt64) -> Bool {
        lock.withLock {
            guard entries[id] != nil else { return false }
            entries[id]?.activeHttpSessions[token] = session
            return true
        }
    }

    func finishHttpSession(token: UUID, for id: UInt64) {
        lock.withLock {
            _ = entries[id]?.activeHttpSessions.removeValue(forKey: token)
        }
    }

    func setStatusHandler(_ handler: ((LicenseStatus, Bool) -> Void)?, for id: UInt64) {
        lock.withLock {
            entries[id]?.onStatusChange = handler
        }
    }

    func statusHandler(for id: UInt64) -> ((LicenseStatus, Bool) -> Void)? {
        lock.withLock { entries[id]?.onStatusChange }
    }

    func wallClock(for id: UInt64) -> (@Sendable () -> Date)? {
        lock.withLock { entries[id]?.wallClock }
    }

    func monotonicClock(for id: UInt64) -> (@Sendable () -> TimeInterval)? {
        lock.withLock { entries[id]?.monotonicClock }
    }

    func fingerprintProvider(for id: UInt64) -> (@Sendable () async -> String?)? {
        lock.withLock { entries[id]?.fingerprintProvider }
    }

    func retrySleep(for id: UInt64) -> (@Sendable (TimeInterval) async -> Void)? {
        lock.withLock { entries[id]?.retrySleep }
    }

    func trackSleepTask(
        _ task: Task<Void, Never>,
        token: UUID,
        flag: SleepTaskFlag,
        for id: UInt64
    ) -> Bool {
        lock.withLock {
            guard entries[id] != nil else { return false }
            if !flag.finished {
                entries[id]?.activeSleepTasks[token] = task
            }
            return true
        }
    }

    func finishSleepTask(token: UUID, flag: SleepTaskFlag, for id: UInt64) {
        lock.withLock {
            flag.finished = true
            _ = entries[id]?.activeSleepTasks.removeValue(forKey: token)
        }
    }
}

private func licenseEngineStatusCallback(ctx: UInt64, statusCode: Int32, allowed: Int32) {
    guard let status = LicenseManager.licenseStatus(from: statusCode) else { return }
    let callback = LicenseEngineCallbackRegistry.shared.statusHandler(for: ctx)
    callback?(status, allowed != 0)
}

private func licenseEngineWallClockCallback(ctx: UInt64) -> Double {
    guard let clock = LicenseEngineCallbackRegistry.shared.wallClock(for: ctx) else {
        return Date().timeIntervalSince1970
    }
    return clock().timeIntervalSince1970
}

private func licenseEngineMonoClockCallback(ctx: UInt64) -> Double {
    guard let clock = LicenseEngineCallbackRegistry.shared.monotonicClock(for: ctx) else {
        return Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }
    return clock()
}

private func licenseEngineFingerprintCallback(
    ctx: UInt64,
    buf: UnsafeMutablePointer<UInt8>?,
    len: Int
) -> Int32 {
    guard let provider = LicenseEngineCallbackRegistry.shared.fingerprintProvider(for: ctx) else {
        return -1
    }
    let semaphore = DispatchSemaphore(value: 0)
    let box = FingerprintCallbackBox()
    Task.detached {
        let value = await provider()
        box.set(value)
        semaphore.signal()
    }
    semaphore.wait()
    guard let fingerprint = box.get() else {
        return -1
    }
    let utf8 = Array(fingerprint.utf8)
    guard let buf, utf8.count <= len else {
        return -1
    }
    if !utf8.isEmpty {
        buf.initialize(from: utf8, count: utf8.count)
    }
    return Int32(utf8.count)
}

private func licenseEngineRetrySleepCallback(ctx: UInt64, delaySeconds: Double) {
    guard let sleep = LicenseEngineCallbackRegistry.shared.retrySleep(for: ctx) else {
        return
    }
    let semaphore = DispatchSemaphore(value: 0)
    let token = UUID()
    let flag = SleepTaskFlag()
    let task = Task.detached {
        await sleep(delaySeconds)
        LicenseEngineCallbackRegistry.shared.finishSleepTask(token: token, flag: flag, for: ctx)
        semaphore.signal()
    }
    if !LicenseEngineCallbackRegistry.shared.trackSleepTask(
        task, token: token, flag: flag, for: ctx
    ) {
        task.cancel()
    }
    semaphore.wait()
}

// MARK: - License Manager Configuration Types

/// Optional test override passed into the Rust `macdns-license` response verifier.
/// Production uses the pinned account key and expected host owned by `macdns-license`.
struct LicenseResponseVerifier: Sendable {
    let accountId: String
    let publicKeyHex: String?
    let host: String?

    init(
        accountId: String,
        publicKeyHex: String? = nil,
        host: String? = nil
    ) {
        self.accountId = accountId
        self.publicKeyHex = publicKeyHex
        self.host = host
    }
}

private func licenseEngineHttpTransportCallback(
    ctx: UInt64,
    reqPtr: UnsafePointer<UInt8>?,
    reqLen: Int,
    replyCtx: UnsafeMutableRawPointer?,
    replySink: LicenseBindings.PlatformHttpReplySinkFn
) {
    let replyData: Data
    if let reqPtr, reqLen > 0 {
        let requestData = Data(bytes: reqPtr, count: reqLen)
        switch LicenseEngineCallbackRegistry.shared.httpSessionMode(for: ctx) {
        case .unregistered:
            replyData = MacOSURLSessionTransport.encodeReply(
                .failure(kind: "cancelled", message: "License manager deallocated")
            )
        case .production:
            let token = UUID()
            replyData = MacOSURLSessionTransport.perform(
                requestData: requestData,
                baseSession: nil,
                onSessionCreated: { session in
                    LicenseEngineCallbackRegistry.shared.trackHttpSession(
                        session, token: token, for: ctx
                    )
                },
                onSessionFinished: {
                    LicenseEngineCallbackRegistry.shared.finishHttpSession(token: token, for: ctx)
                }
            )
        case .injected(let injectedSession):
            let token = UUID()
            replyData = MacOSURLSessionTransport.perform(
                requestData: requestData,
                baseSession: injectedSession,
                onSessionCreated: { session in
                    LicenseEngineCallbackRegistry.shared.trackHttpSession(
                        session, token: token, for: ctx
                    )
                },
                onSessionFinished: {
                    LicenseEngineCallbackRegistry.shared.finishHttpSession(token: token, for: ctx)
                }
            )
        }
    } else {
        replyData = MacOSURLSessionTransport.encodeReply(
            .failure(kind: "invalid_request", message: "Empty HTTP request")
        )
    }

    replyData.withUnsafeBytes { raw in
        guard let base = raw.bindMemory(to: UInt8.self).baseAddress, !replyData.isEmpty else {
            return
        }
        replySink(replyCtx, base, replyData.count)
    }
}

/// Optional test override passed into the Rust `macdns-license` retry loop.
/// Production retry defaults, backoff math, and execution live exclusively in `macdns-license`.
struct LicenseRetryPolicy: Sendable {
    var baseDelay: TimeInterval?
    var multiplier: Double?
    var maxDelay: TimeInterval?
    var maxAttempts: Int?
    private(set) var customSleep: (@Sendable (TimeInterval) async -> Void)?

    init(
        baseDelay: TimeInterval? = nil,
        multiplier: Double? = nil,
        maxDelay: TimeInterval? = nil,
        maxAttempts: Int? = nil,
        sleep: (@Sendable (TimeInterval) async -> Void)? = nil
    ) {
        self.baseDelay = baseDelay
        self.multiplier = multiplier
        self.maxDelay = maxDelay
        self.maxAttempts = maxAttempts
        self.customSleep = sleep
    }
}

// MARK: - License Manager

final class LicenseManager: Sendable {

    // MARK: - Keygen.sh Configuration

    enum KeygenConfig {
        static let accountId = "07ef1cef-27fc-4e94-970a-7c5e89201289"

        // Trial policy for creating trial licenses.
        static let trialPolicyId = "f84203af-417a-4337-9153-2124fdcc2ca8"

        /// Info.plist key the build fills from `KEYGEN_TRIAL_TOKEN`. The token
        /// never lives in the repository. A build without it cannot create
        /// trials. A release build fails without it.
        static let trialTokenInfoKey = "KeygenTrialToken"
        static let trialToken = trialToken(from: Bundle.main.infoDictionary)

        static func trialToken(from info: [String: Any]?) -> String? {
            guard
                let token = info?[trialTokenInfoKey] as? String,
                !token.isEmpty,
                !token.hasPrefix("@@")
            else {
                return nil
            }
            return token
        }

        // Paid product scope for validate-key, a public endpoint without a token.
        static let productId = "b2ace9b9-0a7e-43ca-8866-be62d6ec80e0"
    }

    // MARK: - Singleton & FFI Queue

    static let shared = LicenseManager()

    private static let ffiQueue = DispatchQueue(
        label: "app.macdns.license.ffi",
        attributes: .concurrent
    )

    // MARK: - Properties

    private let dylib: CoreDylib
    private let callbackCtx: UInt64
    private let engineConfigData: Data
    private let hasWallClock: Bool
    private let hasMonoClock: Bool
    private let hasFingerprintProvider: Bool
    private let hasRetrySleep: Bool
    private let engineHandleBox = EngineHandleBox()
    private let serviceLifecycleLock = NSLock()

    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { LicenseEngineCallbackRegistry.shared.statusHandler(for: callbackCtx) }
        set { LicenseEngineCallbackRegistry.shared.setStatusHandler(newValue, for: callbackCtx) }
    }

    // MARK: - Initialization

    private convenience init() {
        self.init(
            licensePath: PathResolver.licenseFile,
            injectedSession: nil,
            requestTimeout: LicenseRequestBudget.perRequest,
            validationWaitTimeout: LicenseRequestBudget.operation,
            verifier: nil,
            retryPolicy: LicenseRetryPolicy(),
            wallClock: nil,
            monotonicClock: nil,
            fingerprintProvider: nil,
            trialToken: KeygenConfig.trialToken,
            dylib: .shared
        )
    }

    convenience init(
        session: URLSession,
        licensePath: URL,
        validationWaitTimeout: TimeInterval? = nil,
        fingerprintProvider: @escaping @Sendable () async -> String?,
        verifier: LicenseResponseVerifier? = nil,
        retryPolicy: LicenseRetryPolicy = LicenseRetryPolicy(),
        wallClock: @escaping @Sendable () -> Date = { Date() },
        monotonicClock: @escaping @Sendable () -> TimeInterval = {
            Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
        },
        trialToken: String? = KeygenConfig.trialToken,
        dylib: CoreDylib = .shared
    ) {
        let rawTimeout = session.configuration.timeoutIntervalForRequest
        let requestTimeout =
            (rawTimeout > 0 && rawTimeout.isFinite)
            ? rawTimeout : LicenseRequestBudget.perRequest
        self.init(
            licensePath: licensePath,
            injectedSession: session,
            requestTimeout: requestTimeout,
            validationWaitTimeout: validationWaitTimeout ?? LicenseRequestBudget.operation,
            verifier: verifier,
            retryPolicy: retryPolicy,
            wallClock: wallClock,
            monotonicClock: monotonicClock,
            fingerprintProvider: fingerprintProvider,
            trialToken: trialToken,
            dylib: dylib
        )
    }

    private init(
        licensePath: URL,
        injectedSession: URLSession?,
        requestTimeout: TimeInterval,
        validationWaitTimeout: TimeInterval,
        verifier: LicenseResponseVerifier?,
        retryPolicy: LicenseRetryPolicy,
        wallClock: (@Sendable () -> Date)?,
        monotonicClock: (@Sendable () -> TimeInterval)?,
        fingerprintProvider: (@Sendable () async -> String?)?,
        trialToken: String?,
        dylib: CoreDylib
    ) {
        self.dylib = dylib
        let customSleep = retryPolicy.customSleep
        let ctx = LicenseEngineCallbackRegistry.shared.register(
            wallClock: wallClock,
            monotonicClock: monotonicClock,
            fingerprintProvider: fingerprintProvider,
            retrySleep: customSleep,
            injectedSession: injectedSession
        )
        self.callbackCtx = ctx

        var configDict: [String: Any] = [
            "license_path": licensePath.path,
            "base_url_override": NSNull(),
            "request_timeout_secs": requestTimeout,
            "trial_token": trialToken ?? NSNull(),
            "validation_wait_timeout_secs": validationWaitTimeout,
        ]
        if let verifier {
            configDict["account_id"] = verifier.accountId
            if let publicKeyHex = verifier.publicKeyHex {
                configDict["public_key_hex"] = publicKeyHex
            }
            if let host = verifier.host {
                configDict["expected_host"] = host
            }
        }
        if let baseDelay = retryPolicy.baseDelay {
            configDict["retry_base_delay_secs"] = baseDelay
        }
        if let multiplier = retryPolicy.multiplier {
            configDict["retry_multiplier"] = multiplier
        }
        if let maxDelay = retryPolicy.maxDelay {
            configDict["retry_max_delay_secs"] = maxDelay
        }
        if let maxAttempts = retryPolicy.maxAttempts {
            configDict["retry_max_attempts"] = maxAttempts
        }

        self.hasWallClock = wallClock != nil
        self.hasMonoClock = monotonicClock != nil
        self.hasFingerprintProvider = fingerprintProvider != nil
        self.hasRetrySleep = customSleep != nil
        self.engineConfigData = (try? JSONSerialization.data(withJSONObject: configDict)) ?? Data()

        if ensureEngineHandle() == 0 {
            AgentLogger.shared.error("Failed to create Rust license manager engine")
        }
    }

    deinit {
        LicenseEngineCallbackRegistry.shared.unregister(callbackCtx)
        let handle = engineHandleBox.takeForDestroy()
        if handle != 0 {
            _ = LicenseBindings.engineDestroy(handle: handle, dylib: dylib)
        }
    }

    private func ensureEngineHandle() -> UInt64 {
        engineHandleBox.ensureHandle {
            var wallClockFn: LicenseBindings.LicenseClockCallbackFn?
            if hasWallClock {
                wallClockFn = licenseEngineWallClockCallback
            }
            var monoClockFn: LicenseBindings.LicenseClockCallbackFn?
            if hasMonoClock {
                monoClockFn = licenseEngineMonoClockCallback
            }
            var fingerprintFn: LicenseBindings.LicenseFingerprintCallbackFn?
            if hasFingerprintProvider {
                fingerprintFn = licenseEngineFingerprintCallback
            }
            var retrySleepFn: LicenseBindings.LicenseRetrySleepCallbackFn?
            if hasRetrySleep {
                retrySleepFn = licenseEngineRetrySleepCallback
            }
            return LicenseBindings.engineCreate(
                callbackCtx: callbackCtx,
                config: engineConfigData,
                statusCallback: licenseEngineStatusCallback,
                wallClockCallback: wallClockFn,
                monoClockCallback: monoClockFn,
                fingerprintCallback: fingerprintFn,
                retrySleepCallback: retrySleepFn,
                httpTransportCallback: licenseEngineHttpTransportCallback,
                dylib: dylib
            )
        }
    }

    // MARK: - Public Interface

    func initialize() async {
        _ = await runCommandAsync(["op": "initialize"])
    }

    func ensureValidLicense() async -> Bool {
        guard let data = await runCommandAsync(["op": "ensure_valid_license"]),
            case .success(let allowed) = LicenseOp.boolean(
                data, "allowed", op: "ensure_valid_license"
            )
        else {
            return false
        }
        return allowed
    }

    func validateLicense() async -> LicenseInfo {
        let data = await runCommandAsync(["op": "validate_license"])
        return Self.decodeLicenseInfo(from: data)
    }

    func activateLicense(key: String) async -> LicenseActivationResult {
        guard let data = await runCommandAsync(["op": "activate_license", "key": key]),
            case .success(let kind) = LicenseOp.string(data, "kind", op: "activate_license")
        else {
            return .error(message: "License activation failed")
        }
        let message = (data["message"] as? String) ?? "License activation failed"
        switch kind {
        case "success":
            return .success(
                message: (data["message"] as? String) ?? "License activated successfully"
            )
        case "already_activated":
            return .alreadyActivated
        case "machine_limit":
            let limit = (data["limit"] as? NSNumber)?.intValue ?? 2
            return .machineLimit(limit: limit)
        case "invalid_key":
            return .invalidKey
        case "network_error":
            return .networkError(message: message)
        default:
            return .error(message: message)
        }
    }

    func getLicenseInfo() async -> LicenseInfo {
        let data = await runCommandAsync(["op": "get_license_info"])
        return Self.decodeLicenseInfo(from: data)
    }

    func isServiceAllowed() async -> Bool {
        guard let data = await runCommandAsync(["op": "is_service_allowed"]),
            case .success(let allowed) = LicenseOp.boolean(
                data, "allowed", op: "is_service_allowed"
            )
        else {
            return false
        }
        return allowed
    }

    nonisolated func cachedServiceAllowed() -> Bool {
        let handle = ensureEngineHandle()
        guard handle != 0,
            let cmdData = try? JSONSerialization.data(withJSONObject: [
                "op": "cached_service_allowed"
            ]),
            case .success(.ok(let raw)) = LicenseBindings.engineCommand(
                handle: handle,
                cmd: cmdData,
                dylib: dylib
            ),
            let data = raw as? [String: Any],
            case .success(let allowed) = LicenseOp.boolean(
                data, "allowed", op: "cached_service_allowed"
            )
        else {
            return false
        }
        return allowed
    }

    nonisolated func setServicesRunning(_ running: Bool) {
        let handle = ensureEngineHandle()
        let dylib = self.dylib
        guard handle != 0,
            let cmdData = try? JSONSerialization.data(withJSONObject: [
                "op": "set_services_running",
                "running": running,
            ])
        else {
            return
        }
        serviceLifecycleLock.withLock {
            _ = LicenseBindings.engineCommand(handle: handle, cmd: cmdData, dylib: dylib)
        }
    }

    nonisolated func reconcileAfterWake() {
        let handle = ensureEngineHandle()
        let dylib = self.dylib
        guard handle != 0,
            let cmdData = try? JSONSerialization.data(withJSONObject: [
                "op": "reconcile_after_wake"
            ])
        else {
            return
        }
        serviceLifecycleLock.withLock {
            _ = LicenseBindings.engineCommand(handle: handle, cmd: cmdData, dylib: dylib)
        }
    }

    func isValidationScheduled() async -> Bool {
        guard let data = await runCommandAsync(["op": "is_validation_scheduled"]),
            case .success(let scheduled) = LicenseOp.boolean(
                data, "scheduled", op: "is_validation_scheduled"
            )
        else {
            return false
        }
        return scheduled
    }

    func waitForPendingRetry() async {
        _ = await runCommandAsync(["op": "wait_for_pending_retry"])
    }

    // MARK: - Internal Helpers

    fileprivate static func licenseStatus(from code: Int32) -> LicenseStatus? {
        switch code {
        case 0: return .trial
        case 1: return .trialExpired
        case 2: return .valid
        case 3: return .expired
        case 4: return .invalid
        case 5: return .unknown
        default: return nil
        }
    }

    private func runCommandAsync(_ cmd: [String: Any]) async -> [String: Any]? {
        let handle = ensureEngineHandle()
        let dylib = self.dylib
        guard handle != 0,
            JSONSerialization.isValidJSONObject(cmd),
            let cmdData = try? JSONSerialization.data(withJSONObject: cmd)
        else {
            return nil
        }
        return await withCheckedContinuation { continuation in
            Self.ffiQueue.async {
                switch LicenseBindings.engineCommand(handle: handle, cmd: cmdData, dylib: dylib) {
                case .success(.ok(let data)):
                    continuation.resume(returning: data as? [String: Any])
                case .success(.protocolError(let code, let message)):
                    AgentLogger.shared.error(
                        "License engine command failed (\(code)): \(message)"
                    )
                    continuation.resume(returning: nil)
                case .failure(let error):
                    AgentLogger.shared.error(
                        "License engine FFI error: \(error.localizedDescription)"
                    )
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private static func decodeLicenseInfo(from data: [String: Any]?) -> LicenseInfo {
        guard let data,
            let b64 = data["info_json_b64"] as? String,
            let jsonData = Data(base64Encoded: b64),
            let info = try? JSONCoding.decoder.decode(LicenseInfo.self, from: jsonData)
        else {
            return LicenseInfo.unavailable
        }
        return info
    }

}
