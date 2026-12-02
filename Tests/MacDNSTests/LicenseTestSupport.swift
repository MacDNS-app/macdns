// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Foundation
import Shared

@testable import MacDNSAgent

/// Test-only Ed25519 Keygen response signer used by `LicenseMachineReactivationTests`.
struct LicenseTestResponseSigner: @unchecked Sendable {
    static let signedHeaders = "(request-target) host date digest"

    let accountId: String
    let privateKey: Curve25519.Signing.PrivateKey

    init(
        accountId: String = LicenseManager.KeygenConfig.accountId,
        privateKey: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()
    ) {
        self.accountId = accountId
        self.privateKey = privateKey
    }

    var publicKeyHex: String {
        privateKey.publicKey.rawRepresentation
            .map { String(format: "%02x", $0) }
            .joined()
    }

    func makeVerifier(
        host: String = LicenseTestOps.expectedHost
    ) -> LicenseResponseVerifier {
        LicenseResponseVerifier(
            accountId: accountId,
            publicKeyHex: publicKeyHex,
            host: host
        )
    }

    static func requestBody(of request: URLRequest) -> Data? {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 4096
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        while stream.hasBytesAvailable {
            let read = stream.read(&buffer, maxLength: bufferSize)
            guard read > 0 else { break }
            data.append(buffer, count: read)
        }
        return data
    }

    static func echoingRequestMeta(of request: URLRequest, into body: Data) -> Data {
        guard
            let requestBody = requestBody(of: request),
            let requestJSON = try? JSONSerialization.jsonObject(with: requestBody)
                as? [String: Any],
            var json = (try? JSONSerialization.jsonObject(with: body))
                as? [String: Any]
        else {
            return body
        }
        if let requestMeta = requestJSON["meta"] as? [String: Any],
            let nonce = requestMeta["nonce"]
        {
            var meta = json["meta"] as? [String: Any] ?? [:]
            meta["nonce"] = nonce
            if let scope = requestMeta["scope"] {
                meta["scope"] = scope
            }
            json["meta"] = meta
            return (try? JSONSerialization.data(withJSONObject: json)) ?? body
        }
        if request.httpMethod == "POST",
            request.url?.path.hasSuffix("/machines") == true,
            let requestData = requestJSON["data"] as? [String: Any],
            var responseData = json["data"] as? [String: Any]
        {
            if let reqAttrs = requestData["attributes"] as? [String: Any],
                let fingerprint = reqAttrs["fingerprint"] as? String
            {
                var respAttrs = responseData["attributes"] as? [String: Any] ?? [:]
                if respAttrs["fingerprint"] == nil {
                    respAttrs["fingerprint"] = fingerprint
                    responseData["attributes"] = respAttrs
                }
            }
            if let reqRels = requestData["relationships"] as? [String: Any],
                let reqLicense = reqRels["license"]
            {
                var respRels = responseData["relationships"] as? [String: Any] ?? [:]
                if respRels["license"] == nil {
                    respRels["license"] = reqLicense
                    responseData["relationships"] = respRels
                }
            }
            json["data"] = responseData
            return (try? JSONSerialization.data(withJSONObject: json)) ?? body
        }
        return body
    }

    static func httpDateString(for date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        return formatter.string(from: date)
    }

    static func digest(of body: Data) -> String {
        "sha-256=" + Data(SHA256.hash(data: body)).base64EncodedString()
    }

    static func requestTarget(method: String?, url: URL?) -> String? {
        guard let method = method?.lowercased(), !method.isEmpty, let url else { return nil }
        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query, !query.isEmpty {
            path += "?\(query)"
        }
        return "\(method) \(path)"
    }

    func headers(
        for request: URLRequest,
        body: Data,
        date: Date,
        keyid: String? = nil,
        algorithm: String = "ed25519",
        signedHeaderList: String = LicenseTestResponseSigner.signedHeaders,
        signingKey: Curve25519.Signing.PrivateKey? = nil
    ) -> [String: String] {
        let url = request.url!
        let host = url.host ?? LicenseTestOps.expectedHost
        let target = Self.requestTarget(method: request.httpMethod, url: url) ?? ""
        let digest = Self.digest(of: body)
        let dateHeader = Self.httpDateString(for: date)
        let signingString = [
            "(request-target): \(target)",
            "host: \(host)",
            "date: \(dateHeader)",
            "digest: \(digest)",
        ].joined(separator: "\n")
        let key = signingKey ?? privateKey
        let signature = (try? key.signature(for: Data(signingString.utf8))) ?? Data()
        return [
            "Content-Type": "application/vnd.api+json",
            "Date": dateHeader,
            "Digest": digest,
            "Keygen-Signature":
                "keyid=\"\(keyid ?? accountId)\", algorithm=\"\(algorithm)\", "
                + "signature=\"\(signature.base64EncodedString())\", "
                + "headers=\"\(signedHeaderList)\"",
        ]
    }

    func receipt(body: String, date: Date) -> LicenseValidationReceipt {
        var request = URLRequest(
            url: URL(
                string:
                    "https://api.keygen.sh/v1/accounts/\(accountId)/licenses/actions/validate-key"
            )!
        )
        request.httpMethod = "POST"
        let payload = Data(body.utf8)
        let signed = headers(for: request, body: payload, date: date)
        return LicenseValidationReceipt(
            body: payload,
            date: signed["Date"] ?? "",
            signature: signed["Keygen-Signature"] ?? ""
        )
    }

    func response(
        for request: URLRequest,
        statusCode: Int,
        body: String,
        date: Date = Date()
    ) -> (HTTPURLResponse, Data) {
        let payload = Self.echoingRequestMeta(of: request, into: Data(body.utf8))
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: statusCode,
            httpVersion: nil,
            headerFields: headers(for: request, body: payload, date: date)
        )!
        return (response, payload)
    }

    static func unsignedResponse(
        for request: URLRequest,
        statusCode: Int,
        body: String
    ) -> (HTTPURLResponse, Data) {
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: statusCode,
            httpVersion: nil,
            headerFields: ["Content-Type": "application/vnd.api+json"]
        )!
        return (response, Data(body.utf8))
    }
}

/// Test-only helper for inspecting and seeding Rust `macdns-license` sidecar
/// files and querying Rust license ops directly in Swift E2E tests.
enum LicenseTestFailClosedReason: String {
    case stateLoadFailed
    case statePersistenceFailed
    case networkGraceExpired
}

struct LicenseTestFailClosedState {
    let reason: LicenseTestFailClosedReason
    let engagedAt: Date
}

struct LicenseTestAdmissionJournalEntry {
    let armedAt: Date
}

struct LicenseTestTrustedTimeMark {
    let serverTime: Date
}

struct LicenseTestStore {
    let path: URL

    var failClosedPath: URL {
        URL(fileURLWithPath: path.path + ".fail-closed")
    }

    var admissionJournalPath: URL {
        URL(fileURLWithPath: path.path + ".admission-journal")
    }

    var trustedTimePath: URL {
        URL(fileURLWithPath: path.path + ".trusted-time")
    }

    func save(_ state: LicenseState) -> Bool {
        guard let data = try? JSONCoding.encoder.encode(state) else { return false }
        let meta: [String: Any] = [
            "op": "store_save_license",
            "path": path.path,
            "json_b64": data.base64EncodedString(),
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(out, "saved", op: "store_save_license")
        {
            return saved
        }
        return false
    }

    func clearFailClosedState() -> Bool {
        let meta: [String: Any] = [
            "op": "store_clear_fail_closed",
            "path": path.path,
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let cleared) = LicenseOp.boolean(
                out, "cleared", op: "store_clear_fail_closed"
            )
        {
            return cleared
        }
        return false
    }

    func saveFailClosedState(_ state: LicenseTestFailClosedState) -> Bool {
        saveFailClosed(reason: state.reason, engagedAt: state.engagedAt)
    }

    func saveFailClosed(reason: LicenseTestFailClosedReason, engagedAt: Date = Date()) -> Bool {
        let payload: [String: Any] = [
            "reason": reason.rawValue,
            "engagedAt": engagedAt.timeIntervalSinceReferenceDate,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return false }
        let meta: [String: Any] = [
            "op": "store_save_fail_closed",
            "path": path.path,
            "json_b64": data.base64EncodedString(),
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(out, "saved", op: "store_save_fail_closed")
        {
            return saved
        }
        return false
    }

    func isFailClosedEngaged() -> Bool {
        let meta: [String: Any] = [
            "op": "store_load_fail_closed",
            "path": path.path,
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let outcome) = LicenseOp.string(out, "outcome", op: "store_load_fail_closed")
        {
            return outcome == "loaded"
        }
        return false
    }

    func saveAdmissionJournal(_ entry: LicenseTestAdmissionJournalEntry) -> Bool {
        saveAdmissionJournal(armedAt: entry.armedAt)
    }

    func saveAdmissionJournal(armedAt: Date = Date()) -> Bool {
        let payload: [String: Any] = [
            "armedAt": armedAt.timeIntervalSinceReferenceDate,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return false }
        let meta: [String: Any] = [
            "op": "store_save_admission_journal",
            "path": path.path,
            "json_b64": data.base64EncodedString(),
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(
                out, "saved", op: "store_save_admission_journal"
            )
        {
            return saved
        }
        return false
    }

    func saveTrustedTimeMark(_ mark: LicenseTestTrustedTimeMark) -> Bool {
        saveTrustedTimeMark(serverTime: mark.serverTime)
    }

    func saveTrustedTimeMark(serverTime: Date) -> Bool {
        let meta: [String: Any] = [
            "op": "store_save_trusted_time_mark",
            "path": path.path,
            "server_time_epoch_secs": serverTime.timeIntervalSince1970,
        ]
        if case .success(let out) = LicenseOp.run(meta),
            case .success(let saved) = LicenseOp.boolean(
                out, "saved", op: "store_save_trusted_time_mark"
            )
        {
            return saved
        }
        return false
    }
}

enum LicenseTestOps {
    static let expectedHost = "api.keygen.sh"
    static let gracePeriodSeconds: TimeInterval = 72 * 60 * 60
    static let serialAbsenceSamples: Int = 3
    static let serialAbsenceSampleInterval: TimeInterval = 1

    static func blockReasonMessage(
        latch: LicenseTestFailClosedReason?,
        clockTrusted: Bool,
        licenseFileExists: Bool = true,
        operationInterrupted: Bool = false,
        machineIdentityUnavailable: Bool = false,
        checkUnanswered: Bool = false
    ) -> String? {
        let op = "block_reason_message"
        let meta: [String: Any] = [
            "op": op,
            "latch": latch?.rawValue ?? NSNull(),
            "clock_trusted": clockTrusted,
            "license_file_exists": licenseFileExists,
            "operation_interrupted": operationInterrupted,
            "machine_identity_unavailable": machineIdentityUnavailable,
            "check_unanswered": checkUnanswered,
        ]
        if case .success(let data) = LicenseOp.run(meta),
            case .success(let message) = LicenseOp.nullableString(data, "message", op: op)
        {
            return message
        }
        return nil
    }

    static func fingerprint(
        platformUUID: String,
        serial: String?,
        modelIdentifier: String,
        dylib: CoreDylib = .shared
    ) -> String? {
        let op = "fingerprint_compute"
        let meta: [String: Any] = [
            "op": op,
            "platform_uuid": platformUUID,
            "serial": serial ?? NSNull(),
            "model_identifier": modelIdentifier,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let fp) = LicenseOp.nullableString(data, "fingerprint", op: op)
        {
            return fp
        }
        return nil
    }

    static func readMacOSHardwareIdentity(
        dylib: CoreDylib = .shared
    ) -> (platformUUID: String, serial: String?, modelIdentifier: String)? {
        let op = "hardware_read_macos"
        guard case .success(let data) = LicenseOp.run(["op": op], dylib: dylib),
            case .success(let readable) = LicenseOp.boolean(data, "readable", op: op),
            readable,
            case .success(let uuid?) = LicenseOp.nullableString(data, "platform_uuid", op: op),
            case .success(let model?) = LicenseOp.nullableString(data, "model_identifier", op: op),
            case .success(let serial) = LicenseOp.nullableString(data, "serial", op: op)
        else {
            return nil
        }
        return (platformUUID: uuid, serial: serial, modelIdentifier: model)
    }

    static func verifyResponse(
        verifier: LicenseResponseVerifier,
        request: URLRequest,
        response: HTTPURLResponse,
        body: Data,
        expectedNonce: Int?,
        now: Date?
    ) -> [String: Any]? {
        let meta: [String: Any] = [
            "op": "verify_response",
            "account_id": verifier.accountId,
            "public_key_hex": verifier.publicKeyHex ?? "",
            "expected_host": verifier.host ?? LicenseTestOps.expectedHost,
            "freshness_tolerance_secs": 300.0,
            "method": request.httpMethod ?? NSNull(),
            "url": request.url?.absoluteString ?? NSNull(),
            "signature_header": response.value(forHTTPHeaderField: "Keygen-Signature") ?? NSNull(),
            "digest_header": response.value(forHTTPHeaderField: "Digest") ?? NSNull(),
            "date_header": response.value(forHTTPHeaderField: "Date") ?? NSNull(),
            "body_b64": body.base64EncodedString(),
            "expected_nonce": expectedNonce ?? NSNull(),
            "now_epoch_secs": now?.timeIntervalSince1970 ?? NSNull(),
        ]
        if case .success(let data) = LicenseOp.run(meta) {
            return data
        }
        return nil
    }

    static func verifyStoredReceipt(
        verifier: LicenseResponseVerifier,
        receipt: LicenseValidationReceipt,
        method: String,
        url: URL
    ) -> [String: Any]? {
        let meta: [String: Any] = [
            "op": "verify_stored_receipt",
            "account_id": verifier.accountId,
            "public_key_hex": verifier.publicKeyHex ?? "",
            "expected_host": verifier.host ?? LicenseTestOps.expectedHost,
            "method": method,
            "url": url.absoluteString,
            "receipt_body_b64": receipt.body.base64EncodedString(),
            "receipt_date": receipt.date,
            "receipt_signature": receipt.signature,
        ]
        if case .success(let data) = LicenseOp.run(meta) {
            return data
        }
        return nil
    }
}

// MARK: - Test-Only LicenseManager Adapter (Exercises `dns_license_engine_*`)

private final class LicenseTestFingerprintBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?

    func set(_ newValue: String?) {
        lock.withLock { value = newValue }
    }

    func get() -> String? {
        lock.withLock { value }
    }
}

private final class LicenseTestSleepTaskFlag: @unchecked Sendable {
    var finished = false
}

private final class LicenseTestEngineHandleBox: @unchecked Sendable {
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

private final class LicenseTestCallbackRegistry: @unchecked Sendable {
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

    static let shared = LicenseTestCallbackRegistry()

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
        flag: LicenseTestSleepTaskFlag,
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

    func finishSleepTask(token: UUID, flag: LicenseTestSleepTaskFlag, for id: UInt64) {
        lock.withLock {
            flag.finished = true
            _ = entries[id]?.activeSleepTasks.removeValue(forKey: token)
        }
    }
}

private func licenseTestStatusCallback(ctx: UInt64, statusCode: Int32, allowed: Int32) {
    guard let status = LicenseManager.licenseStatus(from: statusCode) else { return }
    let callback = LicenseTestCallbackRegistry.shared.statusHandler(for: ctx)
    callback?(status, allowed != 0)
}

private func licenseTestWallClockCallback(ctx: UInt64) -> Double {
    guard let clock = LicenseTestCallbackRegistry.shared.wallClock(for: ctx) else {
        return Date().timeIntervalSince1970
    }
    return clock().timeIntervalSince1970
}

private func licenseTestMonoClockCallback(ctx: UInt64) -> Double {
    guard let clock = LicenseTestCallbackRegistry.shared.monotonicClock(for: ctx) else {
        return Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }
    return clock()
}

private func licenseTestFingerprintCallback(
    ctx: UInt64,
    buf: UnsafeMutablePointer<UInt8>?,
    len: Int
) -> Int32 {
    guard let provider = LicenseTestCallbackRegistry.shared.fingerprintProvider(for: ctx) else {
        return -1
    }
    let semaphore = DispatchSemaphore(value: 0)
    let box = LicenseTestFingerprintBox()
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

private func licenseTestRetrySleepCallback(ctx: UInt64, delaySeconds: Double) {
    guard let sleep = LicenseTestCallbackRegistry.shared.retrySleep(for: ctx) else {
        return
    }
    let semaphore = DispatchSemaphore(value: 0)
    let token = UUID()
    let flag = LicenseTestSleepTaskFlag()
    let task = Task.detached {
        await sleep(delaySeconds)
        LicenseTestCallbackRegistry.shared.finishSleepTask(token: token, flag: flag, for: ctx)
        semaphore.signal()
    }
    if !LicenseTestCallbackRegistry.shared.trackSleepTask(
        task, token: token, flag: flag, for: ctx
    ) {
        task.cancel()
    }
    semaphore.wait()
}

private func licenseTestHttpTransportCallback(
    ctx: UInt64,
    reqPtr: UnsafePointer<UInt8>?,
    reqLen: Int,
    replyCtx: UnsafeMutableRawPointer?,
    replySink: LicenseBindings.PlatformHttpReplySinkFn
) {
    let replyData: Data
    if let reqPtr, reqLen > 0 {
        let requestData = Data(bytes: reqPtr, count: reqLen)
        switch LicenseTestCallbackRegistry.shared.httpSessionMode(for: ctx) {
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
                    LicenseTestCallbackRegistry.shared.trackHttpSession(
                        session, token: token, for: ctx
                    )
                },
                onSessionFinished: {
                    LicenseTestCallbackRegistry.shared.finishHttpSession(token: token, for: ctx)
                }
            )
        case .injected(let injectedSession):
            let token = UUID()
            replyData = MacOSURLSessionTransport.perform(
                requestData: requestData,
                baseSession: injectedSession,
                onSessionCreated: { session in
                    LicenseTestCallbackRegistry.shared.trackHttpSession(
                        session, token: token, for: ctx
                    )
                },
                onSessionFinished: {
                    LicenseTestCallbackRegistry.shared.finishHttpSession(token: token, for: ctx)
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

/// Optional test override passed into the Rust `macdns-license` response verifier.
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

/// Optional test override passed into the Rust `macdns-license` retry loop.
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

/// Test-only harness wrapping `dns_license_engine_*` so license unit and
/// acceptance tests inject deterministic clocks, fingerprints, retry hooks, and
/// loopback `URLSession`s against the live Rust `macdns-license` crate.
final class LicenseManager: Sendable {
    enum KeygenConfig {
        static let accountId = "07ef1cef-27fc-4e94-970a-7c5e89201289"
        static let trialPolicyId = "f84203af-417a-4337-9153-2124fdcc2ca8"
        static let trialTokenInfoKey = KeygenTrialToken.trialTokenInfoKey
        static let trialToken = KeygenTrialToken.trialToken(from: Bundle.main.infoDictionary)
        static let productId = "b2ace9b9-0a7e-43ca-8866-be62d6ec80e0"

        static func trialToken(from info: [String: Any]?) -> String? {
            KeygenTrialToken.trialToken(from: info)
        }
    }

    private static let ffiQueue = DispatchQueue(
        label: "app.macdns.license.test.ffi",
        attributes: .concurrent
    )

    private let dylib: CoreDylib
    private let callbackCtx: UInt64
    private let engineConfigData: Data
    private let hasWallClock: Bool
    private let hasMonoClock: Bool
    private let hasFingerprintProvider: Bool
    private let hasRetrySleep: Bool
    private let engineHandleBox = LicenseTestEngineHandleBox()
    private let serviceLifecycleLock = NSLock()

    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { LicenseTestCallbackRegistry.shared.statusHandler(for: callbackCtx) }
        set { LicenseTestCallbackRegistry.shared.setStatusHandler(newValue, for: callbackCtx) }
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
        let ctx = LicenseTestCallbackRegistry.shared.register(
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

        _ = ensureEngineHandle()
    }

    deinit {
        LicenseTestCallbackRegistry.shared.unregister(callbackCtx)
        let handle = engineHandleBox.takeForDestroy()
        if handle != 0 {
            _ = LicenseBindings.engineDestroy(handle: handle, dylib: dylib)
        }
    }

    private func ensureEngineHandle() -> UInt64 {
        engineHandleBox.ensureHandle {
            var wallClockFn: LicenseBindings.LicenseClockCallbackFn?
            if hasWallClock {
                wallClockFn = licenseTestWallClockCallback
            }
            var monoClockFn: LicenseBindings.LicenseClockCallbackFn?
            if hasMonoClock {
                monoClockFn = licenseTestMonoClockCallback
            }
            var fingerprintFn: LicenseBindings.LicenseFingerprintCallbackFn?
            if hasFingerprintProvider {
                fingerprintFn = licenseTestFingerprintCallback
            }
            var retrySleepFn: LicenseBindings.LicenseRetrySleepCallbackFn?
            if hasRetrySleep {
                retrySleepFn = licenseTestRetrySleepCallback
            }
            return LicenseBindings.engineCreate(
                callbackCtx: callbackCtx,
                config: engineConfigData,
                statusCallback: licenseTestStatusCallback,
                wallClockCallback: wallClockFn,
                monoClockCallback: monoClockFn,
                fingerprintCallback: fingerprintFn,
                retrySleepCallback: retrySleepFn,
                httpTransportCallback: licenseTestHttpTransportCallback,
                dylib: dylib
            )
        }
    }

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
                case .success(.protocolError), .failure:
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
