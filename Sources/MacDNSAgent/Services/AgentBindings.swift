// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared

/// A decoded answer of `dns_agent_eval_json` or `dns_agent_command_json`.
enum AgentEnvelope {
    case ok(data: Any)
    case protocolError(code: String, message: String)
}

private enum AgentHostRegistry {
    private static let lock = NSLock()
    private static var handlers: [UInt64: (Data) -> Data] = [:]

    static func register(handle: UInt64, handler: @escaping (Data) -> Data) {
        guard handle != 0 else { return }
        lock.withLock {
            handlers[handle] = handler
        }
    }

    static func unregister(handle: UInt64) {
        guard handle != 0 else { return }
        lock.withLock {
            _ = handlers.removeValue(forKey: handle)
        }
    }

    static func dispatch(handle: UInt64, requestData: Data) -> Data {
        let handler = lock.withLock { handlers[handle] }
        guard let handler else {
            return Data("{}".utf8)
        }
        return handler(requestData)
    }
}

private let agentHostCallback: AgentBindings.AgentHostCallbackFn = {
    handleId, reqPtr, reqLen, replyCtx, replySink in
    let requestData: Data
    if let reqPtr, reqLen > 0 {
        requestData = Data(bytes: reqPtr, count: reqLen)
    } else {
        requestData = Data()
    }
    let replyData = AgentHostRegistry.dispatch(handle: handleId, requestData: requestData)
    replyData.withUnsafeBytes { raw in
        guard let base = raw.bindMemory(to: UInt8.self).baseAddress, !replyData.isEmpty else {
            return
        }
        replySink(replyCtx, base, replyData.count)
    }
}

private let agentHttpTransportCallback: AgentBindings.PlatformHttpTransportCallbackFn = {
    _, reqPtr, reqLen, replyCtx, replySink in
    let replyData: Data
    if let reqPtr, reqLen > 0 {
        let requestData = Data(bytes: reqPtr, count: reqLen)
        replyData = MacOSURLSessionTransport.perform(requestData: requestData)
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

/// Function pointers into `libmacdns_resolver.dylib` for the `macdns-agent` ABI.
///
/// Loads strictly through `CoreDylib` (never opens a second dylib handle).
/// Every returned C string is freed through `dns_agent_free_json` in a `defer`.
struct AgentBindings {
    typealias PlatformHttpReplySinkFn =
        @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int) -> Void
    typealias PlatformHttpTransportCallbackFn =
        @convention(c) (
            UInt64,
            UnsafePointer<UInt8>?,
            Int,
            UnsafeMutableRawPointer?,
            PlatformHttpReplySinkFn
        ) -> Void

    typealias AgentHostReplySinkFn =
        @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int) -> Void
    typealias AgentHostCallbackFn =
        @convention(c) (
            UInt64,
            UnsafePointer<UInt8>?,
            Int,
            UnsafeMutableRawPointer?,
            AgentHostReplySinkFn
        ) -> Void

    typealias DnsAgentEvalJsonFn =
        @convention(c) (
            UnsafePointer<UInt8>?,
            Int,
            UnsafePointer<UInt8>?,
            Int,
            UnsafePointer<UInt8>?,
            Int
        ) -> UnsafeMutablePointer<CChar>?
    typealias DnsAgentFreeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
    typealias DnsAgentSetHttpTransportFn = @convention(c) (PlatformHttpTransportCallbackFn?) -> Int32
    typealias DnsAgentSetHostCallbackFn = @convention(c) (AgentHostCallbackFn?) -> Int32
    typealias DnsAgentCreateFn = @convention(c) (UnsafePointer<UInt8>?, Int) -> UInt64
    typealias DnsAgentDestroyFn = @convention(c) (UInt64) -> Int32
    typealias DnsAgentCommandJsonFn =
        @convention(c) (
            UInt64,
            UnsafePointer<UInt8>?,
            Int,
            UnsafePointer<UInt8>?,
            Int
        ) -> UnsafeMutablePointer<CChar>?

    let fnAgentEvalJson: DnsAgentEvalJsonFn
    let fnAgentFreeJson: DnsAgentFreeJsonFn
    let fnAgentSetHttpTransport: DnsAgentSetHttpTransportFn
    let fnAgentSetHostCallback: DnsAgentSetHostCallbackFn
    let fnAgentCreate: DnsAgentCreateFn
    let fnAgentDestroy: DnsAgentDestroyFn
    let fnAgentCommandJson: DnsAgentCommandJsonFn

    private static let httpTransportLock = NSLock()
    private static var httpTransportRegistered = false
    private static let hostCallbackLock = NSLock()
    private static var hostCallbackRegistered = false

    static func load(from dylib: CoreDylib) -> Result<AgentBindings, ConfigBindingsError> {
        let handle: UnsafeMutableRawPointer
        switch dylib.ensureLoaded() {
        case .success(let loaded):
            handle = loaded
        case .failure(let error):
            return .failure(.dylibUnavailable(error))
        }
        func sym<T>(_ name: String) -> T? {
            guard let pointer = dlsym(handle, name) else { return nil }
            return unsafeBitCast(pointer, to: T.self)
        }
        let fnAgentEvalJson: DnsAgentEvalJsonFn?
        fnAgentEvalJson = sym("dns_agent_eval_json")
        let fnAgentFreeJson: DnsAgentFreeJsonFn?
        fnAgentFreeJson = sym("dns_agent_free_json")
        let fnAgentSetHttpTransport: DnsAgentSetHttpTransportFn?
        fnAgentSetHttpTransport = sym("dns_agent_set_http_transport_callback")
        let fnAgentSetHostCallback: DnsAgentSetHostCallbackFn?
        fnAgentSetHostCallback = sym("dns_agent_set_host_callback")
        let fnAgentCreate: DnsAgentCreateFn?
        fnAgentCreate = sym("dns_agent_create")
        let fnAgentDestroy: DnsAgentDestroyFn?
        fnAgentDestroy = sym("dns_agent_destroy")
        let fnAgentCommandJson: DnsAgentCommandJsonFn?
        fnAgentCommandJson = sym("dns_agent_command_json")

        guard let evalFn = fnAgentEvalJson else {
            return .failure(.symbolMissing("dns_agent_eval_json"))
        }
        guard let freeFn = fnAgentFreeJson else {
            return .failure(.symbolMissing("dns_agent_free_json"))
        }
        guard let setTransportFn = fnAgentSetHttpTransport else {
            return .failure(.symbolMissing("dns_agent_set_http_transport_callback"))
        }
        guard let setHostFn = fnAgentSetHostCallback else {
            return .failure(.symbolMissing("dns_agent_set_host_callback"))
        }
        guard let createFn = fnAgentCreate else {
            return .failure(.symbolMissing("dns_agent_create"))
        }
        guard let destroyFn = fnAgentDestroy else {
            return .failure(.symbolMissing("dns_agent_destroy"))
        }
        guard let commandFn = fnAgentCommandJson else {
            return .failure(.symbolMissing("dns_agent_command_json"))
        }
        return .success(
            AgentBindings(
                fnAgentEvalJson: evalFn,
                fnAgentFreeJson: freeFn,
                fnAgentSetHttpTransport: setTransportFn,
                fnAgentSetHostCallback: setHostFn,
                fnAgentCreate: createFn,
                fnAgentDestroy: destroyFn,
                fnAgentCommandJson: commandFn
            )
        )
    }

    @discardableResult
    static func ensureHostCallbackRegistered(dylib: CoreDylib = .shared) -> Bool {
        if hostCallbackLock.withLock({ hostCallbackRegistered }) {
            return true
        }
        guard case .success(let bindings) = load(from: dylib) else {
            return false
        }
        let ok = bindings.fnAgentSetHostCallback(agentHostCallback) == 1
        if ok {
            hostCallbackLock.withLock { hostCallbackRegistered = true }
        }
        return ok
    }

    static func registerHost(handle: UInt64, handler: @escaping (Data) -> Data) {
        AgentHostRegistry.register(handle: handle, handler: handler)
    }

    static func unregisterHost(handle: UInt64) {
        AgentHostRegistry.unregister(handle: handle)
    }

    @discardableResult
    static func ensureHttpTransportRegistered(dylib: CoreDylib = .shared) -> Bool {
        if httpTransportLock.withLock({ httpTransportRegistered }) {
            return true
        }
        guard case .success(let bindings) = load(from: dylib) else {
            return false
        }
        let ok = bindings.fnAgentSetHttpTransport(agentHttpTransportCallback) == 1
        if ok {
            httpTransportLock.withLock { httpTransportRegistered = true }
        }
        return ok
    }

    static func setHttpTransportCallback(
        _ callback: PlatformHttpTransportCallbackFn?,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else {
            return false
        }
        let ok = bindings.fnAgentSetHttpTransport(callback) == 1
        if ok {
            httpTransportLock.withLock { httpTransportRegistered = (callback != nil) }
        }
        return ok
    }

    static func create(
        config: Data,
        dylib: CoreDylib = .shared
    ) -> UInt64 {
        guard case .success(let bindings) = load(from: dylib) else {
            return 0
        }
        _ = ensureHttpTransportRegistered(dylib: dylib)
        _ = ensureHostCallbackRegistered(dylib: dylib)
        return Self.withPart(config) { configPtr, configLen in
            bindings.fnAgentCreate(configPtr, configLen)
        }
    }

    @discardableResult
    static func destroy(
        handle: UInt64,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard handle != 0, case .success(let bindings) = load(from: dylib) else {
            return false
        }
        return bindings.fnAgentDestroy(handle) == 1
    }

    static func eval(
        meta: Data,
        doc1: Data? = nil,
        doc2: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<AgentEnvelope, ConfigBindingsError> {
        let loadResult = load(from: dylib)
        guard case .success(let bindings) = loadResult else {
            if case .failure(let error) = loadResult {
                return .failure(error)
            }
            return .failure(.noAnswer)
        }
        let answer: Data? = Self.withPart(meta) { metaPtr, metaLen in
            Self.withOptionalPart(doc1) { doc1Ptr, doc1Len in
                Self.withOptionalPart(doc2) { doc2Ptr, doc2Len in
                    guard let ptr = bindings.fnAgentEvalJson(metaPtr, metaLen, doc1Ptr, doc1Len, doc2Ptr, doc2Len)
                    else {
                        return nil
                    }
                    defer { bindings.fnAgentFreeJson(ptr) }
                    return Data(bytes: ptr, count: strlen(ptr))
                }
            }
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
    }

    static func command(
        handle: UInt64,
        cmd: Data,
        doc: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<AgentEnvelope, ConfigBindingsError> {
        let loadResult = load(from: dylib)
        guard case .success(let bindings) = loadResult else {
            if case .failure(let error) = loadResult {
                return .failure(error)
            }
            return .failure(.noAnswer)
        }
        let answer: Data? = Self.withPart(cmd) { cmdPtr, cmdLen in
            Self.withOptionalPart(doc) { docPtr, docLen in
                guard let ptr = bindings.fnAgentCommandJson(handle, cmdPtr, cmdLen, docPtr, docLen) else {
                    return nil
                }
                defer { bindings.fnAgentFreeJson(ptr) }
                return Data(bytes: ptr, count: strlen(ptr))
            }
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
    }

    // MARK: - Typed Convenience Helpers

    static func commandObject(
        handle: UInt64,
        cmd: [String: Any],
        doc: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> [String: Any]? {
        guard handle != 0,
            JSONSerialization.isValidJSONObject(cmd),
            let cmdData = try? JSONSerialization.data(withJSONObject: cmd),
            case .success(.ok(let raw)) = command(handle: handle, cmd: cmdData, doc: doc, dylib: dylib),
            let dict = raw as? [String: Any]
        else {
            return nil
        }
        return dict
    }

    /// Executes a command whose `data` payload is a JSON object and returns the
    /// raw UTF-8 JSON bytes of `data` without parsing through `JSONSerialization`.
    /// Used by `readFullConfig` so a 16 MiB `state.json` reply (~43 MiB base64)
    /// stays well inside the App's 5 s XPC deadline.
    static func commandRawDataObject(
        handle: UInt64,
        cmd: [String: Any],
        doc: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Data? {
        guard handle != 0,
            JSONSerialization.isValidJSONObject(cmd),
            let cmdData = try? JSONSerialization.data(withJSONObject: cmd),
            case .success(let bindings) = load(from: dylib)
        else {
            return nil
        }
        let prefix = Array(#"{"ok":true,"data":{"#.utf8)
        let dataStartOffset = prefix.count - 1
        return Self.withPart(cmdData) { cmdPtr, cmdLen in
            Self.withOptionalPart(doc) { docPtr, docLen in
                guard let ptr = bindings.fnAgentCommandJson(handle, cmdPtr, cmdLen, docPtr, docLen) else {
                    return nil
                }
                defer { bindings.fnAgentFreeJson(ptr) }
                let totalLen = strlen(ptr)
                guard totalLen >= prefix.count + 2 else { return nil }
                let rawBytes = UnsafeRawBufferPointer(start: ptr, count: totalLen)
                for i in 0..<prefix.count where rawBytes[i] != prefix[i] {
                    return nil
                }
                guard rawBytes[totalLen - 2] == UInt8(ascii: "}"),
                    rawBytes[totalLen - 1] == UInt8(ascii: "}")
                else {
                    return nil
                }
                return Data(
                    bytes: ptr.advanced(by: dataStartOffset),
                    count: totalLen - dataStartOffset - 1
                )
            }
        }
    }

    static func evalObject(
        _ payload: [String: Any],
        dylib: CoreDylib = .shared
    ) -> [String: Any]? {
        guard JSONSerialization.isValidJSONObject(payload),
            let data = try? JSONSerialization.data(withJSONObject: payload),
            case .success(.ok(let raw)) = eval(meta: data, dylib: dylib),
            let dict = raw as? [String: Any]
        else {
            return nil
        }
        return dict
    }

    static func evalEncodable<T: Encodable>(
        _ payload: T,
        dylib: CoreDylib = .shared
    ) -> [String: Any]? {
        guard let data = try? JSONEncoder().encode(payload),
            case .success(.ok(let raw)) = eval(meta: data, dylib: dylib),
            let dict = raw as? [String: Any]
        else {
            return nil
        }
        return dict
    }

    static func decodeUpdateInfo(from data: Any) -> UpdateInfo? {
        guard let dict = data as? [String: Any],
            let found = dict["found"] as? Bool,
            found,
            let currentVersion = dict["current_version"] as? String,
            let latestVersion = dict["latest_version"] as? String,
            let isUpdateAvailable = dict["is_update_available"] as? Bool
        else {
            return nil
        }
        return UpdateInfo(
            currentVersion: currentVersion,
            latestVersion: latestVersion,
            isUpdateAvailable: isUpdateAvailable
        )
    }

    private static func withPart<R>(_ data: Data, _ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        if data.isEmpty {
            var placeholder: UInt8 = 0
            return withUnsafePointer(to: &placeholder) { body($0, 0) }
        }
        return data.withUnsafeBytes { raw in
            body(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
    }

    private static func withOptionalPart<R>(
        _ data: Data?,
        _ body: (UnsafePointer<UInt8>?, Int) -> R
    ) -> R {
        guard let data else {
            return body(nil, 0)
        }
        return withPart(data, body)
    }

    static func decodeEnvelope(_ answer: Data) -> Result<AgentEnvelope, ConfigBindingsError> {
        guard let object = try? JSONSerialization.jsonObject(with: answer) as? [String: Any] else {
            return .failure(.malformedEnvelope("not a JSON object"))
        }
        guard object.count == 2, let ok = object["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else {
            return .failure(.malformedEnvelope("expected exactly ok and data or error"))
        }
        if ok.boolValue {
            guard let data = object["data"] else {
                return .failure(.malformedEnvelope("ok envelope has no data"))
            }
            return .success(.ok(data: data))
        }
        guard
            let error = object["error"] as? [String: Any],
            let rawCode = error["code"] as? String,
            let message = error["message"] as? String
        else {
            return .failure(.malformedEnvelope("error envelope lacks code or message"))
        }
        guard ConfigProtocolErrorCode(rawValue: rawCode) != nil else {
            return .failure(.malformedEnvelope("unknown error code \(rawCode)"))
        }
        return .success(.protocolError(code: rawCode, message: message))
    }
}

/// Thread-safe RAII owner for an opaque `dns_agent_create` handle.
///
/// Creates the handle lazily on first use so a missing dylib at startup does
/// not permanently poison the owner, and destroys it on `deinit`.
final class AgentHandleBox: @unchecked Sendable {
    private let lock = NSLock()
    private let configProvider: () -> Data?
    private let dylib: CoreDylib
    private var handle: UInt64 = 0

    init(dylib: CoreDylib = .shared, configProvider: @escaping () -> Data?) {
        self.dylib = dylib
        self.configProvider = configProvider
    }

    var currentHandle: UInt64 {
        lock.withLock { handle }
    }

    func ensureHandle() -> UInt64 {
        lock.withLock {
            if handle != 0 {
                return handle
            }
            guard let config = configProvider() else {
                return 0
            }
            let created = AgentBindings.create(config: config, dylib: dylib)
            handle = created
            return created
        }
    }

    deinit {
        let toDestroy = lock.withLock { () -> UInt64 in
            let current = handle
            handle = 0
            return current
        }
        if toDestroy != 0 {
            AgentBindings.destroy(handle: toDestroy, dylib: dylib)
        }
    }
}

/// Info.plist reader for the build-injected Keygen trial token.
///
/// The token never lives in the repository. A build without it cannot create
/// trials, and a release build fails without it.
enum KeygenTrialToken {
    static let trialTokenInfoKey = "KeygenTrialToken"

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
}
