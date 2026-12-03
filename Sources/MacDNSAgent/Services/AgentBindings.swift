// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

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
/// `dns_agent_command_json` is reached only through `CoreJSONExport`, which
/// releases every answer through `dns_agent_free_json`.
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

    let fnAgentSetHttpTransport: DnsAgentSetHttpTransportFn
    let fnAgentSetHostCallback: DnsAgentSetHostCallbackFn
    let fnAgentCreate: DnsAgentCreateFn
    let fnAgentDestroy: DnsAgentDestroyFn
    let commandExport: CoreJSONExport<DnsAgentCommandJsonFn>

    private static let httpTransportLock = NSLock()
    private static var httpTransportRegistered = false
    private static let hostCallbackLock = NSLock()
    private static var hostCallbackRegistered = false

    static func load(from dylib: CoreDylib) -> Result<AgentBindings, ConfigBindingsError> {
        CoreSymbols.bind(from: dylib) { core throws(ConfigBindingsError) in
            AgentBindings(
                fnAgentSetHttpTransport: try core.sym("dns_agent_set_http_transport_callback"),
                fnAgentSetHostCallback: try core.sym("dns_agent_set_host_callback"),
                fnAgentCreate: try core.sym("dns_agent_create"),
                fnAgentDestroy: try core.sym("dns_agent_destroy"),
                commandExport: try CoreJSONExport(
                    call: core.sym("dns_agent_command_json"),
                    release: core.sym("dns_agent_free_json")
                )
            )
        }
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

    static func create(
        config: Data,
        dylib: CoreDylib = .shared
    ) -> UInt64 {
        guard case .success(let bindings) = load(from: dylib) else {
            return 0
        }
        _ = ensureHttpTransportRegistered(dylib: dylib)
        _ = ensureHostCallbackRegistered(dylib: dylib)
        return withCoreJSONPart(config) { configPtr, configLen in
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

    /// The raw answer of one engine command. `doc` is `nil` when the command
    /// reads no document.
    private static func answer(
        handle: UInt64,
        cmd: Data,
        doc: Data?,
        dylib: CoreDylib
    ) -> Result<Data, ConfigBindingsError> {
        load(from: dylib).flatMap { bindings in
            withCoreJSONPart(cmd) { cmdPtr, cmdLen in
                withCoreJSONPart(doc) { docPtr, docLen in
                    bindings.commandExport.callAndRelease { $0(handle, cmdPtr, cmdLen, docPtr, docLen) }
                }
            }
        }
    }

    static func command(
        handle: UInt64,
        cmd: Data,
        doc: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<CoreEvalEnvelope, ConfigBindingsError> {
        answer(handle: handle, cmd: cmd, doc: doc, dylib: dylib).flatMap(CoreEvalEnvelope.decode)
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
            case .success(let raw) = answer(handle: handle, cmd: cmdData, doc: doc, dylib: dylib)
        else {
            return nil
        }
        let prefix = Data(#"{"ok":true,"data":{"#.utf8)
        guard raw.count >= prefix.count + 2,
            raw.starts(with: prefix),
            raw[raw.endIndex - 2] == UInt8(ascii: "}"),
            raw[raw.endIndex - 1] == UInt8(ascii: "}")
        else {
            return nil
        }
        return Data(raw[(raw.startIndex + prefix.count - 1)..<(raw.endIndex - 1)])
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
