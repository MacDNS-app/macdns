// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import os

/// Codes of the configuration ABI's `{"ok": false}` envelope. Each one means
/// the request itself is invalid, so resending the same bytes fails the same
/// way. Contract: `macdns_config::abi` in the resolver crate.
public enum ConfigProtocolErrorCode: String, CaseIterable, Sendable {
    case nullInput = "null_input"
    case invalidUTF8 = "invalid_utf8"
    case payloadTooLarge = "payload_too_large"
    case depthExceeded = "depth_exceeded"
    case invalidJSON = "invalid_json"
    case unknownOp = "unknown_op"
    case invalidArgument = "invalid_argument"
}

/// The ABI argument a protocol error is about.
public enum ConfigABIPart: String, CaseIterable, Sendable {
    case meta
    case doc1
    case doc2
}

public struct ConfigProtocolError: Error, Equatable, Sendable {
    public let code: ConfigProtocolErrorCode
    public let part: ConfigABIPart
    public let message: String
}

/// A decoded answer of `dns_config_validate_json` or `dns_config_store_json`.
public enum ConfigEnvelope {
    /// The op ran. `data` is the op's result as `JSONSerialization` decodes
    /// it. A configuration that fails validation is reported inside `data`.
    case ok(data: Any)
    case protocolError(ConfigProtocolError)
}

/// Why no envelope could be obtained. None of these is a validation verdict,
/// and a caller must not treat any of them as one.
public enum ConfigBindingsError: Error, Equatable, LocalizedError, Sendable {
    case dylibUnavailable(CoreDylibError)
    case symbolMissing(String)
    /// The export returned NULL: it panicked or broke its envelope contract.
    case noAnswer
    case malformedEnvelope(String)

    public var errorDescription: String? {
        switch self {
        case .dylibUnavailable(let error):
            return "configuration core unavailable: \(error.localizedDescription)"
        case .symbolMissing(let name):
            return "configuration core is missing \(name)"
        case .noAnswer:
            return "configuration core returned no answer"
        case .malformedEnvelope(let reason):
            return "configuration core returned a malformed answer: \(reason)"
        }
    }
}

/// Why `ConfigBindings.withStateFileLock` did not run its body.
public enum ConfigStateLockError: Error, Equatable, LocalizedError, Sendable {
    case core(ConfigBindingsError)
    /// The core refused the path or could not take the lock. It logs why.
    case refused(path: String)

    public var errorDescription: String? {
        switch self {
        case .core(let error):
            return error.localizedDescription
        case .refused(let path):
            return "could not lock \(path)"
        }
    }
}

/// Function pointers into `libmacdns_resolver.dylib` for the configuration ABI.
///
/// Loads through `CoreDylib`, which has no side effects, so the App and the
/// Agent can both use the core without starting the resolver. The exports
/// work before `dns_init`. Every answer is released through
/// `dns_config_free_json` in a `defer`.
public struct ConfigBindings {
    typealias DnsConfigValidateJsonFn =
        @convention(c) (
            UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int
        ) -> UnsafeMutablePointer<CChar>?
    typealias DnsConfigStoreJsonFn = DnsConfigValidateJsonFn
    typealias DnsConfigFreeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
    typealias DnsConfigLockAcquireFn = @convention(c) (UnsafePointer<CChar>?) -> Int64
    typealias DnsConfigLockReleaseFn = @convention(c) (Int64) -> Int32
    typealias DnsConfigClassifyFn =
        @convention(c) (Int64, Int64, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> Int32

    private static let logger = Logger(subsystem: "app.macdns", category: "ConfigBindings")

    let fnConfigValidateJson: DnsConfigValidateJsonFn
    let fnConfigStoreJson: DnsConfigStoreJsonFn
    let fnConfigFreeJson: DnsConfigFreeJsonFn
    let fnConfigLockAcquire: DnsConfigLockAcquireFn
    let fnConfigLockRelease: DnsConfigLockReleaseFn
    let fnConfigClassifyRevisionBytes: DnsConfigClassifyFn

    /// Resolves the bindings. A failed load is never cached, so a later call
    /// succeeds once `CoreDylib` can load the dylib.
    static func load(from dylib: CoreDylib) -> Result<ConfigBindings, ConfigBindingsError> {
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
        guard let fnConfigValidateJson: DnsConfigValidateJsonFn = sym("dns_config_validate_json") else {
            return .failure(.symbolMissing("dns_config_validate_json"))
        }
        guard let fnConfigStoreJson: DnsConfigStoreJsonFn = sym("dns_config_store_json") else {
            return .failure(.symbolMissing("dns_config_store_json"))
        }
        guard let fnConfigFreeJson: DnsConfigFreeJsonFn = sym("dns_config_free_json") else {
            return .failure(.symbolMissing("dns_config_free_json"))
        }
        guard let fnConfigLockAcquire: DnsConfigLockAcquireFn = sym("dns_config_lock_acquire") else {
            return .failure(.symbolMissing("dns_config_lock_acquire"))
        }
        guard let fnConfigLockRelease: DnsConfigLockReleaseFn = sym("dns_config_lock_release") else {
            return .failure(.symbolMissing("dns_config_lock_release"))
        }
        guard let fnConfigClassifyRevisionBytes: DnsConfigClassifyFn = sym("dns_config_classify_revision_bytes") else {
            return .failure(.symbolMissing("dns_config_classify_revision_bytes"))
        }
        return .success(
            ConfigBindings(
                fnConfigValidateJson: fnConfigValidateJson,
                fnConfigStoreJson: fnConfigStoreJson,
                fnConfigFreeJson: fnConfigFreeJson,
                fnConfigLockAcquire: fnConfigLockAcquire,
                fnConfigLockRelease: fnConfigLockRelease,
                fnConfigClassifyRevisionBytes: fnConfigClassifyRevisionBytes
            )
        )
    }

    /// Runs one validation op. `meta` is the `{"op": ...}` control object,
    /// `doc1` and `doc2` the documents the op reads, `nil` when unused. An
    /// empty `Data` is sent as a present, empty part, which the ABI rejects as
    /// `invalid_json`.
    public static func validate(
        meta: Data,
        doc1: Data? = nil,
        doc2: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<ConfigEnvelope, ConfigBindingsError> {
        if let configAnswer = dylib.configAnswer {
            return configAnswer(meta, doc1, doc2)
        }
        switch load(from: dylib) {
        case .success(let bindings):
            return bindings.validate(meta: meta, doc1: doc1, doc2: doc2)
        case .failure(let error):
            return .failure(error)
        }
    }

    func validate(meta: Data, doc1: Data?, doc2: Data?) -> Result<ConfigEnvelope, ConfigBindingsError> {
        let answer: Data? = Self.withPart(meta) { metaPtr, metaLen in
            Self.withPart(doc1) { doc1Ptr, doc1Len in
                Self.withPart(doc2) { doc2Ptr, doc2Len in
                    guard
                        let ptr = fnConfigValidateJson(metaPtr, metaLen, doc1Ptr, doc1Len, doc2Ptr, doc2Len)
                    else {
                        return nil
                    }
                    defer { fnConfigFreeJson(ptr) }
                    return Data(bytes: ptr, count: strlen(ptr))
                }
            }
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
    }

    /// Runs one store op. Same parts and envelopes as `validate`. A lock,
    /// I/O or size failure is an outcome inside `.ok(data:)`, never an error
    /// here. A test core answers through its `storeAnswer`, and one built
    /// without it answers `.dylibUnavailable`.
    public static func store(
        meta: Data,
        doc1: Data? = nil,
        doc2: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<ConfigEnvelope, ConfigBindingsError> {
        if let storeAnswer = dylib.storeAnswer {
            return storeAnswer(meta, doc1, doc2)
        }
        switch load(from: dylib) {
        case .success(let bindings):
            return bindings.store(meta: meta, doc1: doc1, doc2: doc2)
        case .failure(let error):
            return .failure(error)
        }
    }

    func store(meta: Data, doc1: Data?, doc2: Data?) -> Result<ConfigEnvelope, ConfigBindingsError> {
        let answer: Data? = Self.withPart(meta) { metaPtr, metaLen in
            Self.withPart(doc1) { doc1Ptr, doc1Len in
                Self.withPart(doc2) { doc2Ptr, doc2Len in
                    guard
                        let ptr = fnConfigStoreJson(metaPtr, metaLen, doc1Ptr, doc1Len, doc2Ptr, doc2Len)
                    else {
                        return nil
                    }
                    defer { fnConfigFreeJson(ptr) }
                    return Data(bytes: ptr, count: strlen(ptr))
                }
            }
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
    }

    /// Runs `body` while this thread holds the exclusive `state.json` lock of
    /// `stateFile` (`flock` on `<stateFile>.lock`, created `0600`, its parent
    /// directory never created). Reentrant on the calling thread. Other
    /// threads and processes wait.
    public static func withStateFileLock<T>(
        stateFile: URL,
        dylib: CoreDylib = .shared,
        _ body: () throws -> T
    ) throws -> T {
        let bindings: ConfigBindings
        switch load(from: dylib) {
        case .success(let loaded):
            bindings = loaded
        case .failure(let error):
            throw ConfigStateLockError.core(error)
        }
        let token = stateFile.withUnsafeFileSystemRepresentation { bindings.fnConfigLockAcquire($0) }
        guard token > 0 else {
            throw ConfigStateLockError.refused(path: stateFile.path)
        }
        defer {
            if bindings.fnConfigLockRelease(token) != 1 {
                logger.error("releasing the state lock of \(stateFile.path, privacy: .public) failed")
            }
        }
        return try body()
    }

    /// Classifies a save sent on `expected` against a file at `current`
    /// whose canonical payloads are `incoming` and `persisted`, comparing the
    /// payloads in place: `1` accept, `2` idempotent retry, `3` conflict, `-1`
    /// for a negative revision or a payload above 96 MiB. Same seam as
    /// `store`: a `CoreDylib(configAnswer:)` core answers `.dylibUnavailable`.
    public static func classifyRevision(
        expected: Int64,
        current: Int64,
        incoming: Data,
        persisted: Data,
        dylib: CoreDylib = .shared
    ) -> Result<Int32, ConfigBindingsError> {
        load(from: dylib).map { bindings in
            withPart(incoming) { inPtr, inLen in
                withPart(persisted) { perPtr, perLen in
                    bindings.fnConfigClassifyRevisionBytes(expected, current, inPtr, inLen, perPtr, perLen)
                }
            }
        }
    }

    /// Passes `data` as `(pointer, length)`: `nil` as `(NULL, 0)`, an empty
    /// `Data` as a non-NULL pointer with length 0.
    private static func withPart<R>(_ data: Data?, _ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        guard let data else {
            return body(nil, 0)
        }
        if data.isEmpty {
            var placeholder: UInt8 = 0
            return withUnsafePointer(to: &placeholder) { body($0, 0) }
        }
        return data.withUnsafeBytes { raw in
            body(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
    }

    /// Decodes an envelope, rejecting any shape outside the contract instead
    /// of guessing.
    static func decodeEnvelope(_ answer: Data) -> Result<ConfigEnvelope, ConfigBindingsError> {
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
            let rawPart = error["part"] as? String,
            let message = error["message"] as? String
        else {
            return .failure(.malformedEnvelope("error envelope lacks code, part or message"))
        }
        guard let code = ConfigProtocolErrorCode(rawValue: rawCode) else {
            return .failure(.malformedEnvelope("unknown error code \(rawCode)"))
        }
        guard let part = ConfigABIPart(rawValue: rawPart) else {
            return .failure(.malformedEnvelope("unknown error part \(rawPart)"))
        }
        return .success(.protocolError(ConfigProtocolError(code: code, part: part, message: message)))
    }
}
