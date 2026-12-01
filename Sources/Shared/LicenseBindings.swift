// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation

/// A decoded answer of `dns_license_eval_json`.
public enum LicenseEnvelope {
    /// The op ran. `data` is the op's result as `JSONSerialization` decodes it.
    /// Every verification failure, policy denial, clock distrust, or store
    /// error travels inside `data`.
    case ok(data: Any)
    case protocolError(code: String, message: String)
}

/// Function pointers into `libmacdns_resolver.dylib` for the license ABI.
///
/// Loads through `CoreDylib`, which has no side effects, so the App and the
/// Agent can both use the core without starting the resolver. The exports work
/// before `dns_init`. Every answer is released through `dns_license_free_json`
/// in a `defer`.
public struct LicenseBindings {
    public typealias LicenseStatusCallbackFn = @convention(c) (UInt64, Int32, Int32) -> Void
    public typealias LicenseClockCallbackFn = @convention(c) (UInt64) -> Double
    public typealias LicenseFingerprintCallbackFn =
        @convention(c) (UInt64, UnsafeMutablePointer<UInt8>?, Int) -> Int32
    public typealias LicenseRetrySleepCallbackFn = @convention(c) (UInt64, Double) -> Void
    public typealias PlatformHttpReplySinkFn =
        @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int) -> Void
    public typealias PlatformHttpTransportCallbackFn =
        @convention(c) (
            UInt64,
            UnsafePointer<UInt8>?,
            Int,
            UnsafeMutableRawPointer?,
            PlatformHttpReplySinkFn
        ) -> Void

    typealias DnsLicenseEvalJsonFn =
        @convention(c) (UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?
    typealias DnsLicenseFreeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
    typealias DnsLicenseEngineCreateFn =
        @convention(c) (
            UInt64,
            UnsafePointer<UInt8>?,
            Int,
            LicenseStatusCallbackFn?,
            LicenseClockCallbackFn?,
            LicenseClockCallbackFn?,
            LicenseFingerprintCallbackFn?,
            LicenseRetrySleepCallbackFn?,
            PlatformHttpTransportCallbackFn?
        ) -> UInt64
    typealias DnsLicenseEngineDestroyFn = @convention(c) (UInt64) -> Int32
    typealias DnsLicenseEngineCommandJsonFn =
        @convention(c) (UInt64, UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?

    let fnLicenseEvalJson: DnsLicenseEvalJsonFn
    let fnLicenseFreeJson: DnsLicenseFreeJsonFn
    let fnLicenseEngineCreate: DnsLicenseEngineCreateFn
    let fnLicenseEngineDestroy: DnsLicenseEngineDestroyFn
    let fnLicenseEngineCommandJson: DnsLicenseEngineCommandJsonFn

    /// Resolves the bindings. A failed load is never cached, so a later call
    /// succeeds once `CoreDylib` can load the dylib.
    static func load(from dylib: CoreDylib) -> Result<LicenseBindings, ConfigBindingsError> {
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
        guard let fnLicenseEvalJson: DnsLicenseEvalJsonFn = sym("dns_license_eval_json") else {
            return .failure(.symbolMissing("dns_license_eval_json"))
        }
        guard let fnLicenseFreeJson: DnsLicenseFreeJsonFn = sym("dns_license_free_json") else {
            return .failure(.symbolMissing("dns_license_free_json"))
        }
        guard let fnLicenseEngineCreate: DnsLicenseEngineCreateFn = sym("dns_license_engine_create") else {
            return .failure(.symbolMissing("dns_license_engine_create"))
        }
        guard let fnLicenseEngineDestroy: DnsLicenseEngineDestroyFn = sym("dns_license_engine_destroy") else {
            return .failure(.symbolMissing("dns_license_engine_destroy"))
        }
        guard let fnLicenseEngineCommandJson: DnsLicenseEngineCommandJsonFn = sym("dns_license_engine_command_json")
        else {
            return .failure(.symbolMissing("dns_license_engine_command_json"))
        }
        return .success(
            LicenseBindings(
                fnLicenseEvalJson: fnLicenseEvalJson,
                fnLicenseFreeJson: fnLicenseFreeJson,
                fnLicenseEngineCreate: fnLicenseEngineCreate,
                fnLicenseEngineDestroy: fnLicenseEngineDestroy,
                fnLicenseEngineCommandJson: fnLicenseEngineCommandJson
            )
        )
    }

    /// Runs one license op. `meta` is the `{"op": ...}` control object.
    /// An empty `Data` is sent as a non-NULL pointer with length 0, which the
    /// ABI rejects as `invalid_json`.
    public static func eval(
        meta: Data,
        dylib: CoreDylib = .shared
    ) -> Result<LicenseEnvelope, ConfigBindingsError> {
        switch load(from: dylib) {
        case .success(let bindings):
            return bindings.eval(meta: meta)
        case .failure(let error):
            return .failure(error)
        }
    }

    public static func engineCreate(
        callbackCtx: UInt64,
        config: Data,
        statusCallback: LicenseStatusCallbackFn?,
        wallClockCallback: LicenseClockCallbackFn?,
        monoClockCallback: LicenseClockCallbackFn?,
        fingerprintCallback: LicenseFingerprintCallbackFn?,
        retrySleepCallback: LicenseRetrySleepCallbackFn? = nil,
        httpTransportCallback: PlatformHttpTransportCallbackFn? = nil,
        dylib: CoreDylib = .shared
    ) -> UInt64 {
        guard case .success(let bindings) = load(from: dylib) else {
            return 0
        }
        return Self.withPart(config) { configPtr, configLen in
            bindings.fnLicenseEngineCreate(
                callbackCtx,
                configPtr,
                configLen,
                statusCallback,
                wallClockCallback,
                monoClockCallback,
                fingerprintCallback,
                retrySleepCallback,
                httpTransportCallback
            )
        }
    }

    public static func engineDestroy(
        handle: UInt64,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard handle != 0, case .success(let bindings) = load(from: dylib) else {
            return false
        }
        return bindings.fnLicenseEngineDestroy(handle) != 0
    }

    public static func engineCommand(
        handle: UInt64,
        cmd: Data,
        dylib: CoreDylib = .shared
    ) -> Result<LicenseEnvelope, ConfigBindingsError> {
        switch load(from: dylib) {
        case .success(let bindings):
            return bindings.engineCommand(handle: handle, cmd: cmd)
        case .failure(let error):
            return .failure(error)
        }
    }

    func eval(meta: Data) -> Result<LicenseEnvelope, ConfigBindingsError> {
        let answer: Data? = Self.withPart(meta) { metaPtr, metaLen in
            guard let ptr = fnLicenseEvalJson(metaPtr, metaLen) else {
                return nil
            }
            defer { fnLicenseFreeJson(ptr) }
            return Data(bytes: ptr, count: strlen(ptr))
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
    }

    func engineCommand(
        handle: UInt64,
        cmd: Data
    ) -> Result<LicenseEnvelope, ConfigBindingsError> {
        let answer: Data? = Self.withPart(cmd) { cmdPtr, cmdLen in
            guard let ptr = fnLicenseEngineCommandJson(handle, cmdPtr, cmdLen) else {
                return nil
            }
            defer { fnLicenseFreeJson(ptr) }
            return Data(bytes: ptr, count: strlen(ptr))
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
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

    /// Decodes an envelope, rejecting any shape outside the contract instead
    /// of guessing.
    static func decodeEnvelope(_ answer: Data) -> Result<LicenseEnvelope, ConfigBindingsError> {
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
