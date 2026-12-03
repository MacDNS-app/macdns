// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation

/// A decoded answer of `dns_captive_eval_json`.
public enum CaptiveEnvelope {
    /// The op ran. `data` is the op's result as `JSONSerialization` decodes it.
    /// Every policy outcome, rejection, or retry verdict travels inside `data`.
    case ok(data: Any)
    case protocolError(code: String, message: String)
}

/// Function pointers into `libmacdns_resolver.dylib` for the captive-portal ABI.
///
/// Loads through `CoreDylib`, which has no side effects, so the App and the
/// Agent can both use the core without starting the resolver. The exports work
/// while the resolver is stopped. Every answer is released through `dns_captive_free_json`
/// in a `defer`.
public struct CaptiveBindings {
    typealias DnsCaptiveEvalJsonFn =
        @convention(c) (UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?
    typealias DnsCaptiveFreeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void

    let fnCaptiveEvalJson: DnsCaptiveEvalJsonFn
    let fnCaptiveFreeJson: DnsCaptiveFreeJsonFn

    /// Resolves the bindings. A failed load is never cached, so a later call
    /// succeeds once `CoreDylib` can load the dylib.
    static func load(from dylib: CoreDylib) -> Result<CaptiveBindings, ConfigBindingsError> {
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
        guard let fnCaptiveEvalJson: DnsCaptiveEvalJsonFn = sym("dns_captive_eval_json") else {
            return .failure(.symbolMissing("dns_captive_eval_json"))
        }
        guard let fnCaptiveFreeJson: DnsCaptiveFreeJsonFn = sym("dns_captive_free_json") else {
            return .failure(.symbolMissing("dns_captive_free_json"))
        }
        return .success(
            CaptiveBindings(
                fnCaptiveEvalJson: fnCaptiveEvalJson,
                fnCaptiveFreeJson: fnCaptiveFreeJson
            )
        )
    }

    /// Runs one captive-portal policy op. `meta` is the `{"op": ...}` control
    /// object. An empty `Data` is sent as a non-NULL pointer with length 0,
    /// which the ABI rejects as `invalid_json`.
    public static func eval(
        meta: Data,
        dylib: CoreDylib = .shared
    ) -> Result<CaptiveEnvelope, ConfigBindingsError> {
        switch load(from: dylib) {
        case .success(let bindings):
            return bindings.eval(meta: meta)
        case .failure(let error):
            return .failure(error)
        }
    }

    func eval(meta: Data) -> Result<CaptiveEnvelope, ConfigBindingsError> {
        let answer: Data? = Self.withPart(meta) { metaPtr, metaLen in
            guard let ptr = fnCaptiveEvalJson(metaPtr, metaLen) else {
                return nil
            }
            defer { fnCaptiveFreeJson(ptr) }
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
    static func decodeEnvelope(_ answer: Data) -> Result<CaptiveEnvelope, ConfigBindingsError> {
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
