// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation

/// The `dns_*_free_json` export that releases a Rust-owned answer.
public typealias CoreJSONFreeFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void

/// The single-part eval exports (`dns_captive_eval_json`,
/// `dns_license_eval_json`, `dns_agent_eval_json`): one `(pointer, length)`
/// request in, one Rust-owned JSON envelope out.
typealias CoreEvalJsonFn = @convention(c) (UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?

/// Symbol lookup in `libmacdns_resolver.dylib`, loaded through `CoreDylib`,
/// which has no side effects, so the App and the Agent can both use the core
/// without starting the resolver.
public struct CoreSymbols {
    private let handle: UnsafeMutableRawPointer

    /// Hands the loaded core to `bind`. A failed load is never cached, so a
    /// later call succeeds once `CoreDylib` can load the dylib.
    public static func bind<Bound>(
        from dylib: CoreDylib,
        _ bind: (CoreSymbols) throws(ConfigBindingsError) -> Bound
    ) -> Result<Bound, ConfigBindingsError> {
        switch dylib.ensureLoaded() {
        case .success(let handle):
            do {
                return .success(try bind(CoreSymbols(handle: handle)))
            } catch {
                return .failure(error)
            }
        case .failure(let error):
            return .failure(.dylibUnavailable(error))
        }
    }

    public func sym<T>(_ name: String) throws(ConfigBindingsError) -> T {
        guard let pointer = dlsym(handle, name) else {
            throw .symbolMissing(name)
        }
        return unsafeBitCast(pointer, to: T.self)
    }
}

/// One core export whose answer is a Rust-owned C string, bound together with
/// the `dns_*_free_*` export that releases it.
///
/// The export is reachable only through `callAndRelease`, which releases
/// the string in a `defer` on every path. Invariant lint J21 checks this type
/// and that every binding of such an export goes through it.
public struct CoreJSONExport<Call> {
    private let call: Call
    private let release: CoreJSONFreeFn

    public init(call: Call, release: CoreJSONFreeFn) {
        self.call = call
        self.release = release
    }

    /// Calls the export through `invoke` and copies its answer out. NULL
    /// means the export panicked or broke its envelope contract.
    public func callAndRelease(_ invoke: (Call) -> UnsafeMutablePointer<CChar>?) -> Result<Data, ConfigBindingsError> {
        guard let answer = invoke(call) else {
            return .failure(.noAnswer)
        }
        defer { release(answer) }
        return .success(Data(bytes: answer, count: strlen(answer)))
    }
}

extension CoreJSONExport where Call == CoreEvalJsonFn {
    /// Runs one op. `meta` is the `{"op": ...}` control object. An empty
    /// `Data` is sent as a non-NULL pointer with length 0, which the ABI
    /// rejects as `invalid_json`.
    func eval(meta: Data) -> Result<CoreEvalEnvelope, ConfigBindingsError> {
        withCoreJSONPart(meta) { metaPtr, metaLen in
            callAndRelease { $0(metaPtr, metaLen) }
        }
        .flatMap(CoreEvalEnvelope.decode)
    }
}

/// Passes `data` as `(pointer, length)`: `nil` as `(NULL, 0)`, an empty
/// `Data` as a non-NULL pointer with length 0.
public func withCoreJSONPart<R>(_ data: Data?, _ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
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

/// A decoded answer of a single-part eval export.
public enum CoreEvalEnvelope {
    /// The op ran. `data` is the op's result as `JSONSerialization` decodes
    /// it. Every policy outcome, rejection or retry verdict travels inside
    /// `data`.
    case ok(data: Any)
    case protocolError(code: String, message: String)

    /// Decodes an envelope, rejecting any shape outside the contract instead
    /// of guessing.
    public static func decode(_ answer: Data) -> Result<CoreEvalEnvelope, ConfigBindingsError> {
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
