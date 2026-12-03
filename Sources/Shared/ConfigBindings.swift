// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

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
enum ConfigEnvelope {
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

/// Function pointers into `libmacdns_resolver.dylib` for the configuration ABI.
///
/// The exports work while the resolver is stopped. Each answer is released
/// through `dns_config_free_json` by `CoreJSONExport`.
struct ConfigBindings {
    typealias DnsConfigJsonFn =
        @convention(c) (
            UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int
        ) -> UnsafeMutablePointer<CChar>?

    private let validateExport: CoreJSONExport<DnsConfigJsonFn>
    private let storeExport: CoreJSONExport<DnsConfigJsonFn>

    private static func load(from dylib: CoreDylib) -> Result<ConfigBindings, ConfigBindingsError> {
        CoreSymbols.bind(from: dylib) { core throws(ConfigBindingsError) in
            ConfigBindings(
                validateExport: try CoreJSONExport(
                    call: core.sym("dns_config_validate_json"),
                    release: core.sym("dns_config_free_json")
                ),
                storeExport: try CoreJSONExport(
                    call: core.sym("dns_config_store_json"),
                    release: core.sym("dns_config_free_json")
                )
            )
        }
    }

    /// Runs one validation op. `meta` is the `{"op": ...}` control object,
    /// `doc1` and `doc2` the documents the op reads, `nil` when unused. An
    /// empty `Data` is sent as a present, empty part, which the ABI rejects as
    /// `invalid_json`.
    static func validate(
        meta: Data,
        doc1: Data? = nil,
        doc2: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<ConfigEnvelope, ConfigBindingsError> {
        if let configAnswer = dylib.configAnswer {
            return configAnswer(meta, doc1, doc2)
        }
        return load(from: dylib).flatMap { $0.validateExport.run(meta: meta, doc1: doc1, doc2: doc2) }
    }

    /// Runs one store op. Same parts and envelopes as `validate`. A lock,
    /// I/O or size failure is an outcome inside `.ok(data:)`, never an error
    /// here. A test core answers through its `storeAnswer`, and one built
    /// without it answers `.dylibUnavailable`.
    static func store(
        meta: Data,
        doc1: Data? = nil,
        doc2: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<ConfigEnvelope, ConfigBindingsError> {
        if let storeAnswer = dylib.storeAnswer {
            return storeAnswer(meta, doc1, doc2)
        }
        return load(from: dylib).flatMap { $0.storeExport.run(meta: meta, doc1: doc1, doc2: doc2) }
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

extension CoreJSONExport where Call == ConfigBindings.DnsConfigJsonFn {
    fileprivate func run(meta: Data, doc1: Data?, doc2: Data?) -> Result<ConfigEnvelope, ConfigBindingsError> {
        withCoreJSONPart(meta) { metaPtr, metaLen in
            withCoreJSONPart(doc1) { doc1Ptr, doc1Len in
                withCoreJSONPart(doc2) { doc2Ptr, doc2Len in
                    callAndRelease { $0(metaPtr, metaLen, doc1Ptr, doc1Len, doc2Ptr, doc2Len) }
                }
            }
        }
        .flatMap(ConfigBindings.decodeEnvelope)
    }
}
