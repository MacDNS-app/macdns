// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import os

/// Why a configuration op gave no usable answer. None of these is a validation
/// verdict: the caller fails closed and must not read one as "valid" or
/// "invalid input".
public enum ConfigOpError: Error, Equatable, LocalizedError, Sendable {
    case core(ConfigBindingsError)
    /// The core refused the request. Requests are built by the facades, so this
    /// is a broken contract between the facade and the core.
    case protocolError(ConfigProtocolError)
    /// The request or the answer does not match the op's schema.
    case malformedExchange(op: String)

    public var errorDescription: String? {
        switch self {
        case .core(let error):
            return error.localizedDescription
        case .protocolError(let error):
            return
                "configuration core refused the request: \(error.code.rawValue) on \(error.part.rawValue): \(error.message)"
        case .malformedExchange(let op):
            return "configuration core answer to \(op) does not match its schema"
        }
    }
}

/// Runs one `dns_config_validate_json` or `dns_config_store_json` op and
/// returns its `data` object. Shapes of `meta` and `data` per op:
/// `Tests/Fixtures/config-abi/README.md`.
public enum ConfigOp {
    private static let logger = Logger(subsystem: "app.macdns", category: "ConfigOp")

    /// Every failure is logged here, once, with the op name.
    public static func run(
        _ meta: [String: Any],
        doc1: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<[String: Any], ConfigOpError> {
        logged(meta) { ConfigBindings.validate(meta: $0, doc1: doc1, dylib: dylib) }
    }

    /// Runs one `dns_config_store_json` op. A lock, I/O or size failure is an
    /// outcome inside the returned `data`, as the op's README entry lists.
    /// Every failure is logged here, once, with the op name.
    public static func store(
        _ meta: [String: Any],
        doc1: Data? = nil,
        doc2: Data? = nil,
        dylib: CoreDylib = .shared
    ) -> Result<[String: Any], ConfigOpError> {
        logged(meta) { ConfigBindings.store(meta: $0, doc1: doc1, doc2: doc2, dylib: dylib) }
    }

    private static func logged(
        _ meta: [String: Any],
        _ call: (Data) -> Result<ConfigEnvelope, ConfigBindingsError>
    ) -> Result<[String: Any], ConfigOpError> {
        let op = meta["op"] as? String ?? "?"
        let result = exchange(meta, op: op, call)
        if case .failure(let error) = result {
            logger.error("\(op, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        }
        return result
    }

    private static func exchange(
        _ meta: [String: Any],
        op: String,
        _ call: (Data) -> Result<ConfigEnvelope, ConfigBindingsError>
    ) -> Result<[String: Any], ConfigOpError> {
        guard JSONSerialization.isValidJSONObject(meta),
            let metaData = try? JSONSerialization.data(withJSONObject: meta)
        else {
            return .failure(.malformedExchange(op: op))
        }
        switch call(metaData) {
        case .failure(let error):
            return .failure(.core(error))
        case .success(.protocolError(let error)):
            return .failure(.protocolError(error))
        case .success(.ok(let data)):
            guard let data = data as? [String: Any] else { return .failure(.malformedExchange(op: op)) }
            return .success(data)
        }
    }

    /// `document` as `JSONSerialization` writes it, for a `dns_config_store_json`
    /// document, or nil when it holds a value JSON cannot carry. The nesting is
    /// the core's to judge: `isValidJSONObject` refuses the 513 open containers
    /// `jsonObject(with:)` reads, so it only checks each top-level value.
    public static func storeDocument(_ document: [String: Any]) -> Data? {
        let serializable = document.values.allSatisfy { value in
            value is [Any] || value is [String: Any]
                ? JSONSerialization.isValidJSONObject(value)
                : JSONSerialization.isValidJSONObject([value])
        }
        guard serializable else { return nil }
        return try? JSONSerialization.data(withJSONObject: document)
    }

    /// `data[key]` as a string, `nil` for JSON null, or a schema failure.
    public static func nullableString(
        _ data: [String: Any], _ key: String, op: String
    ) -> Result<String?, ConfigOpError> {
        switch data[key] {
        case is NSNull: return .success(nil)
        case let text as String: return .success(text)
        default: return .failure(.malformedExchange(op: op))
        }
    }

    /// `data[key]` as an array of strings, or a schema failure.
    public static func strings(_ data: [String: Any], _ key: String, op: String) -> Result<[String], ConfigOpError> {
        guard let items = data[key] as? [String] else { return .failure(.malformedExchange(op: op)) }
        return .success(items)
    }

    /// `data[key]` as an array of JSON integers, or a schema failure.
    public static func integers(_ data: [String: Any], _ key: String, op: String) -> Result<[Int], ConfigOpError> {
        guard let items = data[key] as? [NSNumber], items.allSatisfy(isInteger) else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(items.map(\.intValue))
    }

    /// `data[key]` as a JSON integer, or a schema failure.
    public static func integer(_ data: [String: Any], _ key: String, op: String) -> Result<Int, ConfigOpError> {
        guard let number = data[key] as? NSNumber, isInteger(number) else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(number.intValue)
    }

    /// `data[key]` as a JSON integer, `nil` for JSON null, or a schema failure.
    public static func nullableInteger(
        _ data: [String: Any], _ key: String, op: String
    ) -> Result<Int?, ConfigOpError> {
        if data[key] is NSNull { return .success(nil) }
        return integer(data, key, op: op).map { $0 }
    }

    /// `data[key]` as a JSON `true` or `false`, or a schema failure.
    public static func boolean(_ data: [String: Any], _ key: String, op: String) -> Result<Bool, ConfigOpError> {
        guard let number = data[key] as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(number.boolValue)
    }

    /// `data[key]` read as one of `T`'s raw values, or a schema failure.
    public static func choice<T: RawRepresentable>(
        _ data: [String: Any], _ key: String, op: String
    ) -> Result<T, ConfigOpError> where T.RawValue == String {
        guard let raw = data[key] as? String, let value = T(rawValue: raw) else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(value)
    }

    /// `data[key]` read as one of `T`'s raw values, `nil` for JSON null, or a
    /// schema failure.
    public static func nullableChoice<T: RawRepresentable>(
        _ data: [String: Any], _ key: String, op: String
    ) -> Result<T?, ConfigOpError> where T.RawValue == String {
        if data[key] is NSNull { return .success(nil) }
        return choice(data, key, op: op).map { $0 }
    }

    private static func isInteger(_ number: NSNumber) -> Bool {
        CFGetTypeID(number) != CFBooleanGetTypeID() && !CFNumberIsFloatType(number)
    }
}
