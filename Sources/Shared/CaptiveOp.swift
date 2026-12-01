// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import os

/// Runs one `dns_captive_eval_json` op and returns its `data` object. Shapes of
/// `meta` and `data` per op: `Tests/Fixtures/captive-abi/README.md`.
public enum CaptiveOp {
    private static let logger = Logger(subsystem: "app.macdns", category: "CaptiveOp")

    /// Every failure is logged here, once, with the op name.
    public static func run(
        _ meta: [String: Any],
        dylib: CoreDylib = .shared
    ) -> Result<[String: Any], ConfigOpError> {
        let op = meta["op"] as? String ?? "?"
        let result = exchange(meta, op: op, dylib: dylib)
        if case .failure(let error) = result {
            logger.error("\(op, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        }
        return result
    }

    private static func exchange(
        _ meta: [String: Any],
        op: String,
        dylib: CoreDylib
    ) -> Result<[String: Any], ConfigOpError> {
        guard JSONSerialization.isValidJSONObject(meta),
            let metaData = try? JSONSerialization.data(withJSONObject: meta)
        else {
            return .failure(.malformedExchange(op: op))
        }
        switch CaptiveBindings.eval(meta: metaData, dylib: dylib) {
        case .failure(let error):
            return .failure(.core(error))
        case .success(.protocolError(let code, let message)):
            guard let parsedCode = ConfigProtocolErrorCode(rawValue: code) else {
                return .failure(.malformedExchange(op: op))
            }
            return .failure(.protocolError(ConfigProtocolError(code: parsedCode, part: .meta, message: message)))
        case .success(.ok(let data)):
            guard let data = data as? [String: Any] else { return .failure(.malformedExchange(op: op)) }
            return .success(data)
        }
    }

    /// `data[key]` as a string, or a schema failure.
    public static func string(_ data: [String: Any], _ key: String, op: String) -> Result<String, ConfigOpError> {
        guard let text = data[key] as? String else { return .failure(.malformedExchange(op: op)) }
        return .success(text)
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

    /// `data[key]` as a JSON `true` or `false`, or a schema failure.
    public static func boolean(_ data: [String: Any], _ key: String, op: String) -> Result<Bool, ConfigOpError> {
        guard let number = data[key] as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(number.boolValue)
    }

    /// `data[key]` as a JSON `true` or `false`, `nil` for JSON null, or a schema failure.
    public static func nullableBoolean(
        _ data: [String: Any], _ key: String, op: String
    ) -> Result<Bool?, ConfigOpError> {
        if data[key] is NSNull { return .success(nil) }
        return boolean(data, key, op: op).map { $0 }
    }

    /// `data[key]` as a JSON integer, or a schema failure.
    public static func integer(_ data: [String: Any], _ key: String, op: String) -> Result<Int, ConfigOpError> {
        guard let number = data[key] as? NSNumber, isInteger(number) else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(number.intValue)
    }

    /// `data[key]` as a non-negative 64-bit JSON integer (including `UInt64.max`),
    /// or a schema failure.
    public static func uint64(_ data: [String: Any], _ key: String, op: String) -> Result<UInt64, ConfigOpError> {
        guard let number = data[key] as? NSNumber,
            isInteger(number),
            number.compare(NSNumber(value: 0)) != .orderedAscending
        else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(number.uint64Value)
    }

    /// `data[key]` as a non-negative 64-bit JSON integer, `nil` for JSON null,
    /// or a schema failure.
    public static func nullableUInt64(
        _ data: [String: Any], _ key: String, op: String
    ) -> Result<UInt64?, ConfigOpError> {
        if data[key] is NSNull { return .success(nil) }
        return uint64(data, key, op: op).map { $0 }
    }

    /// `data[key]` as a JSON number, or a schema failure.
    public static func double(_ data: [String: Any], _ key: String, op: String) -> Result<Double, ConfigOpError> {
        guard let number = data[key] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else {
            return .failure(.malformedExchange(op: op))
        }
        return .success(number.doubleValue)
    }

    private static func isInteger(_ number: NSNumber) -> Bool {
        CFGetTypeID(number) != CFBooleanGetTypeID() && !CFNumberIsFloatType(number)
    }
}
