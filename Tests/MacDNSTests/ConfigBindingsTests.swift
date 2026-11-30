// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import XCTest

@testable import Shared

/// `ConfigBindings` over the real debug `libmacdns_resolver.dylib`: the
/// protocol fixtures in `Tests/Fixtures/config-abi/validate-protocol-*.json`,
/// the Swift API's part encoding and envelope decoding, and the explicit
/// errors when the dylib or its symbols are missing.
final class ConfigBindingsTests: XCTestCase {
    private typealias ValidateFn =
        @convention(c) (
            UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int
        ) -> UnsafeMutablePointer<CChar>?
    private typealias FreeFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void

    private static let allCodes = Set(ConfigProtocolErrorCode.allCases.map(\.rawValue))

    // MARK: - Fixtures over the raw export

    func testProtocolFixturesMatchTheDebugDylib() throws {
        let validate: ValidateFn = try XCTUnwrap(CoreDylib.shared.symbol("dns_config_validate_json"))
        let free: FreeFn = try XCTUnwrap(CoreDylib.shared.symbol("dns_config_free_json"))

        let files = try protocolFixtureFiles()
        XCTAssertEqual(files.count, 7, "one fixture file per protocol error code")

        var codes = Set<String>()
        for file in files {
            let fixture = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any]
            )
            let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
            for testCase in cases {
                let name = "\(file.lastPathComponent): \(testCase["name"] ?? "?")"
                let meta = try FixturePart(testCase["meta"])
                let doc1 = try FixturePart(testCase["doc1"])
                let doc2 = try FixturePart(testCase["doc2"])
                let answer: Data? = meta.withPointer { mp, ml in
                    doc1.withPointer { d1p, d1l in
                        doc2.withPointer { d2p, d2l in
                            guard let ptr = validate(mp, ml, d1p, d1l, d2p, d2l) else { return nil }
                            defer { free(ptr) }
                            return Data(bytes: ptr, count: strlen(ptr))
                        }
                    }
                }
                let envelope = try XCTUnwrap(answer, "\(name): NULL answer")
                let expect = try XCTUnwrap(testCase["expect"] as? [String: Any])
                guard case .success(.protocolError(let error)) = ConfigBindings.decodeEnvelope(envelope) else {
                    XCTFail("\(name): expected a protocol error, got \(String(decoding: envelope, as: UTF8.self))")
                    continue
                }
                XCTAssertEqual(expect["ok"] as? Bool, false, name)
                XCTAssertEqual(error.code.rawValue, expect["code"] as? String, name)
                XCTAssertEqual(error.part.rawValue, expect["part"] as? String, name)
                XCTAssertFalse(error.message.isEmpty, name)
                codes.insert(error.code.rawValue)
            }
        }
        XCTAssertEqual(codes, Self.allCodes, "the fixtures cover every protocol error code")
    }

    // MARK: - ConfigBindings.validate

    func testValidateReportsUnknownOpBeforeAnyOpIsWired() throws {
        let error = try protocolError(meta: Data(#"{"op":"no_such_op"}"#.utf8))
        XCTAssertEqual(error.code, .unknownOp)
        XCTAssertEqual(error.part, .meta)
    }

    func testValidateSendsEmptyDataAsAPresentEmptyPart() throws {
        let error = try protocolError(meta: Data())
        XCTAssertEqual(error.code, .invalidJSON, "empty meta must not read as a missing one")
        XCTAssertEqual(error.part, .meta)
    }

    func testValidateMetaDepthBoundary() throws {
        func meta(depth: Int) -> Data {
            let nest = String(repeating: "[", count: depth - 1) + String(repeating: "]", count: depth - 1)
            return Data(#"{"op":"no_such_op","n":\#(nest)}"#.utf8)
        }
        XCTAssertEqual(try protocolError(meta: meta(depth: 16)).code, .unknownOp)
        XCTAssertEqual(try protocolError(meta: meta(depth: 17)).code, .depthExceeded)
    }

    func testValidateMetaSizeBoundary() throws {
        func meta(bytes: Int) -> Data {
            let prefix = #"{"op":"no_such_op","pad":""#
            let suffix = #""}"#
            let fill = String(repeating: "a", count: bytes - prefix.utf8.count - suffix.utf8.count)
            let data = Data((prefix + fill + suffix).utf8)
            precondition(data.count == bytes)
            return data
        }
        XCTAssertEqual(try protocolError(meta: meta(bytes: 1_048_576)).code, .unknownOp)
        let error = try protocolError(meta: meta(bytes: 1_048_577))
        XCTAssertEqual(error.code, .payloadTooLarge)
        XCTAssertEqual(error.part, .meta)
    }

    func testValidateRejectsRawNulAndInvalidUTF8() throws {
        XCTAssertEqual(try protocolError(meta: Data(#"{"op":"x"}"#.utf8) + Data([0])).code, .invalidArgument)
        XCTAssertEqual(try protocolError(meta: Data([0x7B, 0x22, 0xFF, 0x22, 0x7D])).code, .invalidUTF8)
    }

    func testValidateDoesNotReadDocumentsForAnUnknownOp() throws {
        let error = try protocolError(
            meta: Data(#"{"op":"no_such_op"}"#.utf8),
            doc1: Data("not json".utf8),
            doc2: Data()
        )
        XCTAssertEqual(error.code, .unknownOp)
    }

    // MARK: - ConfigBindings.store

    func testStoreReportsUnknownOpForANameItDoesNotRegister() throws {
        for op in ["no_such_store_op", "policy_validate_structural"] {
            let error = try storeProtocolError(meta: Data(#"{"op":"\#(op)"}"#.utf8))
            XCTAssertEqual(error.code, .unknownOp, op)
            XCTAssertEqual(error.part, .meta, op)
        }
    }

    func testStoreSharesTheProtocolChecks() throws {
        XCTAssertEqual(try storeProtocolError(meta: Data()).code, .invalidJSON)
        XCTAssertEqual(try storeProtocolError(meta: Data(#"{"op":"load_raw",}"#.utf8)).code, .invalidJSON)
        XCTAssertEqual(try storeProtocolError(meta: Data("[]".utf8)).code, .invalidArgument)
        let nest = String(repeating: "[", count: 16) + String(repeating: "]", count: 16)
        XCTAssertEqual(try storeProtocolError(meta: Data(#"{"op":"x","n":\#(nest)}"#.utf8)).code, .depthExceeded)
        let error = try storeProtocolError(
            meta: Data(#"{"op":"no_such_store_op"}"#.utf8),
            doc1: Data("not json".utf8),
            doc2: Data()
        )
        XCTAssertEqual(error.code, .unknownOp, "the op is resolved before any document is read")
    }

    func testStoreHasNoTestSeam() {
        let core = CoreDylib(configAnswer: { _, _, _ in .success(.ok(data: NSNull())) })
        guard case .failure(.dylibUnavailable) = ConfigBindings.store(meta: Data(#"{"op":"load_raw"}"#.utf8), dylib: core)
        else {
            return XCTFail("a validate seam must never answer a store op")
        }
    }

    // MARK: - ConfigBindings.withStateFileLock

    func testStateFileLockHoldsFlockAndIsReentrant() throws {
        let dir = try temporaryDirectory()
        let stateFile = dir.appendingPathComponent("state.json")
        let lockFile = dir.appendingPathComponent("state.json.lock")
        var nestedRan = false
        try ConfigBindings.withStateFileLock(stateFile: stateFile) {
            let mode = try XCTUnwrap(
                FileManager.default.attributesOfItem(atPath: lockFile.path)[.posixPermissions] as? NSNumber
            )
            XCTAssertEqual(mode.intValue & 0o777, 0o600)
            XCTAssertFalse(FileManager.default.fileExists(atPath: stateFile.path), "locking never creates state.json")
            XCTAssertFalse(try lockableElsewhere(lockFile), "another process must see the flock")
            try ConfigBindings.withStateFileLock(stateFile: stateFile) {
                nestedRan = true
            }
            XCTAssertFalse(try lockableElsewhere(lockFile), "the outer acquisition still holds the flock")
        }
        XCTAssertTrue(nestedRan, "the same thread re-enters without deadlock")
        XCTAssertTrue(try lockableElsewhere(lockFile), "the flock is released after the outermost body")
    }

    func testStateFileLockMakesOtherThreadsWait() throws {
        let stateFile = try temporaryDirectory().appendingPathComponent("state.json")
        let entered = DispatchSemaphore(value: 0)
        let attempted = DispatchSemaphore(value: 0)
        try ConfigBindings.withStateFileLock(stateFile: stateFile) {
            DispatchQueue.global().async {
                attempted.signal()
                _ = try? ConfigBindings.withStateFileLock(stateFile: stateFile) {
                    entered.signal()
                }
            }
            attempted.wait()
            XCTAssertEqual(entered.wait(timeout: .now() + 0.3), .timedOut, "another thread must wait for the holder")
        }
        XCTAssertEqual(entered.wait(timeout: .now() + 10), .success, "the waiter runs once the holder is done")
    }

    func testStateFileLockNeverCreatesAMissingParent() throws {
        let missing = try temporaryDirectory().appendingPathComponent("missing")
        let stateFile = missing.appendingPathComponent("state.json")
        XCTAssertThrowsError(try ConfigBindings.withStateFileLock(stateFile: stateFile) {}) { error in
            XCTAssertEqual(error as? ConfigStateLockError, .refused(path: stateFile.path))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: missing.path))
    }

    func testStateFileLockRefusesADirectory() throws {
        let stateFile = try temporaryDirectory().appendingPathComponent("state.json")
        try FileManager.default.createDirectory(at: stateFile, withIntermediateDirectories: false)
        var ran = false
        XCTAssertThrowsError(try ConfigBindings.withStateFileLock(stateFile: stateFile) { ran = true }) { error in
            XCTAssertEqual(error as? ConfigStateLockError, .refused(path: stateFile.path))
        }
        XCTAssertFalse(ran)
    }

    func testStateFileLockWithoutACoreIsACoreError() {
        let missing = CoreDylibError.libraryNotFound(path: "/nonexistent/libmacdns_resolver.dylib", message: "missing")
        let dylib = CoreDylib(pathProvider: { .failure(missing) })
        let stateFile = URL(fileURLWithPath: "/tmp/state.json")
        XCTAssertThrowsError(try ConfigBindings.withStateFileLock(stateFile: stateFile, dylib: dylib) {}) { error in
            XCTAssertEqual(error as? ConfigStateLockError, .core(.dylibUnavailable(missing)))
        }
    }

    // MARK: - Unavailable core

    func testMissingDylibIsAnExplicitError() {
        let missing = CoreDylibError.libraryNotFound(path: "/nonexistent/libmacdns_resolver.dylib", message: "missing")
        let dylib = CoreDylib(pathProvider: { .failure(missing) })
        let result = ConfigBindings.validate(meta: Data(#"{"op":"no_such_op"}"#.utf8), dylib: dylib)
        guard case .failure(let error) = result else {
            return XCTFail("a missing dylib must never yield an envelope")
        }
        XCTAssertEqual(error, .dylibUnavailable(missing))
    }

    func testDylibWithoutConfigSymbolsIsAnExplicitError() {
        let dylib = CoreDylib(pathProvider: { .success("/usr/lib/libz.1.dylib") })
        let result = ConfigBindings.validate(meta: Data(#"{"op":"no_such_op"}"#.utf8), dylib: dylib)
        guard case .failure(let error) = result else {
            return XCTFail("a dylib without the configuration ABI must never yield an envelope")
        }
        XCTAssertEqual(error, .symbolMissing("dns_config_validate_json"))
    }

    // MARK: - Envelope decoding

    func testDecodesSuccessEnvelope() throws {
        let result = ConfigBindings.decodeEnvelope(Data(#"{"ok":true,"data":{"valid":false,"n":[1]}}"#.utf8))
        guard case .success(.ok(let data)) = result else {
            return XCTFail("expected a success envelope, got \(result)")
        }
        let object = try XCTUnwrap(data as? [String: Any])
        XCTAssertEqual(object["valid"] as? Bool, false)
        XCTAssertEqual(object["n"] as? [Int], [1])

        guard case .success(.ok(let null)) = ConfigBindings.decodeEnvelope(Data(#"{"ok":true,"data":null}"#.utf8))
        else {
            return XCTFail("null data is a valid answer")
        }
        XCTAssertTrue(null is NSNull)
    }

    func testDecodesEveryProtocolErrorCode() {
        for code in ConfigProtocolErrorCode.allCases {
            let text = #"{"ok":false,"error":{"code":"\#(code.rawValue)","part":"doc2","message":"m"}}"#
            guard case .success(.protocolError(let error)) = ConfigBindings.decodeEnvelope(Data(text.utf8)) else {
                XCTFail("\(code) must decode")
                continue
            }
            XCTAssertEqual(error, ConfigProtocolError(code: code, part: .doc2, message: "m"))
        }
    }

    func testRejectsEnvelopesOutsideTheContract() {
        let malformed = [
            "",
            "[]",
            #"{"ok":1,"data":{}}"#,
            #"{"ok":"true","data":{}}"#,
            #"{"ok":true}"#,
            #"{"ok":true,"data":{},"extra":1}"#,
            #"{"ok":false,"data":{}}"#,
            #"{"ok":false,"error":"unknown_op"}"#,
            #"{"ok":false,"error":{"code":"internal","part":"meta","message":"m"}}"#,
            #"{"ok":false,"error":{"code":"unknown_op","part":"doc3","message":"m"}}"#,
            #"{"ok":false,"error":{"code":"unknown_op","part":"meta"}}"#,
        ]
        for text in malformed {
            guard case .failure(.malformedEnvelope) = ConfigBindings.decodeEnvelope(Data(text.utf8)) else {
                XCTFail("must reject \(text)")
                continue
            }
        }
    }

    // MARK: - Helpers

    private func storeProtocolError(meta: Data, doc1: Data? = nil, doc2: Data? = nil) throws -> ConfigProtocolError {
        switch ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2) {
        case .success(.protocolError(let error)):
            return error
        case .success(.ok(let data)):
            throw NSError(domain: "ConfigBindingsTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "unexpected ok: \(data)"])
        case .failure(let error):
            throw error
        }
    }

    private func temporaryDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ConfigBindingsTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    /// Whether another open file description can take the lock now, the way a
    /// second process would see it.
    private func lockableElsewhere(_ lockFile: URL) throws -> Bool {
        let descriptor = open(lockFile.path, O_RDWR)
        guard descriptor >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { close(descriptor) }
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            XCTAssertEqual(errno, EWOULDBLOCK)
            return false
        }
        flock(descriptor, LOCK_UN)
        return true
    }

    private func protocolError(meta: Data, doc1: Data? = nil, doc2: Data? = nil) throws -> ConfigProtocolError {
        switch ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2) {
        case .success(.protocolError(let error)):
            return error
        case .success(.ok(let data)):
            throw NSError(domain: "ConfigBindingsTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "unexpected ok: \(data)"])
        case .failure(let error):
            throw error
        }
    }

    private func protocolFixtureFiles() throws -> [URL] {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            root.deleteLastPathComponent()
        }
        let dir = root.appendingPathComponent("Tests/Fixtures/config-abi")
        return try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("validate-protocol-") && $0.pathExtension == "json" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }
}

/// One `(ptr, len)` argument decoded from a protocol fixture.
private enum FixturePart {
    case null(length: Int)
    case bytes(Data)

    init(_ spec: Any?) throws {
        guard let spec, !(spec is NSNull) else {
            self = .null(length: 0)
            return
        }
        let object = try XCTUnwrap(spec as? [String: Any], "fixture part must be null or an object")
        if let length = object["null_with_length"] as? Int {
            self = .null(length: length)
        } else if let text = object["text"] as? String {
            self = .bytes(Data(text.utf8))
        } else if let hex = object["hex"] as? String {
            var data = Data()
            var index = hex.startIndex
            while index < hex.endIndex {
                let next = hex.index(index, offsetBy: 2)
                data.append(try XCTUnwrap(UInt8(hex[index..<next], radix: 16)))
                index = next
            }
            self = .bytes(data)
        } else if let padded = object["padded"] as? [String: Any] {
            let prefix = Data(try XCTUnwrap(padded["prefix"] as? String).utf8)
            let fill = Data(try XCTUnwrap(padded["fill"] as? String).utf8)
            let suffix = Data(try XCTUnwrap(padded["suffix"] as? String).utf8)
            let total = try XCTUnwrap(padded["total_bytes"] as? Int)
            XCTAssertEqual(fill.count, 1)
            var data = prefix
            data.append(Data(repeating: fill[0], count: total - prefix.count - suffix.count))
            data.append(suffix)
            self = .bytes(data)
        } else {
            throw NSError(domain: "FixturePart", code: 1, userInfo: [NSLocalizedDescriptionKey: "unknown part \(object)"])
        }
    }

    /// Mirrors the ABI: NULL with the given length, or a non-NULL pointer even
    /// for an empty part.
    func withPointer<R>(_ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        switch self {
        case .null(let length):
            return body(nil, length)
        case .bytes(let data) where data.isEmpty:
            var placeholder: UInt8 = 0
            return withUnsafePointer(to: &placeholder) { body($0, 0) }
        case .bytes(let data):
            return data.withUnsafeBytes { body($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        }
    }
}
