// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import XCTest

@testable import MacDNS
@testable import Shared

/// Thin Swift↔core boundary test proving that `RevisionAwareConfigFileStore.save`
/// in a second process serializes behind another process's `flock` on
/// `state.json.lock`, the lock `macdns_config::file_lock` takes. Agent bounce
/// cross-process CAS scenarios live in `macdns-agent/tests/cross_process_cas.rs`.
final class StateFileCrossProcessCASTests: XCTestCase {
    private static let driverStateFileKey = "MACDNS_CROSS_PROCESS_CAS_STATE_FILE"
    private static let driverExpectedRevisionKey = "MACDNS_CROSS_PROCESS_CAS_EXPECTED_REVISION"
    private static let driverReadyFileKey = "MACDNS_CROSS_PROCESS_CAS_READY_FILE"
    private static let driverResultFileKey = "MACDNS_CROSS_PROCESS_CAS_RESULT_FILE"

    func testSubprocessFallbackCASDriver() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let statePath = environment[Self.driverStateFileKey],
            let expected = environment[Self.driverExpectedRevisionKey].flatMap(ConfigRevision.init),
            let readyPath = environment[Self.driverReadyFileKey],
            let resultPath = environment[Self.driverResultFileKey]
        else {
            return
        }
        let stateFile = URL(fileURLWithPath: statePath)
        let coreLoaded: Bool
        if case .success = CoreDylib.shared.ensureLoaded() { coreLoaded = true } else { coreLoaded = false }
        try Data().write(to: URL(fileURLWithPath: readyPath))

        let first = RevisionAwareConfigFileStore.save(
            snapshot: ["logRepliesEnabled": true],
            expectedRevision: expected,
            stateFile: stateFile,
            timestamp: 900_000_000
        )
        let rebased = RevisionAwareConfigFileStore.save(
            snapshot: ["logRepliesEnabled": true],
            expectedRevision: expected + 1,
            stateFile: stateFile,
            timestamp: 900_000_001
        )
        let result: [String: Any] = [
            "coreLoaded": coreLoaded,
            "first": first.map { NSNumber(value: $0) } ?? NSNull(),
            "rebased": rebased.map { NSNumber(value: $0) } ?? NSNull(),
        ]
        try JSONSerialization.data(withJSONObject: result).write(
            to: URL(fileURLWithPath: resultPath),
            options: .atomic
        )
    }

    func testSecondProcessAppFallbackCASWaitsBehindCoreStateFileLock() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let directory = try makeTemporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        try Data(#"{"schemaVersion":1,"configRevision":1,"dnssecEnabled":false}"#.utf8).write(to: stateFile)

        let readyFile = directory.appendingPathComponent("ready")
        let resultFile = directory.appendingPathComponent("result.json")
        let child = Process()
        child.executableURL = URL(fileURLWithPath: ProcessInfo.processInfo.arguments[0])
        child.arguments = [
            "-XCTest",
            "MacDNSTests.StateFileCrossProcessCASTests/testSubprocessFallbackCASDriver",
            Bundle(for: Self.self).bundlePath,
        ]
        var environment = ProcessInfo.processInfo.environment
        environment[Self.driverStateFileKey] = stateFile.path
        environment[Self.driverExpectedRevisionKey] = "1"
        environment[Self.driverReadyFileKey] = readyFile.path
        environment[Self.driverResultFileKey] = resultFile.path
        child.environment = environment
        let pipe = Pipe()
        child.standardOutput = pipe
        child.standardError = pipe
        addTeardownBlock {
            if child.isRunning {
                child.terminate()
                child.waitUntilExit()
            }
        }

        var readyWhileHeld = false
        var finishedWhileHeld = false
        try withStateLockHeld(stateFile: stateFile) {
            try child.run()
            let readyDeadline = Date().addingTimeInterval(15)
            while !FileManager.default.fileExists(atPath: readyFile.path),
                child.isRunning,
                Date() < readyDeadline
            {
                Thread.sleep(forTimeInterval: 0.02)
            }
            readyWhileHeld = FileManager.default.fileExists(atPath: readyFile.path)
            // Keep the lock briefly while the child attempts its CAS.
            let holdUntil = Date().addingTimeInterval(0.35)
            while Date() < holdUntil, !FileManager.default.fileExists(atPath: resultFile.path) {
                Thread.sleep(forTimeInterval: 0.02)
            }
            finishedWhileHeld = FileManager.default.fileExists(atPath: resultFile.path)
            // Advance the file to revision 2 before releasing the lock.
            try Data(#"{"schemaVersion":1,"configRevision":2,"dnssecEnabled":true}"#.utf8).write(
                to: stateFile,
                options: .atomic
            )
        }

        child.waitUntilExit()
        let log = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertEqual(child.terminationStatus, 0, "second process failed:\n\(log)")
        XCTAssertTrue(readyWhileHeld, "the second process must start its CAS while the lock is held")
        XCTAssertFalse(finishedWhileHeld, "the second process must wait until state.json.lock is released")

        let result = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: resultFile)) as? [String: Any]
        )
        XCTAssertEqual(result["coreLoaded"] as? Bool, true)
        XCTAssertTrue(result["first"] is NSNull, "stale CAS at revision 1 must be refused")
        XCTAssertEqual((result["rebased"] as? NSNumber)?.int64Value, 3)

        let after = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: stateFile)) as? [String: Any]
        )
        XCTAssertEqual(after["configRevision"] as? Int, 3)
        XCTAssertEqual(after["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(after["logRepliesEnabled"] as? Bool, true)
    }

    /// Runs `body` while this process holds `flock(LOCK_EX)` on
    /// `<stateFile>.lock`, as `macdns_config::file_lock` takes it. The
    /// descriptor is close-on-exec, so the child never inherits the lock.
    private func withStateLockHeld(stateFile: URL, _ body: () throws -> Void) throws {
        let lockPath = stateFile.path + ".lock"
        let descriptor = open(lockPath, O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { close(descriptor) }
        guard flock(descriptor, LOCK_EX) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { flock(descriptor, LOCK_UN) }
        try body()
    }

    private func makeTemporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-cross-cas-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }
}
