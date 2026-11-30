// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNS
@testable import MacDNSAgent
@testable import Shared

/// `state.json.lock` excludes writers across processes (F1C-01). A real
/// isolated Agent saves through `MacDNSAgent.saveFullConfig` with a backend
/// bounce, and while its save holds the lock with the accepted document on
/// disk, a second process runs the App fallback CAS
/// (`RevisionAwareConfigFileStore.save`) on the same file. The second process
/// must wait for the whole Agent transaction, then lose its CAS against the
/// revision the Agent consumed, whether the save committed or the bounce
/// failed and rolled back.
final class StateFileCrossProcessCASTests: XCTestCase {
    private static let snapshotOp = "policy_build_runtime_snapshot"
    private static let marker = "cas-marker.example"

    private static let driverStateFileKey = "MACDNS_CROSS_PROCESS_CAS_STATE_FILE"
    private static let driverExpectedRevisionKey = "MACDNS_CROSS_PROCESS_CAS_EXPECTED_REVISION"
    private static let driverReadyFileKey = "MACDNS_CROSS_PROCESS_CAS_READY_FILE"
    private static let driverResultFileKey = "MACDNS_CROSS_PROCESS_CAS_RESULT_FILE"

    /// The second process. Runs only when a test of this class launched it,
    /// and passes trivially otherwise. It writes its result instead of
    /// asserting, so the launching test owns every verdict.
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
        // Loaded before the ready signal, so the time the launching test
        // waits is spent in the CAS and not in `dlopen`.
        let coreLoaded: Bool
        if case .success = CoreDylib.shared.ensureLoaded() { coreLoaded = true } else { coreLoaded = false }
        try Data().write(to: URL(fileURLWithPath: readyPath))

        let first = RevisionAwareConfigFileStore.save(
            snapshot: ["logRepliesEnabled": true],
            expectedRevision: expected,
            stateFile: stateFile,
            timestamp: 900_000_000
        )
        // The same edit rebased on the revision the Agent left: only the
        // revision differs, so a refused first attempt was a conflict.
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

    func testSecondProcessCASWaitsForASuccessfulAgentSave() throws {
        let probe = LockHoldProbe(marker: Self.marker)
        let (agent, env) = try startAgent(probe: probe)
        let before = try readState(env.stateFile)
        let revision = ConfigRevisionPolicy.revision(from: before)
        let child = try prepareSecondProcess(stateFile: env.stateFile, expectedRevision: revision)
        probe.onHold = { child.launchAndWaitWhileTheLockIsHeld() }

        let response = try save(Self.candidate(withUnparsableCAA: false), through: agent, revision: revision)

        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, revision + 1)
        let outcome = try child.finish()
        assertExcluded(probe: probe, child: child, outcome: outcome)
        XCTAssertEqual(outcome.first, .null, "a CAS on the revision the Agent consumed must not commit")
        XCTAssertEqual(outcome.rebased, .written(revision + 2))

        let after = try readState(env.stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: after), revision + 2)
        XCTAssertEqual(after["dnssecEnabled"] as? Bool, true, "the Agent's save must survive the second writer")
        XCTAssertEqual(after["logRepliesEnabled"] as? Bool, true)
    }

    /// The bounce restart replays the candidate, the resolver refuses its CAA
    /// value, and the Agent writes the previous document back at the consumed
    /// revision before it releases the lock.
    func testSecondProcessCASWaitsForAFailedBounceToRollBack() throws {
        let probe = LockHoldProbe(marker: Self.marker)
        let (agent, env) = try startAgent(probe: probe)
        let before = try readState(env.stateFile)
        let revision = ConfigRevisionPolicy.revision(from: before)
        let candidate = Self.candidate(withUnparsableCAA: true)
        XCTAssertNil(MacDNSAgent.fullConfigAdmissionRejection(for: candidate))
        let child = try prepareSecondProcess(stateFile: env.stateFile, expectedRevision: revision)
        probe.onHold = { child.launchAndWaitWhileTheLockIsHeld() }

        let response = try save(candidate, through: agent, revision: revision)

        XCTAssertEqual(response.status, .rejected, "\(response)")
        XCTAssertEqual(response.rejectionReason, .runtimeApplyFailure)
        XCTAssertEqual(response.authoritativeRevision, revision + 1, "the rollback consumes the revision")
        let outcome = try child.finish()
        assertExcluded(probe: probe, child: child, outcome: outcome)
        XCTAssertEqual(outcome.first, .null, "a CAS on the revision the rollback consumed must not commit")
        XCTAssertEqual(outcome.rebased, .written(revision + 2))

        let after = try readState(env.stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: after), revision + 2)
        XCTAssertEqual(after["dnssecEnabled"] as? Bool, false, "the rolled-back document must be the one rebased")
        XCTAssertEqual(after["logRepliesEnabled"] as? Bool, true)
    }

    // MARK: - Exclusion

    private func assertExcluded(
        probe: LockHoldProbe,
        child: SecondProcess,
        outcome: SecondProcess.Outcome,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertTrue(
            outcome.coreLoaded, "the second process must reach the configuration core", file: file, line: line)
        XCTAssertEqual(
            probe.holds, 1, "the Agent must pause once with its accepted document on disk", file: file, line: line)
        XCTAssertEqual(
            child.readyWhileHeld, true, "the second process must start its CAS during the hold", file: file, line: line)
        XCTAssertEqual(
            child.finishedWhileHeld,
            false,
            "the second process must wait on state.json.lock until the Agent's transaction ends",
            file: file,
            line: line
        )
    }

    /// Pauses the Agent inside its save, under `state.json.lock`, at the
    /// first snapshot of the candidate the bounce restart replays from disk:
    /// the accepted document is written and the transaction is not over.
    private final class LockHoldProbe: @unchecked Sendable {
        let marker: String
        private let lock = NSLock()
        private var armed = false
        private var count = 0
        var onHold: (() -> Void)?

        init(marker: String) { self.marker = marker }

        var holds: Int { lock.withLock { count } }

        func arm() { lock.withLock { armed = true } }

        func observe(op: String, doc1: Data?, stateFile: URL) {
            guard op == StateFileCrossProcessCASTests.snapshotOp,
                let doc1, Self.contains(doc1, marker),
                let onDisk = try? Data(contentsOf: stateFile), Self.contains(onDisk, marker)
            else {
                return
            }
            let hold: (() -> Void)? = lock.withLock {
                guard armed else { return nil }
                armed = false
                count += 1
                return onHold
            }
            hold?()
        }

        private static func contains(_ data: Data, _ text: String) -> Bool {
            data.range(of: Data(text.utf8)) != nil
        }
    }

    /// The App fallback writer in its own process: this test bundle run by
    /// `xctest` on `testSubprocessFallbackCASDriver`.
    private final class SecondProcess: @unchecked Sendable {
        enum Revision: Equatable {
            case null
            case written(ConfigRevision)
        }

        struct Outcome {
            let coreLoaded: Bool
            let first: Revision
            let rebased: Revision
        }

        private let process: Process
        private let output = Pipe()
        private let readyFile: URL
        private let resultFile: URL
        private(set) var readyWhileHeld: Bool?
        private(set) var finishedWhileHeld: Bool?
        /// Set once `process.run()` succeeded. `waitUntilExit` on a process
        /// that never launched blocks forever.
        private(set) var launched = false

        init(process: Process, readyFile: URL, resultFile: URL) {
            self.process = process
            self.readyFile = readyFile
            self.resultFile = resultFile
            process.standardOutput = output
            process.standardError = output
        }

        /// Runs on the Agent's save queue while it holds the lock. The CAS
        /// itself takes milliseconds, so a second process still running a
        /// second after it signalled is waiting for the lock.
        func launchAndWaitWhileTheLockIsHeld() {
            do {
                try process.run()
            } catch {
                readyWhileHeld = false
                return
            }
            launched = true
            let deadline = Date().addingTimeInterval(60)
            while !FileManager.default.fileExists(atPath: readyFile.path), process.isRunning, Date() < deadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            readyWhileHeld = FileManager.default.fileExists(atPath: readyFile.path)
            Thread.sleep(forTimeInterval: 1.0)
            finishedWhileHeld = FileManager.default.fileExists(atPath: resultFile.path) || !process.isRunning
        }

        func terminateIfRunning() {
            if process.isRunning { process.terminate() }
        }

        func finish(file: StaticString = #filePath, line: UInt = #line) throws -> Outcome {
            guard launched else {
                XCTFail(
                    "the second process never launched: the Agent did not hold state.json.lock "
                        + "with the marker on disk, or Process.run() failed",
                    file: file, line: line)
                throw SecondProcessNotLaunched()
            }
            let deadline = Date().addingTimeInterval(60)
            while process.isRunning, Date() < deadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            terminateIfRunning()
            let exitDeadline = Date().addingTimeInterval(5)
            while process.isRunning, Date() < exitDeadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
                while process.isRunning {
                    Thread.sleep(forTimeInterval: 0.02)
                }
            }
            process.waitUntilExit()
            let log = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            XCTAssertEqual(process.terminationStatus, 0, "second process failed:\n\(log)", file: file, line: line)
            let result = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(contentsOf: resultFile)) as? [String: Any],
                "second process wrote no result:\n\(log)",
                file: file,
                line: line
            )
            func revision(_ key: String) -> Revision {
                (result[key] as? NSNumber).map { .written($0.int64Value) } ?? .null
            }
            return Outcome(
                coreLoaded: result["coreLoaded"] as? Bool ?? false,
                first: revision("first"),
                rebased: revision("rebased")
            )
        }
    }

    private func prepareSecondProcess(stateFile: URL, expectedRevision: ConfigRevision) throws -> SecondProcess {
        let directory = try makeHermeticTempDir()
        let readyFile = directory.appendingPathComponent("ready")
        let resultFile = directory.appendingPathComponent("result.json")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: ProcessInfo.processInfo.arguments[0])
        process.arguments = [
            "-XCTest",
            "MacDNSTests.StateFileCrossProcessCASTests/testSubprocessFallbackCASDriver",
            Bundle(for: Self.self).bundlePath,
        ]
        var environment = ProcessInfo.processInfo.environment
        environment[Self.driverStateFileKey] = stateFile.path
        environment[Self.driverExpectedRevisionKey] = String(expectedRevision)
        environment[Self.driverReadyFileKey] = readyFile.path
        environment[Self.driverResultFileKey] = resultFile.path
        process.environment = environment
        let child = SecondProcess(process: process, readyFile: readyFile, resultFile: resultFile)
        addTeardownBlock { child.terminateIfRunning() }
        return child
    }

    // MARK: - Agent

    private func startAgent(probe: LockHoldProbe) throws -> (MacDNSAgent, AgentTestEnvironment) {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
            throw NSError(domain: "StateFileCrossProcessCASTests", code: 1)
        }
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        addTeardownBlock {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let stateFile = tempDir.appendingPathComponent(PathResolver.stateFile.lastPathComponent)
        let core = CoreDylib(configAnswer: { meta, doc1, doc2 in
            let op = ((try? JSONSerialization.jsonObject(with: meta)) as? [String: Any])?["op"] as? String ?? "?"
            probe.observe(op: op, doc1: doc1, stateFile: stateFile)
            return ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
        }, storeAnswer: { meta, doc1, doc2 in
            ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
        })
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort(),
            configCore: core
        )
        XCTAssertEqual(env.stateFile, stateFile)
        try writeInitialState(to: env.stateFile)
        let agent = MacDNSAgent(environment: env)

        var ok = false
        let started = expectation(description: "agent started")
        agent.startResolver {
            ok = $0
            started.fulfill()
        }
        wait(for: [started], timeout: 15)
        guard ok else {
            XCTFail("the Agent must start and replay the persisted policy")
            throw NSError(domain: "StateFileCrossProcessCASTests", code: 2)
        }
        probe.arm()
        return (agent, env)
    }

    private func save(
        _ policy: [String: Any],
        through agent: MacDNSAgent,
        revision: ConfigRevision
    ) throws -> FullConfigSaveResponse {
        var payload = policy
        payload["configRevision"] = revision
        var reply: Data?
        let replied = expectation(description: "saveFullConfig replied")
        agent.saveFullConfig(config: payload) {
            reply = $0
            replied.fulfill()
        }
        wait(for: [replied], timeout: 120)
        return try XCTUnwrap(FullConfigSaveResponse.decoded(from: reply), "saveFullConfig must answer")
    }

    private func writeInitialState(to stateFile: URL) throws {
        var config = FullConfigNormalizationPolicy.defaults()
        config["dnssecEnabled"] = false
        config["logRepliesEnabled"] = false
        config["dnsOverrides"] = [Self.override(1, "host.example", "A", "10.1.0.1")]
        config["customZones"] = [Any]()
        let data = try JSONSerialization.data(
            withJSONObject: ConfigSchemaPolicy.stamped(config),
            options: [.prettyPrinted, .sortedKeys]
        )
        try data.write(to: stateFile, options: .atomic)
    }

    private func readState(_ stateFile: URL) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: stateFile)) as? [String: Any])
    }

    // MARK: - Policy

    /// Turns DNSSEC on, which bounces the backend, and adds the marker the
    /// probe waits for. `withUnparsableCAA` adds a CAA value the core admits
    /// and the resolver refuses on the restart, which fails the bounce.
    private static func candidate(withUnparsableCAA: Bool) -> [String: Any] {
        var overrides = [
            override(1, "host.example", "A", "10.1.0.1"),
            override(2, marker, "A", "10.1.9.1"),
        ]
        if withUnparsableCAA {
            overrides.append(override(3, "caa.example", "CAA", "bogus"))
        }
        return ["dnssecEnabled": true, "dnsOverrides": overrides, "customZones": [Any]()]
    }

    private static func override(_ index: Int, _ domain: String, _ qtype: String, _ value: String) -> [String: Any] {
        [
            "id": String(format: "0F1C0001-0000-4000-8000-%012ld", index),
            "domain": domain,
            "qtype": qtype,
            "value": value,
            "enabled": true,
        ]
    }
}

private struct SecondProcessNotLaunched: Error {}
