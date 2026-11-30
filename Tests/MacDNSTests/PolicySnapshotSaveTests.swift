// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared
import XCTest

@testable import MacDNSAgent

/// A save builds the runtime snapshots of the persisted and the candidate
/// policy before it writes `state.json`. A configuration core that gives no
/// answer then refuses the save as an internal fault with nothing written and
/// the live policy untouched, and a rollback republishes the previous bytes
/// without asking the core again, so it never stops a healthy resolver.
///
/// Every answer is read over UDP from a real resolver listener started by an
/// isolated Agent. `.example` is a built-in local zone, so no query leaves the
/// Mac.
final class PolicySnapshotSaveTests: XCTestCase {
    private static let snapshotOp = "policy_build_runtime_snapshot"

    func testSaveIsRefusedWithNothingWrittenWhenTheSnapshotOpGivesNoAnswer() throws {
        let fault = SnapshotFault()
        let (agent, env) = try startAgent(previous: "10.1.0.1", fault: fault)
        let bytesBefore = try Data(contentsOf: env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        fault.mode = .noAnswer
        let refused = try save(Self.policy(hostAddress: "10.1.1.1"), through: agent, stateFile: env.stateFile)

        XCTAssertEqual(refused.status, .rejected)
        XCTAssertEqual(refused.rejectionReason, .persistenceFailure)
        XCTAssertEqual(refused.authoritativeRevision, revisionBefore)
        XCTAssertGreaterThan(fault.snapshotCalls, 0, "the save must ask the core for the snapshot")
        XCTAssertEqual(try Data(contentsOf: env.stateFile), bytesBefore, "state.json must stay byte-identical")
        XCTAssertTrue(ResolverModule.shared.isRunning(), "a core without an answer must not stop DNS")
        assertHost(answers: "10.1.0.1", port: env.resolverPort, phase: "after refused save")

        // The revision was not consumed: the same save at the same revision
        // commits once the core answers again.
        fault.mode = .passThrough
        let committed = try save(Self.policy(hostAddress: "10.1.1.1"), through: agent, stateFile: env.stateFile)
        XCTAssertEqual(committed.status, .committed, "\(committed)")
        XCTAssertEqual(committed.authoritativeRevision, revisionBefore + 1)
        assertHost(answers: "10.1.1.1", port: env.resolverPort, phase: "after retried save")
    }

    /// Both allowlists are classified before the write, like the snapshots,
    /// so a core that gives no allowlist verdict refuses the save with
    /// nothing written instead of writing and rolling back.
    func testSaveIsRefusedWithNothingWrittenWhenTheAllowlistOpGivesNoAnswer() throws {
        let fault = AllowlistFault()
        let (agent, env) = try startAgent(previous: "10.1.0.1", core: Self.core(fault))
        let bytesBefore = try Data(contentsOf: env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        fault.refusing = true
        let refused = try save(Self.policy(hostAddress: "10.1.4.1"), through: agent, stateFile: env.stateFile)

        XCTAssertEqual(refused.status, .rejected)
        XCTAssertEqual(refused.rejectionReason, .persistenceFailure)
        XCTAssertEqual(refused.authoritativeRevision, revisionBefore)
        XCTAssertGreaterThan(fault.refusedCalls, 0, "the save must ask the core for the allowlist verdict")
        XCTAssertEqual(try Data(contentsOf: env.stateFile), bytesBefore, "state.json must stay byte-identical")
        XCTAssertTrue(ResolverModule.shared.isRunning(), "a core without an answer must not stop DNS")
        assertHost(answers: "10.1.0.1", port: env.resolverPort, phase: "after refused save")
    }

    /// The reviewer's answer: `{"status": "missing"}` without the `domains`
    /// member the op always sends. It is no verdict, so the save is refused
    /// before the first write instead of writing, failing the allowlist sync
    /// and rolling back over a consumed revision.
    func testSaveIsRefusedWithNothingWrittenWhenTheAllowlistAnswerIsMalformed() throws {
        let fault = AllowlistFault()
        let (agent, env) = try startAgent(previous: "10.1.0.1", core: Self.core(fault))
        let bytesBefore = try Data(contentsOf: env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        fault.malformedAnswer = ["status": "missing"]
        let refused = try save(Self.policy(hostAddress: "10.1.4.1"), through: agent, stateFile: env.stateFile)

        XCTAssertEqual(refused.status, .rejected)
        XCTAssertEqual(refused.rejectionReason, .persistenceFailure)
        XCTAssertEqual(refused.authoritativeRevision, revisionBefore)
        XCTAssertGreaterThan(fault.refusedCalls, 0, "the save must ask the core for the allowlist verdict")
        XCTAssertEqual(try Data(contentsOf: env.stateFile), bytesBefore, "state.json must stay byte-identical")
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: try readState(env.stateFile)), revisionBefore)
        XCTAssertTrue(ResolverModule.shared.isRunning(), "a malformed answer must not stop DNS")
        assertHost(answers: "10.1.0.1", port: env.resolverPort, phase: "after refused save")
    }

    /// The resolver refuses the candidate (hickory cannot parse the CAA
    /// value), so the save rolls back. From then on the snapshot op gives no
    /// answer: a rollback that rebuilt the previous snapshot would fail and
    /// stop DNS although the previous policy was still live.
    func testRollbackKeepsServicesRunningWhenTheSnapshotOpFailsAfterTheCandidate() throws {
        let fault = SnapshotFault()
        let (agent, env) = try startAgent(previous: "10.1.0.1", fault: fault)
        let previousPolicy = Self.policyFields(of: try readState(env.stateFile))

        var candidate = Self.policy(hostAddress: "10.1.2.1")
        var overrides = try XCTUnwrap(candidate["dnsOverrides"] as? [[String: Any]])
        overrides.append(Self.override(2, "caa.example", "CAA", "bogus"))
        candidate["dnsOverrides"] = overrides
        XCTAssertNil(MacDNSAgent.fullConfigAdmissionRejection(for: candidate))

        fault.mode = .noAnswerAfterCandidate(marker: "caa.example")
        let rejected = try save(candidate, through: agent, stateFile: env.stateFile)

        XCTAssertEqual(rejected.status, .rejected)
        XCTAssertEqual(rejected.rejectionReason, .runtimeApplyFailure)
        XCTAssertTrue(fault.candidateSeen, "the candidate must reach the core and the resolver")
        XCTAssertEqual(fault.snapshotCallsAfterCandidate, 0, "the rollback must not ask the core")
        let persisted = try readState(env.stateFile)
        XCTAssertEqual(rejected.authoritativeRevision, ConfigRevisionPolicy.revision(from: persisted))
        XCTAssertEqual(Self.policyFields(of: persisted), previousPolicy)
        XCTAssertTrue(ResolverModule.shared.isRunning(), "a rollback that needs no core answer must not stop DNS")
        assertHost(answers: "10.1.0.1", port: env.resolverPort, phase: "after rolled-back save")
    }

    /// The same rolled-back save, but from the candidate's snapshot on every
    /// op the Agent's core seam carries, through the validate and the store
    /// binding, gives no answer to any request that is not about the
    /// candidate: structural validation, semantic checks, the snapshot and
    /// the allowlist. The rollback writes the persisted document the save
    /// read and validated before it wrote and restores LMDB from the
    /// allowlist read before the write, so it asks the core nothing, leaves
    /// the previous document on disk and keeps DNS answering from it.
    func testRollbackRestoresThePreviousDocumentWhenNoCoreOpAnswers() throws {
        let fault = RollbackCoreFault(marker: "caa.example")
        let (agent, env) = try startAgent(previous: "10.1.0.1", core: Self.core(fault))
        let before = try readState(env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: before)

        var candidate = Self.policy(hostAddress: "10.1.3.1")
        var overrides = try XCTUnwrap(candidate["dnsOverrides"] as? [[String: Any]])
        overrides.append(Self.override(2, "caa.example", "CAA", "bogus"))
        candidate["dnsOverrides"] = overrides
        XCTAssertNil(MacDNSAgent.fullConfigAdmissionRejection(for: candidate))

        fault.armed = true
        let rejected = try save(candidate, through: agent, stateFile: env.stateFile)

        XCTAssertEqual(rejected.status, .rejected)
        XCTAssertEqual(rejected.rejectionReason, .runtimeApplyFailure)
        XCTAssertTrue(fault.candidateSnapshotSeen, "the candidate must reach the core and the resolver")
        XCTAssertEqual(fault.refusedOps, [], "the rollback must not ask the core")
        XCTAssertEqual(rejected.authoritativeRevision, revisionBefore + 1, "the rollback consumes the revision")
        let restored = try Data(contentsOf: env.stateFile)
        XCTAssertFalse(String(decoding: restored, as: UTF8.self).contains("caa.example"))
        // Everything but the consumed revision and the write time is the
        // document that was on disk before the save.
        XCTAssertEqual(
            try Self.canonicalBytes(try readState(env.stateFile), revision: revisionBefore + 1),
            try Self.canonicalBytes(before, revision: revisionBefore + 1)
        )
        XCTAssertTrue(ResolverModule.shared.isRunning(), "a rollback that needs no core answer must not stop DNS")
        assertHost(answers: "10.1.0.1", port: env.resolverPort, phase: "after rolled-back save")
    }

    // MARK: - Agent

    private func startAgent(
        previous address: String,
        fault: SnapshotFault
    ) throws -> (MacDNSAgent, AgentTestEnvironment) {
        try startAgent(previous: address, core: Self.core(fault))
    }

    private func startAgent(
        previous address: String,
        core: CoreDylib
    ) throws -> (MacDNSAgent, AgentTestEnvironment) {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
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

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            configCore: core
        )
        try writeInitialState(Self.policy(hostAddress: address), to: env.stateFile)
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
            throw NSError(domain: "PolicySnapshotSaveTests", code: 1)
        }
        assertHost(answers: address, port: port, phase: "after start")
        return (agent, env)
    }

    /// The real core, except for the snapshot op while `fault` says otherwise.
    private static func core(_ fault: SnapshotFault) -> CoreDylib {
        CoreDylib(
            configAnswer: { meta, doc1, doc2 in
                if op(meta) == snapshotOp, !fault.answers(doc1) {
                    return .failure(.noAnswer)
                }
                return ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
            },
            storeAnswer: { meta, doc1, doc2 in
                ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
    }

    /// The real core, except that no op of either binding answers a request
    /// without the fault's marker once the fault saw the candidate's
    /// snapshot.
    private static func core(_ fault: RollbackCoreFault) -> CoreDylib {
        CoreDylib(
            configAnswer: { meta, doc1, doc2 in
                guard fault.answers(op: op(meta), meta: meta, doc1: doc1, doc2: doc2) else {
                    return .failure(.noAnswer)
                }
                return ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
            },
            storeAnswer: { meta, doc1, doc2 in
                guard fault.answers(op: op(meta), meta: meta, doc1: doc1, doc2: doc2) else {
                    return .failure(.noAnswer)
                }
                return ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
    }

    /// The real core, except for `validate_allowlist` while `fault` refuses.
    private static func core(_ fault: AllowlistFault) -> CoreDylib {
        CoreDylib(
            configAnswer: { meta, doc1, doc2 in
                ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
            },
            storeAnswer: { meta, doc1, doc2 in
                if op(meta) == "validate_allowlist", fault.refuses() {
                    return fault.malformedAnswer.map { .success(.ok(data: $0)) } ?? .failure(.noAnswer)
                }
                return ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
    }

    private static func op(_ meta: Data) -> String {
        ((try? JSONSerialization.jsonObject(with: meta)) as? [String: Any])?["op"] as? String ?? "?"
    }

    /// `config` as sorted JSON without its write time and with `revision`.
    private static func canonicalBytes(_ config: [String: Any], revision: ConfigRevision) throws -> Data {
        var canonical = config
        canonical.removeValue(forKey: "timestamp")
        canonical["configRevision"] = revision
        return try JSONSerialization.data(withJSONObject: canonical, options: [.sortedKeys])
    }

    private func writeInitialState(_ policy: [String: Any], to stateFile: URL) throws {
        var config = FullConfigNormalizationPolicy.defaults()
        config.merge(policy) { _, new in new }
        let data = try JSONSerialization.data(
            withJSONObject: ConfigSchemaPolicy.stamped(config),
            options: [.prettyPrinted, .sortedKeys]
        )
        try FileManager.default.createDirectory(
            at: stateFile.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try StateFileLock.withExclusiveLock(stateFile: stateFile) {
            try data.write(to: stateFile, options: .atomic)
        }
    }

    private func readState(_ stateFile: URL) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: stateFile)) as? [String: Any])
    }

    /// Saves `policy` through `MacDNSAgent.saveFullConfig` at the persisted
    /// revision, as the App does.
    private func save(
        _ policy: [String: Any],
        through agent: MacDNSAgent,
        stateFile: URL
    ) throws -> FullConfigSaveResponse {
        var payload = policy
        payload["configRevision"] = ConfigRevisionPolicy.revision(from: try readState(stateFile))
        var reply: Data?
        let replied = expectation(description: "saveFullConfig replied")
        agent.saveFullConfig(config: payload) {
            reply = $0
            replied.fulfill()
        }
        wait(for: [replied], timeout: 15)
        return try XCTUnwrap(FullConfigSaveResponse.decoded(from: reply), "saveFullConfig must answer")
    }

    // MARK: - Policy

    private static func override(
        _ index: Int,
        _ domain: String,
        _ qtype: String,
        _ value: String
    ) -> [String: Any] {
        [
            "id": String(format: "0F1C0000-0000-4000-8000-%012ld", index),
            "domain": domain,
            "qtype": qtype,
            "value": value,
            "enabled": true,
        ]
    }

    private static func policy(hostAddress: String) -> [String: Any] {
        ["dnsOverrides": [override(1, "host.example", "A", hostAddress)], "customZones": []]
    }

    private static func policyFields(of config: [String: Any]) -> NSDictionary {
        [
            "dnsOverrides": config["dnsOverrides"] ?? NSNull(),
            "customZones": config["customZones"] ?? NSNull(),
        ] as NSDictionary
    }

    /// `host.example` answers NOERROR with exactly the A record `address`.
    private func assertHost(
        answers address: String,
        port: UInt16,
        phase: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard let packet = LoopbackDNSQueryClient.sendUDPAQuery(domain: "host.example", port: port) else {
            return XCTFail("\(phase): no UDP answer for host.example", file: file, line: line)
        }
        let expected = address.split(separator: ".").compactMap { UInt8($0) }
        XCTAssertGreaterThanOrEqual(packet.count, 12 + expected.count, phase, file: file, line: line)
        guard packet.count >= 12 + expected.count else { return }
        XCTAssertEqual(packet[3] & 0x0F, 0, "\(phase): RCODE", file: file, line: line)
        XCTAssertEqual(Int(packet[6]) << 8 | Int(packet[7]), 1, "\(phase): ANCOUNT", file: file, line: line)
        XCTAssertEqual(Array(packet.suffix(expected.count)), expected, "\(phase): A record", file: file, line: line)
    }
}

/// How the test core answers `policy_build_runtime_snapshot`.
private final class SnapshotFault: @unchecked Sendable {
    enum Mode {
        case passThrough
        case noAnswer
        /// Answers until a request carrying `marker` has been answered, then
        /// gives no answer.
        case noAnswerAfterCandidate(marker: String)
    }

    private let lock = NSLock()
    private var _mode = Mode.passThrough
    private var _snapshotCalls = 0
    private var _candidateSeen = false
    private var _snapshotCallsAfterCandidate = 0

    var mode: Mode {
        get { lock.withLock { _mode } }
        set { lock.withLock { _mode = newValue } }
    }

    var snapshotCalls: Int { lock.withLock { _snapshotCalls } }
    var candidateSeen: Bool { lock.withLock { _candidateSeen } }
    var snapshotCallsAfterCandidate: Int { lock.withLock { _snapshotCallsAfterCandidate } }

    /// Records one snapshot request and says whether the core answers it.
    func answers(_ doc1: Data?) -> Bool {
        lock.withLock {
            _snapshotCalls += 1
            switch _mode {
            case .passThrough:
                return true
            case .noAnswer:
                return false
            case .noAnswerAfterCandidate(let marker):
                if _candidateSeen {
                    _snapshotCallsAfterCandidate += 1
                    return false
                }
                if let doc1, String(decoding: doc1, as: UTF8.self).contains(marker) {
                    _candidateSeen = true
                }
                return true
            }
        }
    }
}

/// Gives no answer to `validate_allowlist` while `refusing`, or answers
/// `malformedAnswer` while it is set.
private final class AllowlistFault: @unchecked Sendable {
    private let lock = NSLock()
    private var _refusing = false
    private var _malformedAnswer: [String: Any]?
    private var _refusedCalls = 0

    var refusing: Bool {
        get { lock.withLock { _refusing } }
        set { lock.withLock { _refusing = newValue } }
    }

    var malformedAnswer: [String: Any]? {
        get { lock.withLock { _malformedAnswer } }
        set { lock.withLock { _malformedAnswer = newValue } }
    }

    var refusedCalls: Int { lock.withLock { _refusedCalls } }

    func refuses() -> Bool {
        lock.withLock {
            let refuses = _refusing || _malformedAnswer != nil
            if refuses { _refusedCalls += 1 }
            return refuses
        }
    }
}

/// Gives no answer to any core op once the candidate's runtime snapshot has
/// been answered, except for requests about the candidate itself (they carry
/// `marker`), and records every op it refused.
private final class RollbackCoreFault: @unchecked Sendable {
    private let marker: String
    private let lock = NSLock()
    private var _armed = false
    private var _candidateSnapshotSeen = false
    private var _refusedOps: [String] = []

    init(marker: String) {
        self.marker = marker
    }

    var armed: Bool {
        get { lock.withLock { _armed } }
        set { lock.withLock { _armed = newValue } }
    }

    var candidateSnapshotSeen: Bool { lock.withLock { _candidateSnapshotSeen } }
    var refusedOps: [String] { lock.withLock { _refusedOps } }

    func answers(op: String, meta: Data, doc1: Data?, doc2: Data?) -> Bool {
        let aboutCandidate = [meta, doc1, doc2].contains {
            $0.map { String(decoding: $0, as: UTF8.self).contains(marker) } ?? false
        }
        return lock.withLock {
            guard _armed else { return true }
            if _candidateSnapshotSeen, !aboutCandidate {
                _refusedOps.append(op)
                return false
            }
            if op == "policy_build_runtime_snapshot", aboutCandidate {
                _candidateSnapshotSeen = true
            }
            return true
        }
    }
}
