// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared
import XCTest

@testable import MacDNSAgent

/// A save that carries history keys asks the configuration core for the
/// settings it must apply before it writes `state.json`. A core that gives no
/// answer is an internal fault, not "unchanged": the save is refused with
/// nothing written, so turning history off never reports success while
/// recording goes on.
final class QueryHistorySaveTests: XCTestCase {
    func testSaveIsRefusedWithNothingWrittenWhenTheHistoryOpGivesNoAnswer() throws {
        let fault = HistoryFault()
        let (agent, env) = try makeAgent(core: Self.core(fault))
        XCTAssertEqual(try historyEnabled(), true, "the launch must configure the persisted settings")
        let bytesBefore = try Data(contentsOf: env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        fault.refusing = true
        let refused = try save(["queryHistoryEnabled": false], through: agent, stateFile: env.stateFile)

        XCTAssertEqual(refused.status, .rejected)
        XCTAssertEqual(refused.rejectionReason, .persistenceFailure)
        XCTAssertEqual(refused.authoritativeRevision, revisionBefore)
        XCTAssertGreaterThan(fault.refusedCalls, 0, "the save must ask the core for the history settings")
        XCTAssertEqual(try Data(contentsOf: env.stateFile), bytesBefore, "state.json must stay byte-identical")
        XCTAssertEqual(try historyEnabled(), true, "a refused save must leave history recording")

        // The revision was not consumed: the same save commits and applies
        // once the core answers again.
        fault.refusing = false
        let committed = try save(["queryHistoryEnabled": false], through: agent, stateFile: env.stateFile)
        XCTAssertEqual(committed.status, .committed, "\(committed)")
        XCTAssertEqual(committed.authoritativeRevision, revisionBefore + 1)
        XCTAssertEqual(try readState(env.stateFile)["queryHistoryEnabled"] as? Bool, false)
        XCTAssertEqual(try historyEnabled(), false, "the committed save must turn history off")
    }

    /// The reviewer's answer: `settings` turning history off, without the
    /// `error` member the op always sends. It is no verdict, so the save is
    /// refused before anything is written and history keeps recording.
    func testSaveIsRefusedWithNothingWrittenWhenTheHistoryAnswerIsMalformed() throws {
        let fault = HistoryFault()
        let (agent, env) = try makeAgent(core: Self.core(fault))
        XCTAssertEqual(try historyEnabled(), true, "the launch must configure the persisted settings")
        let bytesBefore = try Data(contentsOf: env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        fault.malformedAnswer = [
            "settings": ["enabled": false, "retention_days": 30, "popular_count": 0, "popular_days": 7]
        ]
        fault.refuse { $0[QueryHistorySettings.enabledKey] as? Bool == false }
        let refused = try save(["queryHistoryEnabled": false], through: agent, stateFile: env.stateFile)

        XCTAssertEqual(refused.status, .rejected)
        XCTAssertEqual(refused.rejectionReason, .persistenceFailure)
        XCTAssertEqual(refused.authoritativeRevision, revisionBefore)
        XCTAssertGreaterThan(fault.refusedCalls, 0, "the save must ask the core for the history settings")
        XCTAssertEqual(try Data(contentsOf: env.stateFile), bytesBefore, "state.json must stay byte-identical")
        XCTAssertEqual(try historyEnabled(), true, "a refused save must leave history recording")
    }

    /// The previous settings decide whether the save changes history, so a
    /// core that cannot judge them refuses the save like the new ones do.
    func testSaveIsRefusedWithNothingWrittenWhenThePreviousSettingsGetNoAnswer() throws {
        let fault = HistoryFault()
        let (agent, env) = try makeAgent(core: Self.core(fault))
        let bytesBefore = try Data(contentsOf: env.stateFile)
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        // The persisted document records history, the payload turns it off.
        fault.refuse { $0[QueryHistorySettings.enabledKey] as? Bool == true }
        let refused = try save(["queryHistoryEnabled": false], through: agent, stateFile: env.stateFile)

        XCTAssertEqual(refused.status, .rejected)
        XCTAssertEqual(refused.rejectionReason, .persistenceFailure)
        XCTAssertEqual(refused.authoritativeRevision, revisionBefore)
        XCTAssertGreaterThan(fault.refusedCalls, 0, "the save must ask the core for the previous settings")
        XCTAssertEqual(try Data(contentsOf: env.stateFile), bytesBefore, "state.json must stay byte-identical")
        XCTAssertEqual(try historyEnabled(), true, "a refused save must leave history recording")
    }

    /// A history integer written `30.0` in `state.json` is the value 30 in a
    /// save that changes another key. Only the payload keeps the XPC rule that
    /// refuses a floating-point number.
    func testPersistedIntegerWrittenAsFloatDoesNotBlockAnUnrelatedSave() throws {
        let (agent, env) = try makeAgent(core: .shared, retentionLexeme: "30.0")
        let revisionBefore = ConfigRevisionPolicy.revision(from: try readState(env.stateFile))

        let committed = try save(["logQueriesEnabled": true], through: agent, stateFile: env.stateFile)

        XCTAssertEqual(committed.status, .committed, "\(committed)")
        XCTAssertEqual(committed.authoritativeRevision, revisionBefore + 1)
        let text = try String(contentsOf: env.stateFile, encoding: .utf8)
        XCTAssertEqual(try readState(env.stateFile)["logQueriesEnabled"] as? Bool, true)
        XCTAssertTrue(text.contains("30.0"), text)
    }

    /// No answer for either document is `.unavailable`, never a verdict.
    func testSaveOutcomeIsUnavailableWhenTheCoreGivesNoAnswerForEitherDocument() {
        let previous: [String: Any] = [QueryHistorySettings.enabledKey: true]
        let pending: [String: Any] = [QueryHistorySettings.enabledKey: false]
        for refused in [previous, pending] {
            let fault = HistoryFault()
            fault.refuse { $0[QueryHistorySettings.enabledKey] as? Bool == refused[QueryHistorySettings.enabledKey] as? Bool }
            guard
                case .unavailable = MacDNSAgent.historySettingsOutcome(
                    old: previous,
                    new: pending,
                    dylib: Self.core(fault)
                )
            else {
                return XCTFail("a core without an answer must not decide the history settings: \(refused)")
            }
            XCTAssertEqual(fault.refusedCalls, 1, "\(refused)")
        }
    }

    // MARK: - Agent

    private func makeAgent(
        core: CoreDylib,
        retentionLexeme: String = "30"
    ) throws -> (MacDNSAgent, AgentTestEnvironment) {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        addTeardownBlock {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            ResolverModule.shared.configurePaths(.live)
        }
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort(),
            configCore: core
        )
        try writeInitialState(to: env.stateFile, retentionLexeme: retentionLexeme)
        return (MacDNSAgent(environment: env), env)
    }

    /// The real core, except for `validate_history_settings` while `fault`
    /// refuses.
    private static func core(_ fault: HistoryFault) -> CoreDylib {
        CoreDylib(
            configAnswer: { meta, doc1, doc2 in
                ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
            },
            storeAnswer: { meta, doc1, doc2 in
                if op(meta) == "validate_history_settings", fault.refuses(doc1) {
                    return fault.malformedAnswer.map { .success(.ok(data: $0)) } ?? .failure(.noAnswer)
                }
                return ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
    }

    private static func op(_ meta: Data) -> String {
        ((try? JSONSerialization.jsonObject(with: meta)) as? [String: Any])?["op"] as? String ?? "?"
    }

    /// Whether the resolver records lookups, read through its status answer.
    private func historyEnabled() throws -> Bool {
        let request = try QueryHistoryRequest(.status).encoded()
        let response = try JSONDecoder().decode(
            QueryHistoryResponse<QueryHistoryStatus>.self,
            from: ResolverModule.shared.queryHistory(request)
        )
        switch response {
        case .ok(let status):
            return status.enabled
        case .disabled:
            return false
        case .unavailable(let reason), .error(let reason):
            XCTFail("history status: \(reason)")
            throw NSError(domain: "QueryHistorySaveTests", code: 1)
        }
    }

    /// The defaults, with `queryHistoryRetentionDays` spelled `retentionLexeme`.
    private func writeInitialState(to stateFile: URL, retentionLexeme: String) throws {
        var config = ConfigSchemaPolicy.stamped(FullConfigNormalizationPolicy.defaults())
        config[QueryHistorySettings.retentionDaysKey] = 30
        let text = try XCTUnwrap(
            String(
                data: try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys]),
                encoding: .utf8
            )
        )
        let key = "\"\(QueryHistorySettings.retentionDaysKey)\" : "
        XCTAssertTrue(text.contains(key + "30,"), text)
        let data = Data(text.replacingOccurrences(of: key + "30,", with: key + retentionLexeme + ",").utf8)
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

    /// Saves `payload` through `MacDNSAgent.saveFullConfig` at the persisted
    /// revision, as the App does.
    private func save(
        _ payload: [String: Any],
        through agent: MacDNSAgent,
        stateFile: URL
    ) throws -> FullConfigSaveResponse {
        var payload = payload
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
}

/// Gives no answer to `validate_history_settings` while `refusing`, or for
/// the documents a `refuse(_:)` predicate selects. With `malformedAnswer`
/// set, those requests get that answer instead.
private final class HistoryFault: @unchecked Sendable {
    private let lock = NSLock()
    private var predicate: (([String: Any]) -> Bool)?
    private var _malformedAnswer: [String: Any]?
    private var _refusedCalls = 0

    var malformedAnswer: [String: Any]? {
        get { lock.withLock { _malformedAnswer } }
        set { lock.withLock { _malformedAnswer = newValue } }
    }

    var refusing: Bool {
        get { lock.withLock { predicate != nil } }
        set { lock.withLock { predicate = newValue ? { _ in true } : nil } }
    }

    func refuse(_ selects: @escaping ([String: Any]) -> Bool) {
        lock.withLock { predicate = selects }
    }

    var refusedCalls: Int { lock.withLock { _refusedCalls } }

    func refuses(_ doc1: Data?) -> Bool {
        lock.withLock {
            guard let predicate else { return false }
            let document = doc1.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any] ?? [:]
            let refused = predicate(document)
            if refused { _refusedCalls += 1 }
            return refused
        }
    }
}
