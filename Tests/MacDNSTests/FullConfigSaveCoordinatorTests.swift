// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import ServiceManagement
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

@MainActor
final class FullConfigSaveCoordinatorTests: XCTestCase {
    func testKeepsOneRealSaveInFlightUntilCallback() async {
        let backend = ControlledConfigSaveBackend()
        let coordinator = makeCoordinator(backend: backend)

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { backend.requests.count == 1 }
        coordinator.enqueue(snapshot(value: "B"))
        coordinator.enqueue(snapshot(value: "C"))

        for _ in 0..<100 {
            await Task.yield()
        }
        XCTAssertEqual(backend.requests.count, 1)
        XCTAssertEqual(backend.maximumActiveCalls, 1)
        XCTAssertFalse(coordinator.isIdle)

        backend.resolveNext(.success(FullConfigSaveResponse(status: .committed)))
        await waitUntil { backend.requests.count == 2 }
        backend.resolveNext(.success(FullConfigSaveResponse(status: .committed)))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(backend.requests.count, 2)
        XCTAssertEqual(backend.requests[0]["value"] as? String, "A")
        XCTAssertEqual(backend.requests[1]["value"] as? String, "C")
        XCTAssertEqual(backend.maximumActiveCalls, 1)
        XCTAssertEqual(coordinator.revision, 2)
    }

    func testLifecycleBusyRetriesWithoutApplyingAuthoritativeState() async {
        let backend = ControlledConfigSaveBackend()
        var appliedAuthoritative = 0
        var authoritativeLoads = 0
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { config in
                await backend.save(config)
            },
            loadAuthoritative: {
                authoritativeLoads += 1
                return ["value": "server-side", "configRevision": 9]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in appliedAuthoritative += 1; return true }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { backend.requests.count == 1 }

        // The agent was starting or stopping: the edit must survive.
        backend.resolveNext(
            .success(
                FullConfigSaveResponse(
                    status: .lifecycleBusy,
                    authoritativeRevision: 4
                )
            )
        )
        // The retry is deferred behind the capped backoff, so allow real time.
        await waitUntilTimed { backend.requests.count == 2 }

        XCTAssertEqual(authoritativeLoads, 0)
        XCTAssertEqual(appliedAuthoritative, 0)
        XCTAssertEqual(coordinator.revision, 4)
        XCTAssertEqual(backend.requests[1]["value"] as? String, "A")

        backend.resolveNext(
            .success(
                FullConfigSaveResponse(
                    status: .committed,
                    authoritativeRevision: 5
                )
            )
        )
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(coordinator.revision, 5)
        XCTAssertEqual(appliedAuthoritative, 0)
    }

    func testAmbiguousResponseRebasesOnceWithoutDecreasingRevision() async {
        var saveCalls = 0
        var applied: [[String: Any]] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 5,
            saveToAgent: { _ in
                saveCalls += 1
                return .failure(.decodingFailed("ambiguous reply"))
            },
            loadAuthoritative: {
                ["configRevision": 3, "value": "server-side"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true }
        )
        coordinator.adopt(loaded: ["configRevision": 5, "value": "server-side"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 2)
        XCTAssertEqual(coordinator.revision, 5)
        XCTAssertTrue(applied.isEmpty)
    }

    func testDecodingFailureRecognizesConfirmedCommitWithoutFallback() async {
        var saveCalls = 0
        var fallbackCalls = 0
        var fallbackAllowed = false
        var applied: [[String: Any]] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in
                saveCalls += 1
                fallbackAllowed = true
                return .failure(.decodingFailed("ambiguous reply"))
            },
            loadAuthoritative: {
                ["configRevision": 1, "value": "A"]
            },
            shouldUseFallback: { fallbackAllowed },
            saveFallback: { _, _ in
                fallbackCalls += 1
                return 1
            },
            applyAuthoritative: { applied.append($0); return true }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 1)
        XCTAssertEqual(fallbackCalls, 0)
        XCTAssertEqual(coordinator.revision, 1)
        XCTAssertEqual(applied.first?["value"] as? String, "A")
    }

    func testDecodingFailureRebasesAndRetriesWithoutFallback() async {
        var requests: [[String: Any]] = []
        var fallbackCalls = 0
        var fallbackAllowed = false
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    fallbackAllowed = true
                    return .failure(.decodingFailed("ambiguous reply"))
                }
                return .success(
                    FullConfigSaveResponse(
                        status: .committed,
                        authoritativeRevision: 2
                    )
                )
            },
            loadAuthoritative: {
                ["configRevision": 1, "value": "server-side"]
            },
            shouldUseFallback: { fallbackAllowed },
            saveFallback: { _, _ in
                fallbackCalls += 1
                return nil
            },
            applyAuthoritative: { _ in true }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "server-side"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 1]
        )
        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "A"])
        XCTAssertEqual(fallbackCalls, 0)
        XCTAssertEqual(coordinator.revision, 2)
    }

    func testDecodingFailureRetainsSnapshotWhenReloadIsUnavailable() async {
        var requests: [[String: Any]] = []
        var fallbackCalls = 0
        var fallbackAllowed = false
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    fallbackAllowed = true
                    return .failure(.decodingFailed("ambiguous reply"))
                }
                return .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { nil },
            shouldUseFallback: { fallbackAllowed },
            saveFallback: { _, _ in
                fallbackCalls += 1
                return nil
            },
            applyAuthoritative: { _ in true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }

        XCTAssertFalse(coordinator.isIdle)
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(fallbackCalls, 0)

        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 0]
        )
        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "A"])
        XCTAssertEqual(fallbackCalls, 0)
        XCTAssertEqual(coordinator.revision, 1)
    }

    func testConfirmedAgentUnavailabilityUsesRevisionAwareFallback() async {
        var fallbackExpectedRevision: ConfigRevision?
        let coordinator = FullConfigSaveCoordinator(
            revision: 4,
            saveToAgent: { _ in .failure(.agentNotResponding) },
            loadAuthoritative: { nil },
            shouldUseFallback: { true },
            saveFallback: { _, expectedRevision in
                fallbackExpectedRevision = expectedRevision
                return expectedRevision + 1
            },
            applyAuthoritative: { _ in true }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(fallbackExpectedRevision, 4)
        XCTAssertEqual(coordinator.revision, 5)
    }

    func testAmbiguousAgentFailureDoesNotFallbackOverAuthoritativeRollback() async {
        var fallbackCalls = 0
        var applied: [[String: Any]] = []
        let authoritative: [String: Any] = [
            "configRevision": 1,
            "value": "rolled-back",
        ]
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in .failure(.agentNotResponding) },
            loadAuthoritative: { authoritative },
            saveFallback: { _, expectedRevision in
                fallbackCalls += 1
                return expectedRevision + 1
            },
            applyAuthoritative: { applied.append($0); return true }
        )

        coordinator.enqueue(snapshot(value: "rejected"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(fallbackCalls, 0)
        XCTAssertEqual(applied.count, 1)
        XCTAssertEqual(applied.first?["value"] as? String, "rolled-back")
        XCTAssertEqual(coordinator.revision, 1)
    }

    func testConflictAppliesAuthoritativeConfigWithoutResending() async {
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(
                        status: .conflict,
                        authoritativeRevision: 3
                    )
                )
            },
            loadAuthoritative: {
                ["configRevision": 3, "value": "other"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A"])
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["other"])
        XCTAssertEqual(outcomes, [.conflict])
        XCTAssertEqual(coordinator.revision, 3)
    }

    func testConflictWithUnavailableReloadRetriesAtTheStaleRevision() async {
        var requests: [[String: Any]] = []
        var loadCalls = 0
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(
                        status: .conflict,
                        authoritativeRevision: 1
                    )
                )
            },
            loadAuthoritative: {
                loadCalls += 1
                return loadCalls == 1
                    ? nil
                    : ["configRevision": 1, "value": "server-side"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in },
            publishOutcome: { outcomes.append($0) }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        // The retry must conflict again, not win at the Agent's revision.
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 0]
        )
        XCTAssertEqual(loadCalls, 2)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["server-side"])
        XCTAssertEqual(outcomes, [.conflict])
        XCTAssertEqual(coordinator.revision, 1)
    }

    func testNewerSnapshotConflictsInTurnAfterInFlightConflict() async {
        let backend = ControlledConfigSaveBackend()
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { config in
                await backend.save(config)
            },
            loadAuthoritative: {
                ["configRevision": 4, "value": "other"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        let conflict = FullConfigSaveResponse(
            status: .conflict,
            authoritativeRevision: 4
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { backend.requests.count == 1 }
        coordinator.enqueue(snapshot(value: "B"))
        backend.resolveNext(.success(conflict))
        await waitUntil { backend.requests.count == 2 }

        // B was edited on top of the same stale configuration as A.
        XCTAssertEqual(backend.requests[1]["value"] as? String, "B")
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: backend.requests[1]),
            0
        )
        XCTAssertTrue(applied.isEmpty)
        XCTAssertTrue(outcomes.isEmpty)

        backend.resolveNext(.success(conflict))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(backend.requests.count, 2)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["other"])
        XCTAssertEqual(outcomes, [.conflict])
        XCTAssertEqual(coordinator.revision, 4)
    }

    func testConflictMessageSaysTheChangeWasNotSaved() throws {
        let message = try XCTUnwrap(FullConfigSaveOutcome.conflict.failureMessage)

        XCTAssertTrue(message.contains("changed elsewhere"))
        XCTAssertTrue(message.contains("not saved"))
    }

    func testDefinitiveSaveFailureRevertsAndReportsIt() async throws {
        var saveCalls = 0
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 2,
            saveToAgent: { _ in
                saveCalls += 1
                return .failure(.agentError("refused"))
            },
            loadAuthoritative: {
                ["configRevision": 2, "value": "server-side"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 1)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["server-side"])
        XCTAssertEqual(outcomes.count, 1)
        let message = try XCTUnwrap(outcomes.first?.failureMessage)
        XCTAssertTrue(message.contains("not saved"))
        XCTAssertTrue(message.contains("reverted"))
    }

    func testConflictFromAnAgentOwnedRevisionBumpResendsTheEdit() async {
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                let status: FullConfigSaveResponse.Status =
                    requests.count == 1 ? .conflict : .committed
                return .success(
                    FullConfigSaveResponse(
                        status: status,
                        authoritativeRevision: requests.count == 1 ? 2 : 3
                    )
                )
            },
            // The Agent recorded a blocklist refresh: the revision moved and
            // nothing the App edits changed.
            loadAuthoritative: {
                ["configRevision": 2, "value": "base", "schemaVersion": 4]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(
            loaded: ["configRevision": 0, "value": "base", "schemaVersion": 4]
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "A"])
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 2]
        )
        XCTAssertTrue(applied.isEmpty)
        XCTAssertEqual(outcomes, [.committed])
        XCTAssertEqual(coordinator.revision, 3)
    }

    func testConflictAfterTheAppsOwnCommitResendsTheNextEdit() async {
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var authoritative: [String: Any] = [:]
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                // The second request is sent on the revision the App's own
                // commit produced, after the Agent consumed one more.
                let conflicts = requests.count == 2
                return .success(
                    FullConfigSaveResponse(
                        status: conflicts ? .conflict : .committed,
                        authoritativeRevision: [1, 2, 3][requests.count - 1]
                    )
                )
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }
        authoritative = ["configRevision": 2, "value": "A"]
        coordinator.enqueue(snapshot(value: "B"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "B", "B"])
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 1, 2]
        )
        XCTAssertEqual(outcomes, [.committed, .committed])
        XCTAssertEqual(coordinator.revision, 3)
    }

    func testSecondConflictAfterAResendDropsTheEdit() async {
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(
                        status: .conflict,
                        authoritativeRevision: 2
                    )
                )
            },
            loadAuthoritative: { ["configRevision": 2, "value": "base"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["base"])
        XCTAssertEqual(outcomes, [.conflict])
    }

    func testUnavailableAgentRetainsSnapshotWhenFallbackAndReloadFail() async {
        var saveCalls = 0
        var fallbackCalls = 0
        var shouldSucceed = false
        var shouldUseFallback = true
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in
                saveCalls += 1
                return shouldSucceed
                    ? .success(FullConfigSaveResponse(status: .committed))
                    : .failure(.agentNotResponding)
            },
            loadAuthoritative: { nil },
            shouldUseFallback: { shouldUseFallback },
            saveFallback: { _, _ in
                fallbackCalls += 1
                return nil
            },
            applyAuthoritative: { _ in true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }

        XCTAssertFalse(coordinator.isIdle)
        XCTAssertEqual(saveCalls, 0)
        XCTAssertEqual(fallbackCalls, 1)

        shouldUseFallback = false
        shouldSucceed = true
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 1)
        XCTAssertEqual(coordinator.revision, 1)
    }

    func testFallbackConflictReloadsFileRevisionAndRetries() async {
        var fallbackExpectedRevisions: [ConfigRevision] = []
        var persisted: [String: Any] = [
            "configRevision": 1,
            "value": "other",
        ]
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in .failure(.agentNotResponding) },
            loadAuthoritative: { persisted },
            shouldUseFallback: { true },
            saveFallback: { snapshot, expectedRevision in
                fallbackExpectedRevisions.append(expectedRevision)
                guard
                    ConfigRevisionPolicy.revision(from: persisted)
                        == expectedRevision
                else {
                    return nil
                }
                persisted = snapshot
                persisted["configRevision"] = expectedRevision + 1
                return expectedRevision + 1
            },
            applyAuthoritative: { _ in true }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "other"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(fallbackExpectedRevisions, [0, 1])
        XCTAssertEqual(coordinator.revision, 2)
        XCTAssertEqual(persisted["value"] as? String, "A")
    }

    /// The fallback's own commit is the base of the next edit, so a write
    /// that fails after it is sent again instead of being taken for someone
    /// else's change.
    func testFailedFallbackWriteAfterTheAppsOwnFallbackCommitResendsTheNextEdit() async {
        var persisted: [String: Any] = ["configRevision": 0, "value": "base"]
        var failNextWrite = false
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in .failure(.agentNotResponding) },
            loadAuthoritative: { persisted },
            shouldUseFallback: { true },
            saveFallback: { snapshot, expectedRevision in
                if failNextWrite {
                    failNextWrite = false
                    return nil
                }
                persisted = snapshot
                persisted["configRevision"] = expectedRevision + 1
                return expectedRevision + 1
            },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }
        failNextWrite = true
        coordinator.enqueue(snapshot(value: "B"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(persisted["value"] as? String, "B")
        XCTAssertEqual(outcomes, [.committed, .committed])
        XCTAssertEqual(coordinator.revision, 2)
    }

    func testFallbackConflictOverAChangedConfigDropsTheEdit() async {
        var fallbackExpectedRevisions: [ConfigRevision] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let persisted: [String: Any] = ["configRevision": 1, "value": "other"]
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in .failure(.agentNotResponding) },
            loadAuthoritative: { persisted },
            shouldUseFallback: { true },
            saveFallback: { _, expectedRevision in
                fallbackExpectedRevisions.append(expectedRevision)
                return nil
            },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(fallbackExpectedRevisions, [0])
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["other"])
        XCTAssertEqual(outcomes, [.conflict])
        XCTAssertEqual(coordinator.revision, 1)
    }

    func testFallbackThatKeepsFailingReportsTheDroppedEdit() async {
        var fallbackCalls = 0
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in .failure(.agentNotResponding) },
            loadAuthoritative: { ["configRevision": 0, "value": "base"] },
            shouldUseFallback: { true },
            saveFallback: { _, _ in
                fallbackCalls += 1
                return nil
            },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(fallbackCalls, 2)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["base"])
        XCTAssertEqual(outcomes, [.rejected(reason: .persistenceFailure)])
    }

    func testAmbiguousFailureOverAChangedConfigDropsTheEdit() async {
        var saveCalls = 0
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in
                saveCalls += 1
                return .failure(.decodingFailed("ambiguous reply"))
            },
            loadAuthoritative: { ["configRevision": 1, "value": "other"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 1)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["other"])
        XCTAssertEqual(outcomes, [.conflict])
        XCTAssertEqual(coordinator.revision, 1)
    }

    /// The write that failed ambiguously had landed. The edit made meanwhile
    /// starts from it, so it is sent on the revision that write produced.
    func testNewerSnapshotIsSentOnTheRevisionOfALandedAmbiguousWrite() async {
        let backend = ControlledConfigSaveBackend()
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { config in await backend.save(config) },
            loadAuthoritative: { ["configRevision": 1, "value": "A"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { backend.requests.count == 1 }
        coordinator.enqueue(snapshot(value: "B"))
        backend.resolveNext(.failure(.decodingFailed("ambiguous reply")))
        await waitUntil { backend.requests.count == 2 }
        backend.resolveNext(
            .success(
                FullConfigSaveResponse(status: .committed, authoritativeRevision: 2)
            )
        )
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(backend.requests.map { $0["value"] as? String }, ["A", "B"])
        XCTAssertEqual(
            backend.requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 1]
        )
        XCTAssertEqual(outcomes, [.committed])
        XCTAssertEqual(coordinator.revision, 2)
    }

    /// The write that failed ambiguously landed and the Agent then consumed a
    /// revision for state of its own. That is the App's own write, not a
    /// conflict.
    func testAmbiguousWriteThatLandedBeforeAnAgentOwnedRevisionIsNotAConflict() async {
        var saveCalls = 0
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in
                saveCalls += 1
                return .failure(.decodingFailed("ambiguous reply"))
            },
            loadAuthoritative: { ["configRevision": 2, "value": "A"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 1)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["A"])
        XCTAssertEqual(outcomes, [])
        XCTAssertEqual(coordinator.revision, 2)
    }

    /// The edit made while an ambiguous write was in flight is sent on the
    /// current revision, not on the one the landed write produced.
    func testNewerSnapshotIsSentOnTheCurrentRevisionAfterALandedAmbiguousWrite() async {
        let backend = ControlledConfigSaveBackend()
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { config in await backend.save(config) },
            loadAuthoritative: { ["configRevision": 2, "value": "A"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { backend.requests.count == 1 }
        coordinator.enqueue(snapshot(value: "B"))
        backend.resolveNext(.failure(.decodingFailed("ambiguous reply")))
        await waitUntil { backend.requests.count == 2 }
        backend.resolveNext(
            .success(
                FullConfigSaveResponse(status: .committed, authoritativeRevision: 3)
            )
        )
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(backend.requests.map { $0["value"] as? String }, ["A", "B"])
        XCTAssertEqual(
            backend.requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 2]
        )
        XCTAssertEqual(outcomes, [.committed])
        XCTAssertEqual(coordinator.revision, 3)
    }

    func testPermanentRejectionReloadsWithoutRetryLoop() async {
        var saveCalls = 0
        var loadCalls = 0
        var applied: [[String: Any]] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { _ in
                saveCalls += 1
                return .success(
                    FullConfigSaveResponse(
                        status: .rejected,
                        authoritativeRevision: 1,
                        rejectionReason: .invalidConfiguration
                    )
                )
            },
            loadAuthoritative: {
                loadCalls += 1
                return ["configRevision": 1, "value": "server-side"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(saveCalls, 1)
        XCTAssertEqual(loadCalls, 1)
        XCTAssertEqual(coordinator.revision, 1)
        XCTAssertEqual(applied.count, 1)
    }

    func testNewerSnapshotSurvivesRejectedInFlightSave() async {
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var firstSaveContinuation: CheckedContinuation<Result<FullConfigSaveResponse, XPCError>, Never>?
        let authoritativeA: [String: Any] = [
            "configRevision": 1,
            "value": "A",
        ]
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    return await withCheckedContinuation { continuation in
                        firstSaveContinuation = continuation
                    }
                }
                return .success(
                    FullConfigSaveResponse(
                        status: .committed,
                        authoritativeRevision: 2
                    )
                )
            },
            loadAuthoritative: { authoritativeA },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { firstSaveContinuation != nil }
        coordinator.enqueue(snapshot(value: "B"))
        firstSaveContinuation?.resume(
            returning: .success(
                FullConfigSaveResponse(
                    status: .rejected,
                    authoritativeRevision: 1,
                    rejectionReason: .runtimeApplyFailure
                )
            )
        )
        await waitUntil { coordinator.isIdle }

        XCTAssertTrue(applied.isEmpty)
        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(requests[0]["value"] as? String, "A")
        XCTAssertEqual(requests[1]["value"] as? String, "B")
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [0, 1]
        )
        XCTAssertEqual(coordinator.revision, 2)
    }

    /// A rejected save rolls back to revision 8, another writer turns on
    /// DNSSEC at revision 9 before the App reloads, and an edit queued during
    /// the rejected save never saw that change. It must not go out on
    /// revision 9 and turn DNSSEC off again.
    func testEditQueuedDuringARejectedSaveNeverOverwritesAnotherWriter() async {
        let base: [String: Any] = [
            "configRevision": 7, "zone": "ok", "dnssecEnabled": false, "logQueriesEnabled": false,
        ]
        var persisted = base
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var firstSaveContinuation: CheckedContinuation<Result<FullConfigSaveResponse, XPCError>, Never>?
        var otherWriterLands: (() -> Void)?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    return await withCheckedContinuation { firstSaveContinuation = $0 }
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: {
                otherWriterLands?()
                otherWriterLands = nil
                return persisted
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["zone": "bad", "dnssecEnabled": false, "logQueriesEnabled": false])
        await waitUntil { firstSaveContinuation != nil }
        coordinator.enqueue(["zone": "bad", "dnssecEnabled": false, "logQueriesEnabled": true])
        persisted["configRevision"] = 8
        otherWriterLands = {
            persisted["configRevision"] = 9
            persisted["dnssecEnabled"] = true
        }
        firstSaveContinuation?.resume(
            returning: .success(
                FullConfigSaveResponse(
                    status: .rejected, authoritativeRevision: 8, rejectionReason: .invalidConfiguration)
            )
        )
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 9)
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7])
        XCTAssertEqual(applied.last?["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(outcomes, [.rejected(reason: .invalidConfiguration), .conflict])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// The same race after a definitive XPC failure, which carries no
    /// revision at all.
    func testEditQueuedDuringAFailedSaveNeverOverwritesAnotherWriter() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "zone": "ok", "dnssecEnabled": false, "logQueriesEnabled": false,
        ]
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var firstSaveContinuation: CheckedContinuation<Result<FullConfigSaveResponse, XPCError>, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    return await withCheckedContinuation { firstSaveContinuation = $0 }
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: { persisted },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["zone": "bad", "dnssecEnabled": false, "logQueriesEnabled": false])
        await waitUntil { firstSaveContinuation != nil }
        coordinator.enqueue(["zone": "bad", "dnssecEnabled": false, "logQueriesEnabled": true])
        persisted["configRevision"] = 8
        persisted["dnssecEnabled"] = true
        firstSaveContinuation?.resume(returning: .failure(.agentError("refused")))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7])
        XCTAssertEqual(applied.last?["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(outcomes, [.rejected(reason: nil), .conflict])
        XCTAssertEqual(coordinator.revision, 8)
    }

    /// An edit queued during a failed save still goes out once the reload
    /// shows only a revision the Agent consumed for state of its own.
    func testEditQueuedDuringAFailedSaveIsSentAfterAnAgentOwnedRevision() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "zone": "ok", "dnssecEnabled": false, "logQueriesEnabled": false,
        ]
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var firstSaveContinuation: CheckedContinuation<Result<FullConfigSaveResponse, XPCError>, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    return await withCheckedContinuation { firstSaveContinuation = $0 }
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: { persisted },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["zone": "bad", "dnssecEnabled": false, "logQueriesEnabled": false])
        await waitUntil { firstSaveContinuation != nil }
        coordinator.enqueue(["zone": "ok", "dnssecEnabled": false, "logQueriesEnabled": true])
        persisted["configRevision"] = 8
        firstSaveContinuation?.resume(returning: .failure(.agentError("refused")))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 8])
        XCTAssertEqual(persisted["logQueriesEnabled"] as? Bool, true)
        XCTAssertEqual(outcomes, [.rejected(reason: nil), .committed])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// An Agent that commits only on the persisted revision.
    private func casSave(
        _ request: [String: Any],
        into persisted: inout [String: Any]
    ) -> Result<FullConfigSaveResponse, XPCError> {
        let current = ConfigRevisionPolicy.revision(from: persisted)
        guard ConfigRevisionPolicy.revision(from: request) == current else {
            return .success(FullConfigSaveResponse(status: .conflict, authoritativeRevision: current))
        }
        persisted = request
        persisted["configRevision"] = current + 1
        return .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: current + 1))
    }

    func testRevisionReadWithoutAnAnswerDoesNotDisableSavesAfterAReload() async {
        var coreAnswers = false
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(status: .committed, authoritativeRevision: 3)
                )
            },
            loadAuthoritative: { ["configRevision": 2, "value": "base"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) },
            readRevision: { config in
                guard coreAnswers else { return .max }
                return ConfigRevisionPolicy.revision(from: config)
            }
        )
        coordinator.adopt(loaded: ["configRevision": 1, "value": "base"])
        coreAnswers = true

        coordinator.adopt(loaded: ["configRevision": 2, "value": "base"])
        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [2])
        XCTAssertEqual(outcomes, [.committed])
        XCTAssertEqual(coordinator.revision, 3)
    }

    func testNothingIsSentWhileTheRevisionIsUnknownAndTheNextReloadRecovers() async {
        var coreAnswers = false
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(status: .committed, authoritativeRevision: 3)
                )
            },
            loadAuthoritative: { ["configRevision": 2, "value": "base"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) },
            readRevision: { config in
                guard coreAnswers else { return .max }
                return ConfigRevisionPolicy.revision(from: config)
            }
        )
        coordinator.adopt(loaded: ["configRevision": 1, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }
        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(coordinator.revision, .max)

        coreAnswers = true
        coordinator.enqueue(snapshot(value: "B"))
        await waitUntil { coordinator.isIdle }
        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(applied.last?["value"] as? String, "base")
        XCTAssertEqual(coordinator.revision, 2)

        coordinator.enqueue(snapshot(value: "C"))
        await waitUntil { coordinator.isIdle }
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [2])
        XCTAssertEqual(requests.map { $0["value"] as? String }, ["C"])
        XCTAssertEqual(outcomes, [.committed])
    }

    /// An edit queued while the reload that recovers an unknown revision runs
    /// was made on a configuration that never saw that revision, so it is
    /// dropped and the reload shows the authoritative configuration.
    func testEditQueuedWhileAnUnknownRevisionIsRecoveredNeverOverwritesAnotherWriter() async {
        var coreAnswers = false
        var persisted: [String: Any] = [
            "configRevision": 2, "dnssecEnabled": true, "logQueriesEnabled": false,
        ]
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var editDuringReload: (() -> Void)?
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                let current = ConfigRevisionPolicy.revision(from: persisted)
                guard ConfigRevisionPolicy.revision(from: request) == current else {
                    return .success(FullConfigSaveResponse(status: .conflict, authoritativeRevision: current))
                }
                persisted = request
                persisted["configRevision"] = current + 1
                return .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: current + 1))
            },
            loadAuthoritative: {
                editDuringReload?()
                editDuringReload = nil
                coreAnswers = true
                return persisted
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) },
            readRevision: { config in
                guard coreAnswers else { return .max }
                return ConfigRevisionPolicy.revision(from: config)
            }
        )
        coordinator.adopt(loaded: [
            "configRevision": 1, "dnssecEnabled": false, "logQueriesEnabled": false,
        ])
        XCTAssertEqual(coordinator.revision, .max)

        editDuringReload = {
            coordinator.enqueue(["dnssecEnabled": false, "logQueriesEnabled": true])
        }
        coordinator.enqueue(["dnssecEnabled": false, "logQueriesEnabled": false])
        await waitUntil { coordinator.isIdle }

        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(applied.last?["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(applied.last?["logQueriesEnabled"] as? Bool, false)
        XCTAssertEqual(outcomes, [])
        XCTAssertEqual(coordinator.revision, 2)
    }

    func testCoordinatorRequestsMatchAgentCASAcrossConsecutiveMutations() async {
        var persisted: [String: Any] = [
            "configRevision": 0,
            "value": "initial",
        ]
        var expectedRevisions: [ConfigRevision] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                let expected = ConfigRevisionPolicy.revision(from: request)
                expectedRevisions.append(expected)
                // The Agent's CAS commits a save only at the persisted revision.
                guard expected == ConfigRevisionPolicy.revision(from: persisted) else {
                    return .success(FullConfigSaveResponse(status: .rejected))
                }
                persisted = request
                persisted["configRevision"] = expected + 1
                return .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { persisted },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }
        coordinator.enqueue(snapshot(value: "B"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(expectedRevisions, [0, 1])
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 2)
        XCTAssertEqual(persisted["value"] as? String, "B")
    }

    func testHungSaveTransitionsToStalledWithoutStartingSecondTransaction() async {
        var requests: [[String: Any]] = []
        var loadCalls = 0
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var applied: [[String: Any]] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return requests.count == 1
                    ? .failure(.timeout)
                    : .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: {
                loadCalls += 1
                return authoritative
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(outcomes, [.stalled])
        XCTAssertFalse(coordinator.isIdle)

        // Still unreachable: the snapshot is retained and nothing is written.
        let stalledRetry = retryContinuation
        retryContinuation = nil
        stalledRetry?.resume()
        await waitUntil { retryContinuation != nil }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(loadCalls, 1)
        XCTAssertEqual(coordinator.revision, 7)

        // The reload proves the stalled write never consumed the revision.
        authoritative = ["configRevision": 7, "value": "server-side"]
        let recoveryRetry = retryContinuation
        retryContinuation = nil
        recoveryRetry?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "A"])
        XCTAssertEqual(
            requests.map { ConfigRevisionPolicy.revision(from: $0) },
            [7, 7]
        )
        XCTAssertEqual(loadCalls, 2)
        XCTAssertEqual(outcomes, [.stalled, .recovered, .committed])
        XCTAssertEqual(coordinator.revision, 8)
        XCTAssertTrue(applied.isEmpty)
    }

    func testStalledSaveThatLandedIsAdoptedWithoutRewriting() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var applied: [[String: Any]] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return .failure(.timeout)
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }

        XCTAssertEqual(requests.count, 1)

        // The Agent committed the stalled write before the reply was lost.
        authoritative = ["configRevision": 8, "value": "A"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(outcomes, [.stalled, .recovered])
        XCTAssertEqual(coordinator.revision, 8)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["A"])
    }

    /// The stalled write never landed and another writer changed the same
    /// value meanwhile. Sending the edit on the new revision would overwrite it.
    func testStalledSaveOverAnotherWritersChangeDropsTheEdit() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var applied: [[String: Any]] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return requests.count == 1
                    ? .failure(.timeout)
                    : .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 7, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        authoritative = ["configRevision": 8, "value": "other"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(outcomes, [.stalled, .recovered, .conflict])
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["other"])
        XCTAssertEqual(coordinator.revision, 8)
    }

    /// The Agent consumed the revision for state of its own, so the edit still
    /// applies and is sent on the new revision.
    func testStalledSaveAfterAnAgentOwnedRevisionIsSentAgain() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return requests.count == 1
                    ? .failure(.timeout)
                    : .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 7, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        authoritative = ["configRevision": 8, "value": "base", "agentOwned": "refreshed"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "A"])
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 8])
        XCTAssertEqual(outcomes, [.stalled, .recovered, .committed])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// The stalled write landed, and the edit made meanwhile starts from it.
    func testNewerEditAfterALandedStalledWriteIsSentOnItsRevision() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return requests.count == 1
                    ? .failure(.timeout)
                    : .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 7, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        coordinator.enqueue(snapshot(value: "B"))
        authoritative = ["configRevision": 8, "value": "A"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "B"])
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 8])
        XCTAssertEqual(outcomes, [.stalled, .recovered, .committed])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// The stalled write landed and the Agent then consumed a revision for
    /// state of its own. The edit made meanwhile starts from the landed write,
    /// so it is sent on the current revision instead of being dropped.
    func testNewerEditAfterALandedStalledWriteAndAnAgentOwnedRevisionIsSent() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return requests.count == 1
                    ? .failure(.timeout)
                    : .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 7, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        coordinator.enqueue(snapshot(value: "B"))
        authoritative = ["configRevision": 9, "value": "A"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "B"])
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 9])
        XCTAssertEqual(outcomes, [.stalled, .recovered, .committed])
        XCTAssertEqual(coordinator.revision, 10)
    }

    /// The stalled write landed and the Agent then consumed a revision for
    /// state of its own. Nothing is pending, so the landed write is adopted
    /// without a conflict.
    func testLandedStalledWriteFollowedByAnAgentOwnedRevisionIsNotAConflict() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return .failure(.timeout)
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 7, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        authoritative = ["configRevision": 9, "value": "A"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A"])
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["A"])
        XCTAssertEqual(outcomes, [.stalled, .recovered])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// A stalled write did not land and another writer changed the same value
    /// at the next revision while the App reloaded. The edit made during the
    /// reload started from the old value, so it must not be sent on the new
    /// revision without being checked against it.
    func testEditMadeDuringAStalledWriteReloadNeverOverwritesAnotherWriter() async {
        var persisted: [String: Any] = ["configRevision": 0, "value": "base"]
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        var editDuringReload: (() -> Void)?
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                guard requests.count > 1 else { return .failure(.timeout) }
                let current = ConfigRevisionPolicy.revision(from: persisted)
                guard ConfigRevisionPolicy.revision(from: request) == current else {
                    return .success(FullConfigSaveResponse(status: .conflict, authoritativeRevision: current))
                }
                persisted = request
                persisted["configRevision"] = current + 1
                return .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: current + 1))
            },
            loadAuthoritative: {
                editDuringReload?()
                editDuringReload = nil
                return persisted
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        persisted = ["configRevision": 1, "value": "other"]
        editDuringReload = { coordinator.enqueue(self.snapshot(value: "B")) }
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(persisted["value"] as? String, "other")
        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "B"])
        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [0, 0])
        XCTAssertEqual(applied.last?["value"] as? String, "other")
        XCTAssertFalse(outcomes.contains(.committed))
        XCTAssertEqual(outcomes.last, .conflict)
        XCTAssertEqual(coordinator.revision, 1)
    }

    /// An old Agent's answer cannot prove that an unanswered write did not
    /// land, so its same-revision reload replaces the edit instead of
    /// sending it a second time.
    func testStalledWriteIsNotResentOnAnOldAgentsSameRevisionAnswer() async {
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return requests.count == 1
                    ? .failure(.timeout)
                    : .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: 1))
            },
            loadAuthoritativeConfig: {
                AuthoritativeConfig(
                    displayConfig: ["configRevision": 0, "value": "base"],
                    provenance: .legacyAgentWithoutExactMetadata
                )
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in
                await withCheckedContinuation { continuation in
                    retryContinuation = continuation
                }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(outcomes, [.stalled, .recovered, .conflict])
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["base"])
        XCTAssertEqual(coordinator.revision, 0)
    }

    /// An edit based on an old Agent's answer, whose numbers went through
    /// Foundation, cannot prove it still applies on an exact answer: the
    /// stored `2.0000000000000001` reads as `2` from the old Agent.
    func testEditBasedOnAnOldAgentsAnswerIsNotResentOnAnExactAnswer() async {
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(
                        status: requests.count == 1 ? .conflict : .committed,
                        authoritativeRevision: requests.count == 1 ? 2 : 3
                    )
                )
            },
            loadAuthoritativeConfig: {
                AuthoritativeConfig(
                    displayConfig: ["configRevision": 2, "value": 2],
                    provenance: .rustExact(canonicalDocument: Data(#"{"configRevision":2,"value":2}"#.utf8))
                )
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(
            loaded: ["configRevision": 0, "value": 2],
            provenance: .legacyAgentWithoutExactMetadata
        )

        coordinator.enqueue(["value": 3])
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(outcomes, [.conflict])
    }

    /// One edit is resent at most once, even when a retryable answer sends it
    /// back through the retry loop between two conflicts.
    func testAnEditRebasesOnlyOnceAcrossALifecycleBusyRetry() async {
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var authoritativeRevision: ConfigRevision = 1
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                let status: FullConfigSaveResponse.Status = requests.count == 2 ? .lifecycleBusy : .conflict
                if requests.count == 2 {
                    authoritativeRevision = 2
                }
                return .success(
                    FullConfigSaveResponse(
                        status: status,
                        authoritativeRevision: requests.count == 2 ? 1 : authoritativeRevision
                    )
                )
            },
            // Only Agent-owned revisions: every reload holds the edit's base.
            loadAuthoritative: { ["configRevision": authoritativeRevision, "value": "base"] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            retryDelay: { _ in },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [0, 1, 1])
        XCTAssertEqual(outcomes, [.conflict])
    }

    /// The Agent rolls back a DNSSEC change at revision 8 and the reload that
    /// would revert the App fails, so the App still shows DNSSEC on. The next
    /// edit changes only query logging: it is reconciled with the
    /// authoritative configuration first, so DNSSEC stays off.
    func testEditAfterARejectionWhoseReloadFailedNeverResendsTheRejectedValue() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "dnssecEnabled": false, "logQueriesEnabled": false,
        ]
        var reloadAvailable = false
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    persisted["configRevision"] = 8
                    return .success(
                        FullConfigSaveResponse(
                            status: .rejected, authoritativeRevision: 8, rejectionReason: .runtimeApplyFailure)
                    )
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: { reloadAvailable ? persisted : nil },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["dnssecEnabled": true, "logQueriesEnabled": false])
        await waitUntil { coordinator.isIdle }
        XCTAssertTrue(applied.isEmpty)

        reloadAvailable = true
        coordinator.enqueue(["dnssecEnabled": true, "logQueriesEnabled": true])
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 8])
        XCTAssertEqual(requests.last?["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["logQueriesEnabled"] as? Bool, true)
        XCTAssertEqual(applied.last?["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(applied.last?["logQueriesEnabled"] as? Bool, true)
        XCTAssertEqual(outcomes, [.rejected(reason: .runtimeApplyFailure), .committed])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// An edit queued while the DNSSEC change was in flight still carries it.
    /// After the rejection, only the key the edit changed goes out.
    func testEditQueuedDuringARejectedSaveDoesNotResendTheRejectedValue() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "dnssecEnabled": false, "logQueriesEnabled": false,
        ]
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var firstSaveContinuation: CheckedContinuation<Result<FullConfigSaveResponse, XPCError>, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    return await withCheckedContinuation { firstSaveContinuation = $0 }
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: { persisted },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["dnssecEnabled": true, "logQueriesEnabled": false])
        await waitUntil { firstSaveContinuation != nil }
        coordinator.enqueue(["dnssecEnabled": true, "logQueriesEnabled": true])
        persisted["configRevision"] = 8
        firstSaveContinuation?.resume(
            returning: .success(
                FullConfigSaveResponse(
                    status: .rejected, authoritativeRevision: 8, rejectionReason: .runtimeApplyFailure)
            )
        )
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 8])
        XCTAssertEqual(requests.last?["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["logQueriesEnabled"] as? Bool, true)
        XCTAssertEqual(applied.last?["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(outcomes, [.rejected(reason: .runtimeApplyFailure), .committed])
    }

    /// While no reload can reconcile the App with a refused write, the next
    /// edit is held and retried on the existing backoff, never sent.
    func testEditAfterARejectionIsNotSentWhileTheReloadKeepsFailing() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "dnssecEnabled": false, "logQueriesEnabled": false,
        ]
        var reloadAvailable = false
        var loadCalls = 0
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        var heldRetry: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    persisted["configRevision"] = 8
                    return .success(
                        FullConfigSaveResponse(
                            status: .rejected, authoritativeRevision: 8, rejectionReason: .runtimeApplyFailure)
                    )
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: {
                loadCalls += 1
                return reloadAvailable ? persisted : nil
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            retryDelay: { _ in await withCheckedContinuation { heldRetry = $0 } },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["dnssecEnabled": true, "logQueriesEnabled": false])
        await waitUntil { coordinator.isIdle }
        coordinator.enqueue(["dnssecEnabled": true, "logQueriesEnabled": true])
        await waitUntil { heldRetry != nil }

        XCTAssertEqual(loadCalls, 2)
        XCTAssertEqual(requests.count, 1)
        XCTAssertTrue(applied.isEmpty)
        XCTAssertEqual(outcomes, [.rejected(reason: .runtimeApplyFailure)])
        XCTAssertFalse(coordinator.isIdle)

        reloadAvailable = true
        heldRetry?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [7, 8])
        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["logQueriesEnabled"] as? Bool, true)
        XCTAssertEqual(outcomes, [.rejected(reason: .runtimeApplyFailure), .committed])
    }

    /// After a refused write the App could not revert, an edit to a key that
    /// another writer changed to a third value is dropped, not sent.
    func testEditAfterARejectionOverAnotherWritersChangeOfTheSameKeyIsDropped() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "dnssecEnabled": false, "dohDispatchMode": "a",
        ]
        var reloadAvailable = false
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                persisted["configRevision"] = 8
                return .success(
                    FullConfigSaveResponse(
                        status: .rejected, authoritativeRevision: 8, rejectionReason: .runtimeApplyFailure)
                )
            },
            loadAuthoritative: { reloadAvailable ? persisted : nil },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["dnssecEnabled": true, "dohDispatchMode": "a"])
        await waitUntil { coordinator.isIdle }
        persisted["configRevision"] = 9
        persisted["dohDispatchMode"] = "c"
        reloadAvailable = true
        coordinator.enqueue(["dnssecEnabled": true, "dohDispatchMode": "b"])
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(persisted["dohDispatchMode"] as? String, "c")
        XCTAssertEqual(applied.last?["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(applied.last?["dohDispatchMode"] as? String, "c")
        XCTAssertEqual(outcomes, [.rejected(reason: .runtimeApplyFailure), .conflict])
        XCTAssertEqual(coordinator.revision, 9)
    }

    /// Another writer enabled DNSSEC at revision 2. The App's logging edit
    /// conflicts, and the App cannot show the reloaded document, so it keeps
    /// showing DNSSEC off. The revision stays at 1, so the next logging edit,
    /// a full snapshot with DNSSEC off, conflicts instead of committing.
    func testConflictReloadTheAppCannotShowIsNotAdopted() async {
        var persisted: [String: Any] = [
            "configRevision": 2, "dnssecEnabled": true, "logQueriesEnabled": false,
        ]
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 1,
            saveToAgent: { request in
                requests.append(request)
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: { persisted },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in false },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: [
            "configRevision": 1, "dnssecEnabled": false, "logQueriesEnabled": false,
        ])

        coordinator.enqueue(["dnssecEnabled": false, "logQueriesEnabled": true])
        await waitUntil { coordinator.isIdle }
        XCTAssertEqual(coordinator.revision, 1)

        coordinator.enqueue(["dnssecEnabled": false, "logQueriesEnabled": true])
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.map { ConfigRevisionPolicy.revision(from: $0) }, [1, 1])
        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(persisted["logQueriesEnabled"] as? Bool, false)
        XCTAssertEqual(outcomes, [.conflict, .conflict])
        XCTAssertEqual(coordinator.revision, 1)
    }

    /// The reload after a refused write cannot be shown, so the App still
    /// shows the refused value and DNSSEC off. The next edit is not sent over
    /// the authoritative document it never showed.
    func testEditAfterARejectionWhoseReloadCannotBeShownIsNotSent() async {
        var persisted: [String: Any] = [
            "configRevision": 7, "dnssecEnabled": false, "dohDispatchMode": "a",
            "logQueriesEnabled": false,
        ]
        var requests: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                if requests.count == 1 {
                    persisted["configRevision"] = 8
                    persisted["dnssecEnabled"] = true
                    return .success(
                        FullConfigSaveResponse(
                            status: .rejected, authoritativeRevision: 8, rejectionReason: .runtimeApplyFailure)
                    )
                }
                return self.casSave(request, into: &persisted)
            },
            loadAuthoritative: { persisted },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in false },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: persisted)

        coordinator.enqueue(["dnssecEnabled": false, "dohDispatchMode": "b", "logQueriesEnabled": false])
        await waitUntil { coordinator.isIdle }
        coordinator.enqueue(["dnssecEnabled": false, "dohDispatchMode": "b", "logQueriesEnabled": true])
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(persisted["dnssecEnabled"] as? Bool, true)
        XCTAssertEqual(outcomes, [.rejected(reason: .runtimeApplyFailure), .conflict])
    }

    /// The reload that would recover an unknown revision cannot be shown, so
    /// the revision stays unknown and nothing is sent.
    func testUnknownRevisionRecoveryTheAppCannotShowKeepsTheRevisionUnknown() async {
        var requests: [[String: Any]] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: .max,
            saveToAgent: { request in
                requests.append(request)
                return .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: 3))
            },
            loadAuthoritative: { ["configRevision": 2, "dnssecEnabled": true] },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in false }
        )

        coordinator.enqueue(["dnssecEnabled": false])
        await waitUntil { coordinator.isIdle }
        XCTAssertEqual(coordinator.revision, .max)

        coordinator.enqueue(["dnssecEnabled": false])
        await waitUntil { coordinator.isIdle }

        XCTAssertTrue(requests.isEmpty)
        XCTAssertEqual(coordinator.revision, .max)
    }

    /// A stalled write over another writer's change is dropped, and a reload
    /// the App cannot show leaves the revision where it was.
    func testStalledWriteReloadTheAppCannotShowIsNotAdopted() async {
        var requests: [[String: Any]] = []
        var authoritative: [String: Any]?
        var outcomes: [FullConfigSaveOutcome] = []
        var retryContinuation: CheckedContinuation<Void, Never>?
        let coordinator = FullConfigSaveCoordinator(
            revision: 7,
            saveToAgent: { request in
                requests.append(request)
                return .failure(.timeout)
            },
            loadAuthoritative: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in false },
            retryDelay: { _ in
                await withCheckedContinuation { retryContinuation = $0 }
            },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: ["configRevision": 7, "value": "base"])

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { retryContinuation != nil }
        authoritative = ["configRevision": 8, "value": "other"]
        retryContinuation?.resume()
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(outcomes, [.stalled, .recovered, .conflict])
        XCTAssertEqual(coordinator.revision, 7)
    }

    func testPermanentRejectionReloadsAndSurfacesReason() async {
        var loadCalls = 0
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = FullConfigSaveCoordinator(
            revision: 3,
            saveToAgent: { _ in
                .success(
                    FullConfigSaveResponse(
                        status: .rejected,
                        authoritativeRevision: 3,
                        rejectionReason: .invalidConfiguration
                    )
                )
            },
            loadAuthoritative: {
                loadCalls += 1
                return ["configRevision": 3, "value": "server-side"]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )

        coordinator.enqueue(snapshot(value: "invalid-zone"))
        await waitUntil { coordinator.isIdle }

        XCTAssertEqual(loadCalls, 1)
        XCTAssertEqual(applied.map { $0["value"] as? String }, ["server-side"])
        XCTAssertEqual(outcomes, [.rejected(reason: .invalidConfiguration)])
        XCTAssertEqual(coordinator.revision, 3)

        let message = outcomes.first?.failureMessage
        XCTAssertNotNil(message)
        XCTAssertTrue(message?.contains("rejected it as invalid") == true)
    }

    func testEveryRejectionReasonProducesADistinctMessage() {
        let reasons: [FullConfigSaveResponse.RejectionReason?] = [
            .invalidConfiguration,
            .persistenceFailure,
            .runtimeApplyFailure,
            .revisionExhausted,
            nil,
        ]
        let messages = reasons.map {
            FullConfigSaveOutcome.rejected(reason: $0).failureMessage
        }

        XCTAssertEqual(Set(messages.compactMap { $0 }).count, reasons.count)
        XCTAssertNil(FullConfigSaveOutcome.committed.failureMessage)
        XCTAssertNil(FullConfigSaveOutcome.recovered.failureMessage)
        XCTAssertNotNil(FullConfigSaveOutcome.stalled.failureMessage)
        XCTAssertFalse(
            messages.contains(FullConfigSaveOutcome.conflict.failureMessage)
        )
    }

    func testWaitForCurrentSaveAttemptWaitsThroughConflictRebaseBeforeReturning() async {
        let backend = ControlledConfigSaveBackend()
        let coordinator = FullConfigSaveCoordinator(
            revision: 86,
            saveToAgent: { config in
                await backend.save(config)
            },
            loadAuthoritative: {
                ["configRevision": 88, "isEnabled": true]
            },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true }
        )
        coordinator.adopt(loaded: ["configRevision": 86, "isEnabled": true])

        coordinator.enqueue(["isEnabled": false])
        await waitUntil { backend.requests.count == 1 }

        var waitCompleted = false
        let waiter = Task { @MainActor in
            await coordinator.waitForCurrentSaveAttempt()
            waitCompleted = true
        }

        for _ in 0..<20 {
            await Task.yield()
        }
        XCTAssertFalse(waitCompleted)

        // Conflict triggers reload + rebase + a second save inside the same attempt.
        backend.resolveNext(
            .success(FullConfigSaveResponse(status: .conflict, authoritativeRevision: 88))
        )
        await waitUntil { backend.requests.count == 2 }
        XCTAssertEqual(backend.requests[1]["configRevision"] as? ConfigRevision, 88)
        XCTAssertFalse(
            waitCompleted,
            "waitForCurrentSaveAttempt must wait for the rebased save before teardown stops the resolver"
        )

        backend.resolveNext(
            .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: 89))
        )
        await waiter.value
        XCTAssertTrue(waitCompleted)
        XCTAssertEqual(coordinator.revision, 89)
        XCTAssertTrue(coordinator.isIdle)
    }

    func testWaitForCurrentSaveAttemptReturnsBeforeLifecycleBusyAndStalledBackoff() async {
        for failureResult in [
            Result<FullConfigSaveResponse, XPCError>.success(
                FullConfigSaveResponse(status: .lifecycleBusy, authoritativeRevision: 4)
            ),
            .failure(.timeout),
        ] {
            let backend = ControlledConfigSaveBackend()
            var releaseRetryDelay: CheckedContinuation<Void, Never>?
            var retryDelayEntered = false
            let coordinator = FullConfigSaveCoordinator(
                revision: 3,
                saveToAgent: { config in
                    await backend.save(config)
                },
                loadAuthoritative: {
                    ["configRevision": 3, "isEnabled": true]
                },
                saveFallback: { _, _ in nil },
                applyAuthoritative: { _ in true },
                retryDelay: { _ in
                    retryDelayEntered = true
                    await withCheckedContinuation { continuation in
                        releaseRetryDelay = continuation
                    }
                }
            )
            coordinator.adopt(loaded: ["configRevision": 3, "isEnabled": true])

            coordinator.enqueue(["isEnabled": false])
            await waitUntil { backend.requests.count == 1 }

            var waitCompleted = false
            let waiter = Task { @MainActor in
                await coordinator.waitForCurrentSaveAttempt()
                waitCompleted = true
            }

            backend.resolveNext(failureResult)
            await waitUntil { retryDelayEntered }
            await waiter.value
            XCTAssertTrue(
                waitCompleted,
                "waitForCurrentSaveAttempt must not block on retry backoff sleeps"
            )

            // Calling again while sleeping for retry returns immediately.
            await coordinator.waitForCurrentSaveAttempt()

            // Unblock the retry sleep and let the worker finish cleanly.
            releaseRetryDelay?.resume()
            await waitUntil { backend.requests.count == 2 }
            backend.resolveNext(
                .success(FullConfigSaveResponse(status: .committed, authoritativeRevision: 5))
            )
            await waitUntil { coordinator.isIdle }
        }
    }

    func testWaitForCurrentSaveAttemptWaitsForCoalescedFollowUpSave() async {
        let backend = ControlledConfigSaveBackend()
        let coordinator = makeCoordinator(backend: backend)

        coordinator.enqueue(snapshot(value: "A"))
        await waitUntil { backend.requests.count == 1 }

        // A second save arrives while the first is in flight.
        coordinator.enqueue(snapshot(value: "B"))
        var waitCompleted = false
        let waiter = Task { @MainActor in
            await coordinator.waitForCurrentSaveAttempt()
            waitCompleted = true
        }

        backend.resolveNext(.success(FullConfigSaveResponse(status: .committed)))
        await waitUntil { backend.requests.count == 2 }
        XCTAssertFalse(
            waitCompleted,
            "waiter must wait for the follow-up save that was already queued"
        )

        backend.resolveNext(.success(FullConfigSaveResponse(status: .committed)))
        await waiter.value
        XCTAssertTrue(waitCompleted)
        XCTAssertEqual(backend.requests[1]["value"] as? String, "B")
    }

    private func makeCoordinator(
        backend: ControlledConfigSaveBackend
    ) -> FullConfigSaveCoordinator {
        FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { config in
                await backend.save(config)
            },
            loadAuthoritative: { nil },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true }
        )
    }

    private func snapshot(value: String) -> [String: Any] {
        ["value": value]
    }

    /// Waits in real time, for conditions gated behind the retry backoff.
    private func waitUntilTimed(
        _ condition: @escaping @MainActor () -> Bool
    ) async {
        for _ in 0..<600 {
            if condition() {
                return
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTFail("Condition was not met")
    }

    private func waitUntil(
        _ condition: @escaping @MainActor () -> Bool
    ) async {
        for _ in 0..<1_000 {
            if condition() {
                return
            }
            await Task.yield()
        }
        XCTFail("Condition was not met")
    }
}

final class AgentStateFileFallbackPolicyTests: XCTestCase {
    func testEnabledServiceDoesNotAllowFallbackWithoutPIDState() {
        XCTAssertFalse(
            AgentStateFileFallbackPolicy.canUseFallback(
                for: AgentServiceRegistrationStatus(
                    SMAppService.Status.enabled
                )
            )
        )
    }

    func testNonExecutableServiceStatusesAllowFallback() {
        XCTAssertTrue(
            AgentStateFileFallbackPolicy.canUseFallback(
                for: AgentServiceRegistrationStatus(
                    SMAppService.Status.notRegistered
                )
            )
        )
        XCTAssertTrue(
            AgentStateFileFallbackPolicy.canUseFallback(
                for: AgentServiceRegistrationStatus(
                    SMAppService.Status.notFound
                )
            )
        )
        XCTAssertTrue(
            AgentStateFileFallbackPolicy.canUseFallback(
                for: AgentServiceRegistrationStatus(
                    SMAppService.Status.requiresApproval
                )
            )
        )
    }

    func testUnknownServiceStatusFailsClosed() {
        XCTAssertFalse(
            AgentStateFileFallbackPolicy.canUseFallback(for: .unknown)
        )
    }
}

@MainActor
private final class ControlledConfigSaveBackend {
    private(set) var requests: [[String: Any]] = []
    private(set) var maximumActiveCalls = 0
    private var activeCalls = 0
    private var continuations: [CheckedContinuation<Result<FullConfigSaveResponse, XPCError>, Never>] = []

    func save(_ config: [String: Any]) async -> Result<FullConfigSaveResponse, XPCError> {
        requests.append(config)
        activeCalls += 1
        maximumActiveCalls = max(maximumActiveCalls, activeCalls)
        let result = await withCheckedContinuation { continuation in
            continuations.append(continuation)
        }
        activeCalls -= 1
        return result
    }

    func resolveNext(_ result: Result<FullConfigSaveResponse, XPCError>) {
        continuations.removeFirst().resume(returning: result)
    }
}
