// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The `MacDNSAgent` XPC shell answers each exported method with the reply
/// format the App decodes. Launch, restore, blocklist, captive and license
/// behavior is the engine's and is tested in `macdns-agent`,
/// `macdns-license` and `macdns-resolver`.
final class AgentXPCBoundarySmokeTests: XCTestCase {
    private static let replyBudget: TimeInterval = 15.0

    func testAgentXPCShellRoundTripsConfigRuntimeAndCaptiveEndpoints() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
        )
        let agent = MacDNSAgent(environment: env)

        // 1. Read bootstrapped full config over the XPC reply format.
        let readExp = expectation(description: "readFullConfig replied")
        var readData: Data?
        agent.readFullConfig { data in
            readData = data
            readExp.fulfill()
        }
        wait(for: [readExp], timeout: 10)
        let readResponse = try XCTUnwrap(FullConfigReadResponse.decoded(from: readData))
        XCTAssertEqual(readResponse.status, .loaded)
        let initialRevision = try XCTUnwrap(readResponse.extractedRevision)

        // 2. Commit a stopped-state config save through Rust `AgentEngine`.
        let saveExp = expectation(description: "saveFullConfig replied")
        var saveData: Data?
        agent.saveFullConfig(config: [
            "configRevision": initialRevision,
            "isEnabled": false,
            "prefetchEnabled": false,
        ]) { data in
            saveData = data
            saveExp.fulfill()
        }
        wait(for: [saveExp], timeout: 10)
        let saveResponse = try XCTUnwrap(FullConfigSaveResponse.decoded(from: saveData))
        XCTAssertEqual(saveResponse.status, .committed)
        XCTAssertEqual(saveResponse.authoritativeRevision, initialRevision + 1)

        // 3. Query runtime snapshot and captive status through Swift XPC shell.
        let runtime = try readRuntimeState(agent)
        XCTAssertFalse(runtime.servicesRunning)

        let captiveExp = expectation(description: "getCaptivePortalStatus replied")
        var captiveStatus = ""
        agent.getCaptivePortalStatus { status in
            captiveStatus = status
            captiveExp.fulfill()
        }
        wait(for: [captiveExp], timeout: 10)
        XCTAssertFalse(captiveStatus.isEmpty)

        // 4. Approval with no active portal fails closed.
        let approveExp = expectation(description: "approveCaptivePortalBypass replied")
        var approved = true
        agent.approveCaptivePortalBypass { result in
            approved = result
            approveExp.fulfill()
        }
        wait(for: [approveExp], timeout: 10)
        XCTAssertFalse(approved)

        // 5. Blocklist settings reach the App in its format, a save crosses
        // as XPC delivered it, and a document the engine refuses saves nothing.
        let bootstrapped = try readBlocklistSettings(agent)
        XCTAssertEqual(bootstrapped.dbBasePath, env.blocklistsDir.path)
        let disabled = BlocklistSettings(enabled: false, categories: [], dbBasePath: env.blocklistsDir.path)
        XCTAssertTrue(saveBlocklistSettings(agent, try JSONCoding.encoder.encode(disabled)))
        let saved = try readBlocklistSettings(agent)
        XCTAssertFalse(saved.enabled)
        XCTAssertEqual(saved.categories, [])
        XCTAssertFalse(saveBlocklistSettings(agent, Data(#"{"enabled":"yes"}"#.utf8)))
        XCTAssertEqual(try readBlocklistSettings(agent).enabled, false)
    }

    /// `saveFullConfigData` hands the App's bytes to the engine untouched, so
    /// the engine's admission sees exactly what the App wrote, including a
    /// history integer written as `30.0`, which a `[String: Any]` round trip
    /// would turn into `30`.
    func testSaveFullConfigDataHandsTheBytesToTheEngineUntouched() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let agent = MacDNSAgent(
            environment: AgentTestEnvironment.isolated(
                stateRoot: try makeHermeticTempDir(),
                resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
            )
        )
        let readExp = expectation(description: "readFullConfig replied")
        var readData: Data?
        agent.readFullConfig { data in
            readData = data
            readExp.fulfill()
        }
        wait(for: [readExp], timeout: 10)
        let revision = try XCTUnwrap(FullConfigReadResponse.decoded(from: readData)?.extractedRevision)

        let committed = try saveFullConfigData(
            agent,
            #"{"configRevision":\#(revision),"isEnabled":false,"prefetchEnabled":false}"#
        )
        XCTAssertEqual(committed.status, .committed)
        XCTAssertEqual(committed.authoritativeRevision, revision + 1)

        for rejected in [
            #"{"configRevision":\#(revision + 1),"isEnabled":false,"queryHistoryRetentionDays":30.0}"#,
            #"{"configRevision":"#,
            "",
        ] {
            let response = try saveFullConfigData(agent, rejected)
            XCTAssertEqual(response.status, .rejected, rejected)
            XCTAssertEqual(response.rejectionReason, .invalidConfiguration, rejected)
        }

        let integer = try saveFullConfigData(
            agent,
            #"{"configRevision":\#(revision + 1),"isEnabled":false,"queryHistoryRetentionDays":30}"#
        )
        XCTAssertEqual(integer.status, .committed, "only the float form is refused")
    }

    /// A `Data` argument already limits NSXPC to `NSData`, the restriction
    /// `FullConfigPayloadPolicy` sets by hand for the dictionary of
    /// `saveFullConfig(config:)`.
    func testSaveFullConfigDataAcceptsOnlyData() {
        let interface = NSXPCInterface(with: MacDNSXPCProtocol.self)
        FullConfigPayloadPolicy.restrictPayloadClasses(on: interface)

        let classes = interface.classes(
            for: #selector(MacDNSXPCProtocol.saveFullConfigData(_:withReply:)),
            argumentIndex: 0,
            ofReply: false
        )
        XCTAssertEqual(classes.map { "\($0)" }, ["NSData"])
    }

    // MARK: - Helpers

    private func saveFullConfigData(_ agent: MacDNSAgent, _ json: String) throws -> FullConfigSaveResponse {
        let box = SyncBox<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.saveFullConfigData(Data(json.utf8)) { data in
            box.set(data)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return try XCTUnwrap(FullConfigSaveResponse.decoded(from: box.get()))
    }

    private func readRuntimeState(_ agent: MacDNSAgent) throws -> AgentRuntimeStateSnapshot {
        let box = SyncBox<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.getRuntimeState { data in
            box.set(data)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return try JSONDecoder().decode(AgentRuntimeStateSnapshot.self, from: try XCTUnwrap(box.get()))
    }

    private func readBlocklistSettings(_ agent: MacDNSAgent) throws -> BlocklistSettings {
        let box = SyncBox<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.getBlocklistSettings { data in
            box.set(data)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return try JSONCoding.decoder.decode(BlocklistSettings.self, from: try XCTUnwrap(box.get()))
    }

    private func saveBlocklistSettings(_ agent: MacDNSAgent, _ settingsData: Data) -> Bool {
        let box = SyncBox<Bool?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: settingsData) { saved in
            box.set(saved)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return box.get() ?? false
    }
}

private final class SyncBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ initial: T) {
        self.value = initial
    }

    func get() -> T {
        lock.withLock { value }
    }

    func set(_ newValue: T) {
        lock.withLock { value = newValue }
    }
}
