// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNS
@testable import MacDNSAgent
@testable import Shared

/// The Agent's XPC listener and the App's connection in one process: an
/// anonymous listener exports a real `MacDNSAgent` behind the interface
/// `EntryPoint` exports, and the App side sets the remote interface and
/// payload classes `XPCClient.getConnection` sets.
///
/// What differs from production: the listener runs no `CodeSignValidator`
/// and the connection sets no `setCodeSigningRequirement`, which the unsigned
/// test runner cannot satisfy, so `XPCClient` itself cannot send a message
/// here. `boundedRead` replays what `XPCClient.readAuthoritativeConfigAsync`
/// does inside its deadline instead: `readFullConfig`, the decode of the
/// reply, then `authoritativeResult`, cut off at `XPCClient.defaultTimeout`.
final class AgentXPCReplica: NSObject, NSXPCListenerDelegate {
    private let listener = NSXPCListener.anonymous()
    private let agent: MacDNSAgent
    private var connection: NSXPCConnection?

    init(agent: MacDNSAgent) {
        self.agent = agent
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        let exportedInterface = NSXPCInterface(with: MacDNSXPCProtocol.self)
        FullConfigPayloadPolicy.restrictPayloadClasses(on: exportedInterface)
        newConnection.exportedInterface = exportedInterface
        newConnection.exportedObject = agent
        newConnection.resume()
        return true
    }

    struct Read {
        let result: Result<AuthoritativeConfig, XPCError>
        let replyBytes: Int
        let elapsed: Duration
    }

    func boundedRead() async -> Read {
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        let remoteInterface = NSXPCInterface(with: MacDNSXPCProtocol.self)
        FullConfigPayloadPolicy.restrictPayloadClasses(on: remoteInterface)
        connection.remoteObjectInterface = remoteInterface
        connection.resume()
        self.connection = connection
        let deadline = XPCClient(makeConnection: { connection }).defaultTimeout
        let start = ContinuousClock.now
        let (result, bytes) = await withCheckedContinuation { continuation in
            let once = Once(continuation)
            DispatchQueue.global().asyncAfter(deadline: .now() + deadline) {
                once.resume((.failure(.timeout), 0))
            }
            let proxy =
                connection.remoteObjectProxyWithErrorHandler { _ in
                    once.resume((.failure(.agentNotResponding), 0))
                } as? MacDNSXPCProtocol
            proxy?.readFullConfig { data in
                guard let response = FullConfigReadResponse.decoded(from: data) else {
                    return once.resume((.failure(.decodingFailed("no FullConfigReadResponse")), data?.count ?? 0))
                }
                once.resume((response.authoritativeResult, data?.count ?? 0))
            }
        }
        return Read(result: result, replyBytes: bytes, elapsed: ContinuousClock.now - start)
    }

    func invalidate() {
        connection?.invalidate()
        listener.invalidate()
    }

    private final class Once: @unchecked Sendable {
        private var continuation: CheckedContinuation<(Result<AuthoritativeConfig, XPCError>, Int), Never>?
        private let lock = NSLock()

        init(_ continuation: CheckedContinuation<(Result<AuthoritativeConfig, XPCError>, Int), Never>) {
            self.continuation = continuation
        }

        func resume(_ value: (Result<AuthoritativeConfig, XPCError>, Int)) {
            lock.lock()
            let continuation = self.continuation
            self.continuation = nil
            lock.unlock()
            continuation?.resume(returning: value)
        }
    }
}

/// The two path-backed reads of `state.json` (Fatia 1C): the Agent's
/// `readFullConfig` reply (`build_full_config_read_wire_json`) and the App's
/// own read while the Agent cannot run (`load_and_validate_state_file`), and
/// the XPC contract between an App and an Agent of different versions.
@MainActor
final class FullConfigReadBoundaryTests: XCTestCase {
    private static let bomOverride =
        #"{"id":"abcdefab-cdef-abcd-efab-000000000002","domain":"host.example","value":"\#u{FEFF}txt","qtype":"TXT","enabled":true}"#

    private func stateFile(_ text: String) throws -> URL {
        try stateFile(Data(text.utf8))
    }

    private func stateFile(_ bytes: Data) throws -> URL {
        let url = try makeHermeticTempDir().appendingPathComponent("state.json")
        try bytes.write(to: url)
        return url
    }

    private func xpcRead(_ url: URL) -> FullConfigReadResponse {
        AgentFullConfigRead.response(stateFile: url)
    }

    private func fallbackRead(_ url: URL) -> StateFileFallbackRead {
        StateFileFallbackRead.read(stateFile: url, dbBasePath: "/macdns-tests/blocklists")
    }

    private func canonical(_ response: FullConfigReadResponse) throws -> String {
        let encoded = try XCTUnwrap(response.canonicalDocumentBase64)
        return String(decoding: try XCTUnwrap(Data(base64Encoded: encoded)), as: UTF8.self)
    }

    private struct NotValid: Error {}

    private func fallbackDocument(
        _ read: StateFileFallbackRead,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> StateFileFallbackRead.Document {
        guard case .valid(let document) = read else {
            XCTFail("the App fallback did not read the file as valid: \(read.outcome)", file: file, line: line)
            throw NotValid()
        }
        return document
    }

    // MARK: - Mixed versions

    /// `FullConfigReadResponse` as every App up to 2.7.2 declares it.
    private struct OldAppResponse: Codable {
        enum Status: String, Codable { case loaded, invalid, ioFailure, incompatibleSchema }
        let status: Status
        let configJSON: Data?
    }

    func testAnOldAppReadsTheReplyOfANewAgent() throws {
        let url = try stateFile(#"{"configRevision":4,"isEnabled":true}"#)
        let reply = try xpcRead(url).encoded()

        let old = try JSONDecoder().decode(OldAppResponse.self, from: reply)

        XCTAssertEqual(old.status, .loaded)
        let config = try XCTUnwrap(
            JSONSerialization.jsonObject(with: try XCTUnwrap(old.configJSON)) as? [String: Any]
        )
        XCTAssertEqual(config["isEnabled"] as? Bool, true)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: config), 4)
    }

    func testANewAppReadsAnOldAgentReplyWithoutExactMetadata() throws {
        let configJSON = try JSONSerialization.data(withJSONObject: ["configRevision": 4, "isEnabled": true])
        let reply = try JSONEncoder().encode(OldAppResponse(status: .loaded, configJSON: configJSON))

        let response = try XCTUnwrap(FullConfigReadResponse.decoded(from: reply))

        XCTAssertNil(response.extractedRevision)
        XCTAssertNil(response.canonicalDocumentBase64)
        let authoritative = try response.authoritativeResult.get()
        XCTAssertEqual(authoritative.provenance, .legacyAgentWithoutExactMetadata)
        XCTAssertEqual(authoritative.displayConfig["isEnabled"] as? Bool, true)
    }

    func testANewAgentReplyKeepsItsExactMetadataAcrossTheWire() throws {
        let url = try stateFile(#"{"configRevision":9,"future":2.0000000000000001}"#)
        let response = xpcRead(url)

        let received = try XCTUnwrap(FullConfigReadResponse.decoded(from: try response.encoded()))

        XCTAssertEqual(received, response)
        XCTAssertEqual(received.extractedRevision, 9)
        XCTAssertTrue(try canonical(received).contains(#""future":2.0000000000000001"#))
        guard case .rustExact = try received.authoritativeResult.get().provenance else {
            return XCTFail("a reply with both fields is exact")
        }
    }

    /// An answer that carries only one of the two fields is not exact.
    func testOneExactFieldAloneIsTheLegacyProvenance() throws {
        let configJSON = try JSONSerialization.data(withJSONObject: ["configRevision": 1])
        for response in [
            FullConfigReadResponse(status: .loaded, configJSON: configJSON, extractedRevision: 1),
            FullConfigReadResponse(status: .loaded, configJSON: configJSON, canonicalDocumentBase64: "e30="),
        ] {
            XCTAssertEqual(try response.authoritativeResult.get().provenance, .legacyAgentWithoutExactMetadata)
        }
    }

    // MARK: - Both boundaries

    func testBothXPCDocumentsLeaveTheBlocklistOut() throws {
        let url = try stateFile(
            #"{"configRevision":2,"blocklist":{"enabled":true,"categories":[]},"isEnabled":true}"#
        )
        let response = xpcRead(url)

        XCTAssertEqual(response.status, .loaded)
        XCTAssertNil(try XCTUnwrap(response.config)["blocklist"])
        XCTAssertFalse(String(decoding: try XCTUnwrap(response.configJSON), as: UTF8.self).contains("blocklist"))
        XCTAssertFalse(try canonical(response).contains("blocklist"))
    }

    func testAKnownKeyBeyondF64IsInvalidOnBothBoundaries() throws {
        let url = try stateFile(#"{"isEnabled":1e310}"#)

        XCTAssertEqual(xpcRead(url), FullConfigReadResponse(status: .invalid))
        guard case .invalidConfiguration = fallbackRead(url).outcome else {
            return XCTFail("the App fallback must report the file as invalid")
        }
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), #"{"isEnabled":1e310}"#)
    }

    func testATimestampBeyondF64LeavesOnlyTheDocumentTheAppShows() throws {
        let text = #"{"configRevision":3,"isEnabled":true,"timestamp":1e310}"#
        let url = try stateFile(text)

        let response = xpcRead(url)
        XCTAssertEqual(response.status, .loaded)
        XCTAssertEqual(response.extractedRevision, 3)
        XCTAssertNil(try XCTUnwrap(response.config)["timestamp"])
        XCTAssertTrue(try canonical(response).contains(#""timestamp":1e310"#))

        let document = try fallbackDocument(fallbackRead(url))
        XCTAssertNil(document.config["timestamp"])
        XCTAssertEqual(document.config["isEnabled"] as? Bool, true)
        XCTAssertTrue(String(decoding: document.canonicalDocument, as: UTF8.self).contains(#""timestamp":1e310"#))
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    func testABlocklistRefreshTimeBeyondF64ReadsAsNone() throws {
        let text = #"{"configRevision":1,"blocklist":{"enabled":true,"categories":[],"last_updated":1e310}}"#
        let url = try stateFile(text)

        let document = try fallbackDocument(fallbackRead(url))

        XCTAssertEqual(
            document.blocklistSettings,
            .valid(BlocklistSettings(enabled: true, categories: [], dbBasePath: "/macdns-tests/blocklists"))
        )
        XCTAssertNil(document.config["blocklist"])
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    /// The default five-category profile reaches `loadBlocklistSettingsFromFile`
    /// whole, with the App's `db_base_path`, inside an envelope no deeper than
    /// the ABI's four levels, and `BlocklistSettingsLoadResolution` applies it
    /// when the Agent gives no settings, as `AppViewModel.loadBlocklistSettings`
    /// does.
    func testTheDefaultBlocklistProfileRoundTripsThroughTheFallback() throws {
        let defaults = BlocklistSettings(dbBasePath: "/macdns-tests/blocklists", lastUpdated: Date(timeIntervalSinceReferenceDate: 786_000_000.25))
        let fragment = BlocklistSettingsTransactionPolicy.fragment(for: defaults)
        let state = try JSONSerialization.data(withJSONObject: ["configRevision": 1, "blocklist": fragment])
        let url = try stateFile(state)

        let meta = try JSONSerialization.data(withJSONObject: [
            "op": "load_and_validate_state_file", "state_path": url.path, "assume_locked": false,
        ])
        guard case .success(.ok(let data)) = ConfigBindings.store(meta: meta) else {
            return XCTFail("load_and_validate_state_file must answer ok")
        }
        XCTAssertLessThanOrEqual(1 + Self.containerDepth(data), 4, "the ABI envelope stays within four levels")
        XCTAssertEqual((data as? [String: Any])?["blocklist_settings_status"] as? String, "valid")

        let document = try fallbackDocument(fallbackRead(url))

        XCTAssertEqual(defaults.categories.count, 5)
        XCTAssertEqual(document.blocklistSettings, .valid(defaults))
        XCTAssertNil(document.config["blocklist"])
        guard case .valid(let fileSettings) = document.blocklistSettings else {
            return XCTFail("the fallback must hand the App the blocklist settings")
        }
        XCTAssertEqual(
            BlocklistSettingsLoadResolution.resolve(agentSettings: nil, fileSettings: { fileSettings }),
            .apply(defaults)
        )
        XCTAssertEqual(try Data(contentsOf: url), state, "a read never rewrites state.json")
    }

    private static func containerDepth(_ value: Any) -> Int {
        switch value {
        case let object as [String: Any]:
            return 1 + (object.values.map(containerDepth).max() ?? 0)
        case let array as [Any]:
            return 1 + (array.map(containerDepth).max() ?? 0)
        default:
            return 0
        }
    }

    /// `isValidJSONObject` accepts 512 open containers, `jsonObject(with:)`
    /// reads 513 when the innermost is empty.
    func testDepthFiveHundredTwelveIsRefusedOverXPCAndReadByTheFallback() throws {
        let retained = #"{"configRevision":1,"deep":"# + String(repeating: "[", count: 512)
            + String(repeating: "]", count: 512) + "}"
        let url = try stateFile(retained)

        XCTAssertEqual(xpcRead(url), FullConfigReadResponse(status: .invalid))
        let document = try fallbackDocument(fallbackRead(url))
        XCTAssertNotNil(document.config["deep"])

        let onlyInBlocklist = #"{"configRevision":1,"blocklist":{"enabled":true,"categories":[],"deep":"#
            + String(repeating: "[", count: 511) + String(repeating: "]", count: 511) + "}}"
        XCTAssertEqual(xpcRead(try stateFile(onlyInBlocklist)).status, .loaded)
    }

    func testAFileAboveSixteenMiBIsUnreadableAndUntouched() throws {
        var bytes = Data(#"{"configRevision":1,"pad":""#.utf8)
        bytes.append(Data(repeating: UInt8(ascii: "a"), count: 16 * 1024 * 1024 + 1 - bytes.count - 2))
        bytes.append(Data(#""}"#.utf8))
        XCTAssertEqual(bytes.count, 16 * 1024 * 1024 + 1)
        let url = try stateFile(bytes)

        XCTAssertEqual(xpcRead(url), FullConfigReadResponse(status: .ioFailure))
        guard case .ioFailure = fallbackRead(url).outcome else {
            return XCTFail("the App fallback must not serve a file above 16 MiB")
        }
        XCTAssertEqual(try Data(contentsOf: url), bytes)
    }

    /// CTO decision (b) of 1B: a leading U+FEFF inside a string survives the
    /// read on both boundaries and reaches the override the App shows.
    func testALeadingByteOrderMarkReachesTheApp() throws {
        let url = try stateFile(#"{"configRevision":1,"dnsOverrides":["# + Self.bomOverride + "]}")

        let response = xpcRead(url)
        let served = try XCTUnwrap(response.config)
        XCTAssertEqual((served["dnsOverrides"] as? [[String: Any]])?.first?["value"] as? String, "\u{FEFF}txt")

        let document = try fallbackDocument(fallbackRead(url))
        XCTAssertEqual(
            (document.config["dnsOverrides"] as? [[String: Any]])?.first?["value"] as? String,
            "\u{FEFF}txt"
        )

        let viewModel = AppViewModel(withoutStartupForTesting: ())
        XCTAssertEqual(
            viewModel.applyLoadedPersistedConfig(served, agentResponding: true, sourceDescription: "test"),
            .loaded
        )
        XCTAssertEqual(viewModel.dnsOverrides.map(\.value), ["\u{FEFF}txt"])
    }

    func testTheDecoderKeepsEveryOtherValueAsJSONSerializationReadsIt() throws {
        let text = #"{"b":true,"i":7,"f":7.5,"n":null,"s":"\#u{FEFF}x","a":[{"t":"\#u{FEFF}"},1]}"#
        let object = try XCTUnwrap(StateDocumentDecoder.object(from: Data(text.utf8)))
        let foundation = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])

        XCTAssertEqual(object["s"] as? String, "\u{FEFF}x")
        XCTAssertEqual(((object["a"] as? [Any])?.first as? [String: Any])?["t"] as? String, "\u{FEFF}")
        for key in ["b", "i", "f", "n"] {
            XCTAssertEqual(object[key] as? NSObject, foundation[key] as? NSObject, key)
        }
        XCTAssertEqual(CFGetTypeID(object["b"] as CFTypeRef), CFBooleanGetTypeID())
        XCTAssertNil(StateDocumentDecoder.object(from: Data("[1]".utf8)))
    }

    // MARK: - Save coordinator

    private func coordinator(
        authoritative: AuthoritativeConfig,
        saveStatus: @escaping (Int) -> Result<FullConfigSaveResponse, XPCError>,
        requests: @escaping ([String: Any]) -> Void,
        outcomes: @escaping (FullConfigSaveOutcome) -> Void
    ) -> FullConfigSaveCoordinator {
        var calls = 0
        return FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                calls += 1
                requests(request)
                return saveStatus(calls)
            },
            loadAuthoritativeConfig: { authoritative },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true },
            publishOutcome: outcomes
        )
    }

    private func waitUntilIdle(_ coordinator: FullConfigSaveCoordinator) async {
        for _ in 0..<1_000 where !coordinator.isIdle {
            await Task.yield()
        }
    }

    /// A conflict that only an Agent-owned revision caused is resent when the
    /// authoritative read is exact, never on an old Agent's answer.
    func testOnlyAnExactAuthoritativeReadRebasesAConflict() async throws {
        let config: [String: Any] = ["configRevision": 2, "value": "base"]
        let exact = AuthoritativeConfig(
            displayConfig: config,
            provenance: .rustExact(canonicalDocument: Data(#"{"configRevision":2,"value":"base"}"#.utf8))
        )
        let legacy = AuthoritativeConfig(displayConfig: config, provenance: .legacyAgentWithoutExactMetadata)
        for (authoritative, expectedRequests, expectedOutcomes) in [
            (exact, 2, [FullConfigSaveOutcome.committed]),
            (legacy, 1, [FullConfigSaveOutcome.conflict]),
        ] {
            var requests = 0
            var outcomes: [FullConfigSaveOutcome] = []
            let coordinator = coordinator(
                authoritative: authoritative,
                saveStatus: { call in
                    .success(
                        FullConfigSaveResponse(
                            status: call == 1 ? .conflict : .committed,
                            authoritativeRevision: call == 1 ? 2 : 3
                        )
                    )
                },
                requests: { _ in requests += 1 },
                outcomes: { outcomes.append($0) }
            )
            coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

            coordinator.enqueue(["value": "A"])
            await waitUntilIdle(coordinator)

            XCTAssertEqual(requests, expectedRequests, "\(authoritative.provenance)")
            XCTAssertEqual(outcomes, expectedOutcomes, "\(authoritative.provenance)")
        }
    }

    /// An unanswered write is never taken as landed from an old Agent's
    /// answer, even when it shows the value the write sent. An exact answer
    /// that shows it proves the write landed.
    func testOnlyAnExactAnswerConfirmsAnAmbiguousWrite() async throws {
        let config: [String: Any] = ["configRevision": 1, "value": "A"]
        let exact = AuthoritativeConfig(
            displayConfig: config,
            provenance: .rustExact(canonicalDocument: Data(#"{"configRevision":1,"value":"A"}"#.utf8))
        )
        let legacy = AuthoritativeConfig(displayConfig: config, provenance: .legacyAgentWithoutExactMetadata)
        for (authoritative, expectedOutcomes) in [(exact, [FullConfigSaveOutcome]()), (legacy, [.conflict])] {
            var outcomes: [FullConfigSaveOutcome] = []
            var requests = 0
            let coordinator = coordinator(
                authoritative: authoritative,
                saveStatus: { _ in .failure(.connectionInterrupted) },
                requests: { _ in requests += 1 },
                outcomes: { outcomes.append($0) }
            )
            coordinator.adopt(loaded: ["configRevision": 0, "value": "base"])

            coordinator.enqueue(["value": "A"])
            await waitUntilIdle(coordinator)

            XCTAssertEqual(requests, 1, "\(authoritative.provenance)")
            XCTAssertEqual(outcomes, expectedOutcomes, "\(authoritative.provenance)")
            XCTAssertEqual(coordinator.editBase?["value"] as? String, "A")
            XCTAssertEqual(coordinator.revision, 1)
        }
    }

    /// The exact read compares the edit base by its exact numbers:
    /// `2.0000000000000001` is not `2`, which Foundation would round it to.
    func testAnExactEditBaseKeepsNumbersFoundationWouldRound() async throws {
        let exactBase = Data(#"{"configRevision":0,"value":2.0000000000000001}"#.utf8)
        let authoritative = AuthoritativeConfig(
            displayConfig: ["configRevision": 2, "value": 2],
            provenance: .rustExact(canonicalDocument: Data(#"{"configRevision":2,"value":2}"#.utf8))
        )
        var requests = 0
        var outcomes: [FullConfigSaveOutcome] = []
        let coordinator = coordinator(
            authoritative: authoritative,
            saveStatus: { call in
                .success(FullConfigSaveResponse(status: call == 1 ? .conflict : .committed, authoritativeRevision: 2))
            },
            requests: { _ in requests += 1 },
            outcomes: { outcomes.append($0) }
        )
        coordinator.adopt(
            loaded: ["configRevision": 0, "value": 2],
            provenance: .rustExact(canonicalDocument: exactBase)
        )

        coordinator.enqueue(["value": 3])
        await waitUntilIdle(coordinator)

        XCTAssertEqual(requests, 1)
        XCTAssertEqual(outcomes, [.conflict])
    }
}
