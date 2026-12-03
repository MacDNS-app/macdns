// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNSAgent
@testable import Shared

/// Swift side of the host callback contract
/// (`Tests/Fixtures/agent-abi/agent-host-callback.json`): `handleHostRequest`
/// answers each request of the fixture with exactly its reply shape, and maps
/// every Darwin notification kind the engine sends. Rust proves the requests
/// it sends and how it parses each reply (`agent_ffi.rs`).
final class AgentHostCallbackContractTests: XCTestCase {
    private struct Fixture {
        struct Case {
            let op: String
            let request: [String: Any]
            let reply: [String: Any]
        }

        let cases: [Case]
        let darwinNotificationKinds: [String]
    }

    /// The Darwin notification each engine kind must post.
    private static let darwinNotifications: [String: CFString] = [
        "proxy_enable": DarwinNotifications.proxyEnable,
        "proxy_disable": DarwinNotifications.proxyDisable,
        "bypass_enable": DarwinNotifications.bypassEnable,
        "bypass_disable": DarwinNotifications.bypassDisable,
        "captive_portal_detected": DarwinNotifications.captivePortalDetected,
        "captive_portal_resolved": DarwinNotifications.captivePortalResolved,
        "license_status_changed": DarwinNotifications.licenseStatusChanged,
        "update_available": DarwinNotifications.updateAvailable,
        "proxy_control_outage_changed": DarwinNotifications.proxyControlOutageChanged,
    ]

    private let monitor = StubAgentNetworkAndWakeMonitor()
    private let proxyControl = StubAgentProxyControlClient()
    private let notifier = RecordingAgentReadinessNotifier()

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    func testEveryRequestIsAnsweredWithTheFixtureReplyShape() throws {
        let fixture = try Self.loadFixture()
        XCTAssertEqual(Set(fixture.cases.map(\.op)).count, 10, "the contract has 10 host ops")
        let agent = try makeAgent(stateRoot: makeHermeticTempDir())
        let failingAgent = try makeAgentThatCannotCreateItsDirectories()

        for (index, testCase) in fixture.cases.enumerated() {
            let label = "case \(index) \(testCase.op)"
            let failsToCreateDirectories = testCase.op == "ensure_directories_exist" && testCase.reply["ok"] as? Bool == false
            configureStubs(toAnswer: testCase)
            let callsBefore = platformCalls(for: testCase.op)

            let replyData = (failsToCreateDirectories ? failingAgent : agent)
                .handleHostRequest(try JSONSerialization.data(withJSONObject: testCase.request))

            if let callsBefore {
                XCTAssertEqual(platformCalls(for: testCase.op), callsBefore + 1, "\(label): the platform was not called")
            }
            if testCase.op == "copy_network_values" {
                XCTAssertEqual(
                    monitor.lastCopiedKeys,
                    testCase.request["keys"] as? [String],
                    "\(label): the store was not asked for the requested keys"
                )
            }

            let reply = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: replyData) as? [String: Any],
                "\(label): the reply is not a JSON object"
            )
            // The reason a directory cannot be created comes from macOS, so
            // only its type is part of the contract.
            let opaqueStrings: Set<String> = failsToCreateDirectories ? ["error"] : []
            assertSameJSON(reply, testCase.reply, path: label, opaqueStrings: opaqueStrings)
        }
    }

    func testEveryDarwinNotificationKindPostsItsNotification() throws {
        let fixture = try Self.loadFixture()
        XCTAssertEqual(Set(fixture.darwinNotificationKinds), Set(Self.darwinNotifications.keys))
        let agent = try makeAgent(stateRoot: makeHermeticTempDir())

        for kind in fixture.darwinNotificationKinds {
            notifier.reset()
            let reply = agent.handleHostRequest(try Self.request(["op": "post_darwin_notification", "kind": kind]))

            XCTAssertEqual(try JSONSerialization.jsonObject(with: reply) as? NSDictionary, [:], kind)
            XCTAssertEqual(notifier.postedNames, [Self.darwinNotifications[kind].map { $0 as String } ?? "?"], kind)
        }
    }

    func testAnUnknownKindOrOpPostsNothingAndAnswersAnEmptyObject() throws {
        let agent = try makeAgent(stateRoot: makeHermeticTempDir())
        notifier.reset()

        for request in [
            ["op": "post_darwin_notification", "kind": "proxy_restart"],
            ["op": "license_cached_service_allowed"],
            ["op": "captive_get_status"],
            ["op": "on_network_ready", "reason": "direct-doh-healthy"],
        ] {
            let reply = agent.handleHostRequest(try Self.request(request))
            XCTAssertEqual(try JSONSerialization.jsonObject(with: reply) as? NSDictionary, [:], "\(request)")
        }
        XCTAssertEqual(notifier.postedNames, [])
    }

    /// configd values JSON cannot carry are left out of the copy instead of
    /// failing the whole reply. Rust reads none of them.
    func testCopyNetworkValuesLeavesOutWhatJSONCannotCarry() throws {
        let agent = try makeAgent(stateRoot: makeHermeticTempDir())
        let key = "State:/Network/Global/IPv4"
        monitor.setNetworkValues([
            key: [
                "PrimaryInterface": "en0",
                "LeaseStartTime": Date(timeIntervalSinceReferenceDate: 0),
                "Nested": ["Addresses": ["10.0.0.2"], "Expires": Date(timeIntervalSinceReferenceDate: 0)],
            ]
        ])

        let reply = agent.handleHostRequest(try Self.request(["op": "copy_network_values", "keys": [key]]))

        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: reply) as? [String: Any])
        assertSameJSON(
            object,
            ["values": [key: ["PrimaryInterface": "en0", "Nested": ["Addresses": ["10.0.0.2"]]]]],
            path: "copy_network_values"
        )
    }

    /// A request without its keys reads nothing and answers an empty store,
    /// which Rust reads as disconnected.
    func testCopyNetworkValuesWithoutKeysAnswersAnEmptyStore() throws {
        let agent = try makeAgent(stateRoot: makeHermeticTempDir())
        monitor.setNetworkValues(["State:/Network/Global/IPv4": ["PrimaryInterface": "en0"]])

        for request: [String: Any] in [
            ["op": "copy_network_values"],
            ["op": "copy_network_values", "keys": "State:/Network/Global/IPv4"],
            ["op": "copy_network_values", "keys": [1]],
        ] {
            let reply = agent.handleHostRequest(try Self.request(request))
            XCTAssertEqual(
                try JSONSerialization.jsonObject(with: reply) as? NSDictionary,
                ["values": [:]] as NSDictionary,
                "\(request)"
            )
        }
        XCTAssertNil(monitor.lastCopiedKeys)
    }

    // MARK: - Stubs

    /// Sets the macOS stubs so the request of `testCase` has its fixture reply.
    private func configureStubs(toAnswer testCase: Fixture.Case) {
        let reply = testCase.reply
        switch testCase.op {
        case "copy_network_values":
            let values = reply["values"] as? [String: Any] ?? [:]
            monitor.setNetworkValues(values.mapValues(Self.configdValue))
        case "proxy_control_state_report":
            proxyControl.setProviderReport(
                (reply["interception_state"] as? String).map {
                    ProxyControlStateReport(
                        state: $0,
                        reason: reply["interception_reason"] as? String,
                        providerVersion: reply["provider_version"] as? String
                    )
                }
            )
        default:
            break
        }
    }

    /// How often the macOS stub behind a command-only `op` was called.
    private func platformCalls(for op: String) -> Int? {
        switch op {
        case "start_network_monitor": return monitor.networkStartCount
        case "stop_network_monitor": return monitor.networkStopCount
        case "start_wake_monitor": return monitor.wakeStartCount
        case "stop_wake_monitor": return monitor.wakeStopCount
        case "proxy_control_ensure_session": return proxyControl.ensureSessionInstalledCount
        case "proxy_control_disconnect": return proxyControl.disconnectCount
        default: return nil
        }
    }

    /// The value configd holds for a fixture value: `{"$data": base64}` is
    /// the wire form of `CFData`.
    private static func configdValue(_ value: Any) -> Any {
        switch value {
        case let object as [String: Any]:
            if object.count == 1, let base64 = object["$data"] as? String, let data = Data(base64Encoded: base64) {
                return data
            }
            return object.mapValues(configdValue)
        case let array as [Any]:
            return array.map(configdValue)
        default:
            return value
        }
    }

    private func makeAgent(stateRoot: URL) throws -> MacDNSAgent {
        MacDNSAgent(
            environment: AgentTestEnvironment.isolated(
                stateRoot: stateRoot,
                resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort(),
                proxyControlClient: proxyControl,
                readinessNotifier: notifier,
                networkAndWakeMonitor: monitor
            )
        )
    }

    /// An Agent whose support directory would sit under a regular file.
    private func makeAgentThatCannotCreateItsDirectories() throws -> MacDNSAgent {
        let blocker = try makeHermeticTempDir().appendingPathComponent("not-a-directory")
        try Data().write(to: blocker)
        return try makeAgent(stateRoot: blocker.appendingPathComponent("MacDNS", isDirectory: true))
    }

    // MARK: - Fixture

    private static func loadFixture() throws -> Fixture {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            root.deleteLastPathComponent()
        }
        let url = root.appendingPathComponent("Tests/Fixtures/agent-abi/agent-host-callback.json")
        let object = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        )
        let cases = try XCTUnwrap(object["cases"] as? [[String: Any]]).map { entry in
            Fixture.Case(
                op: try XCTUnwrap(entry["op"] as? String),
                request: try XCTUnwrap(entry["request"] as? [String: Any]),
                reply: try XCTUnwrap(entry["reply"] as? [String: Any])
            )
        }
        return Fixture(
            cases: cases,
            darwinNotificationKinds: try XCTUnwrap(object["darwin_notification_kinds"] as? [String])
        )
    }

    private static func request(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object)
    }

    // MARK: - JSON comparison

    /// `actual` has the keys, JSON types and values of `expected`. A JSON
    /// boolean never matches a number. Keys in `opaqueStrings` need only be
    /// strings.
    private func assertSameJSON(
        _ actual: Any,
        _ expected: Any,
        path: String,
        opaqueStrings: Set<String> = [],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        switch expected {
        case is NSNull:
            XCTAssertTrue(actual is NSNull, "\(path): expected null, got \(actual)", file: file, line: line)
        case let expectedNumber as NSNumber:
            guard let actualNumber = actual as? NSNumber else {
                return XCTFail("\(path): expected \(expectedNumber), got \(actual)", file: file, line: line)
            }
            XCTAssertEqual(
                Self.isBoolean(actualNumber),
                Self.isBoolean(expectedNumber),
                "\(path): boolean and number differ",
                file: file,
                line: line
            )
            XCTAssertEqual(actualNumber, expectedNumber, path, file: file, line: line)
        case let expectedString as String:
            guard let actualString = actual as? String else {
                return XCTFail("\(path): expected a string, got \(actual)", file: file, line: line)
            }
            if let key = path.split(separator: ".").last.map(String.init), opaqueStrings.contains(key) {
                XCTAssertFalse(actualString.isEmpty, path, file: file, line: line)
            } else {
                XCTAssertEqual(actualString, expectedString, path, file: file, line: line)
            }
        case let expectedArray as [Any]:
            guard let actualArray = actual as? [Any], actualArray.count == expectedArray.count else {
                return XCTFail("\(path): expected \(expectedArray), got \(actual)", file: file, line: line)
            }
            for (index, element) in expectedArray.enumerated() {
                assertSameJSON(
                    actualArray[index], element, path: "\(path)[\(index)]",
                    opaqueStrings: opaqueStrings, file: file, line: line
                )
            }
        case let expectedObject as [String: Any]:
            guard let actualObject = actual as? [String: Any] else {
                return XCTFail("\(path): expected an object, got \(actual)", file: file, line: line)
            }
            XCTAssertEqual(Set(actualObject.keys), Set(expectedObject.keys), "\(path): keys", file: file, line: line)
            for (key, value) in expectedObject {
                guard let actualValue = actualObject[key] else { continue }
                assertSameJSON(
                    actualValue, value, path: "\(path).\(key)",
                    opaqueStrings: opaqueStrings, file: file, line: line
                )
            }
        default:
            XCTFail("\(path): the fixture holds a value JSON cannot: \(expected)", file: file, line: line)
        }
    }

    private static func isBoolean(_ number: NSNumber) -> Bool {
        CFGetTypeID(number) == CFBooleanGetTypeID()
    }
}
