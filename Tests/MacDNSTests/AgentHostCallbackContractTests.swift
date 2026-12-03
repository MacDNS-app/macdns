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
    ]

    private let monitor = StubAgentNetworkAndWakeMonitor()
    private let proxyControl = StubAgentProxyControlClient()
    private let notifier = RecordingAgentReadinessNotifier()
    private let platform = PlatformBox()

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    func testEveryRequestIsAnsweredWithTheFixtureReplyShape() throws {
        let fixture = try Self.loadFixture()
        XCTAssertEqual(Set(fixture.cases.map(\.op)).count, 14, "the contract has 14 host ops")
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

    // MARK: - Stubs

    /// Sets the macOS stubs so the request of `testCase` has its fixture reply.
    private func configureStubs(toAnswer testCase: Fixture.Case) {
        let reply = testCase.reply
        switch testCase.op {
        case "is_network_connected":
            monitor.setConnected(reply["connected"] as? Bool ?? false)
        case "current_network_identity":
            monitor.setNetworkIdentity(reply["identity"] as? String)
        case "dhcp_dns_servers":
            monitor.setDHCPDNSServers(reply["servers"] as? [String] ?? [])
        case "current_ephemeral_routes":
            let routes = reply["routes"] as? [[String: Any]] ?? []
            platform.set(
                routes: EphemeralSearchDomainRoutes(
                    searchDomains: routes.compactMap { $0["domain"] as? String },
                    resolvers: routes.first?["servers"] as? [String] ?? []
                )
            )
        case "current_network_profile":
            let interface = reply["primary_interface"] as? String ?? ""
            let index = (reply["interface_index"] as? NSNumber)?.uint32Value ?? 0
            let hasIPv4 = reply["has_ipv4"] as? Bool ?? false
            let hasIPv6 = reply["has_ipv6"] as? Bool ?? false
            platform.set(
                profile: NetworkProfileSnapshot(
                    globalIPv4: hasIPv4 ? ["Router": "192.168.1.1", "PrimaryInterface": interface] : nil,
                    globalIPv6: hasIPv6 ? ["Router": "fe80::1", "PrimaryInterface": interface] : nil,
                    serviceDNS: ["ServerAddresses": reply["dns_servers"] as? [String] ?? []],
                    interfaceIndex: { _ in index }
                )
            )
        case "proxy_control_state_report":
            proxyControl.setPersistentOutageActive(reply["unreachable"] as? Bool ?? false)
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

    private func makeAgent(stateRoot: URL) throws -> MacDNSAgent {
        let platform = self.platform
        return MacDNSAgent(
            environment: AgentTestEnvironment.isolated(
                stateRoot: stateRoot,
                resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort(),
                proxyControlClient: proxyControl,
                networkProfileProvider: { platform.profile },
                readinessNotifier: notifier,
                ephemeralRoutesProvider: { platform.routes },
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

/// The profile and routes the environment's providers answer.
private final class PlatformBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _profile = NetworkProfileSnapshot.disconnected
    private var _routes = EphemeralSearchDomainRoutes.empty

    var profile: NetworkProfileSnapshot { lock.withLock { _profile } }
    var routes: EphemeralSearchDomainRoutes { lock.withLock { _routes } }

    func set(profile: NetworkProfileSnapshot) {
        lock.withLock { _profile = profile }
    }

    func set(routes: EphemeralSearchDomainRoutes) {
        lock.withLock { _routes = routes }
    }
}
