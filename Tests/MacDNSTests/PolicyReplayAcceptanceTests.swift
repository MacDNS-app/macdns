// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// End-to-end evidence for the policy replay invariant: the Agent replays
/// `state.json` on every start and save as one snapshot built by
/// `policy_build_runtime_snapshot`, the resolver publishes it atomically, and
/// a snapshot the resolver rejects leaves the previous policy answering.
///
/// Every answer is read over UDP from a real resolver listener started by an
/// isolated Agent. Owners and targets use the approved UTS-46 spellings
/// (`domain-name-conformance.json`), so the answers also pin their canonical
/// forms. `.example` is a built-in local zone, so a name no override or forward
/// zone claims answers NXDOMAIN locally instead of reaching an upstream.
final class PolicyReplayAcceptanceTests: XCTestCase {
    private enum Answer: Equatable, CustomStringConvertible {
        case a(String)
        case cname(String)

        var description: String {
            switch self {
            case .a(let address): return "A \(address)"
            case .cname(let target): return "CNAME \(target)"
            }
        }
    }

    private struct Reply: Equatable {
        let rcode: UInt8
        let answers: [Answer]
    }

    private static let noError: UInt8 = 0
    private static let nxDomain: UInt8 = 3

    private static let fullwidthA = "\u{FF21}.example"
    private static let kelvinK = "\u{212A}.example"
    private static let accentedHebrewTLD = "\u{00E9}.xn--4db"

    /// Answers of the loopback authority behind the forward zones, per zone.
    private static let forwardedAnswers: [String: [UInt8]] = [
        "fwd.example": [10, 53, 0, 1],
        "fwd2.example": [10, 53, 0, 2],
        "fwd3.example": [10, 53, 0, 3],
    ]

    func testPolicyReplayAcrossStartSaveRestartAndRejectedSnapshot() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let authority: LoopbackForwardZoneAuthority
        do {
            authority = try LoopbackForwardZoneAuthority(answers: Self.forwardedAnswers)
        } catch {
            dohServer.stop()
            blocklistServer.stop()
            TestResolverHooks.resetAll()
            throw error
        }
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            authority.stop()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)

        // 1. state.json exists before the Agent does, as on an upgrade or a
        // reboot. The bootstrap keeps it and the first start replays it.
        let initialPolicy = Self.policy(
            overrides: [
                Self.override(1, Self.fullwidthA, "A", "10.1.0.1"),
                Self.override(2, Self.kelvinK, "A", "10.1.0.2"),
                Self.override(3, Self.accentedHebrewTLD, "A", "10.1.0.3"),
                Self.override(4, "alias.example", "CNAME", Self.kelvinK),
                Self.override(5, "off.example", "A", "10.1.0.9", enabled: false),
            ],
            zones: [Self.zone(1, "Fwd.Example")]
        )
        try writeInitialState(initialPolicy, to: env.stateFile)
        let agent = MacDNSAgent(environment: env)

        try startResolver(agent)
        assertReplies(
            [
                "a.example": Reply(rcode: Self.noError, answers: [.a("10.1.0.1")]),
                "k.example": Reply(rcode: Self.noError, answers: [.a("10.1.0.2")]),
                "xn--9ca.xn--4db": Reply(rcode: Self.noError, answers: [.a("10.1.0.3")]),
                "alias.example": Reply(rcode: Self.noError, answers: [.cname("k.example"), .a("10.1.0.2")]),
                // A disabled entry never reaches the snapshot.
                "off.example": Reply(rcode: Self.nxDomain, answers: []),
                "start.fwd.example": Reply(rcode: Self.noError, answers: [.a("10.53.0.1")]),
            ],
            port: port,
            phase: "start from state.json"
        )
        XCTAssertTrue(authority.queriedNames().contains("start.fwd.example"))

        // 2. A save through the Agent replays the new policy into the running
        // resolver, and a restart replays it again from state.json.
        let savedPolicy = Self.policy(
            overrides: [
                Self.override(1, Self.fullwidthA, "A", "10.1.1.1"),
                Self.override(2, Self.kelvinK, "A", "10.1.0.2"),
                Self.override(3, Self.accentedHebrewTLD, "A", "10.1.1.3"),
                Self.override(4, "alias.example", "CNAME", Self.fullwidthA),
                Self.override(5, "off.example", "A", "10.1.0.9", enabled: false),
            ],
            zones: [Self.zone(2, "Fwd2.Example")]
        )
        let saved = try save(savedPolicy, through: agent, stateFile: env.stateFile)
        XCTAssertEqual(saved.status, .committed, "a valid policy must commit: \(saved)")
        XCTAssertNil(saved.rejectionReason)

        func assertSavedPolicyAnswers(fresh label: String, phase: String) {
            assertReplies(
                [
                    "a.example": Reply(rcode: Self.noError, answers: [.a("10.1.1.1")]),
                    "k.example": Reply(rcode: Self.noError, answers: [.a("10.1.0.2")]),
                    "xn--9ca.xn--4db": Reply(rcode: Self.noError, answers: [.a("10.1.1.3")]),
                    "alias.example": Reply(rcode: Self.noError, answers: [.cname("a.example"), .a("10.1.1.1")]),
                    "off.example": Reply(rcode: Self.nxDomain, answers: []),
                    "\(label).fwd2.example": Reply(rcode: Self.noError, answers: [.a("10.53.0.2")]),
                    // The replaced zone no longer routes.
                    "\(label).fwd.example": Reply(rcode: Self.nxDomain, answers: []),
                    // A zone only the rejected save below carries never routes.
                    "\(label).fwd3.example": Reply(rcode: Self.nxDomain, answers: []),
                ],
                port: port,
                phase: phase
            )
            let seen = authority.queriedNames()
            XCTAssertTrue(seen.contains("\(label).fwd2.example"), "\(phase): \(seen)")
            XCTAssertFalse(seen.contains("\(label).fwd.example"), "\(phase): \(seen)")
            XCTAssertFalse(seen.contains("\(label).fwd3.example"), "\(phase): \(seen)")
        }

        assertSavedPolicyAnswers(fresh: "saved", phase: "after save")
        try restartResolver(agent)
        assertSavedPolicyAnswers(fresh: "restarted", phase: "after restart")

        // 3. A policy that passes offline validation but that the resolver
        // refuses at apply time: hickory cannot parse the CAA value (decision
        // 5(b)). The valid changes come first, so a per-entry or best-effort
        // apply would leave them answering.
        let rejectedPolicy = Self.policy(
            overrides: [
                Self.override(1, Self.fullwidthA, "A", "10.1.2.1"),
                Self.override(2, Self.kelvinK, "A", "10.1.2.2"),
                Self.override(3, Self.accentedHebrewTLD, "A", "10.1.2.3"),
                Self.override(4, "alias.example", "CNAME", Self.kelvinK),
                Self.override(5, "off.example", "A", "10.1.2.9"),
                Self.override(6, "caa.example", "CAA", "bogus"),
            ],
            zones: [Self.zone(2, "Fwd2.Example"), Self.zone(3, "Fwd3.Example")]
        )
        XCTAssertNil(
            MacDNSAgent.fullConfigAdmissionRejection(for: rejectedPolicy),
            "the CAA value must pass offline admission and fail only when the resolver applies it"
        )

        // The replay the Agent runs on start and save, against the live
        // resolver. A save's rollback republishes the previous policy, so only
        // a replay without one shows whether the rejected snapshot left the
        // published policy untouched.
        var resolverVerdicts: [PolicySnapshotApplyResult] = []
        XCTAssertFalse(
            MacDNSAgent.replayPolicy(rejectedPolicy) { snapshot in
                let verdict = ResolverModule.shared.applyPolicySnapshot(snapshot)
                resolverVerdicts.append(verdict)
                return verdict
            }
        )
        XCTAssertEqual(resolverVerdicts.count, 1, "the policy reaches the resolver as one snapshot")
        let resolverRejection = try XCTUnwrap(
            resolverVerdicts.first?.rejection,
            "the snapshot must pass the core and be refused by the resolver"
        )
        XCTAssertTrue(resolverRejection.contains("caa.example"), resolverRejection)
        assertSavedPolicyAnswers(fresh: "replayed", phase: "after rejected replay")

        let rejected = try save(rejectedPolicy, through: agent, stateFile: env.stateFile)
        XCTAssertEqual(rejected.status, .rejected)
        XCTAssertEqual(rejected.rejectionReason, .runtimeApplyFailure)
        let persisted = try readState(env.stateFile)
        XCTAssertEqual(rejected.authoritativeRevision, ConfigRevisionPolicy.revision(from: persisted))
        XCTAssertEqual(
            Self.policyFields(of: persisted),
            Self.policyFields(of: savedPolicy),
            "the rejected save must roll state.json back to the committed policy"
        )

        assertSavedPolicyAnswers(fresh: "rejected", phase: "after rejected save")
        try restartResolver(agent)
        assertSavedPolicyAnswers(fresh: "rejected-restarted", phase: "restart after rejected save")

        let stopped = expectation(description: "final stop")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            stopped.fulfill()
        }
        wait(for: [stopped], timeout: 10)
    }

    // MARK: - Policy documents

    private static func override(
        _ index: Int,
        _ domain: String,
        _ qtype: String,
        _ value: String,
        enabled: Bool = true
    ) -> [String: Any] {
        [
            "id": String(format: "0F1B0000-0000-4000-8000-%012ld", index),
            "domain": domain,
            "qtype": qtype,
            "value": value,
            "enabled": enabled,
        ]
    }

    private static func zone(_ index: Int, _ domain: String) -> [String: Any] {
        [
            "id": String(format: "0F1B0000-0000-4000-9000-%012ld", index),
            "domain": domain,
            "forwardIP": "127.0.0.1",
            "enabled": true,
        ]
    }

    private static func policy(overrides: [[String: Any]], zones: [[String: Any]]) -> [String: Any] {
        ["dnsOverrides": overrides, "customZones": zones]
    }

    /// The policy collections in a comparable form.
    private static func policyFields(of config: [String: Any]) -> NSDictionary {
        [
            "dnsOverrides": config["dnsOverrides"] ?? NSNull(),
            "customZones": config["customZones"] ?? NSNull(),
        ] as NSDictionary
    }

    // MARK: - Agent driving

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
        let data = try Data(contentsOf: stateFile)
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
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

    private func startResolver(_ agent: MacDNSAgent) throws {
        var ok = false
        let started = expectation(description: "agent started")
        agent.startResolver {
            ok = $0
            started.fulfill()
        }
        wait(for: [started], timeout: 15)
        guard ok else {
            XCTFail("the Agent must start and replay the persisted policy")
            throw NSError(domain: "PolicyReplayAcceptanceTests", code: 1)
        }
    }

    private func restartResolver(_ agent: MacDNSAgent) throws {
        var ok = false
        let stopped = expectation(description: "agent stopped")
        agent.stopResolverForce(force: false) {
            ok = $0
            stopped.fulfill()
        }
        wait(for: [stopped], timeout: 15)
        XCTAssertTrue(ok, "the Agent must stop before the restart")
        try startResolver(agent)
    }

    private func requireDebugDylib() throws -> String {
        if let path = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"],
            FileManager.default.fileExists(atPath: path)
        {
            return path
        }
        let fallback = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("rust-resolver/target/debug/libmacdns_resolver.dylib").path
        guard FileManager.default.fileExists(atPath: fallback) else {
            XCTFail("Debug libmacdns_resolver.dylib not found; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH")
            throw NSError(domain: "PolicyReplayAcceptanceTests", code: 2)
        }
        return fallback
    }

    // MARK: - DNS answers

    private func assertReplies(
        _ expected: [String: Reply],
        port: UInt16,
        phase: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        for name in expected.keys.sorted() {
            guard let packet = LoopbackDNSQueryClient.sendUDPAQuery(domain: name, port: port) else {
                XCTFail("\(phase): no UDP answer for \(name)", file: file, line: line)
                continue
            }
            XCTAssertEqual(
                Self.reply(from: packet),
                expected[name],
                "\(phase): \(name)",
                file: file,
                line: line
            )
        }
    }

    /// RCODE and the A and CNAME records of the answer section, in order.
    /// `nil` when the packet is truncated or malformed.
    private static func reply(from packet: [UInt8]) -> Reply? {
        guard packet.count >= 12 else { return nil }
        let questions = Int(packet[4]) << 8 | Int(packet[5])
        let answerCount = Int(packet[6]) << 8 | Int(packet[7])
        var offset = 12
        for _ in 0..<questions {
            guard readName(packet, at: &offset) != nil, offset + 4 <= packet.count else { return nil }
            offset += 4
        }
        var answers: [Answer] = []
        for _ in 0..<answerCount {
            guard readName(packet, at: &offset) != nil, offset + 10 <= packet.count else { return nil }
            let type = Int(packet[offset]) << 8 | Int(packet[offset + 1])
            let length = Int(packet[offset + 8]) << 8 | Int(packet[offset + 9])
            offset += 10
            guard offset + length <= packet.count else { return nil }
            switch type {
            case 1 where length == 4:
                answers.append(.a(packet[offset..<offset + 4].map(String.init).joined(separator: ".")))
            case 5:
                var target = offset
                guard let name = readName(packet, at: &target) else { return nil }
                answers.append(.cname(name))
            default:
                break
            }
            offset += length
        }
        return Reply(rcode: packet[3] & 0x0F, answers: answers)
    }

    /// Reads a possibly compressed name, lowercased and without the root dot,
    /// and moves `offset` past it.
    private static func readName(_ packet: [UInt8], at offset: inout Int) -> String? {
        var labels: [String] = []
        var cursor = offset
        var jumped = false
        for _ in 0..<128 {
            guard cursor < packet.count else { return nil }
            let length = Int(packet[cursor])
            if length == 0 {
                if !jumped { offset = cursor + 1 }
                return labels.joined(separator: ".").lowercased()
            }
            if length & 0xC0 == 0xC0 {
                guard cursor + 1 < packet.count else { return nil }
                if !jumped { offset = cursor + 2 }
                jumped = true
                cursor = (length & 0x3F) << 8 | Int(packet[cursor + 1])
                continue
            }
            guard cursor + 1 + length <= packet.count else { return nil }
            labels.append(String(decoding: packet[(cursor + 1)..<(cursor + 1 + length)], as: UTF8.self))
            cursor += 1 + length
        }
        return nil
    }
}

/// The authoritative server behind the test's forward zones: answers an A
/// query for any name under a configured zone with that zone's address,
/// REFUSED for names outside every zone.
///
/// Forward zones always reach port 53, and macOS lets an unprivileged process
/// bind port 53 only on the wildcard address. The socket is pinned to `lo0`
/// with `IP_BOUND_IF`, so it never receives traffic from another interface.
final class LoopbackForwardZoneAuthority: @unchecked Sendable {
    private let fd: Int32
    private let answers: [String: [UInt8]]
    private let lock = NSLock()
    private var names: [String] = []
    private var stopping = false
    private let finished = DispatchSemaphore(value: 0)

    init(answers: [String: [UInt8]]) throws {
        self.answers = answers
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw Self.failure("socket") }

        var loopbackIndex = if_nametoindex("lo0")
        guard loopbackIndex != 0,
            setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &loopbackIndex, socklen_t(MemoryLayout<UInt32>.size)) == 0
        else {
            let error = Self.failure("IP_BOUND_IF lo0")
            Darwin.close(fd)
            throw error
        }
        var timeout = timeval(tv_sec: 0, tv_usec: 100_000)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
        address.sin_port = UInt16(53).bigEndian
        address.sin_addr.s_addr = INADDR_ANY
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let error = Self.failure("bind UDP *:53 (another DNS server on this Mac holds port 53?)")
            Darwin.close(fd)
            throw error
        }
        self.fd = fd
        Thread { [self] in serve() }.start()
    }

    /// Every question name received, lowercased, in arrival order.
    func queriedNames() -> [String] {
        lock.withLock { names }
    }

    func stop() {
        let alreadyStopping = lock.withLock {
            defer { stopping = true }
            return stopping
        }
        guard !alreadyStopping else { return }
        _ = finished.wait(timeout: .now() + 5)
        Darwin.close(fd)
    }

    private static func failure(_ step: String) -> NSError {
        NSError(
            domain: "LoopbackForwardZoneAuthority",
            code: Int(errno),
            userInfo: [NSLocalizedDescriptionKey: "\(step) failed: \(String(cString: strerror(errno)))"]
        )
    }

    private func serve() {
        defer { finished.signal() }
        var buffer = [UInt8](repeating: 0, count: 1500)
        while !lock.withLock({ stopping }) {
            var peer = sockaddr_storage()
            var peerLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(fd, &buffer, buffer.count, 0, $0, &peerLength)
                }
            }
            guard received > 0, let response = respond(to: Array(buffer.prefix(received))) else { continue }
            _ = withUnsafePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, response, response.count, 0, $0, peerLength)
                }
            }
        }
    }

    private func respond(to query: [UInt8]) -> [UInt8]? {
        guard query.count >= 12, query[2] & 0x80 == 0 else { return nil }
        var offset = 12
        var labels: [String] = []
        while offset < query.count, query[offset] != 0 {
            let length = Int(query[offset])
            guard length & 0xC0 == 0, offset + 1 + length < query.count else { return nil }
            labels.append(String(decoding: query[(offset + 1)..<(offset + 1 + length)], as: UTF8.self))
            offset += 1 + length
        }
        guard offset + 5 <= query.count else { return nil }
        let questionEnd = offset + 5
        let qtype = Int(query[offset + 1]) << 8 | Int(query[offset + 2])
        let name = labels.joined(separator: ".").lowercased()
        lock.withLock { names.append(name) }

        let address = answers.first { name == $0.key || name.hasSuffix("." + $0.key) }?.value
        let answerA = address != nil && qtype == 1
        var response: [UInt8] = [
            query[0], query[1],
            0x84 | (query[2] & 0x01),  // QR, AA, RD copied
            0x80 | (address == nil ? 5 : 0),  // RA, NOERROR or REFUSED
            0x00, 0x01,
            0x00, answerA ? 0x01 : 0x00,
            0x00, 0x00,
            0x00, 0x00,
        ]
        response.append(contentsOf: query[12..<questionEnd])
        if answerA, let address {
            response.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04])
            response.append(contentsOf: address)
        }
        return response
    }
}
