// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// `DNSPolicyStructuralPolicy` as the 1B facade over `policy_validate_structural`:
/// the op's `approved` column through the real dylib, the two-key projection
/// and merge, and the explicit failure when the dylib is unreachable.
final class DNSPolicyStructuralFacadeTests: XCTestCase {
    private static let meta = Data(#"{"op":"policy_validate_structural"}"#.utf8)

    /// Gate 2B on the Swift side: every fixture vector sent as is to the op,
    /// numbers checked on the text the op wrote, because Foundation would
    /// round `7.1` back to `7.0999999999999996` when decoding it.
    func testOpAnswersTheApprovedColumnThroughTheDylib() throws {
        let fixture = try ConfigABIFixture.load("policy_validate_structural")
        for vector in fixture.vectors {
            let label = "policy_validate_structural/\(vector.name)"
            var decoded = try data(doc1: try XCTUnwrap(vector.doc1, label))
            let expected = vector.expectation(.approved)
            var documentText: String?
            if let encoded = decoded.removeValue(forKey: "document_b64") as? String {
                let bytes = try XCTUnwrap(Data(base64Encoded: encoded), label)
                documentText = String(decoding: bytes, as: UTF8.self)
                decoded["document"] = try JSONSerialization.jsonObject(with: bytes)
            } else {
                decoded["document"] = NSNull()
            }
            XCTAssertTrue(
                ConfigABIJSON.matches(actual: decoded, expected: expected),
                "\(label): got \(ConfigABIJSON.text(decoded)), expected \(ConfigABIJSON.text(expected))"
            )
            for check in vector.numberChecks {
                let key = try XCTUnwrap(check.path.last as? String, label)
                let text = try XCTUnwrap(documentText, label)
                XCTAssertTrue(
                    Self.holdsNumber(text, key: key, decimal: check.approvedDecimal),
                    "\(label): \(key) is not \(check.approvedDecimal) in \(text)"
                )
            }
        }
    }

    func testOnlyKnownFieldsCrossAndEveryOtherKeyIsMergedBackUntouched() throws {
        let unknownNumber = NSNumber(value: 7.1)
        let nested: [String: Any] = ["a": [1, 2], "b": NSNull()]
        let candidate: [String: Any] = [
            "customZones": [
                [
                    "id": "abcdefab-cdef-abcd-efab-000000000001",
                    "domain": "corp.example",
                    "forwardIP": "10.0.0.53",
                    "enabled": true,
                    "weight": unknownNumber,
                    "nested": nested,
                ]
            ],
            "dnsOverrides": [
                [
                    "id": "abcdefab-cdef-abcd-efab-000000000002",
                    "domain": "host.example",
                    "value": "  v=spf1 -all ",
                    "qtype": "TXT",
                    "enabled": false,
                    "comment": "from a newer build",
                ]
            ],
            "topLevel": ["kept": true],
            // Only a Swift value: it could not cross the bridge at all.
            "notJSON": Date(timeIntervalSinceReferenceDate: 0),
        ]

        let validated = try XCTUnwrap(DNSPolicyStructuralPolicy.validateAndNormalize(candidate))

        let zone = try XCTUnwrap((validated.normalizedConfig["customZones"] as? [[String: Any]])?.first)
        XCTAssertEqual(zone["id"] as? String, "ABCDEFAB-CDEF-ABCD-EFAB-000000000001")
        XCTAssertTrue((zone["weight"] as AnyObject) === unknownNumber)
        XCTAssertEqual(zone["nested"] as? NSDictionary, nested as NSDictionary)
        XCTAssertEqual(Set(zone.keys), ["id", "domain", "forwardIP", "enabled", "weight", "nested"])
        let entry = try XCTUnwrap((validated.normalizedConfig["dnsOverrides"] as? [[String: Any]])?.first)
        XCTAssertEqual(entry["id"] as? String, "ABCDEFAB-CDEF-ABCD-EFAB-000000000002")
        XCTAssertEqual(entry["value"] as? String, "  v=spf1 -all ")
        XCTAssertEqual(entry["comment"] as? String, "from a newer build")
        XCTAssertEqual(validated.normalizedConfig["topLevel"] as? NSDictionary, ["kept": true] as NSDictionary)
        XCTAssertEqual(
            validated.normalizedConfig["notJSON"] as? Date,
            Date(timeIntervalSinceReferenceDate: 0)
        )
        XCTAssertEqual(validated.customZones, [
            ForwardZone(
                id: try XCTUnwrap(UUID(uuidString: "ABCDEFAB-CDEF-ABCD-EFAB-000000000001")),
                domain: "corp.example",
                forwardIP: "10.0.0.53",
                enabled: true
            ),
        ])
        XCTAssertEqual(validated.dnsOverrides, [
            DNSOverride(
                id: try XCTUnwrap(UUID(uuidString: "ABCDEFAB-CDEF-ABCD-EFAB-000000000002")),
                domain: "host.example",
                value: "  v=spf1 -all ",
                qtype: "TXT",
                enabled: false
            ),
        ])
    }

    /// A known field the bridge cannot carry, a Foundation-only quirk and a
    /// non-Bool `enabled` are verdicts the core decides, not repairs.
    func testKnownFieldsTheCoreRejectsStayRejected() {
        let id = "00000000-0000-0000-0000-000000000001"
        func zone(_ key: String, _ value: Any) -> [String: Any] {
            var zone: [String: Any] = [
                "id": id, "domain": "corp.example", "forwardIP": "10.0.0.53", "enabled": true,
            ]
            zone[key] = value
            return zone
        }
        for (label, candidate) in [
            ("UUID object id", ["customZones": [zone("id", UUID())]]),
            ("NSNumber enabled", ["customZones": [zone("enabled", NSNumber(value: 1))]]),
            ("NaN domain", ["customZones": [zone("domain", Double.nan)]]),
            ("null collection", ["dnsOverrides": NSNull()]),
            ("entry is a string", ["customZones": ["corp.example"]]),
        ] as [(String, [String: Any])] {
            XCTAssertNil(DNSPolicyStructuralPolicy.validateAndNormalize(candidate), label)
        }
        // Earlier builds parsed ids with `UUID(uuidString:)`, which stops at a
        // NUL, so a persisted `<uuid>\0junk` stays accepted and is written back
        // canonical.
        let cut = DNSPolicyStructuralPolicy.validateAndNormalize(
            ["customZones": [zone("id", "\(id)\u{0}junk")]]
        )
        XCTAssertEqual(cut?.customZones.first?.id.uuidString, id)
        XCTAssertEqual(
            (cut?.normalizedConfig["customZones"] as? [[String: Any]])?.first?["id"] as? String,
            id
        )
    }

    /// `JSONSerialization` drops a leading U+FEFF from every string it
    /// decodes, escaped or not. The core's answer must come back with every
    /// scalar, or the facade hands semantic admission and `state.json` a
    /// value other than the one the caller sent.
    func testLeadingByteOrderMarkSurvivesTheCoreAnswer() throws {
        func candidate(_ value: String) -> [String: Any] {
            [
                "customZones": [[String: Any]](),
                "dnsOverrides": [
                    [
                        "id": "ABCDEFAB-CDEF-ABCD-EFAB-000000000003",
                        "domain": "txt.example",
                        "value": value,
                        "qtype": "TXT",
                        "enabled": true,
                    ]
                ],
            ]
        }
        let tooLong = "\u{FEFF}" + String(repeating: "a", count: 253)
        let fits = "\u{FEFF}" + String(repeating: "a", count: 250)
        XCTAssertEqual(tooLong.utf8.count, 256)
        XCTAssertEqual(fits.utf8.count, 253)

        for value in [tooLong, fits] {
            let label = "\(value.utf8.count)-byte TXT"
            let validated = try XCTUnwrap(DNSPolicyStructuralPolicy.validateAndNormalize(candidate(value)), label)
            let model = try XCTUnwrap(validated.dnsOverrides.first, label)
            XCTAssertEqual(Array(model.value.utf8), Array(value.utf8), "\(label): model")
            let entry = try XCTUnwrap((validated.normalizedConfig["dnsOverrides"] as? [[String: Any]])?.first)
            XCTAssertEqual(Array(try XCTUnwrap(entry["value"] as? String).utf8), Array(value.utf8), "\(label): document")
        }

        let rejected = try XCTUnwrap(DNSPolicyStructuralPolicy.validateAndNormalize(candidate(tooLong)))
        guard case .rejected = DNSPolicySemanticPolicy.failure(zones: [], overrides: rejected.dnsOverrides) else {
            return XCTFail("semantic admission must reject the 256-byte TXT value")
        }
        guard case .rejected = MacDNSAgent.fullConfigAdmissionFailure(for: candidate(tooLong)) else {
            return XCTFail("save admission must reject the 256-byte TXT value")
        }
        XCTAssertNil(MacDNSAgent.fullConfigAdmissionFailure(for: candidate(fits)))
    }

    func testUnreachableDylibIsAnExplicitFailureNotASwiftVerdict() {
        let missing = CoreDylibError.libraryNotFound(path: "/nonexistent", message: "no dylib in this test")
        let dylib = CoreDylib(pathProvider: { .failure(missing) })
        XCTAssertNil(
            DNSPolicyStructuralPolicy.validateAndNormalize(["isEnabled": true], dylib: dylib)
        )
        XCTAssertNotNil(DNSPolicyStructuralPolicy.validateAndNormalize(["isEnabled": true]))
    }

    private func data(doc1: Data) throws -> [String: Any] {
        guard case .success(.ok(let data)) = ConfigBindings.validate(meta: Self.meta, doc1: doc1) else {
            XCTFail("policy_validate_structural did not answer with data")
            return [:]
        }
        return try XCTUnwrap(data as? [String: Any])
    }

    /// `"key":decimal` followed by the end of the value, in compact JSON.
    private static func holdsNumber(_ text: String, key: String, decimal: String) -> Bool {
        let needle = "\"\(key)\":\(decimal)"
        var searchStart = text.startIndex
        while let range = text.range(of: needle, range: searchStart..<text.endIndex) {
            if range.upperBound == text.endIndex || ",}]".contains(text[range.upperBound]) {
                return true
            }
            searchStart = range.upperBound
        }
        return false
    }
}

/// Gate 5 (1B): the 700 000-number document passes the structural check on
/// the three paths that run it in 1B, with the numbers at the top level and in
/// an unknown key of an entry. On disk it is 16 100 007 bytes; Foundation
/// writes it back as 102 200 007, above the 96 MiB `doc1` limit, so only the
/// two-key projection lets it through. Since 1C the XPC and App fallback
/// reads are path-backed, and the XPC read is proven within the App's
/// bounded read deadline.
final class DNSPolicyStructuralGate5Tests: XCTestCase {
    private enum Placement: CaseIterable {
        case topLevel
        case insideEntry
    }

    private static let count = 700_000
    private static let lexeme = "100000000000000000e127"
    private static let zoneID = "abcdefab-cdef-abcd-efab-000000000001"
    /// What Foundation decodes the lexeme to (`1.0000000000000005e+144`, not
    /// `1e144`): every path must keep the value it read, untouched.
    private static let expected: Double = {
        let array = try? JSONSerialization.jsonObject(with: Data("[\(lexeme)]".utf8)) as? [NSNumber]
        return array?.first?.doubleValue ?? .nan
    }()

    func testFixtureSizesOnDiskAndInFoundation() throws {
        let fixture = Self.document(.topLevel)
        XCTAssertEqual(fixture.count, 16_100_007)
        let decoded = try XCTUnwrap(JSONSerialization.jsonObject(with: fixture) as? [String: Any])
        let foundation = try JSONSerialization.data(withJSONObject: decoded)
        XCTAssertEqual(foundation.count, 102_200_007)
        XCTAssertGreaterThan(foundation.count, 96 * 1024 * 1024)
    }

    /// Two more ways Foundation inflates unknown keys: it writes `/` as `\/`
    /// (11 MB of slashes become 22 000 004 bytes, 21 MiB) and `1e-7` as
    /// `9.9999999999999995e-08` (2.2 million of them become 50 600 001 bytes, 48.3 MiB). Neither
    /// reaches the bridge, so both stay as Foundation read them.
    func testOtherFoundationInflationsStayOnTheSwiftSide() throws {
        let slashes = String(repeating: "/", count: 11_000_000)
        let tiny = Array(repeating: "1e-7", count: 2_200_000).joined(separator: ",")
        let text = #"{"customZones":[{"id":""# + Self.zoneID
            + #"","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true,"s":""# + slashes
            + #""}],"n":["# + tiny + "]}"
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let inflatedSlashes = try JSONSerialization.data(withJSONObject: [slashes])
        let inflatedNumbers = try JSONSerialization.data(withJSONObject: config["n"] as Any)
        XCTAssertEqual(inflatedSlashes.count, 22_000_004)
        XCTAssertEqual(inflatedNumbers.count, 50_600_001)

        let validated = try XCTUnwrap(DNSPolicyStructuralPolicy.validateAndNormalize(config))

        let zone = try XCTUnwrap((validated.normalizedConfig["customZones"] as? [[String: Any]])?.first)
        XCTAssertEqual(zone["s"] as? String, slashes)
        let numbers = try XCTUnwrap(validated.normalizedConfig["n"] as? [NSNumber])
        XCTAssertEqual(numbers.count, 2_200_000)
        XCTAssertEqual(numbers.last?.doubleValue, (config["n"] as? [NSNumber])?.last?.doubleValue)
    }

    /// The App's bounded read over XPC, owed to 1C by CTO decision (a) of 1B:
    /// a real `MacDNSAgent` answers `readFullConfig` through
    /// `build_full_config_read_response`, and the reply is decoded and checked
    /// as `XPCClient.readAuthoritativeConfigAsync` does, within the client's
    /// unchanged 5 s deadline (`XPCClient.defaultTimeout`). `AgentXPCReplica`
    /// says what differs from the signed production connection. The App then
    /// validates the policy as `applyPersistedConfig` does, and every number
    /// keeps the value it had.
    func testBoundedXPCReadServesTheDocumentWithinTheClientDeadline() async throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            return XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        XCTAssertEqual(XPCClient(makeConnection: { NSXPCConnection() }).defaultTimeout, 5)
        for placement in Placement.allCases {
            let tempDir = try makeHermeticTempDir()
            let env = AgentTestEnvironment.isolated(
                stateRoot: tempDir,
                resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
            )
            try Self.document(placement).write(to: env.stateFile, options: .atomic)
            let replica = AgentXPCReplica(agent: MacDNSAgent(environment: env))
            defer { replica.invalidate() }

            let read = await replica.boundedRead()

            let authoritative: AuthoritativeConfig
            switch read.result {
            case .success(let config):
                authoritative = config
            case .failure(let error):
                return XCTFail("\(placement): the bounded read failed after \(read.elapsed): \(error)")
            }
            print("Gate5 bounded XPC read \(placement): \(read.elapsed), reply \(read.replyBytes) B")
            guard case .rustExact = authoritative.provenance else {
                return XCTFail("\(placement): the reply carries no exact metadata")
            }
            let validated = try XCTUnwrap(
                DNSPolicyStructuralPolicy.validateAndNormalize(authoritative.displayConfig),
                "\(placement)"
            )
            try assertKeepsTheNumbers(validated, placement)
        }
    }

    /// App disk fallback, the `.useStateFileFallback` branch of
    /// `AppViewModel.performPersistedStateLoadAttempt`: the path-backed read
    /// `StateFileFallbackRead` runs on the file, then
    /// `applyLoadedPersistedConfig` on a view model. The view model shows the
    /// file's settings, the save coordinator keeps the unknown key in the base
    /// of later edits, and the file stays byte for byte as it was.
    @MainActor
    func testAppDiskFallbackShowsTheFileAndKeepsTheNumbersForLaterSaves() throws {
        for placement in Placement.allCases {
            let stateFile = try makeHermeticTempDir().appendingPathComponent("state.json")
            let document = Self.document(placement, settings: Self.userSettings)
            try document.write(to: stateFile, options: .atomic)
            let viewModel = AppViewModel(withoutStartupForTesting: ())

            let start = ContinuousClock.now
            let fileRead = StateFileFallbackRead.read(stateFile: stateFile, dbBasePath: "/macdns-tests/blocklists")
            let fileOutcome = fileRead.outcome
            guard case .valid(let config) = fileOutcome else {
                return XCTFail("\(placement): the fallback classified the file as \(fileOutcome)")
            }
            XCTAssertFalse(
                AgentSetupRequirementPolicy.requiresAgentSetup(stateFile: fileOutcome, supportDirectoryExists: true),
                "\(placement)"
            )
            let outcome = viewModel.applyLoadedPersistedConfig(
                config,
                agentResponding: false,
                sourceDescription: "State loaded from file (agent service unavailable)",
                provenance: try XCTUnwrap(fileRead.authoritative).provenance
            )
            report("App disk fallback", placement, start)

            XCTAssertEqual(outcome, .loaded, "\(placement)")
            XCTAssertEqual(viewModel.persistedStateAvailability, .loaded, "\(placement)")
            XCTAssertFalse(viewModel.agentResponding, "\(placement)")
            XCTAssertTrue(viewModel.isEnabled, "\(placement)")
            XCTAssertFalse(viewModel.dnssecEnabled, "\(placement)")
            XCTAssertFalse(viewModel.prefetchEnabled, "\(placement)")
            XCTAssertEqual(viewModel.dnsOverrides.map(\.domain), ["host.example"], "\(placement)")
            XCTAssertEqual(viewModel.dnsOverrides.map(\.value), ["10.0.0.10"], "\(placement)")
            switch placement {
            case .topLevel:
                XCTAssertTrue(viewModel.customZones.isEmpty)
            case .insideEntry:
                XCTAssertEqual(viewModel.customZones.map(\.domain), ["corp.example"])
                XCTAssertEqual(viewModel.customZones.map(\.id.uuidString), [Self.zoneID.uppercased()])
            }

            let coordinator = viewModel.fullConfigSaveCoordinator
            XCTAssertEqual(coordinator.revision, 7, "\(placement)")
            let editBase = try XCTUnwrap(coordinator.editBase, "\(placement)")
            XCTAssertEqual(editBase["isEnabled"] as? Bool, true, "\(placement)")
            try assertHoldsTheNumbers(editBase, placement)

            XCTAssertEqual(try Data(contentsOf: stateFile), document, "\(placement): the fallback changed the file")
        }
    }

    /// Agent start: `startServices` reads the file for mutation, runs the
    /// admission check and replays the policy into the resolver.
    func testAgentStart() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            return XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        for placement in Placement.allCases {
            let tempDir = try makeHermeticTempDir()
            let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
            let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
            let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
            let agent = MacDNSAgent(environment: env)
            defer {
                _ = ResolverModule.shared.stop(force: true)
                TestResolverHooks.resetAll()
                dohServer.stop()
                blocklistServer.stop()
                ResolverModule.shared.configurePaths(.live)
            }
            try Self.document(placement).write(to: env.stateFile, options: .atomic)

            let start = ContinuousClock.now
            let started = expectation(description: "started \(placement)")
            agent.startResolver { ok in
                XCTAssertTrue(ok, "Agent start refused the \(placement) document")
                started.fulfill()
            }
            wait(for: [started], timeout: 120)
            report("Agent start", placement, start)

            guard case .valid(let persisted) = StateFileLock.load(stateFile: env.stateFile) else {
                return XCTFail("\(placement): state file unreadable after start")
            }
            let validated = try XCTUnwrap(
                DNSPolicyStructuralPolicy.validateAndNormalize(persisted),
                "\(placement)"
            )
            try assertKeepsTheNumbers(validated, placement)

            let stopped = expectation(description: "stopped \(placement)")
            agent.stopResolverForce(force: false) { ok in
                XCTAssertTrue(ok)
                stopped.fulfill()
            }
            wait(for: [stopped], timeout: 30)
        }
    }

    // MARK: - Fixture

    /// User settings the App disk fallback must show, written before the
    /// fixture's keys.
    private static let userSettings =
        #""isEnabled":true,"dnssecEnabled":false,"prefetchEnabled":false,"configRevision":7,"#
        + #""dnsOverrides":[{"id":"abcdefab-cdef-abcd-efab-000000000002","domain":"host.example","#
        + #""value":"10.0.0.10","qtype":"A","enabled":true}],"#

    /// `settings` is a run of `"key":value,` members placed first in the
    /// object. Empty, the result is the Gate 5 fixture exactly.
    private static func document(_ placement: Placement, settings: String = "") -> Data {
        let prefix: String
        let suffix: String
        switch placement {
        case .topLevel:
            prefix = "{" + settings + #""k":["#
            suffix = "]}"
        case .insideEntry:
            prefix = "{" + settings + #""customZones":[{"id":""# + zoneID
                + #"","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true,"k":["#
            suffix = "]}]}"
        }
        let element = Data(lexeme.utf8)
        var data = Data(capacity: prefix.utf8.count + count * (element.count + 1) + suffix.utf8.count)
        data.append(contentsOf: prefix.utf8)
        for index in 0..<count {
            if index > 0 { data.append(UInt8(ascii: ",")) }
            data.append(element)
        }
        data.append(contentsOf: suffix.utf8)
        return data
    }

    private func writeStateFile(_ placement: Placement) throws -> URL {
        let url = try makeHermeticTempDir().appendingPathComponent("state.json")
        try Self.document(placement).write(to: url, options: .atomic)
        return url
    }

    private func assertKeepsTheNumbers(
        _ validated: ValidatedDNSPolicyConfig,
        _ placement: Placement,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let numbers: [Any]
        switch placement {
        case .topLevel:
            numbers = try XCTUnwrap(validated.normalizedConfig["k"] as? [Any], file: file, line: line)
            XCTAssertTrue(validated.customZones.isEmpty, file: file, line: line)
        case .insideEntry:
            let zones = try XCTUnwrap(
                validated.normalizedConfig["customZones"] as? [[String: Any]],
                file: file,
                line: line
            )
            XCTAssertEqual(zones.count, 1, file: file, line: line)
            XCTAssertEqual(zones.first?["id"] as? String, Self.zoneID.uppercased(), file: file, line: line)
            numbers = try XCTUnwrap(zones.first?["k"] as? [Any], file: file, line: line)
            XCTAssertEqual(validated.customZones.map(\.domain), ["corp.example"], file: file, line: line)
        }
        XCTAssertEqual(numbers.count, Self.count, "\(placement)", file: file, line: line)
        for index in [0, Self.count / 2, Self.count - 1] {
            XCTAssertEqual(
                (numbers[index] as? NSNumber)?.doubleValue,
                Self.expected,
                "\(placement)[\(index)]",
                file: file,
                line: line
            )
        }
    }

    /// The 700 000 numbers, read where `placement` put them, still hold the
    /// value Foundation decoded.
    private func assertHoldsTheNumbers(
        _ config: [String: Any],
        _ placement: Placement,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let numbers: [Any]
        switch placement {
        case .topLevel:
            numbers = try XCTUnwrap(config["k"] as? [Any], "\(placement)", file: file, line: line)
        case .insideEntry:
            let zones = try XCTUnwrap(config["customZones"] as? [[String: Any]], file: file, line: line)
            XCTAssertEqual(zones.count, 1, file: file, line: line)
            numbers = try XCTUnwrap(zones.first?["k"] as? [Any], "\(placement)", file: file, line: line)
        }
        XCTAssertEqual(numbers.count, Self.count, "\(placement)", file: file, line: line)
        for index in [0, Self.count / 2, Self.count - 1] {
            XCTAssertEqual(
                (numbers[index] as? NSNumber)?.doubleValue,
                Self.expected,
                "\(placement)[\(index)]",
                file: file,
                line: line
            )
        }
    }

    private func report(_ path: String, _ placement: Placement, _ start: ContinuousClock.Instant, extra: String = "") {
        let elapsed = ContinuousClock.now - start
        print("Gate5 \(path) \(placement): \(elapsed) \(extra)")
    }
}
