// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS
@testable import Shared

/// Replays `Tests/Fixtures/agent-abi/agent-eval.json` through `AgentOp`, the
/// App's only path to `dns_agent_eval_json`: every vector's `meta` goes in as
/// the App builds it and its `data` must equal `baseline`.
final class AgentOpContractTests: XCTestCase {
    private static let expectedOps: Set<String> = [
        "protection_status",
        "history_zoom_into",
        "history_bucket_range",
        "history_single_lookups_expired",
        "history_next_host_limit",
        "history_merge_newest_log",
        "history_adds_newer_log",
        "history_older_log_request",
        "history_classify_outcomes",
        "history_dominant_outcome",
        "history_answer_sources",
        "history_activity_summary",
        "content_filter_should_keep_enabled",
        "runtime_state_needs_refresh",
    ]

    func testEveryVectorOfTheContractAnswersItsBaseline() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let vectors = try Self.loadVectors()
        XCTAssertFalse(vectors.isEmpty)
        var seenOps = Set<String>()
        for vector in vectors {
            let name = try XCTUnwrap(vector["name"] as? String)
            let meta = try XCTUnwrap(vector["meta"] as? [String: Any], name)
            let baseline = try XCTUnwrap(vector["baseline"] as? [String: Any], name)
            if let op = meta["op"] as? String {
                seenOps.insert(op)
            }
            switch AgentOp.run(meta) {
            case .success(let data):
                XCTAssertEqual(data as NSDictionary, baseline as NSDictionary, name)
            case .failure(let error):
                XCTFail("\(name): \(error.localizedDescription)")
            }
        }
        XCTAssertEqual(seenOps, Self.expectedOps)
    }

    /// Swift facades over the new `AgentOp` ops round-trip cleanly and fall
    /// back safely when the core dylib is unavailable.
    func testSwiftFacadesRoundTripAndFailSafelyWithoutCore() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let noCore = CoreDylib(pathProvider: { .failure(.libraryNotFound(path: "", message: "no core")) })

        XCTAssertEqual(
            QueryOutcome.classify(entries: [("blocked", 0), ("provider", 1)]),
            [.blocked, .other]
        )
        XCTAssertEqual(
            QueryOutcome.classify(entries: [("cache", 0)], dylib: noCore),
            [.other]
        )

        let host = QueryHistoryTopHosts.Host(
            name: "example.com", count: 10, cache: 0, provider: 0, blocked: 8, notFound: 0,
            failed: 0, lastSeen: 0, blockRule: "", blockCategory: ""
        )
        XCTAssertEqual(QueryOutcome.dominant(in: host), .blocked)
        XCTAssertEqual(QueryOutcome.dominant(in: host, dylib: noCore), .answered)

        XCTAssertEqual(
            QueriesFormat.answerSources(routes: ["cache": 10], providers: [], dylib: noCore),
            ""
        )

        let domains = [
            BlockedDomain(domain: "b.example", category: .rebinding, blockCount: 5),
            BlockedDomain(domain: "a.example", category: .adsTracking, blockCount: 5),
        ]
        let summary = ActivitySummary(domains: domains, categoryFilter: nil)
        XCTAssertEqual(summary.filteredDomains.map(\.domain), ["a.example", "b.example"])
        XCTAssertEqual(summary.domainCount, 2)
        XCTAssertEqual(summary.totalBlocks, 10)
        XCTAssertEqual(summary.topCategory, .blocklist(.adsTracking))

        let filtered = ActivitySummary(domains: domains, categoryFilter: .rebinding)
        XCTAssertEqual(filtered.filteredDomains.map(\.domain), ["b.example"])
        XCTAssertEqual(filtered.topCategory, .rebinding)

        let noCoreSummary = ActivitySummary(domains: domains, dylib: noCore)
        XCTAssertEqual(noCoreSummary.filteredDomains, [])
        XCTAssertEqual(noCoreSummary.domainCount, 0)
        XCTAssertEqual(noCoreSummary.totalBlocks, 0)
        XCTAssertNil(noCoreSummary.topCategory)

        let filterPolicy = ContentFilterActivationPolicy(
            blockDohDotEnabled: true,
            isEnabled: true,
            servicesRunning: true,
            dnsProxyEnabled: true,
            captiveMode: .none,
            licenseValid: true
        )
        XCTAssertTrue(filterPolicy.shouldKeepEnabled)
        XCTAssertFalse(filterPolicy.shouldKeepEnabled(dylib: noCore))

        var retryNoCore = RuntimeStateRefreshRetryPolicy(dylib: noCore)
        XCTAssertEqual(
            retryNoCore.nextDelay(
                for: AgentRuntimeState(
                    servicesRunning: true,
                    captivePortalDetected: false,
                    forwarding: false,
                    proxyInterceptionState: "intercepting"
                ),
                runtimeDNSDesired: true,
                isStoppingDNS: false,
                softwareUpdateSuspended: false,
                generationsAreCurrent: true
            ),
            1_000_000_000
        )
    }

    /// A malformed call is a broken contract, never a decision.
    func testAnUnknownOpIsAProtocolError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        guard case .failure(.protocolError(let error)) = AgentOp.run(["op": "no_such_op"]) else {
            return XCTFail("an unknown op must answer a protocol error")
        }
        XCTAssertEqual(error.code, .unknownOp)
    }

    private static func loadVectors() throws -> [[String: Any]] {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            root.deleteLastPathComponent()
        }
        let url = root.appendingPathComponent("Tests/Fixtures/agent-abi/agent-eval.json")
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        return try XCTUnwrap(object["vectors"] as? [[String: Any]])
    }
}
