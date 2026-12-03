// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The Swift side of the resolver callback binding: what Rust delivers through
/// each callback `ResolverModule.ensureCallbacksRegistered()` registers (log,
/// query, reply, SERVFAIL, sampled BLOCKED) reaches Swift with every field and
/// at the right level. `dns_test_emit_resolver_callbacks` (test-hooks builds
/// only) fires each callback once, synchronously, with the fixed values
/// asserted here. Which lines the resolver emits, and when, is Rust's.
final class ResolverCallbackContractTests: XCTestCase {
    private typealias EmitResolverCallbacksFn = @convention(c) () -> Int32

    func testEveryResolverCallbackReachesSwiftWithItsFieldsAndLevel() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            return XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let emit: EmitResolverCallbacksFn = try XCTUnwrap(
            CoreDylib.shared.symbol("dns_test_emit_resolver_callbacks"),
            "the debug dylib must be built with --features test-hooks"
        )
        let sink = RecordingCallbackSink()
        ResolverModule.setCallbackSinkForTesting(sink)
        ResolverModule.shared.ensureCallbacksRegistered()
        defer {
            ResolverModule.setCallbackSinkForTesting(nil)
            ResolverModule.shared.ensureCallbacksRegistered()
        }

        XCTAssertEqual(emit(), 1)

        XCTAssertEqual(
            sink.contractEntries(),
            [
                .error("[macdns_resolver::contract] level 0"),
                .warning("[macdns_resolver::contract] level 1"),
                .info("[macdns_resolver::contract] level 2"),
                .debug("[macdns_resolver::contract] level 3"),
                .debug("[macdns_resolver::contract] level 4"),
                .notice("[macdns_resolver::contract] level 5"),
                .notice("[macdns_license::contract] license info"),
                .query(domain: "query.contract.example", qtype: "AAAA"),
                .reply(
                    domain: "reply.contract.example",
                    qtype: "HTTPS",
                    rcode: "NXDOMAIN",
                    answers: 7,
                    provider: "quad9",
                    data: "192.0.2.1,192.0.2.2"
                ),
                .servfail(domain: "servfail.contract.example", qtype: "MX", reason: "upstream-timeout"),
                .blocked(domain: "blocked.contract.example", rule: "contract.example", category: "ads_tracking"),
                .info("blocked telemetry: 3 BLOCKED line(s) suppressed by the log budget"),
                .blocked(
                    domain: "malware.contract.example",
                    rule: "malware.contract.example",
                    category: "malware_security"
                ),
            ]
        )

        // Without a sink the next registration hands Rust the production
        // callbacks again, which write to `AgentLogger` only.
        ResolverModule.setCallbackSinkForTesting(nil)
        ResolverModule.shared.ensureCallbacksRegistered()
        let recorded = sink.contractEntries().count
        XCTAssertEqual(emit(), 1)
        XCTAssertEqual(sink.contractEntries().count, recorded)
    }
}

private final class RecordingCallbackSink: ResolverCallbackSink, @unchecked Sendable {
    enum Entry: Equatable {
        case error(String)
        case warning(String)
        case notice(String)
        case info(String)
        case debug(String)
        case query(domain: String, qtype: String)
        case reply(domain: String, qtype: String, rcode: String, answers: UInt32, provider: String, data: String)
        case servfail(domain: String, qtype: String, reason: String)
        case blocked(domain: String, rule: String, category: String)
    }

    private let lock = NSLock()
    private var entries: [Entry] = []

    /// Rust threads keep logging while the sink is installed. Only the
    /// emitter's lines count: its log targets, its `.contract.example` names
    /// and the suppression line it asks for.
    func contractEntries() -> [Entry] {
        lock.withLock { entries }.filter { entry in
            switch entry {
            case .error(let line), .warning(let line), .notice(let line), .info(let line), .debug(let line):
                return line.hasPrefix("[macdns_resolver::contract]")
                    || line.hasPrefix("[macdns_license::contract]")
                    || line.hasPrefix("blocked telemetry:")
            case .query(let domain, _), .reply(let domain, _, _, _, _, _), .servfail(let domain, _, _),
                .blocked(let domain, _, _):
                return domain.hasSuffix(".contract.example")
            }
        }
    }

    func error(_ message: String) { append(.error(message)) }
    func warning(_ message: String) { append(.warning(message)) }
    func notice(_ message: String) { append(.notice(message)) }
    func info(_ message: String) { append(.info(message)) }
    func debug(_ message: String) { append(.debug(message)) }

    func dnsQuery(domain: String, qtype: String) {
        append(.query(domain: domain, qtype: qtype))
    }

    func dnsReply(domain: String, qtype: String, rcode: String, answers: UInt32, provider: String, data: String) {
        append(.reply(domain: domain, qtype: qtype, rcode: rcode, answers: answers, provider: provider, data: data))
    }

    func dnsServfail(domain: String, qtype: String, reason: String) {
        append(.servfail(domain: domain, qtype: qtype, reason: reason))
    }

    func dnsBlocked(domain: String, rule: String, category: String) {
        append(.blocked(domain: domain, rule: rule, category: category))
    }

    private func append(_ entry: Entry) {
        lock.withLock { entries.append(entry) }
    }
}
