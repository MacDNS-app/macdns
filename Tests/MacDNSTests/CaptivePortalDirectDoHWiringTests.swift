// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

final class CaptivePortalDirectDoHWiringTests: XCTestCase {
    func testDetectorUsesDirectProviderProbeWithoutLoopbackOrDig() throws {
        let detector = try source(
            "Sources/MacDNSAgent/Services/CaptivePortalDetector.swift"
        )
        let captiveFFI = try source(
            "rust-resolver/crates/macdns-resolver/src/captive_ffi.rs"
        )
        let rustDetector = try source(
            "rust-resolver/crates/macdns-captive/src/detector.rs"
        )

        XCTAssertTrue(
            captiveFFI.contains("probe_direct_doh_in_process")
                || captiveFFI.contains("probe_recursive_resolution")
        )
        for (name, contents) in [
            ("CaptivePortalDetector.swift", detector),
            ("captive_ffi.rs", captiveFFI),
            ("detector.rs", rustDetector),
        ] {
            for forbidden in ["Process()", "/usr/bin/dig", "@127.0.0.1", "stale from"] {
                XCTAssertFalse(
                    contents.localizedCaseInsensitiveContains(forbidden),
                    "\(name) must not derive health from \(forbidden)"
                )
            }
        }
    }

    func testDetectorIsTheOnlyDirectProbeCaller() throws {
        let swiftDirectory = repositoryRoot.appendingPathComponent(
            "Sources/MacDNSAgent"
        )
        let swiftEnumerator = try XCTUnwrap(
            FileManager.default.enumerator(
                at: swiftDirectory,
                includingPropertiesForKeys: nil
            )
        )
        var swiftCallers: [String] = []
        for case let file as URL in swiftEnumerator where file.pathExtension == "swift" {
            let contents = try String(contentsOf: file, encoding: .utf8)
            if contents.contains("probeRecursiveResolution()") {
                swiftCallers.append(file.lastPathComponent)
            }
        }

        XCTAssertEqual(swiftCallers.sorted(), [])

        let rustDirectory = repositoryRoot.appendingPathComponent(
            "rust-resolver/crates/macdns-resolver/src"
        )
        let rustEnumerator = try XCTUnwrap(
            FileManager.default.enumerator(
                at: rustDirectory,
                includingPropertiesForKeys: nil
            )
        )
        var rustCallers: [String] = []
        for case let file as URL in rustEnumerator
            where file.pathExtension == "rs" && file.lastPathComponent != "query.rs"
        {
            let contents = try String(contentsOf: file, encoding: .utf8)
            if contents.contains("probe_recursive_resolution(")
                || contents.contains("probe_direct_doh_in_process")
            {
                rustCallers.append(file.lastPathComponent)
            }
        }

        XCTAssertEqual(rustCallers.sorted(), ["captive_ffi.rs", "lib.rs"])
    }

    func testRustProbeBypassesLocalCacheForwardingAndListeners() throws {
        let query = try source(
            "rust-resolver/crates/macdns-resolver/src/query.rs"
        )
        let start = try XCTUnwrap(
            query.range(of: "pub(crate) async fn probe_recursive_resolution")
        )
        let remainder = query[start.lowerBound...]
        let end = try XCTUnwrap(
            remainder.range(of: "\nfn direct_doh_probe_failure_class")
        )
        let body = String(remainder[..<end.lowerBound])

        XCTAssertTrue(body.contains("dispatch("))
        XCTAssertTrue(body.contains("&state.pool"))
        for forbidden in ["handle_wire", "state.cache", "state.forward", "listener"] {
            XCTAssertFalse(body.contains(forbidden))
        }

        let providers = try source(
            "rust-resolver/crates/macdns-resolver/src/providers.rs"
        )
        XCTAssertTrue(providers.contains("o.cache_size = 0;"))
        XCTAssertTrue(
            providers.contains("fn provider_budget_is_single_shot_and_bounded()")
        )
    }

    func testDirectProbeLogsFailuresWithoutLoggingRoutineSuccess() throws {
        let query = try source(
            "rust-resolver/crates/macdns-resolver/src/query.rs"
        )
        let start = try XCTUnwrap(
            query.range(of: "pub(crate) async fn probe_recursive_resolution")
        )
        let remainder = query[start.lowerBound...]
        let end = try XCTUnwrap(
            remainder.range(of: "\nfn direct_doh_probe_failure_class")
        )
        let body = String(remainder[..<end.lowerBound])

        XCTAssertFalse(body.contains("log::info!"))
        XCTAssertFalse(body.contains("winner="))
        XCTAssertTrue(body.contains("log::warn!"))
        XCTAssertTrue(body.contains("failure={}"))
        XCTAssertTrue(body.contains("duration_ms={}"))
    }

    func testCompatibilityProbesTheResolversForwardingWouldUse() throws {
        let captiveFFI = try source(
            "rust-resolver/crates/macdns-resolver/src/captive_ffi.rs"
        )
        XCTAssertTrue(
            captiveFFI.contains("CaptiveConnectivityPolicy::needs_network_dns_probe")
        )
        XCTAssertTrue(
            captiveFFI.contains("probe_network_dns_in_process")
        )

        let detector = try source(
            "Sources/MacDNSAgent/Services/CaptivePortalDetector.swift"
        )
        XCTAssertTrue(detector.contains("NetworkMonitor.getDHCPDNSServers()"))
        XCTAssertTrue(detector.contains("CaptiveBindings.setDHCPServers("))

        let handler = try methodBody(
            declaration: "private func handleNetworkCompatibilityRequired",
            in: "Sources/MacDNSAgent/MacDNSAgent.swift"
        )
        XCTAssertTrue(handler.contains("NetworkMonitor.getDHCPDNSServers()"))

        let forward = try source(
            "rust-resolver/crates/macdns-resolver/src/forward.rs"
        )
        XCTAssertTrue(forward.contains("ForwardResolver::build(servers, port)"))
        XCTAssertTrue(forward.contains("opts.cache_size = 0;"))
    }

    func testWakePathOnlyRequestsARecheck() throws {
        let body = try methodBody(
            declaration: "func systemDidWake",
            in: "Sources/MacDNSAgent/MacDNSAgent.swift"
        )

        XCTAssertTrue(body.contains("trigger: .wake"))
        XCTAssertFalse(body.contains("notifyNetworkChange"))
        XCTAssertFalse(body.contains("flushCache"))
    }

    func testDirectDoHRecoveryKeepsTheProvenProviderPath() throws {
        let body = try methodBody(
            declaration: "private func completeVerifiedDirectDoHRecovery",
            in: "Sources/MacDNSAgent/MacDNSAgent.swift"
        )

        XCTAssertTrue(body.contains("completeDirectDoHRecovery"))
        XCTAssertFalse(body.contains("notifyNetworkChange"))
    }

    func testServiceStartRecheckFollowsSessionInstallation() throws {
        let agent = try source("Sources/MacDNSAgent/MacDNSAgent.swift")
        let session = try XCTUnwrap(
            agent.range(of: "ProxyControlClient.shared.ensureSessionInstalled()")
        )
        let recheck = try XCTUnwrap(
            agent.range(
                of: "enqueueCaptivePortalRecheck(\n                trigger: .serviceStart",
                range: session.upperBound..<agent.endIndex
            )
        )

        XCTAssertLessThan(session.lowerBound, recheck.lowerBound)
    }

    func testResolverPreparationStaysBehindTheApprovedBypass() throws {
        let body = try methodBody(
            declaration: "private func prepareResolverForCaptiveProbe",
            in: "Sources/MacDNSAgent/MacDNSAgent.swift"
        )

        XCTAssertTrue(body.contains("guard captiveFullBypassIsAuthorized()"))
        XCTAssertTrue(body.contains("keepProxyBypass: true"))
        XCTAssertTrue(body.contains("defer"))
        XCTAssertTrue(body.contains("isPreparingCaptiveResolver = false"))
    }

    func testResolverPreparationFailureUsesABoundedDelayedRetry() throws {
        let rustDetector = try source(
            "rust-resolver/crates/macdns-captive/src/detector.rs"
        )

        XCTAssertTrue(rustDetector.contains("failure_count >= max_failures"))
        XCTAssertTrue(rustDetector.contains("error_retry_interval"))
        XCTAssertTrue(
            rustDetector.contains(
                "Resolver preparation retry budget exhausted; preserving approved captive bypass"
            )
        )
    }

    private var repositoryRoot: URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            url.deleteLastPathComponent()
        }
        return url
    }

    private func source(_ relativePath: String) throws -> String {
        try String(
            contentsOf: repositoryRoot.appendingPathComponent(relativePath),
            encoding: .utf8
        )
    }

    private func methodBody(
        declaration: String,
        in relativePath: String
    ) throws -> String {
        let contents = try source(relativePath)
        let start = try XCTUnwrap(contents.range(of: declaration))
        let remainder = contents[start.upperBound...]
        let end = try XCTUnwrap(remainder.range(of: "\n    }"))
        return String(remainder[..<end.lowerBound])
    }
}
