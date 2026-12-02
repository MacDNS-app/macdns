// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

final class CaptivePortalDirectDoHWiringTests: XCTestCase {
    func testDetectorUsesDirectProviderProbeWithoutLoopbackOrDig() throws {
        let agentFFI = try source(
            "rust-resolver/crates/macdns-resolver/src/agent_ffi.rs"
        )
        let captiveFFI = try source(
            "rust-resolver/crates/macdns-resolver/src/captive_ffi.rs"
        )
        let rustDetector = try source(
            "rust-resolver/crates/macdns-captive/src/detector.rs"
        )

        XCTAssertTrue(agentFFI.contains("probe_direct_doh_in_process"))
        XCTAssertTrue(
            captiveFFI.contains("probe_direct_doh_in_process")
                || captiveFFI.contains("probe_recursive_resolution")
        )
        for (name, contents) in [
            ("agent_ffi.rs", agentFFI),
            ("captive_ffi.rs", captiveFFI),
            ("detector.rs", rustDetector),
        ] {
            for forbidden in ["Process()", "Command::new"] {
                XCTAssertFalse(
                    contents.contains(forbidden),
                    "\(name) must not derive health from \(forbidden)"
                )
            }
            for forbidden in ["/usr/bin/dig", "@127.0.0.1", "stale from"] {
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

        XCTAssertEqual(rustCallers.sorted(), ["agent_ffi.rs", "captive_ffi.rs", "lib.rs"])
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
        let agentFFI = try source(
            "rust-resolver/crates/macdns-resolver/src/agent_ffi.rs"
        )
        XCTAssertTrue(
            agentFFI.contains("CaptiveConnectivityPolicy::needs_network_dns_probe")
        )
        XCTAssertTrue(agentFFI.contains("probe_network_dns_in_process"))
        XCTAssertTrue(agentFFI.contains("host.dhcp_dns_servers()"))

        let captiveFFI = try source(
            "rust-resolver/crates/macdns-resolver/src/captive_ffi.rs"
        )
        XCTAssertTrue(
            captiveFFI.contains("CaptiveConnectivityPolicy::needs_network_dns_probe")
        )
        XCTAssertTrue(captiveFFI.contains("probe_network_dns_in_process"))

        let handler = try methodBody(
            declaration: "fn handle_network_compatibility_required",
            in: "rust-resolver/crates/macdns-agent/src/captive_orch.rs"
        )
        XCTAssertTrue(handler.contains("self.host.dhcp_dns_servers()"))

        let forward = try source(
            "rust-resolver/crates/macdns-resolver/src/forward.rs"
        )
        XCTAssertTrue(forward.contains("ForwardResolver::build(servers, port)"))
        XCTAssertTrue(forward.contains("opts.cache_size = 0;"))
    }

    func testWakePathOnlyRequestsARecheck() throws {
        let body = try methodBody(
            declaration: "pub fn system_did_wake",
            in: "rust-resolver/crates/macdns-agent/src/captive_orch.rs"
        )

        XCTAssertTrue(body.contains("CaptiveRecheckTrigger::Wake"))
        XCTAssertFalse(body.contains("on_network_change"))
        XCTAssertFalse(body.contains("flush_cache"))
    }

    func testDirectDoHRecoveryKeepsTheProvenProviderPath() throws {
        let body = try methodBody(
            declaration: "fn complete_verified_direct_doh_recovery",
            in: "rust-resolver/crates/macdns-agent/src/captive_orch.rs"
        )

        XCTAssertTrue(body.contains("direct_doh_recovery_step"))
        XCTAssertFalse(body.contains("on_network_change"))
    }

    func testServiceStartRecheckFollowsSessionInstallation() throws {
        let body = try methodBody(
            declaration: "pub fn start_services",
            in: "rust-resolver/crates/macdns-agent/src/lifecycle.rs"
        )
        let session = try XCTUnwrap(
            body.range(of: "self.host.proxy_control_ensure_session();")
        )
        let recheck = try XCTUnwrap(
            body.range(
                of: "CaptiveRecheckTrigger::ServiceStart",
                range: session.upperBound..<body.endIndex
            )
        )

        XCTAssertLessThan(session.lowerBound, recheck.lowerBound)
    }

    func testResolverPreparationStaysBehindTheApprovedBypass() throws {
        let captiveOrch = try source("rust-resolver/crates/macdns-agent/src/captive_orch.rs")
        let body = try methodBody(
            declaration: "fn prepare_resolver_for_captive_probe",
            in: "rust-resolver/crates/macdns-agent/src/captive_orch.rs"
        )

        XCTAssertTrue(body.contains("self.captive_full_bypass_is_authorized()"))
        XCTAssertTrue(
            body.contains("self.start_services(false, None, Some(expected_stop_generation), true)")
        )
        XCTAssertTrue(body.contains("let _prep_guard = PrepGuard(&self.captive_orch.prep_mu);"))
        XCTAssertTrue(captiveOrch.contains("impl Drop for PrepGuard"))
        XCTAssertTrue(captiveOrch.contains(".is_preparing_captive_resolver = false;"))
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
