// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// End-to-end Swift/Rust boundary tests for the AgentEngine's scheduled update
/// checker (`NetworkReadyGate` deferral, HTTP redirect through
/// `MacOSURLSessionTransport`, cached `getUpdateInfo`, and `updateAvailable`
/// Darwin notification). Scheduling and retry-policy unit tests live in
/// `macdns-agent/src/update_checker.rs`.
final class UpdateCheckSchedulingPolicyTests: XCTestCase {
    func testAgentUpdateCheckerWaitsForNetworkReadyFollowsRedirectAndNotifies() async throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let appcastXML = """
            <?xml version="1.0" encoding="utf-8"?>
            <rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
              <channel>
                <title>MacDNS</title>
                <item>
                  <title>Version 2.9.0</title>
                  <sparkle:shortVersionString>2.9.0</sparkle:shortVersionString>
                  <sparkle:version>290</sparkle:version>
                  <enclosure url="https://example.com/MacDNS-2.9.0.dmg" length="1024" type="application/octet-stream" />
                </item>
              </channel>
            </rss>
            """
        let server = try LoopbackHTTPTestServer { req in
            if req.path == "/redirect-appcast.xml" {
                return .reply(
                    status: 302,
                    headers: ["Location": "/final-appcast.xml"],
                    body: Data()
                )
            }
            return .reply(
                status: 200,
                headers: ["Content-Type": "application/xml"],
                body: Data(appcastXML.utf8)
            )
        }
        defer { server.stop() }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-update-check-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let notifier = RecordingAgentReadinessNotifier()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            updateCheckerEnabled: true,
            appcastFeedURL: "\(server.baseURL.absoluteString)/redirect-appcast.xml",
            currentBundleVersion: "2.8.0",
            readinessNotifier: notifier
        )
        let agent = MacDNSAgent(environment: env)

        try await Task.sleep(for: .milliseconds(150))
        XCTAssertTrue(
            server.recordedRequests().isEmpty,
            "scheduled update check must not fire before NetworkReadyGate releases"
        )

        XCTAssertTrue(agent.markNetworkReadyForTesting(reason: "test-update-check"))

        let deadline = Date().addingTimeInterval(5.0)
        var cachedInfo: UpdateInfo?
        while Date() < deadline {
            cachedInfo = await readUpdateInfo(agent)
            if cachedInfo != nil && notifier.postedNames.contains(DarwinNotifications.updateAvailable as String) {
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }

        let info = try XCTUnwrap(cachedInfo, "cached update info must populate after network-ready")
        XCTAssertEqual(info.currentVersion, "2.8.0")
        XCTAssertEqual(info.latestVersion, "2.9.0")
        XCTAssertTrue(info.isUpdateAvailable)
        XCTAssertTrue(
            notifier.postedNames.contains(DarwinNotifications.updateAvailable as String),
            "updateAvailable notification must fire once a newer appcast version is discovered"
        )
        XCTAssertEqual(
            server.recordedRequests().map(\.path),
            ["/redirect-appcast.xml", "/final-appcast.xml"]
        )
    }

    private func readUpdateInfo(_ agent: MacDNSAgent) async -> UpdateInfo? {
        await withCheckedContinuation { continuation in
            agent.getUpdateInfo { data in
                guard let data, let info = try? JSONDecoder().decode(UpdateInfo.self, from: data) else {
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: info)
            }
        }
    }
}
