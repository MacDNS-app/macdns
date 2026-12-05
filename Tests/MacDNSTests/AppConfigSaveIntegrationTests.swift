// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS

@MainActor
final class AppConfigSaveIntegrationTests: XCTestCase {
    func testXPCClientExposesOnlyTypedFullConfigSaveAPI() {
        let typedSave: ([String: Any]) async -> Result<FullConfigSaveResponse, XPCError> =
            XPCClient.shared.saveFullConfigAsync(config:)

        _ = typedSave
    }

    func testApplyAuthoritativeConfigFromSaveRefreshesStatusMessageOutsideTransitions() {
        let viewModel = AppViewModel(withoutStartupForTesting: ())
        viewModel.persistedStateAvailability = .loaded
        viewModel.agentInstalled = true
        viewModel.agentResponding = true
        viewModel.servicesRunning = false
        viewModel.statusMessage = "Ready"

        // Outside an active transition, reverting `isEnabled` back to `true`
        // must recompute statusMessage instead of leaving stale "Ready".
        XCTAssertTrue(
            viewModel.applyAuthoritativeConfigFromSave([
                "configRevision": 2,
                "isEnabled": true,
            ])
        )
        XCTAssertTrue(viewModel.isEnabled)
        XCTAssertEqual(viewModel.statusMessage, "Starting...")

        // While a stop is in flight, keep the transition status until stop completes.
        viewModel.isStoppingDNS = true
        viewModel.statusMessage = "Stopping..."
        XCTAssertTrue(
            viewModel.applyAuthoritativeConfigFromSave([
                "configRevision": 3,
                "isEnabled": false,
            ])
        )
        XCTAssertFalse(viewModel.isEnabled)
        XCTAssertEqual(viewModel.statusMessage, "Stopping...")

        viewModel.isStoppingDNS = false
        viewModel.updateStatusMessage()
        XCTAssertEqual(viewModel.statusMessage, "Ready")
    }

    func testSnapshotBuilderContainsEveryPersistedConfigKey() throws {
        let zone = ForwardZone(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!,
            domain: "corp.example",
            forwardIP: "10.0.0.53"
        )
        let override = DNSOverride(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000002")!,
            domain: "service.example",
            value: "10.0.0.10",
            qtype: "A"
        )
        let allowed = AllowedDomain(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000003")!,
            domain: "allowed.example"
        )
        let rebindingAllowed = AllowedDomain(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000004")!,
            domain: "*.corp.example"
        )

        let snapshot = FullConfigSnapshotBuilder.build(
            isEnabled: true,
            dnssecEnabled: false,
            logQueriesEnabled: true,
            logRepliesEnabled: true,
            prefetchEnabled: false,
            serveExpiredEnabled: false,
            dohProviders: [.cloudflare, .quad9],
            dohDispatchMode: .parallel,
            dnsAnswerRefinementEnabled: false,
            blockDohDotEnabled: false,
            rebindingProtectionEnabled: true,
            rebindingBlockedRanges: [.private172, .loopback],
            rebindingAllowedDomains: [rebindingAllowed],
            queryHistory: QueryHistorySettings(enabled: false, retentionDays: 14, popularCount: 500, popularDays: 14),
            customZones: [zone],
            dnsOverrides: [override],
            allowedDomains: [allowed]
        )

        XCTAssertEqual(
            Set(snapshot.keys),
            Set([
                "isEnabled",
                "dnssecEnabled",
                "logQueriesEnabled",
                "logRepliesEnabled",
                "prefetchEnabled",
                "serveExpiredEnabled",
                "dohProviders",
                "dohDispatchMode",
                "dnsAnswerRefinementEnabled",
                "blockDohDotEnabled",
                "rebindingProtectionEnabled",
                "rebindingBlockedRanges",
                "rebindingAllowedDomains",
                "queryHistoryEnabled",
                "queryHistoryRetentionDays",
                "popularPrefetchCount",
                "popularPrefetchDays",
                "customZones",
                "dnsOverrides",
                "allowlist",
            ])
        )
        XCTAssertEqual(
            snapshot["dohProviders"] as? [String],
            ["cloudflare", "quad9"]
        )
        XCTAssertEqual(
            snapshot["rebindingBlockedRanges"] as? [String],
            ["rfc1918_172", "loopback"]
        )
        XCTAssertEqual(
            (snapshot["rebindingAllowedDomains"] as? [[String: Any]])?.count,
            1
        )
        XCTAssertEqual(
            (snapshot["customZones"] as? [[String: Any]])?.count,
            1
        )
        XCTAssertEqual(
            QueryHistorySettings.persisted(in: snapshot),
            QueryHistorySettings(enabled: false, retentionDays: 14, popularCount: 500, popularDays: 14)
        )
        XCTAssertNil(snapshot["timestamp"])
        XCTAssertNil(snapshot["configRevision"])
    }

    func testFallbackSaveUsesCompareAndSwapRevision() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 2, "value": "old"]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertEqual(revision, 3)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 3)
        XCTAssertEqual(persisted["value"] as? String, "new")
        XCTAssertEqual(persisted["timestamp"] as? Double, 123)
    }

    func testFallbackSaveRejectsRevisionConflict() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 2, "value": "old"]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 1,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertNil(revision)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 2)
        XCTAssertEqual(persisted["value"] as? String, "old")
    }

    func testFallbackSaveRejectsStructurallyInvalidDNSPolicyBeforeCAS() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 2, "value": "old"]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: [
                "value": "new",
                "customZones": [
                    [
                        "id": "not-a-uuid",
                        "domain": "corp.example",
                        "forwardIP": "10.0.0.53",
                        "enabled": true,
                    ]
                ],
            ],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertNil(revision)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 2)
        XCTAssertEqual(persisted["value"] as? String, "old")
    }

    func testFallbackSaveRefusesToDowngradeANewerSchema() throws {
        let stateFile = try temporaryStateFile(
            config: [
                "configRevision": 2,
                "value": "old",
                "schemaVersion": currentStateSchemaVersion + 1,
            ]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertNil(revision)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(persisted["value"] as? String, "old")
        XCTAssertEqual(
            persisted["schemaVersion"] as? Int,
            currentStateSchemaVersion + 1
        )
    }

    func testFallbackSaveKeepsUnknownPersistedFieldsAndStampsTheSchema() throws {
        let stateFile = try temporaryStateFile(
            config: [
                "configRevision": 2,
                "value": "old",
                "fieldFromANewerBuild": "keep-me",
            ]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertEqual(revision, 3)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(persisted["value"] as? String, "new")
        XCTAssertEqual(persisted["fieldFromANewerBuild"] as? String, "keep-me")
        XCTAssertEqual(
            persisted["schemaVersion"] as? Int,
            currentStateSchemaVersion
        )
    }

    func testFallbackSaveRejectsSemanticallyInvalidDNSPolicyBeforeCAS() throws {
        for (name, snapshot) in Self.semanticallyInvalidSnapshots {
            let stateFile = try temporaryStateFile(
                config: ["configRevision": 2, "value": "old"]
            )

            let revision = RevisionAwareConfigFileStore.save(
                snapshot: snapshot,
                expectedRevision: 2,
                stateFile: stateFile,
                timestamp: 123
            )

            XCTAssertNil(revision, "\(name) must not commit")
            let persisted = try loadConfig(from: stateFile)
            XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 2)
            XCTAssertEqual(persisted["value"] as? String, "old")
        }
    }

    func testFallbackSaveAcceptsSemanticallyValidDNSPolicy() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 2, "value": "old"]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: [
                "customZones": [
                    Self.zone(id: 1, domain: "corp.example", forwardIP: "10.0.0.53")
                ],
                "dnsOverrides": [
                    Self.override(id: 2, domain: "host.example", qtype: "A", value: "10.0.0.10"),
                    Self.override(id: 3, domain: "alias.example", qtype: "CNAME", value: "target.example."),
                    Self.override(id: 4, domain: "mail.example", qtype: "MX", value: "10 mx.example."),
                ],
            ],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertEqual(revision, 3)
    }

    func testFallbackSaveKeepsDisabledEntriesOutOfSemanticValidation() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 2, "value": "old"]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: [
                "dnsOverrides": [
                    Self.override(
                        id: 2,
                        domain: "host.example",
                        qtype: "A",
                        value: "not-an-ip",
                        enabled: false
                    )
                ]
            ],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertEqual(
            revision,
            3,
            "the resolver only receives enabled entries, so a disabled entry must not block a save"
        )
    }

    func testFallbackSaveRejectsStructurallyInvalidPersistedDNSPolicy() throws {
        let stateFile = try temporaryStateFile(
            config: [
                "configRevision": 2,
                "value": "old",
                "dnsOverrides": [
                    [
                        "id": "00000000-0000-0000-0000-000000000001",
                        "domain": "host.example",
                        "value": "10.0.0.10",
                        "qtype": "A",
                        "enabled": 1,
                    ]
                ],
            ]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 2,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertNil(revision)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 2)
        XCTAssertEqual(persisted["value"] as? String, "old")
    }

    func testFallbackSaveNormalizesMissingDNSPolicyCollections() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 0, "value": "old"]
        )

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 0,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertEqual(revision, 1)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual((persisted["customZones"] as? [Any])?.count, 0)
        XCTAssertEqual((persisted["dnsOverrides"] as? [Any])?.count, 0)
    }

    func testConcurrentFallbackCASAllowsOnlyOneWriter() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 0, "value": "initial"]
        )
        let resultLock = NSLock()
        var revisions: [ConfigRevision?] = []

        DispatchQueue.concurrentPerform(iterations: 2) { index in
            let revision = RevisionAwareConfigFileStore.save(
                snapshot: ["value": "writer-\(index)"],
                expectedRevision: 0,
                stateFile: stateFile,
                timestamp: TimeInterval(index)
            )
            resultLock.lock()
            revisions.append(revision)
            resultLock.unlock()
        }

        XCTAssertEqual(revisions.compactMap { $0 }, [1])
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 1)
    }

    func testFallbackSaveDoesNotOverwriteInvalidState() throws {
        let stateFile = try temporaryStateFile(
            config: ["configRevision": 0]
        )
        let invalidData = Data("{invalid".utf8)
        try invalidData.write(to: stateFile, options: .atomic)

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 0,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertNil(revision)
        XCTAssertEqual(try Data(contentsOf: stateFile), invalidData)
    }

    func testFallbackSaveCreatesMissingParentDirectory() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let stateFile =
            root
            .appendingPathComponent("nested", isDirectory: true)
            .appendingPathComponent("state.json")
        addTeardownBlock {
            try? FileManager.default.removeItem(at: root)
        }

        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["value": "new"],
            expectedRevision: 0,
            stateFile: stateFile,
            timestamp: 123
        )

        XCTAssertEqual(revision, 1)
        let persisted = try loadConfig(from: stateFile)
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), 1)
        XCTAssertEqual(persisted["value"] as? String, "new")
    }

    /// Same rejection cases `policy.rs` pins for `build_snapshot`, expressed in
    /// `state.json` shape so the App fallback writer is held to the resolver's
    /// contract.
    private static let semanticallyInvalidSnapshots: [(String, [String: Any])] = [
        (
            "invalid A value",
            ["dnsOverrides": [override(id: 1, domain: "host.example", qtype: "A", value: "not-an-ip")]]
        ),
        (
            "unsupported qtype",
            ["dnsOverrides": [override(id: 1, domain: "host.example", qtype: "NOTAREALTYPE", value: "x")]]
        ),
        (
            "invalid MX rdata",
            ["dnsOverrides": [override(id: 1, domain: "host.example", qtype: "MX", value: "99999 mx.example.")]]
        ),
        (
            "canonical duplicate override",
            [
                "dnsOverrides": [
                    override(id: 1, domain: "a.example", qtype: "A", value: "10.0.0.1"),
                    override(id: 2, domain: "A.EXAMPLE.", qtype: "A", value: "10.0.0.2"),
                ]
            ]
        ),
        (
            "CNAME conflict at one owner",
            [
                "dnsOverrides": [
                    override(id: 1, domain: "alias.example", qtype: "CNAME", value: "target.example."),
                    override(id: 2, domain: "alias.example", qtype: "A", value: "10.0.0.1"),
                ]
            ]
        ),
        (
            "invalid forward IP",
            ["customZones": [zone(id: 1, domain: "corp.example", forwardIP: "nope")]]
        ),
        (
            "canonical duplicate forward zone",
            [
                "customZones": [
                    zone(id: 1, domain: "corp.local", forwardIP: "10.0.0.53"),
                    zone(id: 2, domain: "CORP.LOCAL", forwardIP: "10.0.0.54"),
                ]
            ]
        ),
    ]

    private static func override(
        id: Int,
        domain: String,
        qtype: String,
        value: String,
        enabled: Bool = true
    ) -> [String: Any] {
        [
            "id": String(format: "00000000-0000-0000-0000-%012d", id),
            "domain": domain,
            "value": value,
            "qtype": qtype,
            "enabled": enabled,
        ]
    }

    private static func zone(
        id: Int,
        domain: String,
        forwardIP: String,
        enabled: Bool = true
    ) -> [String: Any] {
        [
            "id": String(format: "00000000-0000-0000-0000-%012d", id),
            "domain": domain,
            "forwardIP": forwardIP,
            "enabled": enabled,
        ]
    }

    private func temporaryStateFile(
        config: [String: Any]
    ) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true
        )
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
        }
        let stateFile = directory.appendingPathComponent("state.json")
        let data = try JSONSerialization.data(withJSONObject: config)
        try data.write(to: stateFile, options: .atomic)
        return stateFile
    }

    private func loadConfig(from stateFile: URL) throws -> [String: Any] {
        try XCTUnwrap(
            JSONSerialization.jsonObject(
                with: Data(contentsOf: stateFile)
            ) as? [String: Any]
        )
    }

    func testRebindingPolicyBridgeFailsClosedOnMalformedPersistedValues() throws {
        // Malformed JSON decoded through Foundation (0 instead of false, unknown range, missing enabled).
        let rawJSON = """
            {
                "configRevision": 2,
                "rebindingProtectionEnabled": 0,
                "rebindingBlockedRanges": ["bogus"],
                "rebindingAllowedDomains": [
                    {"id": "00000000-0000-0000-0000-000000000001", "domain": "evil.example"}
                ]
            }
            """
        let config = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(rawJSON.utf8)) as? [String: Any]
        )
        let parsed = RebindingPolicyBridge.parseSettings(from: config)
        XCTAssertTrue(parsed.enabled)
        XCTAssertEqual(parsed.blockedRanges, Set(RebindingRangeID.defaultBlockedRanges))
        XCTAssertTrue(parsed.allowedDomains.isEmpty)

        // Applying that malformed config to AppViewModel must NOT reconstruct an enabled exception.
        let viewModel = AppViewModel(withoutStartupForTesting: ())
        XCTAssertTrue(viewModel.applyAuthoritativeConfigFromSave(config))
        XCTAssertTrue(viewModel.rebindingProtectionEnabled)
        XCTAssertEqual(viewModel.rebindingBlockedRanges, Set(RebindingRangeID.defaultBlockedRanges))
        XCTAssertTrue(viewModel.rebindingAllowedDomains.isEmpty)
        let snapshot = viewModel.buildFullConfigSnapshot()
        XCTAssertEqual((snapshot["rebindingAllowedDomains"] as? [[String: Any]])?.count, 0)

        // Explicit empty range list stays empty (not overwritten with defaults).
        let explicitEmptyJSON = """
            {
                "rebindingProtectionEnabled": true,
                "rebindingBlockedRanges": [],
                "rebindingAllowedDomains": []
            }
            """
        let explicitEmpty = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(explicitEmptyJSON.utf8)) as? [String: Any]
        )
        let parsedEmpty = RebindingPolicyBridge.parseSettings(from: explicitEmpty)
        XCTAssertTrue(parsedEmpty.enabled)
        XCTAssertTrue(parsedEmpty.blockedRanges.isEmpty)

        // Valid non-empty allowedDomains round-trips through the dylib within envelope depth limits.
        let validJSON = """
            {
                "rebindingProtectionEnabled": true,
                "rebindingBlockedRanges": ["rfc1918_10", "cgnat"],
                "rebindingAllowedDomains": [
                    {"id": "00000000-0000-0000-0000-000000000007", "domain": "corp.example", "enabled": true},
                    {"id": "00000000-0000-0000-0000-000000000008", "domain": "*.plex.direct", "enabled": false}
                ]
            }
            """
        let validConfig = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(validJSON.utf8)) as? [String: Any]
        )
        let parsedValid = RebindingPolicyBridge.parseSettings(from: validConfig)
        XCTAssertTrue(parsedValid.enabled)
        XCTAssertEqual(parsedValid.blockedRanges, [.private10, .cgnat])
        XCTAssertEqual(parsedValid.allowedDomains.count, 2)
        XCTAssertEqual(parsedValid.allowedDomains[0].domain, "corp.example")
        XCTAssertTrue(parsedValid.allowedDomains[0].enabled)
        XCTAssertEqual(parsedValid.allowedDomains[1].domain, "*.plex.direct")
        XCTAssertFalse(parsedValid.allowedDomains[1].enabled)
    }

    func testRebindingDomainExceptionIdentityAndCoverageUseRustSemantics() {
        let viewModel = AppViewModel(withoutStartupForTesting: ())
        viewModel.persistedStateAvailability = .loaded
        viewModel.rebindingAllowedDomains = [
            AllowedDomain(domain: "straße.example", enabled: false),
            AllowedDomain(domain: "corp.example", enabled: true),
            AllowedDomain(domain: "*.plex.direct", enabled: true),
        ]

        // Adding strasse.example must NOT re-enable the disabled straße.example entry.
        XCTAssertTrue(viewModel.addRebindingAllowedDomain(domain: "strasse.example"))
        XCTAssertEqual(viewModel.rebindingAllowedDomains.count, 4)
        XCTAssertFalse(viewModel.rebindingAllowedDomains[0].enabled)
        XCTAssertEqual(viewModel.rebindingAllowedDomains[0].domain, "straße.example")
        XCTAssertEqual(viewModel.rebindingAllowedDomains[3].domain, "strasse.example")
        XCTAssertTrue(viewModel.rebindingAllowedDomains[3].enabled)

        // Coverage follows resolver rules (exact + subdomain, wildcard strict subdomain only).
        XCTAssertTrue(viewModel.rebindingAllowStatus(for: "api.corp.example").isCovered)
        XCTAssertTrue(viewModel.rebindingAllowStatus(for: "nas.plex.direct").isCovered)
        XCTAssertFalse(viewModel.rebindingAllowStatus(for: "plex.direct").isCovered)
        XCTAssertFalse(viewModel.rebindingAllowStatus(for: "straße.example").isCovered)

        // Aliased private IP behind an unlisted target is NOT covered until the target is also allowed.
        let aliasRule = "10.0.0.6 (10.0.0.0/8) via elb.cloud.invalid"
        let partial = viewModel.rebindingAllowStatus(for: "app.corp.example", blockRule: aliasRule)
        XCTAssertFalse(partial.isCovered)
        XCTAssertEqual(partial.targetDomain, "elb.cloud.invalid")
        XCTAssertEqual(partial.nextDomainToAllow, "elb.cloud.invalid")

        XCTAssertTrue(viewModel.addRebindingAllowedDomain(domain: "elb.cloud.invalid"))
        let full = viewModel.rebindingAllowStatus(for: "app.corp.example", blockRule: aliasRule)
        XCTAssertTrue(full.isCovered)
        XCTAssertNil(full.nextDomainToAllow)
    }

    func testActivityReloadKeyChangesWithSelectedCategory() {
        let all = ActivitySection.ReloadKey(range: .day, clears: 0, category: nil)
        let rebinding = ActivitySection.ReloadKey(range: .day, clears: 0, category: .rebinding)
        let ads = ActivitySection.ReloadKey(range: .day, clears: 0, category: .blocklist(.adsTracking))
        XCTAssertNotEqual(all, rebinding)
        XCTAssertNotEqual(rebinding, ads)
    }

    func testDoHProviderEndpointHostsAndToggleUseRustMetadataAndRules() {
        XCTAssertEqual(DoHProviderID.cloudflare.endpointHost, "cloudflare-dns.com")
        XCTAssertEqual(DoHProviderID.google.endpointHost, "dns.google")
        XCTAssertEqual(DoHProviderID.quad9.endpointHost, "dns.quad9.net")

        let viewModel = AppViewModel(withoutStartupForTesting: ())
        viewModel.persistedStateAvailability = .loaded
        viewModel.dohProviders = [.cloudflare]
        XCTAssertFalse(viewModel.canDeselectDoHProvider(.cloudflare))
        viewModel.toggleDoHProvider(.cloudflare)
        XCTAssertEqual(viewModel.dohProviders, [.cloudflare])

        viewModel.toggleDoHProvider(.quad9)
        XCTAssertEqual(viewModel.dohProviders, [.cloudflare, .quad9])
        XCTAssertTrue(viewModel.canDeselectDoHProvider(.cloudflare))
    }

    func testAllowlistAddReEnablesDisabledEntryCanonicalizesAndIgnoresDisabledForCoverage() {
        let viewModel = AppViewModel(withoutStartupForTesting: ())
        viewModel.persistedStateAvailability = .loaded
        viewModel.allowedDomains = [
            AllowedDomain(domain: "example.com", enabled: false)
        ]

        // Disabled entry does not count as covered.
        XCTAssertFalse(viewModel.allowlistStatus(for: "example.com").isCovered)
        XCTAssertFalse(viewModel.allowlistStatus(for: "EXAMPLE.COM.").isCovered)

        // Adding a canonically matching domain re-enables the disabled entry instead of duplicating.
        XCTAssertTrue(viewModel.addToAllowlist(domain: "EXAMPLE.COM."))
        XCTAssertEqual(viewModel.allowedDomains.count, 1)
        XCTAssertEqual(viewModel.allowedDomains[0].domain, "example.com")
        XCTAssertTrue(viewModel.allowedDomains[0].enabled)
        XCTAssertTrue(viewModel.allowlistStatus(for: "EXAMPLE.COM.").isCovered)

        // Adding again while already enabled is a no-op with no duplicate.
        XCTAssertTrue(viewModel.addToAllowlist(domain: "example.com"))
        XCTAssertEqual(viewModel.allowedDomains.count, 1)

        // Invalid domains are rejected.
        XCTAssertFalse(viewModel.addToAllowlist(domain: "not a domain"))
        XCTAssertEqual(viewModel.allowedDomains.count, 1)
    }

    func testAllowlistRemoveAndToggleRespectConfigurationMutationBoundary() {
        let viewModel = AppViewModel(withoutStartupForTesting: ())
        let entry = AllowedDomain(domain: "example.com", enabled: true)
        viewModel.allowedDomains = [entry]

        for blockedState in [
            PersistedStateAvailability.loading, .unavailable, .invalidConfiguration, .agentSetupRequired,
        ] {
            viewModel.persistedStateAvailability = blockedState
            viewModel.toggleAllowlistDomain(id: entry.id)
            XCTAssertTrue(viewModel.allowedDomains[0].enabled, "toggle blocked in \(blockedState)")
            viewModel.removeFromAllowlist(id: entry.id)
            XCTAssertEqual(viewModel.allowedDomains.count, 1, "remove blocked in \(blockedState)")
        }

        viewModel.persistedStateAvailability = .loaded
        viewModel.toggleAllowlistDomain(id: entry.id)
        XCTAssertFalse(viewModel.allowedDomains[0].enabled)
        viewModel.removeFromAllowlist(id: entry.id)
        XCTAssertTrue(viewModel.allowedDomains.isEmpty)
    }

    func testApplyPersistedConfigClearsAllowlistWhenKeyIsAbsent() {
        let viewModel = AppViewModel(withoutStartupForTesting: ())
        viewModel.allowedDomains = [AllowedDomain(domain: "stale.example", enabled: true)]

        let failure = viewModel.applyPersistedConfig(["isEnabled": false])
        XCTAssertNil(failure)
        XCTAssertTrue(viewModel.allowedDomains.isEmpty)
    }
}
