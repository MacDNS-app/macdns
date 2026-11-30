// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS
@testable import MacDNSAgent
@testable import Shared

/// A brand-new install must always reach the Enable action: the Agent that
/// bootstraps `state.json` and registers the trial is installed by Enable or by
/// the first-run trial step.
/// Every policy on that path is exercised here against a support directory that
/// does not exist yet, which is what a pristine Mac looks like.
@MainActor
final class FreshInstallOnboardingTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("fresh-install-tests-\(UUID().uuidString)")
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
        try super.tearDownWithError()
    }

    func testFreshInstallReachesTheEnableActionWithoutALicenseVerdict() {
        let supportDirectory = directory.appendingPathComponent("MacDNS")
        let stateFile = supportDirectory.appendingPathComponent("state.json")
        let licenseFile = supportDirectory.appendingPathComponent("license.json")

        for error in [XPCError.agentNotResponding, .connectionInterrupted] {
            XCTAssertEqual(
                PersistedStateLoadPolicy.decision(
                    for: error,
                    canUseStateFileFallback:
                        AgentStateFileFallbackPolicy.canUseFallback(for: .notRegistered)
                ),
                .useStateFileFallback
            )
        }

        // The read `AppViewModel.readStateFileFallback` runs, through the
        // configuration core and its `state.json.lock`, which never creates
        // the missing support directory.
        let read = StateFileFallbackRead.read(stateFile: stateFile, dbBasePath: "/macdns-tests/blocklists")
        switch read.outcome {
        case .missing, .ioFailure:
            break
        case .valid, .invalidConfiguration:
            XCTFail("a pristine Mac has no configuration to read: \(read.outcome)")
        }
        XCTAssertTrue(
            AgentSetupRequirementPolicy.requiresAgentSetup(
                stateFile: read.outcome,
                supportDirectoryExists: FileManager.default.fileExists(
                    atPath: supportDirectory.path
                )
            )
        )
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: supportDirectory.path),
            "the App's read must not create the support directory"
        )

        let availability = PersistedStateAvailability.agentSetupRequired
        XCTAssertTrue(availability.showsProtectionToggle)
        XCTAssertTrue(availability.allowsUserEnable)

        let license = LicenseInfoFileFallback(path: licenseFile).load()
        XCTAssertFalse(LicenseEnableGatePolicy.blocksEnable(license.info, agentInstalled: false))
    }

    /// The support directory exists (for example after a license file was
    /// written) but no Agent ever ran, so `state.json` is missing: the core's
    /// read says so and the App still offers only Enable.
    func testMissingStateFileInAnExistingSupportDirectoryRequiresAgentSetup() throws {
        let supportDirectory = directory.appendingPathComponent("MacDNS")
        try FileManager.default.createDirectory(at: supportDirectory, withIntermediateDirectories: true)
        let stateFile = supportDirectory.appendingPathComponent("state.json")

        let read = StateFileFallbackRead.read(stateFile: stateFile, dbBasePath: "/macdns-tests/blocklists")

        guard case .missing = read.outcome else {
            return XCTFail("a missing state.json must read as missing, not \(read.outcome)")
        }
        XCTAssertTrue(
            AgentSetupRequirementPolicy.requiresAgentSetup(stateFile: read.outcome, supportDirectoryExists: true)
        )
        XCTAssertFalse(FileManager.default.fileExists(atPath: stateFile.path), "the App's read must not create state.json")
    }

    /// The first Agent launch on a pristine Mac bootstraps `state.json` with
    /// `isEnabled: false` and the default blocklist profile through the core,
    /// and the App's own read then serves it: after Enable installed the
    /// Agent, the App leaves `agentSetupRequired` even before the Agent
    /// answers XPC.
    func testTheFirstAgentLaunchBootstrapsAStateFileTheAppFallbackReads() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            return XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let supportDirectory = directory.appendingPathComponent("MacDNS")
        XCTAssertFalse(FileManager.default.fileExists(atPath: supportDirectory.path))
        // The Agent's `BlocklistManager` creates `blocklists/` when it is
        // built, so the environment counts as part of the first launch.
        let env = AgentTestEnvironment.isolated(
            stateRoot: supportDirectory,
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
        )
        addTeardownBlock {
            ResolverModule.shared.configurePaths(.live)
        }

        _ = MacDNSAgent(environment: env)

        let read = StateFileFallbackRead.read(stateFile: env.stateFile, dbBasePath: env.blocklistsDir.path)
        guard case .valid(let document) = read else {
            return XCTFail("the bootstrapped state.json must read as valid, not \(read.outcome)")
        }
        XCTAssertEqual(document.config["isEnabled"] as? Bool, false)
        XCTAssertNil(document.config["blocklist"])
        XCTAssertFalse(
            AgentSetupRequirementPolicy.requiresAgentSetup(stateFile: read.outcome, supportDirectoryExists: true)
        )
        let defaults = BlocklistSettings(dbBasePath: env.blocklistsDir.path)
        guard case .valid(let settings) = document.blocklistSettings else {
            return XCTFail("the bootstrapped blocklist settings must reach the App: \(document.blocklistSettings)")
        }
        XCTAssertEqual(settings.enabled, defaults.enabled)
        XCTAssertEqual(settings.categories, defaults.categories)
        XCTAssertEqual(settings.categories.count, 5)
        XCTAssertEqual(settings.dbBasePath, env.blocklistsDir.path)
    }

    /// A first launch whose core gives no answer to `bootstrap_state` writes
    /// neither `state.json` nor `blocklist_settings.json`: a later launch,
    /// with the core answering, still bootstraps a file that reaches Enable.
    func testAFirstLaunchWhoseBootstrapGetsNoAnswerWritesNothing() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            return XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let supportDirectory = directory.appendingPathComponent("MacDNS")
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        addTeardownBlock {
            ResolverModule.shared.configurePaths(.live)
        }
        let silentBootstrap = CoreDylib(
            configAnswer: { meta, doc1, doc2 in
                ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
            },
            storeAnswer: { meta, doc1, doc2 in
                let op = ((try? JSONSerialization.jsonObject(with: meta)) as? [String: Any])?["op"] as? String
                if op == "bootstrap_state" {
                    return .failure(.noAnswer)
                }
                return ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
        let faulted = AgentTestEnvironment.isolated(
            stateRoot: supportDirectory,
            resolverPort: port,
            configCore: silentBootstrap
        )

        _ = MacDNSAgent(environment: faulted)

        XCTAssertFalse(FileManager.default.fileExists(atPath: faulted.stateFile.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: faulted.blocklistSettings.path))

        let env = AgentTestEnvironment.isolated(stateRoot: supportDirectory, resolverPort: port)
        _ = MacDNSAgent(environment: env)

        let read = StateFileFallbackRead.read(stateFile: env.stateFile, dbBasePath: env.blocklistsDir.path)
        guard case .valid(let document) = read else {
            return XCTFail("the later launch must bootstrap a valid state.json, not \(read.outcome)")
        }
        XCTAssertEqual(document.config["isEnabled"] as? Bool, false)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: env.blocklistSettings.path),
            "blocklist settings live only in state.json"
        )
    }

    /// After "Quit and Remove Services" the configuration still exists but no Agent
    /// runs, so an ended trial read from `license.json` must not stop Enable from
    /// reinstalling the Agent that activation needs.
    func testEndedTrialWithoutARunningAgentStillReachesEnable() throws {
        let supportDirectory = directory.appendingPathComponent("MacDNS")
        try FileManager.default.createDirectory(
            at: supportDirectory,
            withIntermediateDirectories: true
        )
        let licenseFile = supportDirectory.appendingPathComponent("license.json")
        try JSONCoding.encoder.encode(
            LicenseState(licenseId: "trial-1", status: .trialExpired)
        ).write(to: licenseFile)

        let license = LicenseInfoFileFallback(path: licenseFile).load()

        XCTAssertEqual(license.info?.status, .trialExpired)
        XCTAssertEqual(license.info?.isServiceAllowed, false)
        XCTAssertFalse(LicenseEnableGatePolicy.blocksEnable(license.info, agentInstalled: false))
    }
}
