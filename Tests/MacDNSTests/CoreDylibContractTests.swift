// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Contract tests for `CoreDylib` (F0-03): single `dlopen` owner, 100% symbol
/// coverage across `Sources/` + retained ABI exports, cold-load concurrency and
/// missing -> restored recovery, stopped-resolver allowlist/history,
/// same-port init -> stats -> shutdown -> restart, and port-0 UDP+TCP queries.
final class CoreDylibContractTests: XCTestCase {
    private static let subprocessModeEnvKey = "MACDNS_COREDYLIB_SUBPROCESS_MODE"
    private static let subprocessResultFileEnvKey = "MACDNS_COREDYLIB_SUBPROCESS_RESULT"

    // MARK: - Subprocess driver (no-op unless invoked by parent test)

    func testSubprocessCoreDylibDriver() throws {
        guard let mode = ProcessInfo.processInfo.environment[Self.subprocessModeEnvKey],
            !mode.isEmpty
        else {
            return
        }
        let resultPath = ProcessInfo.processInfo.environment[Self.subprocessResultFileEnvKey]

        func writeOutcome(_ dict: [String: Any]) {
            guard let resultPath,
                let data = try? JSONSerialization.data(withJSONObject: dict)
            else { return }
            try? data.write(to: URL(fileURLWithPath: resultPath), options: .atomic)
        }

        switch mode {
        case "missing-path":
            let first = CoreDylib.shared.ensureLoaded()
            let firstError: String
            switch first {
            case .success:
                firstError = "unexpected-success"
            case .failure(let err):
                firstError = err.localizedDescription
            }
            let handleCachedAfterMissing = CoreDylib.shared.currentLoadedPath != nil
            let lastErrorPresent = CoreDylib.shared.lastError != nil

            setenv("MACDNS_TEST_DYLIB_PATH", "/nonexistent/macdns/libmacdns_resolver.dylib", 1)
            let second = CoreDylib.shared.ensureLoaded()
            let secondError: String
            switch second {
            case .success:
                secondError = "unexpected-success"
            case .failure(let err):
                secondError = err.localizedDescription
            }
            let handleCachedAfterBadPath = CoreDylib.shared.currentLoadedPath != nil

            writeOutcome([
                "firstError": firstError,
                "handleCachedAfterMissing": handleCachedAfterMissing,
                "lastErrorPresent": lastErrorPresent,
                "secondError": secondError,
                "handleCachedAfterBadPath": handleCachedAfterBadPath,
            ])

        case "cold-concurrent":
            let threadCount = 16
            let group = DispatchGroup()
            let lock = NSLock()
            let startGate = DispatchSemaphore(value: 0)
            var pointers: [UInt] = []
            var errors: [String] = []

            for _ in 0..<threadCount {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    startGate.wait()
                    switch CoreDylib.shared.ensureLoaded() {
                    case .success(let ptr):
                        lock.withLock { pointers.append(UInt(bitPattern: ptr)) }
                    case .failure(let err):
                        lock.withLock { errors.append(err.localizedDescription) }
                    }
                    group.leave()
                }
            }
            for _ in 0..<threadCount {
                startGate.signal()
            }
            group.wait()

            let missingSymbolIsNil = CoreDylib.shared.rawSymbol("dns_nonexistent_symbol_xyz") == nil
            let knownSymbolPresent = CoreDylib.shared.rawSymbol("dns_lifecycle_state") != nil

            writeOutcome([
                "pointerCount": pointers.count,
                "uniquePointerCount": Set(pointers).count,
                "errorCount": errors.count,
                "loadedPathPresent": CoreDylib.shared.currentLoadedPath != nil,
                "lastErrorNil": CoreDylib.shared.lastError == nil,
                "missingSymbolIsNil": missingSymbolIsNil,
                "knownSymbolPresent": knownSymbolPresent,
            ])

        case "maintenance-timer-after-recovery", "maintenance-timer-stopped-before-recovery":
            let restoredPath = try XCTUnwrap(ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"])
            let sink = ResolverLogLineSink()
            ResolverModule.setResolverLogLineLogger(sink)
            defer { ResolverModule.resetResolverLogLineLoggerToLive() }

            setenv("MACDNS_TEST_DYLIB_PATH", "/nonexistent/macdns/libmacdns_resolver.dylib", 1)
            ResolverModule.shared.startMaintenanceTimer()
            let loadedAtBoot = CoreDylib.shared.currentLoadedPath != nil
            if mode == "maintenance-timer-stopped-before-recovery" {
                ResolverModule.shared.stopMaintenanceTimer()
            }

            setenv("MACDNS_TEST_DYLIB_PATH", restoredPath, 1)
            let recovered = ResolverModule.shared.canApplyResolverOptions(.default)
            let armedByRecovery = sink.contains(Self.maintenanceTimerStartedLine)

            // Proves the sink observes the line, so `armedByRecovery == false`
            // in the stop mode cannot come from a silent log pipeline.
            ResolverModule.shared.startMaintenanceTimer()
            let armedByExplicitStart = sink.contains(Self.maintenanceTimerStartedLine)
            ResolverModule.shared.stopMaintenanceTimer()

            writeOutcome([
                "loadedAtBoot": loadedAtBoot,
                "recovered": recovered,
                "armedByRecovery": armedByRecovery,
                "armedByExplicitStart": armedByExplicitStart,
            ])

        default:
            XCTFail("Unknown subprocess mode: \(mode)")
        }
    }

    private static let maintenanceTimerStartedLine = "maintenance timer started"

    /// Captures the Rust log lines that `ResolverModule.load()` routes through
    /// its log callback. Rust writes them from its own threads.
    private final class ResolverLogLineSink: ResolverLogLineLogging, @unchecked Sendable {
        private let lock = NSLock()
        private var lines: [String] = []

        func error(_ message: String) { append(message) }
        func warning(_ message: String) { append(message) }
        func info(_ message: String) { append(message) }
        func debug(_ message: String) { append(message) }

        func contains(_ fragment: String) -> Bool {
            lock.withLock { lines.contains { $0.contains(fragment) } }
        }

        private func append(_ line: String) {
            lock.withLock { lines.append(line) }
        }
    }

    // MARK: - Source-level and ABI contract tests

    func testReleaseBuildIgnoresTestDylibPathOverrideAndHasNoAppSideEffects() throws {
        let source = try readRepositoryFile("Sources/Shared/CoreDylib.swift")
        let codeOnly =
            source
            .components(separatedBy: "\n")
            .map { line -> String in
                if let commentRange = line.range(of: "//") {
                    return String(line[..<commentRange.lowerBound])
                }
                return line
            }
            .joined(separator: "\n")

        XCTAssertTrue(codeOnly.contains("#if DEBUG"))
        XCTAssertTrue(codeOnly.contains("#else"))
        XCTAssertTrue(codeOnly.contains("RTLD_LAZY | RTLD_LOCAL"))
        XCTAssertFalse(codeOnly.contains("dlclose"), "CoreDylib must never dlclose")
        XCTAssertFalse(codeOnly.contains("handle = nil"), "CoreDylib must never clear handle")
        XCTAssertFalse(codeOnly.contains("AgentLogger"), "CoreDylib must have zero AgentLogger side effects")

        let debugStart = try XCTUnwrap(codeOnly.range(of: "#if DEBUG"))
        let elseRange = try XCTUnwrap(codeOnly.range(of: "#else", range: debugStart.upperBound..<codeOnly.endIndex))
        let endifRange = try XCTUnwrap(codeOnly.range(of: "#endif", range: elseRange.upperBound..<codeOnly.endIndex))
        let debugBlock = String(codeOnly[debugStart.upperBound..<elseRange.lowerBound])
        let releaseBlock = String(codeOnly[elseRange.upperBound..<endifRange.lowerBound])

        XCTAssertTrue(debugBlock.contains("MACDNS_TEST_DYLIB_PATH"))
        XCTAssertFalse(
            releaseBlock.contains("MACDNS_TEST_DYLIB_PATH"),
            "Release builds must ignore MACDNS_TEST_DYLIB_PATH"
        )
        XCTAssertTrue(releaseBlock.contains("PathResolver.resolverDylib"))
    }

    func testAllProductionSymbolsInSourcesPlusRetainedExportsResolveInDebugDylib() throws {
        let extractedSymbols = try extractProductionSymbolsFromSources()
        XCTAssertFalse(extractedSymbols.isEmpty, "must discover sym(\"...\") calls in Sources/")

        let testHooksInSources = extractedSymbols.filter { $0.hasPrefix("dns_test_") }
        XCTAssertTrue(
            testHooksInSources.isEmpty,
            "Production Sources/ must never reference dns_test_* symbols: \(testHooksInSources)"
        )

        var requiredSymbols = Set(extractedSymbols)
        requiredSymbols.insert("dns_snapshot_cache")

        let loadResult = CoreDylib.shared.ensureLoaded()
        switch loadResult {
        case .success:
            break
        case .failure(let error):
            XCTFail("CoreDylib failed to load debug dylib: \(error.localizedDescription)")
            return
        }

        var missing: [String] = []
        for symbol in requiredSymbols.sorted() where CoreDylib.shared.rawSymbol(symbol) == nil {
            missing.append(symbol)
        }
        XCTAssertTrue(
            missing.isEmpty,
            "Debug dylib is missing production/retained symbols: \(missing)"
        )
    }

    func testColdLoadMissingPathAndBadPathProduceActionableErrorWithoutCaching() throws {
        let outcome = try runSubprocess(mode: "missing-path", clearDylibEnv: true)
        let firstError = try XCTUnwrap(outcome["firstError"] as? String)
        let secondError = try XCTUnwrap(outcome["secondError"] as? String)

        XCTAssertTrue(
            firstError.contains("make test-swift"),
            "missing dylib error must point to make test-swift: \(firstError)"
        )
        XCTAssertEqual(outcome["handleCachedAfterMissing"] as? Bool, false)
        XCTAssertEqual(outcome["lastErrorPresent"] as? Bool, true)
        XCTAssertTrue(
            secondError.contains("dlopen failed"),
            "bad path error must report dlopen failure: \(secondError)"
        )
        XCTAssertEqual(outcome["handleCachedAfterBadPath"] as? Bool, false)
    }

    func testMissingResourcesThenRestoredDylibRecoversInSameProcess() throws {
        let debugDylibPath = try requireDebugDylibPath()
        let tempDir = try makeTempDir()
        let macOSDir = tempDir.appendingPathComponent("Contents/MacOS", isDirectory: true)
        let resourcesDir = tempDir.appendingPathComponent("Contents/Resources", isDirectory: true)
        try FileManager.default.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resourcesDir, withIntermediateDirectories: true)

        let fakeExecutablePath = macOSDir.appendingPathComponent("MacDNSAgent").path
        let expectedResourcesDir = resourcesDir.path
        let expectedDylibPath = resourcesDir.appendingPathComponent("libmacdns_resolver.dylib").path

        let dylib = CoreDylib(pathProvider: {
            guard
                let resolvedResources = PathResolver.resolveResourcesDirectory(
                    bundleResourcePath: nil,
                    executablePath: fakeExecutablePath
                )
            else {
                return .failure(
                    .libraryNotFound(
                        path: expectedDylibPath,
                        message: "libmacdns_resolver.dylib not found under '\(expectedResourcesDir)'"
                    )
                )
            }
            return .success(
                (resolvedResources as NSString).appendingPathComponent("libmacdns_resolver.dylib")
            )
        })

        // Before the dylib is present, resolution and ensureLoaded() must fail without caching.
        XCTAssertNil(
            PathResolver.resolveResourcesDirectory(
                bundleResourcePath: nil,
                executablePath: fakeExecutablePath
            )
        )
        switch dylib.ensureLoaded() {
        case .success:
            XCTFail("ensureLoaded() must fail when libmacdns_resolver.dylib is missing")
        case .failure:
            break
        }
        XCTAssertNil(dylib.currentLoadedPath)
        XCTAssertNotNil(dylib.lastError)

        // Restore the dylib into Contents/Resources and verify same-process recovery.
        try FileManager.default.copyItem(atPath: debugDylibPath, toPath: expectedDylibPath)

        XCTAssertEqual(
            PathResolver.resolveResourcesDirectory(
                bundleResourcePath: nil,
                executablePath: fakeExecutablePath
            ),
            expectedResourcesDir
        )
        switch dylib.ensureLoaded() {
        case .success(let handle):
            XCTAssertNotNil(handle)
        case .failure(let error):
            XCTFail("ensureLoaded() must recover once dylib is restored: \(error.localizedDescription)")
        }
        XCTAssertEqual(dylib.currentLoadedPath, expectedDylibPath)
        XCTAssertNil(dylib.lastError)
        XCTAssertNotNil(
            dylib.rawSymbol("dns_lifecycle_state"),
            "restored dylib must resolve dns_lifecycle_state in the same process"
        )
    }

    /// The Agent asks for the hourly snapshot timer once, at boot. A boot-time
    /// load failure must keep that request pending until the first successful
    /// load, or the timer stays disarmed for the rest of the process.
    func testMaintenanceTimerRequestedBeforeDylibLoadsArmsOnFirstSuccessfulLoad() throws {
        let dylibPath = try requireDebugDylibPath()
        let outcome = try runSubprocess(
            mode: "maintenance-timer-after-recovery",
            clearDylibEnv: false,
            overrideDylibPath: dylibPath
        )
        XCTAssertEqual(outcome["loadedAtBoot"] as? Bool, false)
        XCTAssertEqual(outcome["recovered"] as? Bool, true)
        XCTAssertEqual(
            outcome["armedByRecovery"] as? Bool, true,
            "the first successful load must arm the timer requested while the dylib was missing"
        )
    }

    func testMaintenanceTimerStoppedBeforeDylibLoadsStaysDisarmedAfterLoad() throws {
        let dylibPath = try requireDebugDylibPath()
        let outcome = try runSubprocess(
            mode: "maintenance-timer-stopped-before-recovery",
            clearDylibEnv: false,
            overrideDylibPath: dylibPath
        )
        XCTAssertEqual(outcome["loadedAtBoot"] as? Bool, false)
        XCTAssertEqual(outcome["recovered"] as? Bool, true)
        XCTAssertEqual(
            outcome["armedByRecovery"] as? Bool, false,
            "a stop before the first successful load must clear the pending timer request"
        )
        XCTAssertEqual(outcome["armedByExplicitStart"] as? Bool, true)
    }

    func testColdLoadConcurrencyReturnsSingleStableHandleAndNilForMissingSymbol() throws {
        let dylibPath = try requireDebugDylibPath()
        let outcome = try runSubprocess(
            mode: "cold-concurrent",
            clearDylibEnv: false,
            overrideDylibPath: dylibPath
        )

        XCTAssertEqual(outcome["pointerCount"] as? Int, 16)
        XCTAssertEqual(outcome["uniquePointerCount"] as? Int, 1)
        XCTAssertEqual(outcome["errorCount"] as? Int, 0)
        XCTAssertEqual(outcome["loadedPathPresent"] as? Bool, true)
        XCTAssertEqual(outcome["lastErrorNil"] as? Bool, true)
        XCTAssertEqual(outcome["missingSymbolIsNil"] as? Bool, true)
        XCTAssertEqual(outcome["knownSymbolPresent"] as? Bool, true)
    }

    func testInitReadyStatsShutdownRestartSamePortAndStoppedAllowlistHistory() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LocalBlocklistTestServer(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        try env.ensureDirectoriesExist()

        let module = ResolverModule(paths: env.resolverPaths)
        defer {
            _ = module.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        try TestResolverHooks.installLoopbackHooks(
            dohServer: dohServer,
            blocklistServer: blocklistServer
        )

        // Stopped-resolver allowlist and history operations must succeed before init.
        XCTAssertTrue(module.isStopped())
        XCTAssertEqual(module.boundPort(), 0)
        XCTAssertTrue(module.setAllowlistPath(env.allowlistDB))
        XCTAssertTrue(module.replaceAllowedDomains(["allow-stopped.example"]))
        switch module.listAllowedDomains() {
        case .success(let domains):
            XCTAssertEqual(domains, ["allow-stopped.example"])
        case .failure(let err):
            XCTFail("listAllowedDomains failed while stopped: \(err)")
        }

        XCTAssertTrue(module.configureHistory(.default))
        let historyReq = try QueryHistoryRequest(.status).encoded()
        let historyResp = module.queryHistory(historyReq)
        let historyObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: historyResp) as? [String: Any]
        )
        XCTAssertNotEqual(historyObj["status"] as? String, "error")
        XCTAssertTrue(
            historyObj["status"] as? String == "disabled" || historyObj["status"] as? String == "ok",
            "unexpected stopped history status: \(historyObj)"
        )

        // First session: init -> ready -> stats -> shutdown
        try module.start(port: port, options: .default)
        XCTAssertTrue(module.isRunning())
        XCTAssertEqual(module.lifecycleState(), .serving)
        XCTAssertEqual(module.boundPort(), port)
        let firstSession = module.currentSessionGeneration()
        XCTAssertGreaterThan(firstSession, 0)
        XCTAssertNotNil(module.statsSnapshot())

        XCTAssertTrue(module.stop(force: true))
        XCTAssertTrue(module.isStopped())
        XCTAssertEqual(module.boundPort(), 0)
        XCTAssertEqual(module.currentSessionGeneration(), 0)

        // Immediate restart on the exact same port.
        try module.start(port: port, options: .default)
        XCTAssertTrue(module.isRunning())
        XCTAssertEqual(module.lifecycleState(), .serving)
        XCTAssertEqual(module.boundPort(), port)
        let secondSession = module.currentSessionGeneration()
        XCTAssertGreaterThan(secondSession, firstSession)
        XCTAssertNotNil(module.statsSnapshot())

        XCTAssertTrue(module.stop(force: true))
        XCTAssertTrue(module.isStopped())
        XCTAssertEqual(module.boundPort(), 0)
    }

    func testPortZeroBindsEphemeralPortAndServesRealUDPAndTCPQueries() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LocalBlocklistTestServer(tempDir: tempDir)
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: 0)
        try env.ensureDirectoriesExist()

        let module = ResolverModule(paths: env.resolverPaths)
        defer {
            _ = module.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        try TestResolverHooks.installLoopbackHooks(
            dohServer: dohServer,
            blocklistServer: blocklistServer
        )

        try module.start(port: 0, options: .default)
        XCTAssertTrue(module.isRunning())
        XCTAssertEqual(module.lifecycleState(), .serving)

        let boundPort = module.boundPort()
        XCTAssertGreaterThan(boundPort, 0, "port: 0 must bind an ephemeral non-zero port")

        let udpReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "udp-port0.private.macdns-test.com",
                port: boundPort
            ),
            "UDP A query to 127.0.0.1:\(boundPort) must return a reply"
        )
        XCTAssertEqual(udpReply[3] & 0x0F, 0, "UDP A query must return NOERROR")
        XCTAssertEqual(
            LoopbackDNSQueryClient.parseARecords(from: udpReply),
            [[93, 184, 216, 34]],
            "UDP A answer must match controlled local DoH upstream"
        )

        let tcpReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendTCPAQuery(
                domain: "tcp-port0.private.macdns-test.com",
                port: boundPort
            ),
            "TCP A query (2-byte length prefix) to 127.0.0.1:\(boundPort) must return a reply"
        )
        XCTAssertEqual(tcpReply[3] & 0x0F, 0, "TCP A query must return NOERROR")
        XCTAssertEqual(
            LoopbackDNSQueryClient.parseARecords(from: tcpReply),
            [[93, 184, 216, 34]],
            "TCP A answer must match controlled local DoH upstream"
        )

        let queriedNames = dohServer.queriedNames()
        XCTAssertTrue(
            queriedNames.contains("udp-port0.private.macdns-test.com"),
            "UDP query must hit local DoH upstream, got: \(queriedNames)"
        )
        XCTAssertTrue(
            queriedNames.contains("tcp-port0.private.macdns-test.com"),
            "TCP query must hit local DoH upstream, got: \(queriedNames)"
        )

        XCTAssertTrue(module.stop(force: true))
        XCTAssertTrue(module.isStopped())
        XCTAssertEqual(module.boundPort(), 0)
    }

    // MARK: - Helpers

    private var repositoryRoot: URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            url.deleteLastPathComponent()
        }
        return url
    }

    private func readRepositoryFile(_ relativePath: String) throws -> String {
        try String(
            contentsOf: repositoryRoot.appendingPathComponent(relativePath),
            encoding: .utf8
        )
    }

    private func requireDebugDylibPath() throws -> String {
        if let envPath = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"],
            !envPath.isEmpty,
            FileManager.default.fileExists(atPath: envPath)
        {
            return envPath
        }
        let fallback =
            repositoryRoot
            .appendingPathComponent("rust-resolver/target/debug/libmacdns_resolver.dylib").path
        if FileManager.default.fileExists(atPath: fallback) {
            return fallback
        }
        let message = "Debug libmacdns_resolver.dylib not found; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH"
        XCTFail(message)
        throw NSError(
            domain: "CoreDylibContractTests",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }

    private func extractProductionSymbolsFromSources() throws -> [String] {
        let sourcesDir = repositoryRoot.appendingPathComponent("Sources")
        let enumerator = try XCTUnwrap(
            FileManager.default.enumerator(at: sourcesDir, includingPropertiesForKeys: nil)
        )
        let regex = try NSRegularExpression(pattern: #"\bsym\s*\(\s*"([^"]+)"\s*\)"#)
        var symbols: [String] = []
        for case let file as URL in enumerator where file.pathExtension == "swift" {
            let text = try String(contentsOf: file, encoding: .utf8)
            let range = NSRange(text.startIndex..<text.endIndex, in: text)
            for match in regex.matches(in: text, range: range) {
                if let r = Range(match.range(at: 1), in: text) {
                    symbols.append(String(text[r]))
                }
            }
        }
        return symbols
    }

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-coredylib-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: dir)
        }
        return dir
    }

    private func runSubprocess(
        mode: String,
        clearDylibEnv: Bool,
        overrideDylibPath: String? = nil
    ) throws -> [String: Any] {
        let tempDir = try makeTempDir()
        let resultFile = tempDir.appendingPathComponent("outcome.json")

        let xctestExecutable = ProcessInfo.processInfo.arguments[0]
        let bundlePath = Bundle(for: Self.self).bundlePath

        let process = Process()
        process.executableURL = URL(fileURLWithPath: xctestExecutable)
        process.arguments = [
            "-XCTest",
            "MacDNSTests.CoreDylibContractTests/testSubprocessCoreDylibDriver",
            bundlePath,
        ]

        var env = ProcessInfo.processInfo.environment
        env[Self.subprocessModeEnvKey] = mode
        env[Self.subprocessResultFileEnvKey] = resultFile.path
        if clearDylibEnv {
            env.removeValue(forKey: "MACDNS_TEST_DYLIB_PATH")
        } else if let overrideDylibPath {
            env["MACDNS_TEST_DYLIB_PATH"] = overrideDylibPath
        }
        process.environment = env

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        try process.run()
        process.waitUntilExit()

        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertEqual(
            process.terminationStatus,
            0,
            "subprocess driver (\(mode)) failed:\n\(output)"
        )

        let data = try Data(contentsOf: resultFile)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }
}
