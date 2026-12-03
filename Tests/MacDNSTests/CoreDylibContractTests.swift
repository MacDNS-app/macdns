// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Contract tests for `CoreDylib` (F0-03): single `dlopen` owner, every
/// symbol `Sources/` binds resolves in the debug dylib, cold-load concurrency
/// and missing -> restored recovery.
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
                "missingSymbolIsNil": missingSymbolIsNil,
                "knownSymbolPresent": knownSymbolPresent,
            ])

        default:
            XCTFail("Unknown subprocess mode: \(mode)")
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

    func testAllProductionSymbolsInSourcesResolveInDebugDylib() throws {
        let extractedSymbols = try extractProductionSymbolsFromSources()
        XCTAssertFalse(extractedSymbols.isEmpty, "must discover sym(\"...\") calls in Sources/")

        let testHooksInSources = extractedSymbols.filter { $0.hasPrefix("dns_test_") }
        XCTAssertTrue(
            testHooksInSources.isEmpty,
            "Production Sources/ must never reference dns_test_* symbols: \(testHooksInSources)"
        )

        let requiredSymbols = Set(extractedSymbols)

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
            "Debug dylib is missing production symbols: \(missing)"
        )
    }

    /// The other direction of `verify_build` in `Sources/MacDNS/Makefile`, on
    /// every test run instead of only on a release build: apart from the
    /// `dns_test_*` hooks, the dylib exports exactly what `Sources/` binds.
    func testDebugDylibExportsOnlyWhatSourcesBindPlusTestHooks() throws {
        let dylibPath = try requireDebugDylibPath()
        let bound = Set(try extractProductionSymbolsFromSources())

        let nm = Process()
        nm.executableURL = URL(fileURLWithPath: "/usr/bin/nm")
        nm.arguments = ["-gU", dylibPath]
        let pipe = Pipe()
        nm.standardOutput = pipe
        try nm.run()
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        nm.waitUntilExit()
        XCTAssertEqual(nm.terminationStatus, 0, "nm -gU failed for \(dylibPath)")

        let exported = Set(
            output.split(separator: "\n").compactMap { line -> String? in
                let fields = line.split(separator: " ")
                guard fields.count == 3, fields[1] == "T", fields[2].hasPrefix("_dns_") else { return nil }
                return String(fields[2].dropFirst())
            }
        )
        XCTAssertFalse(exported.isEmpty, "nm found no dns_* export in \(dylibPath)")
        let unbound = exported.filter { !$0.hasPrefix("dns_test_") && !bound.contains($0) }
        XCTAssertEqual(unbound.sorted(), [], "dns_* exports no Sources/ sym(\"...\") binds")
        XCTAssertEqual(bound.subtracting(exported).sorted(), [], "symbols Sources/ binds that the dylib does not export")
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
        XCTAssertNotNil(
            dylib.rawSymbol("dns_lifecycle_state"),
            "restored dylib must resolve dns_lifecycle_state in the same process"
        )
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
        XCTAssertEqual(outcome["missingSymbolIsNil"] as? Bool, true)
        XCTAssertEqual(outcome["knownSymbolPresent"] as? Bool, true)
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
