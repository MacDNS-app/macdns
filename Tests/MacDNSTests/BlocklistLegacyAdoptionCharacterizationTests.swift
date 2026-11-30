// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Gate 2A characterization of the blocklist bootstrap (Fatia 1D, rows
/// 2A-S1 to 2A-S8): how `StateFileBlocklistSettingsStore.bootstrapSettings()`
/// adopts the legacy `blocklist_settings.json` when the `blocklist` fragment
/// of `state.json` is malformed, and what it leaves on disk.
///
/// Where Fatia 1D approved a different outcome than the code before it
/// (decision 4, Q5, Q7 of the 1D plan), the assertions hold the approved one:
/// the legacy file goes once `state.json` holds usable settings, and a legacy
/// file above the grammar's ceilings is never adopted.
final class BlocklistLegacyAdoptionCharacterizationTests: XCTestCase {
    /// Not a dictionary, so `BlocklistSettingsTransactionPolicy.persisted`
    /// reads the fragment as `.malformed`.
    private static let malformedFragment = "not a blocklist"

    // MARK: - 2A-S1

    /// The legacy settings land in `state.json` with `db_base_path` replaced
    /// by this machine's directory and every `nxdomain` action, in any case
    /// and in disabled categories too, turned into `null`.
    func testMalformedFragmentAdoptsTheLegacyProjectionNormalized() throws {
        let environment = try makeEnvironment()
        try writeState(environment, blocklist: Self.malformedFragment)
        let legacy = BlocklistSettings(
            enabled: false,
            categories: [
                CategoryConfig(
                    name: "Ads & Tracking Normal", identifier: "ads_tracking", level: "multi",
                    action: "NXDOMAIN", enabled: false),
                CategoryConfig(
                    name: "Malware & Security Pro", identifier: "malware_security", level: "tif.medium",
                    action: "nxdomain"),
                CategoryConfig(
                    name: "Gambling Pro", identifier: "gambling", level: "gambling", action: "localhost"),
            ],
            dbBasePath: "/legacy/elsewhere/blocklists"
        )
        try writeLegacy(environment, legacy)
        let revisionBefore = try XCTUnwrap(revision(environment))

        environment.store.bootstrapSettings()

        var expected = legacy
        expected.dbBasePath = environment.blocklistsDir
        expected.categories[0].action = "null"
        expected.categories[1].action = "null"
        XCTAssertEqual(try persistedSettings(environment), expected)
        XCTAssertEqual(environment.store.settings(), expected)
        XCTAssertNil(try rawFragment(environment)["db_base_path"], "db_base_path is never user configuration")
        XCTAssertEqual(revision(environment), revisionBefore + 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: environment.legacyFile.path))
    }

    // MARK: - 2A-S2

    func testMalformedFragmentKeepsTheLegacyLastUpdated() throws {
        let environment = try makeEnvironment()
        try writeState(environment, blocklist: Self.malformedFragment)
        var legacy = BlocklistSettings(
            categories: [CategoryConfig(name: "Ads & Tracking Normal", identifier: "ads_tracking", level: "multi")],
            dbBasePath: environment.blocklistsDir
        )
        legacy.lastUpdated = Date(timeIntervalSinceReferenceDate: 812_345_678.5)
        try writeLegacy(environment, legacy)

        environment.store.bootstrapSettings()

        XCTAssertEqual(try persistedSettings(environment), legacy)
        XCTAssertEqual(try rawFragment(environment)["last_updated"] as? Double, 812_345_678.5)
    }

    // MARK: - 2A-S3

    /// The legacy file is read with the strict `Codable` grammar of
    /// `BlocklistSettings`: a missing member is not filled with a default, so
    /// the whole file is ignored and the default profile is written.
    func testMalformedFragmentWithAnIncompleteLegacyProjectionWritesTheDefaultProfile() throws {
        let category: [String: Any] = [
            "name": "Malware & Security Pro", "identifier": "malware_security", "level": "tif.medium",
            "action": "null", "enabled": true,
        ]
        let complete: [String: Any] = [
            "enabled": true,
            "db_base_path": "/legacy/blocklists",
            "categories": [category],
        ]
        var withoutBasePath = complete
        withoutBasePath["db_base_path"] = nil
        let withoutCategoryMember = { (member: String) -> [String: Any] in
            var incomplete = category
            incomplete[member] = nil
            var legacy = complete
            legacy["categories"] = [incomplete]
            return legacy
        }
        // Control: the complete file is adopted, so each case below falls
        // back only because of the member it lacks.
        let control = try makeEnvironment()
        try writeState(control, blocklist: Self.malformedFragment)
        try JSONSerialization.data(withJSONObject: complete).write(to: control.legacyFile)
        control.store.bootstrapSettings()
        XCTAssertEqual(
            try persistedSettings(control)?.categories.map(\.identifier),
            ["malware_security"]
        )

        let cases: [String: [String: Any]] = [
            "no db_base_path": withoutBasePath,
            "category without action": withoutCategoryMember("action"),
            "category without enabled": withoutCategoryMember("enabled"),
        ]
        for (label, legacy) in cases {
            let environment = try makeEnvironment()
            try writeState(environment, blocklist: Self.malformedFragment)
            try JSONSerialization.data(withJSONObject: legacy).write(to: environment.legacyFile)

            environment.store.bootstrapSettings()

            let defaults = BlocklistSettings(dbBasePath: environment.blocklistsDir)
            XCTAssertEqual(try persistedSettings(environment), defaults, label)
            XCTAssertEqual(environment.store.settings(), defaults, label)
        }
    }

    // MARK: - 2A-S4

    func testMalformedFragmentWithoutALegacyFileWritesTheDefaultProfile() throws {
        let environment = try makeEnvironment()
        try writeState(environment, blocklist: Self.malformedFragment)
        let revisionBefore = try XCTUnwrap(revision(environment))

        environment.store.bootstrapSettings()

        let defaults = BlocklistSettings(dbBasePath: environment.blocklistsDir)
        XCTAssertEqual(try persistedSettings(environment), defaults)
        XCTAssertEqual(environment.store.settings(), defaults)
        XCTAssertEqual(revision(environment), revisionBefore + 1)
    }

    // MARK: - 2A-S5

    /// A legacy projection above 128 categories is invalid, so the default
    /// profile is written and the legacy file removed.
    func testMalformedFragmentWithALegacyProjectionAboveTheCategoryCeiling() throws {
        let environment = try makeEnvironment()
        try writeState(environment, blocklist: Self.malformedFragment)
        try writeLegacy(
            environment,
            BlocklistSettings(
                categories: (0...128).map {
                    CategoryConfig(name: "Category \($0)", identifier: "category_\($0)", level: "multi")
                },
                dbBasePath: environment.blocklistsDir
            )
        )

        environment.store.bootstrapSettings()

        XCTAssertEqual(try persistedSettings(environment), BlocklistSettings(dbBasePath: environment.blocklistsDir))
        XCTAssertFalse(FileManager.default.fileExists(atPath: environment.legacyFile.path))
    }

    // MARK: - 2A-S6

    /// A legacy file above the scheduler's 1 MiB ceiling whose settings are
    /// small: whitespace pads it past the limit. It is invalid, so the default
    /// profile is written and the legacy file removed.
    func testMalformedFragmentWithALegacyProjectionAboveOneMebibyte() throws {
        let environment = try makeEnvironment()
        try writeState(environment, blocklist: Self.malformedFragment)
        let legacy = BlocklistSettings(
            enabled: false,
            categories: [
                CategoryConfig(name: "Malware & Security Pro", identifier: "malware_security", level: "tif.medium")
            ],
            dbBasePath: environment.blocklistsDir
        )
        var legacyBytes = try JSONCoding.encoder.encode(legacy)
        legacyBytes.append(Data(repeating: UInt8(ascii: " "), count: 1024 * 1024 + 1 - legacyBytes.count))
        XCTAssertEqual(legacyBytes.count, 1024 * 1024 + 1)
        try legacyBytes.write(to: environment.legacyFile)

        environment.store.bootstrapSettings()

        XCTAssertEqual(try persistedSettings(environment), BlocklistSettings(dbBasePath: environment.blocklistsDir))
        XCTAssertEqual(environment.store.settings(), BlocklistSettings(dbBasePath: environment.blocklistsDir))
        XCTAssertFalse(FileManager.default.fileExists(atPath: environment.legacyFile.path))
    }

    // MARK: - 2A-S7

    /// A `state.json` this build may not read leaves both files with their
    /// bytes and modification dates.
    func testUnreadableOrOversizedStateLeavesBothFilesUntouched() throws {
        for unreadable in [false, true] {
            let label = unreadable ? "mode 000" : "16 MiB + 1"
            let environment = try makeEnvironment()
            if unreadable {
                try writeState(environment, blocklist: Self.malformedFragment)
            } else {
                var bytes = try stateData(blocklist: Self.malformedFragment)
                bytes.append(Data(repeating: UInt8(ascii: " "), count: 16 * 1024 * 1024 + 1 - bytes.count))
                XCTAssertEqual(bytes.count, 16 * 1024 * 1024 + 1)
                try bytes.write(to: environment.stateFile)
            }
            try writeLegacy(environment, BlocklistSettings(categories: [], dbBasePath: "/legacy/blocklists"))
            let stateBytes = try Data(contentsOf: environment.stateFile)
            let legacyBytes = try Data(contentsOf: environment.legacyFile)
            // A later write must show up as a different date.
            Thread.sleep(forTimeInterval: 0.02)
            let stateDate = try modificationDate(environment.stateFile)
            let legacyDate = try modificationDate(environment.legacyFile)
            if unreadable {
                try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: environment.stateFile.path)
            }

            environment.store.bootstrapSettings()

            if unreadable {
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: environment.stateFile.path)
            }
            XCTAssertEqual(try Data(contentsOf: environment.stateFile), stateBytes, label)
            XCTAssertEqual(try Data(contentsOf: environment.legacyFile), legacyBytes, label)
            XCTAssertEqual(try modificationDate(environment.stateFile), stateDate, label)
            XCTAssertEqual(try modificationDate(environment.legacyFile), legacyDate, label)
        }
    }

    // MARK: - 2A-S8

    /// After a bootstrap that ends with an in-limit fragment in `state.json`,
    /// written now or already there, the legacy file is gone.
    func testSuccessfulBootstrapRewritesTheLegacyFile() throws {
        let stale = BlocklistSettings(
            categories: [CategoryConfig(name: "Adult Content", identifier: "adult", level: "nsfw")],
            dbBasePath: "/legacy/blocklists"
        )
        let saved = BlocklistSettings(
            enabled: false,
            categories: [CategoryConfig(name: "Ads & Tracking Normal", identifier: "ads_tracking", level: "multi")],
            dbBasePath: "unused"
        )
        for fragment in [nil, BlocklistSettingsTransactionPolicy.fragment(for: saved)] {
            let label = fragment == nil ? "missing fragment" : "valid fragment"
            let environment = try makeEnvironment()
            try writeState(environment, blocklist: fragment)
            try writeLegacy(environment, stale)

            environment.store.bootstrapSettings()

            var expected = fragment == nil ? BlocklistSettings() : saved
            expected.dbBasePath = environment.blocklistsDir
            XCTAssertEqual(try persistedSettings(environment), expected, label)
            XCTAssertFalse(FileManager.default.fileExists(atPath: environment.legacyFile.path), label)
        }
    }

    // MARK: - Helpers

    private struct Environment {
        let store: StateFileBlocklistSettingsStore
        let stateFile: URL
        let legacyFile: URL
        let blocklistsDir: String
    }

    private func makeEnvironment() throws -> Environment {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-legacy-adoption-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: root)
        }
        let stateFile = root.appendingPathComponent("state.json")
        let legacyFile = root.appendingPathComponent("blocklist_settings.json")
        let blocklistsDir = root.appendingPathComponent("blocklists").path
        return Environment(
            store: StateFileBlocklistSettingsStore(
                stateFile: stateFile,
                projectionFile: legacyFile,
                blocklistsDir: blocklistsDir
            ),
            stateFile: stateFile,
            legacyFile: legacyFile,
            blocklistsDir: blocklistsDir
        )
    }

    /// A current-schema document at revision 5 with `blocklist` set to
    /// `fragment`, or without the key when `fragment` is nil.
    private func stateData(blocklist fragment: Any?) throws -> Data {
        var document = ConfigSchemaPolicy.stamped(FullConfigNormalizationPolicy.defaults())
        document["configRevision"] = 5
        document[BlocklistSettingsTransactionPolicy.stateKey] = fragment
        return try JSONSerialization.data(withJSONObject: document, options: [.sortedKeys])
    }

    private func writeState(_ environment: Environment, blocklist fragment: Any?) throws {
        try stateData(blocklist: fragment).write(to: environment.stateFile)
    }

    private func writeLegacy(_ environment: Environment, _ settings: BlocklistSettings) throws {
        try JSONCoding.encoder.encode(settings).write(to: environment.legacyFile)
    }

    private func document(_ environment: Environment) throws -> [String: Any] {
        let data = try Data(contentsOf: environment.stateFile)
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func rawFragment(_ environment: Environment) throws -> [String: Any] {
        try XCTUnwrap(try document(environment)[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any])
    }

    /// The settings `state.json` holds, read with this machine's directory.
    private func persistedSettings(_ environment: Environment) throws -> BlocklistSettings? {
        let persisted = BlocklistSettingsTransactionPolicy.persisted(
            in: try document(environment),
            dbBasePath: environment.blocklistsDir
        )
        guard case .valid(let settings) = persisted else {
            XCTFail("state.json must hold valid blocklist settings, found \(persisted)")
            return nil
        }
        return settings
    }

    private func revision(_ environment: Environment) -> ConfigRevision? {
        guard let document = try? document(environment) else { return nil }
        return ConfigRevisionPolicy.revision(from: document)
    }

    private func modificationDate(_ url: URL) throws -> Date {
        try XCTUnwrap(try FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date)
    }
}
