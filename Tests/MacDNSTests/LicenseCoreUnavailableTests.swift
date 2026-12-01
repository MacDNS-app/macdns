// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// When the Rust license core library cannot run, every live Swift licensing
/// facade fails closed: `LicenseInfoFileFallback` denies service,
/// `LicenseManager` denies admission and rejects activation, and `LicenseOp`
/// returns a core failure. Also pins Swift Codable wire compatibility for
/// `LicenseState` and `LicenseInfo`.
final class LicenseCoreUnavailableTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    // MARK: - App file fallback

    func testInfoFileFallbackFailsClosedWhenCoreUnavailable() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("license-fallback-unavailable-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let licensePath = dir.appendingPathComponent("license.json")
        let validState = LicenseState(
            status: .valid,
            expiresAt: Date().addingTimeInterval(30 * 24 * 3600)
        )
        let data = try JSONCoding.encoder.encode(validState)
        try data.write(to: licensePath)

        let outcome = LicenseInfoFileFallback(path: licensePath, dylib: unavailable).load()
        XCTAssertEqual(outcome.info?.isServiceAllowed, false)
    }

    // MARK: - LicenseManager engine facade

    func testLicenseManagerFacadeFailsClosedWhenCoreUnavailable() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("license-manager-unavailable-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let manager = LicenseManager(
            session: URLSession(configuration: .ephemeral),
            licensePath: dir.appendingPathComponent("license.json"),
            fingerprintProvider: { "test-fp" },
            dylib: unavailable
        )

        let ensured = await manager.ensureValidLicense()
        XCTAssertFalse(ensured)
        let allowed = await manager.isServiceAllowed()
        XCTAssertFalse(allowed)
        XCTAssertFalse(manager.cachedServiceAllowed())
        let info = await manager.getLicenseInfo()
        XCTAssertFalse(info.isServiceAllowed)
        let validated = await manager.validateLicense()
        XCTAssertFalse(validated.isServiceAllowed)
        let activation = await manager.activateLicense(key: "KEY-1")
        if case .error = activation {
            // Expected fail-closed activation result.
        } else {
            XCTFail("activateLicense must return .error when core is unavailable, got \(activation)")
        }
    }

    func testLicenseOpFailsClosedWhenCoreUnavailable() {
        let result = LicenseOp.run(["op": "hardware_read_macos"], dylib: unavailable)
        if case .success = result {
            XCTFail("LicenseOp.run must fail when core dylib is unavailable")
        }
    }

    // MARK: - Swift Codable wire compatibility

    func testLicenseInfoDecodesWithoutABlockReason() throws {
        let legacy = try JSONCoding.encoder.encode(
            LicenseInfo(
                status: .trial,
                statusDescription: "Trial active",
                isServiceAllowed: true
            )
        )
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: legacy) as? [String: Any]
        )
        object.removeValue(forKey: "blockReason")
        let data = try JSONSerialization.data(withJSONObject: object)
        let legacyDecoded = try JSONCoding.decoder.decode(LicenseInfo.self, from: data)
        XCTAssertNil(legacyDecoded.blockReason)
    }

    func testLicenseInfoCarriesTheBlockReason() throws {
        let withReason = LicenseInfo(
            status: .valid,
            statusDescription: "Licensed",
            isServiceAllowed: false,
            blockReason: "reason"
        )
        let roundTripped = try JSONCoding.decoder.decode(
            LicenseInfo.self,
            from: JSONCoding.encoder.encode(withReason)
        )
        XCTAssertEqual(roundTripped.blockReason, "reason")
    }

    func testLicenseStateNeverEncodesFingerprintAndDecodesLegacyFormats() throws {
        let encoded = try JSONCoding.encoder.encode(
            LicenseState(licenseKey: "key", status: .valid)
        )
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        XCTAssertNil(object["machineFingerprint"])
        XCTAssertNil(object["machineFingerprintVersion"])

        let pinned = Data(
            #"{"status":"valid","licenseKey":"key","machineFingerprint":"forged","machineFingerprintVersion":1}"#
                .utf8
        )
        let decodedPinned = try JSONCoding.decoder.decode(LicenseState.self, from: pinned)
        XCTAssertEqual(decodedPinned.status, .valid)
        XCTAssertEqual(decodedPinned.licenseKey, "key")

        let withoutReactivation = Data(
            #"{"licenseKey":"paid-key","licenseId":"license-1","machineId":"machine-1","status":"valid"}"#
                .utf8
        )
        let decodedLegacy = try JSONCoding.decoder.decode(
            LicenseState.self, from: withoutReactivation
        )
        XCTAssertNil(decodedLegacy.machineReactivationPending)
    }
}
