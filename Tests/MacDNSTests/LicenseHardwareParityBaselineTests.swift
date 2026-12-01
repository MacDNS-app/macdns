// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Darwin
import Foundation
import IOKit
import Shared
import XCTest

@testable import MacDNSAgent

/// Live-Mac hardware fingerprint parity between macOS IOKit/sysctl in Swift and
/// Rust `license_hardware_macos.rs` + `macdns-license::fingerprint`.
final class LicenseHardwareParityBaselineTests: XCTestCase {
    private static let lowercaseHexCharset = CharacterSet(charactersIn: "0123456789abcdef")

    private struct SwiftHardwareReading: Equatable {
        let platformUUID: String
        let serial: String?
        let modelIdentifier: String
    }

    func testLiveMacHardwareFingerprintMatchesRustAndReachesKeygenWirePayload() async throws {
        let swiftReading = try XCTUnwrap(
            Self.readLiveHardwareIdentity(),
            "Live Mac must expose IOPlatformUUID and hw.model"
        )
        XCTAssertFalse(swiftReading.platformUUID.isEmpty)
        XCTAssertFalse(swiftReading.modelIdentifier.isEmpty)

        let expectedReference = Self.referenceVersionOneSHA256(for: swiftReading)
        let expectedFromRust = try XCTUnwrap(
            LicenseTestOps.fingerprint(
                platformUUID: swiftReading.platformUUID,
                serial: swiftReading.serial,
                modelIdentifier: swiftReading.modelIdentifier
            ),
            "Rust fingerprint_compute must derive a fingerprint from live Mac hardware"
        )
        XCTAssertEqual(expectedFromRust.count, 64)
        XCTAssertTrue(
            expectedFromRust.unicodeScalars.allSatisfy {
                Self.lowercaseHexCharset.contains($0)
            },
            "Fingerprint must be 64 lowercase hexadecimal SHA-256 characters"
        )
        XCTAssertEqual(
            expectedFromRust,
            expectedReference,
            "Rust fingerprint must match the 1.x wire formula byte-for-byte"
        )

        // Verify LicenseManager transmits this exact live fingerprint to Keygen.
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("license-hw-parity-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let observedWireKey = HardwareLockedBox<String?>(nil)
        let signer = LoopbackKeygenSigner()
        let server = try LoopbackHTTPTestServer { request in
            if let json = try? JSONSerialization.jsonObject(with: request.body) as? [String: Any],
                let meta = json["meta"] as? [String: Any],
                let key = meta["key"] as? String
            {
                observedWireKey.set(key)
            }
            return .resetConnection
        }
        defer { server.stop() }

        let session = server.makeRedirectingURLSession()
        defer { session.invalidateAndCancel() }

        let manager = LicenseManager(
            session: session,
            licensePath: dir.appendingPathComponent("license.json"),
            validationWaitTimeout: 5,
            fingerprintProvider: { expectedFromRust },
            verifier: signer.makeVerifier(),
            retryPolicy: LicenseRetryPolicy(maxAttempts: 0),
            trialToken: "test-trial-token"
        )

        _ = await manager.ensureValidLicense()
        XCTAssertEqual(observedWireKey.get(), expectedReference)
    }

    func testRustMacOSHardwareIdentityMatchesSwiftByteForByte() throws {
        let swiftReading = try XCTUnwrap(
            Self.readLiveHardwareIdentity(),
            "Live Mac must expose IOPlatformUUID and hw.model via Swift IOKit/sysctl"
        )
        let rustRaw = try XCTUnwrap(
            LicenseTestOps.readMacOSHardwareIdentity(),
            "Rust hardware_read_macos must read live Mac identity"
        )
        let rustReading = SwiftHardwareReading(
            platformUUID: rustRaw.platformUUID,
            serial: rustRaw.serial,
            modelIdentifier: rustRaw.modelIdentifier
        )

        XCTAssertEqual(rustReading, swiftReading)

        let swiftReferenceFingerprint = Self.referenceVersionOneSHA256(for: swiftReading)
        let rustFingerprint = try XCTUnwrap(
            LicenseTestOps.fingerprint(
                platformUUID: rustReading.platformUUID,
                serial: rustReading.serial,
                modelIdentifier: rustReading.modelIdentifier
            ),
            "Rust fingerprint_compute must derive a fingerprint from Rust hardware reading"
        )
        XCTAssertEqual(rustFingerprint, swiftReferenceFingerprint)
    }

    // MARK: - Live Hardware Reading (reference Swift IOKit/sysctl read)

    private static func readLiveHardwareIdentity() -> SwiftHardwareReading? {
        let platformExpert = IOServiceGetMatchingService(
            kIOMainPortDefault,
            IOServiceMatching("IOPlatformExpertDevice")
        )
        guard platformExpert != 0 else { return nil }
        defer { IOObjectRelease(platformExpert) }

        var unmanagedProperties: Unmanaged<CFMutableDictionary>?
        guard
            IORegistryEntryCreateCFProperties(
                platformExpert,
                &unmanagedProperties,
                kCFAllocatorDefault,
                0
            ) == KERN_SUCCESS,
            let properties = unmanagedProperties?.takeRetainedValue() as? [String: Any],
            let platformUUID = properties[kIOPlatformUUIDKey] as? String,
            let modelIdentifier = readModelIdentifier()
        else {
            return nil
        }

        let serial = properties[kIOPlatformSerialNumberKey] as? String
        return SwiftHardwareReading(
            platformUUID: platformUUID,
            serial: serial,
            modelIdentifier: modelIdentifier
        )
    }

    private static func readModelIdentifier() -> String? {
        var size = 0
        guard sysctlbyname("hw.model", nil, &size, nil, 0) == 0, size > 0 else {
            return nil
        }
        var model = [CChar](repeating: 0, count: size)
        guard sysctlbyname("hw.model", &model, &size, nil, 0) == 0 else {
            return nil
        }
        return String(cString: model)
    }

    private static func referenceVersionOneSHA256(
        for reading: SwiftHardwareReading
    ) -> String {
        var components = [reading.platformUUID]
        if let serial = reading.serial {
            components.append(serial)
        }
        components.append(reading.modelIdentifier)
        let joined = components.joined(separator: "|")
        return SHA256.hash(data: Data(joined.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}

private final class HardwareLockedBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) {
        self.value = value
    }

    func get() -> Value {
        lock.withLock { value }
    }

    func set(_ newValue: Value) {
        lock.withLock { value = newValue }
    }
}
