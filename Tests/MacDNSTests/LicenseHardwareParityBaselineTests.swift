// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import CryptoKit
import Darwin
import Foundation
import IOKit
import Shared
import XCTest

@testable import MacDNSAgent

/// Live-Mac hardware fingerprint baseline for Slice 2.0.
///
/// Captures the exact macOS IOKit (`IOPlatformUUID`, `IOPlatformSerialNumber`)
/// and `sysctlbyname("hw.model")` derivation used by `LicenseManager` and
/// `MachineFingerprintPolicy`. Slice 2C will assert byte-for-byte equality
/// between this Swift baseline and Rust `hardware_macos.rs`.
final class LicenseHardwareParityBaselineTests: XCTestCase {
    private static let lowercaseHexCharset = CharacterSet(charactersIn: "0123456789abcdef")

    func testLiveMacHardwareFingerprintMatchesPolicyAndIsDeterministic() async throws {
        let initialReading = try XCTUnwrap(
            Self.readLiveHardwareIdentity(),
            "Live Mac must expose IOPlatformUUID and hw.model"
        )
        XCTAssertFalse(initialReading.platformUUID.isEmpty)
        XCTAssertFalse(initialReading.modelIdentifier.isEmpty)

        let expectedFromPolicy = try XCTUnwrap(
            MachineFingerprintPolicy.fingerprint(for: initialReading),
            "MachineFingerprintPolicy must derive a fingerprint from live Mac hardware"
        )
        XCTAssertEqual(expectedFromPolicy.count, 64)
        XCTAssertTrue(
            expectedFromPolicy.unicodeScalars.allSatisfy {
                Self.lowercaseHexCharset.contains($0)
            },
            "Fingerprint must be 64 lowercase hexadecimal SHA-256 characters"
        )
        XCTAssertEqual(
            expectedFromPolicy,
            Self.referenceVersionOneSHA256(for: initialReading),
            "Fingerprint must match the 1.x wire formula byte-for-byte"
        )

        // Repeated live reads through MachineFingerprintPolicy.resolve must be deterministic.
        var observed: [String] = []
        for _ in 0..<5 {
            let resolution = await MachineFingerprintPolicy.resolve(
                read: { Self.readLiveHardwareIdentity() },
                sleep: { seconds in
                    try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                }
            )
            guard case .fingerprint(let fingerprint) = resolution else {
                return XCTFail("Expected deterministic .fingerprint resolution, got \(resolution)")
            }
            observed.append(fingerprint)
        }
        XCTAssertEqual(Set(observed), [expectedFromPolicy])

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
            fingerprintProvider: {
                let resolution = await MachineFingerprintPolicy.resolve(
                    read: { Self.readLiveHardwareIdentity() },
                    sleep: { seconds in
                        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                    }
                )
                if case .fingerprint(let fp) = resolution {
                    return fp
                }
                return nil
            },
            verifier: signer.makeVerifier(),
            retryPolicy: LicenseRetryPolicy(maxAttempts: 0),
            trialToken: "test-trial-token"
        )

        _ = await manager.ensureValidLicense()
        XCTAssertEqual(observedWireKey.get(), expectedFromPolicy)
    }

    func testRustMacOSHardwareIdentityMatchesSwiftByteForByte() throws {
        let swiftReading = try XCTUnwrap(
            Self.readLiveHardwareIdentity(),
            "Live Mac must expose IOPlatformUUID and hw.model via Swift IOKit/sysctl"
        )
        let rustReading = try XCTUnwrap(
            MachineFingerprintPolicy.readMacOSHardwareIdentity(),
            "Rust hardware_read_macos must read live Mac identity"
        )

        XCTAssertEqual(rustReading.platformUUID, swiftReading.platformUUID)
        XCTAssertEqual(rustReading.serial, swiftReading.serial)
        XCTAssertEqual(rustReading.modelIdentifier, swiftReading.modelIdentifier)
        XCTAssertEqual(rustReading, swiftReading)

        let swiftReferenceFingerprint = Self.referenceVersionOneSHA256(for: swiftReading)
        let rustFingerprint = try XCTUnwrap(
            MachineFingerprintPolicy.fingerprint(for: rustReading),
            "Rust fingerprint_compute must derive a fingerprint from Rust hardware reading"
        )
        XCTAssertEqual(rustFingerprint, swiftReferenceFingerprint)
    }

    // MARK: - Live Hardware Reading (mirrors LicenseManager.readHardwareIdentity)

    private static func readLiveHardwareIdentity() -> HardwareIdentityReading? {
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

        let serial: HardwareIdentityReading.Serial
        if let value = properties[kIOPlatformSerialNumberKey] as? String {
            serial = .present(value)
        } else {
            serial = .absent
        }

        return HardwareIdentityReading(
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
        for reading: HardwareIdentityReading
    ) -> String {
        var components = [reading.platformUUID]
        if case .present(let serial) = reading.serial {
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
