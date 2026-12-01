// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// When the Rust license core library cannot run, every licensing facade fails
/// closed: hardware fingerprints are unreadable, signatures never verify, disk
/// loads fail and saves/clears return false, the trusted clock is untrusted,
/// fail-closed policy denies service, and the App file fallback denies service.
final class LicenseCoreUnavailableTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    // MARK: - Machine fingerprint policy

    func testFingerprintPolicyFailsClosedWhenCoreUnavailable() async {
        let reading = HardwareIdentityReading(
            platformUUID: "11111111-2222-3333-4444-555555555555",
            serial: .present("C02SERIAL001"),
            modelIdentifier: "Mac15,6"
        )
        XCTAssertNil(
            MachineFingerprintPolicy.fingerprint(for: reading, dylib: unavailable)
        )
        XCTAssertNil(
            MachineFingerprintPolicy.readMacOSHardwareIdentity(dylib: unavailable)
        )

        let resolution = await MachineFingerprintPolicy.resolve(
            read: { reading },
            sleep: { _ in },
            dylib: unavailable
        )
        XCTAssertEqual(resolution, .unreadable)
    }

    // MARK: - Response signature verifier

    func testResponseVerifierFailsClosedWhenCoreUnavailable() throws {
        let verifier = LicenseResponseVerifier(
            accountId: "account-1",
            dylib: unavailable
        )
        let url = try XCTUnwrap(
            URL(string: "https://api.keygen.sh/v1/accounts/account-1/licenses/actions/validate-key")
        )
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        let response = try XCTUnwrap(
            HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: [
                    "Keygen-Signature":
                        "keyid=\"account-1\", algorithm=\"ed25519\", signature=\"AAAA\", headers=\"(request-target) host date digest\"",
                    "Digest": LicenseResponseVerifier.digest(of: Data("{}".utf8)),
                    "Date": "Tue, 14 Nov 2023 22:13:20 GMT",
                ]
            )
        )
        let body = Data("{}".utf8)
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        let responseResult = verifier.verify(
            request: request,
            response: response,
            body: body,
            expectedNonce: 42,
            now: now
        )
        if case .success = responseResult {
            XCTFail("verify(request:response:...) must fail closed when core is unavailable")
        }

        let receipt = LicenseValidationReceipt(
            body: body,
            date: "Tue, 14 Nov 2023 22:13:20 GMT",
            signature:
                "keyid=\"account-1\", algorithm=\"ed25519\", signature=\"AAAA\", headers=\"(request-target) host date digest\""
        )
        let storedResult = verifier.verify(stored: receipt, method: "POST", url: url)
        if case .success = storedResult {
            XCTFail("verify(stored:...) must fail closed when core is unavailable")
        }
    }

    // MARK: - State file store

    func testStateFileStoreFailsClosedWhenCoreUnavailable() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("license-core-unavailable-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = LicenseStateFileStore(
            path: dir.appendingPathComponent("license.json"),
            dylib: unavailable
        )
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        guard case .ioFailure = store.load() else {
            return XCTFail("Expected .ioFailure from load() when core is unavailable")
        }
        XCTAssertFalse(store.save(LicenseState(status: .valid)))

        guard case .ioFailure = store.loadFailClosedState() else {
            return XCTFail("Expected .ioFailure from loadFailClosedState() when core is unavailable")
        }
        XCTAssertFalse(
            store.saveFailClosedState(
                LicenseFailClosedState(reason: .networkGraceExpired, engagedAt: now)
            )
        )
        XCTAssertFalse(store.clearFailClosedState())

        guard case .ioFailure = store.loadAdmissionJournal() else {
            return XCTFail("Expected .ioFailure from loadAdmissionJournal() when core is unavailable")
        }
        XCTAssertFalse(
            store.saveAdmissionJournal(LicenseAdmissionJournalEntry(armedAt: now))
        )
        XCTAssertFalse(store.clearAdmissionJournal())

        guard case .lockFailure = store.loadTrustedTimeMark() else {
            return XCTFail("Expected .lockFailure from loadTrustedTimeMark() when core is unavailable")
        }
        XCTAssertFalse(
            store.saveTrustedTimeMark(LicenseTrustedTimeMark(serverTime: now))
        )
    }

    // MARK: - Trusted clock

    func testTrustedClockFailsClosedWhenCoreUnavailable() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("license-clock-unavailable-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = LicenseStateFileStore(
            path: dir.appendingPathComponent("license.json"),
            dylib: unavailable
        )
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let clock = LicenseTrustedClock(
            store: store,
            wallClock: { now },
            uptime: { 100 },
            dylib: unavailable
        )

        guard case .untrusted = clock.now() else {
            return XCTFail("Trusted clock must return .untrusted when core is unavailable")
        }
    }

    // MARK: - Fail-closed policy, schedule, block reason, API error, retry

    func testFailClosedPolicyAndHelpersFailClosedWhenCoreUnavailable() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let future = now.addingTimeInterval(30 * 24 * 3600)
        let state = LicenseState(status: .valid, expiresAt: future)
        let proof = LicenseOfflineProof(validatedAt: now, expiresAt: future)

        for status: LicenseStatus in [.trial, .valid, .trialExpired, .expired, .invalid, .unknown] {
            XCTAssertFalse(
                LicenseFailClosedPolicy.isRunnableStatus(status, dylib: unavailable)
            )
        }
        XCTAssertNil(
            LicenseFailClosedPolicy.effectiveDeadline(for: state, proof: proof, dylib: unavailable)
        )
        XCTAssertEqual(
            LicenseFailClosedPolicy.graceHoursRemaining(
                state,
                proof: proof,
                now: now,
                dylib: unavailable
            ),
            0
        )
        XCTAssertFalse(
            LicenseFailClosedPolicy.allowsService(state, now: now, dylib: unavailable)
        )
        XCTAssertEqual(
            LicenseValidationSchedule.nextInterval(
                now: now,
                deadline: now.addingTimeInterval(300),
                maxInterval: 3600,
                dylib: unavailable
            ),
            60
        )
        XCTAssertNotNil(
            LicenseBlockReason.message(
                latch: .networkGraceExpired,
                clockTrusted: true,
                dylib: unavailable
            )
        )
        XCTAssertNotNil(
            LicenseBlockReason.message(
                latch: nil,
                clockTrusted: false,
                dylib: unavailable
            )
        )
        XCTAssertEqual(
            KeygenAPIError.errors(
                in: Data(#"{"errors":[{"code":"KEY_TAKEN"}]}"#.utf8),
                dylib: unavailable
            ),
            []
        )
        let retryPolicy = LicenseRetryPolicy(baseDelay: 30, multiplier: 2, maxDelay: 900)
        XCTAssertEqual(
            retryPolicy.delay(forAttempt: 3, dylib: unavailable),
            30
        )
    }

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
            session: LicenseManager.makeLicenseSession(),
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

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let validBody = Data(
            #"{"meta":{"valid":true},"data":{"id":"lic-1","attributes":{"key":"KEY-1"}}}"#.utf8
        )
        if case .protocolFailure = LicenseManager.parseKeyValidationVerdict(
            data: validBody,
            statusCode: 200,
            now: now,
            key: "KEY-1",
            dylib: unavailable
        ) {
            // Expected fail-closed verdict.
        } else {
            XCTFail("parseKeyValidationVerdict must fail closed when core is unavailable")
        }
        if case .protocolFailure = LicenseManager.parseTrialLookupVerdict(
            data: validBody,
            statusCode: 200,
            now: now,
            fingerprint: "fp",
            policyId: LicenseManager.KeygenConfig.trialPolicyId,
            dylib: unavailable
        ) {
            // Expected fail-closed verdict.
        } else {
            XCTFail("parseTrialLookupVerdict must fail closed when core is unavailable")
        }
        XCTAssertNil(
            LicenseManager.offlineProof(
                in: validBody,
                validatedAt: now,
                licenseKey: "KEY-1",
                fingerprint: "fp",
                dylib: unavailable
            )
        )
    }
}
